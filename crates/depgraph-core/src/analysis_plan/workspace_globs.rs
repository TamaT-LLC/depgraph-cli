//! The patterns of `workspaces` and of pnpm-workspace.yaml. The Web worker
//! applies the same rules in `workspace-globs.ts`, and both are tested with
//! `fixtures/web-workspace-globs-v1.json`. The worker reports the patterns that
//! are ignored here because their meaning is not certain.

const MAX_PATTERN_LENGTH: usize = 4_096;
const MAX_EXPANDED_PATTERNS: usize = 1_024;

/// The patterns of one workspace, with their braces expanded into the segments
/// of each path.
pub(super) struct WorkspaceGlobs {
    included: Vec<Vec<String>>,
    excluded: Vec<Vec<String>>,
}

pub(super) fn workspace_globs(patterns: &[String]) -> WorkspaceGlobs {
    let (excluded, included) = patterns
        .iter()
        .partition::<Vec<_>, _>(|pattern| pattern.starts_with('!') && !pattern.starts_with("!("));
    WorkspaceGlobs {
        included: included
            .into_iter()
            .flat_map(|pattern| expanded_paths(pattern))
            .collect(),
        excluded: excluded
            .into_iter()
            .flat_map(|pattern| expanded_paths(&pattern[1..]))
            .collect(),
    }
}

/// Exclusions are absolute for ownership: a later positive pattern does not
/// re-admit a package that the workspace declaration excludes.
pub(super) fn workspace_includes(globs: &WorkspaceGlobs, path: &str) -> bool {
    let path = path.split('/').collect::<Vec<_>>();
    let matches =
        |paths: &[Vec<String>]| paths.iter().any(|segments| segments_match(segments, &path));
    matches(&globs.included) && !matches(&globs.excluded)
}

fn expanded_paths(pattern: &str) -> Vec<Vec<String>> {
    if pattern.encode_utf16().count() > MAX_PATTERN_LENGTH || is_unsupported(pattern) {
        return Vec::new();
    }
    expand_braces(pattern)
        .iter()
        .flatten()
        .filter_map(|pattern| pattern_segments(pattern))
        .collect()
}

/// Package managers, or their versions, disagree on extglobs, ranges such as
/// `{1..3}`, `[!a]`, `[[:alpha:]]`, and escapes.
fn is_unsupported(pattern: &str) -> bool {
    let has_range = pattern.split('{').skip(1).any(|rest| {
        rest.split_once('}')
            .is_some_and(|(inner, _)| !inner.contains(',') && inner.contains(".."))
    });
    has_range
        || [
            "\\", "!(", "@(", "+(", "*(", "?(", "[!", "[[:", "[[.", "[[=",
        ]
        .iter()
        .any(|syntax| pattern.contains(syntax))
}

/// The start, the end and the choices of a group in braces.
type BraceGroup<'a> = (usize, usize, Vec<&'a str>);

/// The group that `{` at `start` opens. Braces without a comma are plain text.
fn brace_group_at(pattern: &str, start: usize) -> Option<BraceGroup<'_>> {
    let mut choices = Vec::new();
    let mut depth = 0_usize;
    let mut from = start + 1;
    for (offset, ch) in pattern[start..].char_indices() {
        let index = start + offset;
        match ch {
            '{' => depth += 1,
            '}' => depth -= 1,
            _ => {}
        }
        let closes = depth == 0;
        if closes || (ch == ',' && depth == 1) {
            choices.push(&pattern[from..index]);
            from = index + 1;
        }
        if closes {
            return (choices.len() > 1).then_some((start, index, choices));
        }
    }
    None
}

/// `None` when the pattern stands for too many others.
fn expand_braces(pattern: &str) -> Option<Vec<String>> {
    let mut pending = vec![pattern.to_owned()];
    let mut expanded = Vec::new();
    while let Some(current) = pending.pop() {
        let group = current
            .match_indices('{')
            .find_map(|(start, _)| brace_group_at(&current, start));
        if let Some((start, end, choices)) = group {
            let (before, after) = (&current[..start], &current[end + 1..]);
            pending.extend(
                choices
                    .iter()
                    .map(|choice| format!("{before}{choice}{after}")),
            );
        } else {
            expanded.push(current);
        }
        if pending.len() + expanded.len() > MAX_EXPANDED_PATTERNS {
            return None;
        }
    }
    Some(expanded)
}

/// The segments below the workspace root, or `None` for a path that leaves it.
fn pattern_segments(pattern: &str) -> Option<Vec<String>> {
    let mut segments = Vec::new();
    for segment in pattern.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop()?;
            }
            _ => segments.push(segment.to_owned()),
        }
    }
    Some(segments)
}

enum Token {
    Run,
    Any,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

impl Token {
    fn accepts(&self, ch: char) -> bool {
        match self {
            Token::Run | Token::Any => true,
            Token::Literal(literal) => *literal == ch,
            Token::Class { negated, ranges } => {
                ranges
                    .iter()
                    .any(|(first, last)| (*first..=*last).contains(&ch))
                    != *negated
            }
        }
    }
}

fn character_class(members: &[char]) -> Token {
    let negated = members.first() == Some(&'^');
    let mut rest = &members[usize::from(negated)..];
    let mut ranges = Vec::new();
    while let [first, tail @ ..] = rest {
        if let ['-', last, tail @ ..] = tail {
            ranges.push((*first, *last));
            rest = tail;
        } else {
            ranges.push((*first, *first));
            rest = tail;
        }
    }
    Token::Class { negated, ranges }
}

/// Where the class that `[` at `start` opens ends. `]` as the first member is
/// plain text.
fn class_end(characters: &[char], start: usize) -> Option<usize> {
    let from = start
        + if characters.get(start + 1) == Some(&'^') {
            3
        } else {
            2
        };
    let offset = characters.get(from..)?.iter().position(|ch| *ch == ']')?;
    Some(from + offset)
}

fn tokenize(segment: &str) -> Vec<Token> {
    let characters = segment.chars().collect::<Vec<_>>();
    let mut tokens = Vec::new();
    let mut index = 0;
    while let Some(&ch) = characters.get(index) {
        let end = (ch == '[').then(|| class_end(&characters, index)).flatten();
        tokens.push(match (end, ch) {
            (Some(end), _) => character_class(&characters[index + 1..end]),
            (None, '*') => Token::Run,
            (None, '?') => Token::Any,
            (None, _) => Token::Literal(ch),
        });
        index = end.unwrap_or(index) + 1;
    }
    tokens
}

/// Whether the steps match all values. A repeating step matches any run of the
/// values that it accepts. The table keeps this from backtracking.
fn matches_in_order<S, V: Copy>(
    steps: &[S],
    values: &[V],
    repeats: impl Fn(&S) -> bool,
    accepts: impl Fn(&S, V) -> bool,
) -> bool {
    let mut matched = vec![false; values.len() + 1];
    matched[0] = true;
    for step in steps {
        let repeats = repeats(step);
        let mut next = vec![repeats && matched[0]];
        for (index, value) in values.iter().enumerate() {
            next.push(if repeats {
                matched[index + 1] || (next[index] && accepts(step, *value))
            } else {
                matched[index] && accepts(step, *value)
            });
        }
        matched = next;
    }
    matched[values.len()]
}

fn segment_matches(segment: &str, name: &str) -> bool {
    let name_characters = name.chars().collect::<Vec<_>>();
    (!name.starts_with('.') || segment.starts_with('.'))
        && matches_in_order(
            &tokenize(segment),
            &name_characters,
            |token| matches!(token, Token::Run),
            Token::accepts,
        )
}

fn segments_match(segments: &[String], path: &[&str]) -> bool {
    matches_in_order(
        segments,
        path,
        |segment| *segment == "**",
        |segment, name| match segment.as_str() {
            "**" => !name.starts_with('.'),
            _ => segment_matches(segment, name),
        },
    )
}

#[cfg(test)]
mod tests {
    use serde::Deserialize;

    use super::{workspace_globs, workspace_includes};

    #[derive(Deserialize)]
    struct Table {
        directories: Vec<String>,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        patterns: Vec<String>,
        members: Vec<String>,
    }

    #[test]
    fn workspace_patterns_select_the_members_of_the_shared_table() -> serde_json::Result<()> {
        let table: Table = serde_json::from_str(include_str!(
            "../../../../fixtures/web-workspace-globs-v1.json"
        ))?;
        assert!(!table.cases.is_empty());
        for Case { patterns, members } in &table.cases {
            let globs = workspace_globs(patterns);
            let selected = table
                .directories
                .iter()
                .filter(|directory| workspace_includes(&globs, directory))
                .collect::<Vec<_>>();
            assert_eq!(selected, members.iter().collect::<Vec<_>>(), "{patterns:?}");
        }
        Ok(())
    }

    #[test]
    fn hostile_workspace_patterns_are_bounded() {
        let braces = "{a,b}".repeat(400);
        let stars = format!("{}b", "*a".repeat(1_000));
        let nested = "{".repeat(4_000);
        let name = "a".repeat(255);
        for pattern in [braces, stars, nested, "a".repeat(5_000)] {
            assert!(!workspace_includes(&workspace_globs(&[pattern]), &name));
        }
    }
}
