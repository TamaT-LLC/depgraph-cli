//! The patterns of `workspaces` and of pnpm-workspace.yaml. The Web worker
//! applies the same rules in `workspace-globs.ts`, and both are tested with
//! `fixtures/web-workspace-globs-v1.json`. The worker reports the patterns that
//! are not supported and are ignored here.

/// Each `{` and `[` may be read to the end of the pattern.
const MAX_BRACKETS: usize = 32;
/// In UTF-16, as the worker counts.
const MAX_PATTERN_LENGTH: usize = 4_096;
/// The UTF-16 length that expanding the braces of one workspace may write.
const MAX_EXPANDED_LENGTH: usize = 16_384;
/// The same with the patterns that turn out not to fit, which leave
/// `MAX_EXPANDED_LENGTH` to the others.
const MAX_ATTEMPTED_LENGTH: usize = 16 * MAX_EXPANDED_LENGTH;

struct ExpansionBudget {
    remaining: usize,
    attempts: usize,
}

impl Default for ExpansionBudget {
    fn default() -> Self {
        Self {
            remaining: MAX_EXPANDED_LENGTH,
            attempts: MAX_ATTEMPTED_LENGTH,
        }
    }
}

/// Stands for the patterns of a declaration that was not read. It is never
/// applied, so any package below the workspace may be a member.
pub(super) const UNREAD_WORKSPACE: &str = "\\";

/// The patterns of one workspace, with their braces expanded into the segments
/// of each path.
pub(super) struct WorkspaceGlobs {
    included: Vec<Vec<String>>,
    excluded: Vec<Vec<String>>,
    /// Whether a pattern that is no exclusion was ignored, at least in part.
    has_unsupported_inclusion: bool,
}

pub(super) fn workspace_globs(patterns: &[String]) -> WorkspaceGlobs {
    let mut globs = WorkspaceGlobs {
        included: Vec::new(),
        excluded: Vec::new(),
        has_unsupported_inclusion: false,
    };
    let mut budget = ExpansionBudget::default();
    for pattern in patterns {
        let exclusion = excluded_pattern(pattern);
        let is_exclusion = exclusion.is_some();
        let paths = if is_exclusion {
            &mut globs.excluded
        } else {
            &mut globs.included
        };
        let expanded = expanded_paths(exclusion.unwrap_or(pattern), &mut budget);
        globs.has_unsupported_inclusion |= !is_exclusion && expanded.contains(&None);
        paths.extend(expanded.into_iter().flatten());
    }
    globs
}

/// The pattern after the `!` of an exclusion. `!(a)` is an extglob, and `!!a`
/// can include.
fn excluded_pattern(pattern: &str) -> Option<&str> {
    pattern
        .strip_prefix('!')
        .filter(|pattern| !pattern.starts_with(['(', '!']))
}

/// Exclusions are absolute for ownership: a later positive pattern does not
/// re-admit a package that the workspace declaration excludes.
pub(super) fn workspace_includes(globs: &WorkspaceGlobs, path: &str) -> bool {
    any_path_matches(&globs.included, path) && !any_path_matches(&globs.excluded, path)
}

/// Whether an unsupported pattern may select a directory that is not a member.
pub(super) fn workspace_may_include(globs: &WorkspaceGlobs, path: &str) -> bool {
    globs.has_unsupported_inclusion && !any_path_matches(&globs.excluded, path)
}

fn any_path_matches(patterns: &[Vec<String>], path: &str) -> bool {
    let path = path.split('/').collect::<Vec<_>>();
    patterns
        .iter()
        .any(|segments| segments_match(segments, &path))
}

/// The paths of one pattern without its `!`, with `None` for each part that is
/// not supported.
fn expanded_paths(pattern: &str, budget: &mut ExpansionBudget) -> Vec<Option<Vec<String>>> {
    let expanded = (!is_unsupported(pattern))
        .then(|| expand_braces(pattern, budget))
        .flatten();
    expanded.map_or_else(
        || vec![None],
        |patterns| {
            patterns
                .iter()
                .map(|pattern| pattern_segments(pattern))
                .collect()
        },
    )
}

/// Package managers, or their versions, disagree on extglobs and other groups,
/// ranges such as `{1..3}`, `[!a]`, `[[:alpha:]]`, escapes, a
/// second `!`, and a leading slash.
fn is_unsupported(pattern: &str) -> bool {
    let has_range = pattern.split('{').skip(1).any(|rest| {
        rest.split_once('}')
            .is_some_and(|(inner, _)| !inner.contains(',') && inner.contains(".."))
    });
    pattern.encode_utf16().count() > MAX_PATTERN_LENGTH
        || pattern.matches(['{', '[']).count() > MAX_BRACKETS
        || pattern.starts_with(['!', '/'])
        || has_range
        || ["\\", "(", "|", "[!", "[:", "[.", "[="]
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

/// `None` when the pattern does not fit into the budget.
fn expand_braces(pattern: &str, budget: &mut ExpansionBudget) -> Option<Vec<String>> {
    let mut remaining = budget.remaining;
    let mut pending = vec![pattern.to_owned()];
    let mut expanded = Vec::new();
    while let Some(current) = pending.pop() {
        let group = current
            .match_indices('{')
            .find_map(|(start, _)| brace_group_at(&current, start));
        if let Some((start, end, choices)) = group {
            let length = choices.len() * current.encode_utf16().count();
            if length > remaining.min(budget.attempts) {
                return None;
            }
            remaining -= length;
            budget.attempts -= length;
            let (before, after) = (&current[..start], &current[end + 1..]);
            pending.extend(
                choices
                    .iter()
                    .map(|choice| format!("{before}{choice}{after}")),
            );
        } else {
            expanded.push(current);
        }
    }
    budget.remaining = remaining;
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
        let (last, after) = match tail {
            ['-', last, after @ ..] => (last, after),
            _ => (first, tail),
        };
        ranges.push((*first, *last));
        rest = after;
    }
    Token::Class { negated, ranges }
}

/// Where the class that `[` at `start` opens ends. `]` as the first member is
/// plain text.
fn class_end(characters: &[char], start: usize) -> Option<usize> {
    let from = start + 2 + usize::from(characters.get(start + 1) == Some(&'^'));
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
    // pnpm also selects a directory whose own name is `[a]`.
    name == segment
        || (!name.starts_with('.') || segment.starts_with('.'))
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

    use super::{
        ExpansionBudget, excluded_pattern, expanded_paths, workspace_globs, workspace_includes,
        workspace_may_include,
    };

    #[derive(Deserialize)]
    struct Table {
        directories: Vec<String>,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        patterns: Vec<String>,
        members: Vec<String>,
        #[serde(default)]
        unsupported: Vec<String>,
        /// Directories that are no members, although an unsupported pattern may select them.
        undecided: Option<Vec<String>>,
    }

    #[test]
    fn workspace_patterns_select_the_members_of_the_shared_table() -> serde_json::Result<()> {
        let table: Table = serde_json::from_str(include_str!(
            "../../../../fixtures/web-workspace-globs-v1.json"
        ))?;
        assert!(!table.cases.is_empty());
        let (mut undecided_cases, mut fully_decided_cases) = (0, 0);
        for Case {
            patterns,
            members,
            unsupported,
            undecided,
        } in &table.cases
        {
            let globs = workspace_globs(patterns);
            let selected = table
                .directories
                .iter()
                .filter(|directory| workspace_includes(&globs, directory))
                .collect::<Vec<_>>();
            assert_eq!(selected, members.iter().collect::<Vec<_>>(), "{patterns:?}");
            let ignored = patterns
                .iter()
                .filter(|pattern| {
                    let pattern = excluded_pattern(pattern).unwrap_or(pattern);
                    expanded_paths(pattern, &mut ExpansionBudget::default()).contains(&None)
                })
                .collect::<Vec<_>>();
            assert_eq!(ignored, unsupported.iter().collect::<Vec<_>>());
            if let Some(undecided) = undecided {
                let possible = table
                    .directories
                    .iter()
                    .filter(|directory| {
                        !selected.contains(directory) && workspace_may_include(&globs, directory)
                    })
                    .collect::<Vec<_>>();
                assert_eq!(
                    possible,
                    undecided.iter().collect::<Vec<_>>(),
                    "{patterns:?}"
                );
                if undecided.is_empty() {
                    fully_decided_cases += 1;
                } else {
                    undecided_cases += 1;
                }
            }
        }
        assert!(undecided_cases > 0);
        assert!(fully_decided_cases > 0);
        Ok(())
    }

    #[test]
    fn hostile_workspace_patterns_are_bounded() {
        let name = "a".repeat(255);
        for (pattern, is_supported) in [
            (format!("{}*", "{a,b}".repeat(11)), false),
            ("{".repeat(33), false),
            ("[".repeat(33), false),
            (format!("{}{}", "{".repeat(24), "{a,b}".repeat(5)), true),
            (
                format!("{{{}}}{}", ",".repeat(3_000), "a".repeat(1_000)),
                false,
            ),
            (format!("{}b", "*a".repeat(1_000)), true),
            ("a".repeat(4_097), false),
        ] {
            assert_eq!(
                !expanded_paths(&pattern, &mut ExpansionBudget::default()).contains(&None),
                is_supported
            );
            let globs = workspace_globs(&[pattern]);
            assert!(!workspace_includes(&globs, &name));
        }
        // The patterns of one workspace share the limit.
        let many = (0..100)
            .map(|index| format!("{}{index}", "{a,b}".repeat(8)))
            .collect::<Vec<_>>();
        assert!(workspace_globs(&many).has_unsupported_inclusion);
        // A pattern that does not fit leaves the limit to the others.
        let two_groups = format!("{{a,b,c,d}}{{x,y}}{}", "*".repeat(4_082));
        for oversized in [
            format!("{{{}}}{}", ",".repeat(3_000), "a".repeat(1_000)),
            two_groups.clone(),
        ] {
            let globs = workspace_globs(&[
                "**".to_owned(),
                oversized.clone(),
                "!{packages,apps}/**".to_owned(),
            ]);
            assert!(workspace_includes(&globs, "libs/a"));
            assert!(!workspace_includes(&globs, "apps/a"));
        }
        // Unless too many of them were expanded in part.
        let mut many = vec![two_groups; 20];
        many.push("{packages,apps}/a".to_owned());
        assert!(!workspace_includes(&workspace_globs(&many), "apps/a"));
    }
}
