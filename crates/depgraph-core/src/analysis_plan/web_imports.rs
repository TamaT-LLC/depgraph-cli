//! Bounded lexical discovery of static JavaScript/TypeScript imports.
//!
//! This is not a compiler or a name resolver. It keeps quoted examples and
//! comments out of the dependency plan while retaining multiline declarations,
//! literal loader calls, template expressions, and JSDoc import types.

use std::collections::BTreeSet;

use anyhow::{Result, bail};

use crate::compiler_precise::percent_decode;

#[derive(Debug)]
enum Token<'a> {
    Word(&'a str),
    Literal(String),
    Punct(u8),
}

impl Token<'_> {
    fn word(&self, value: &str) -> bool {
        matches!(self, Self::Word(word) if *word == value)
    }
    fn punct(&self, value: u8) -> bool {
        self.punctuation() == Some(value)
    }
    fn punctuation(&self) -> Option<u8> {
        match self {
            Self::Punct(punct) => Some(*punct),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Found {
    imports: Vec<String>,
    /// The modules of the JSDoc `@import` tags, which count only in JavaScript.
    tag_imports: Vec<String>,
}

pub(super) fn extract(text: &str, is_javascript: bool) -> Result<Vec<String>> {
    let mut found = Found::default();
    collect_code(without_prologue(text), &mut found)?;
    // In TypeScript files the `@import` tag is only prose.
    if is_javascript {
        found.imports.append(&mut found.tag_imports);
    }
    finish(found.imports)
}

/// The text after a byte order mark and a shebang, which can precede a reference.
fn without_prologue(text: &str) -> &str {
    let text = text.trim_start_matches('\u{feff}');
    if !text.starts_with("#!") {
        return text;
    }
    text.split_once('\n').map_or("", |(_, code)| code)
}

/// What an Astro file may load.
pub(super) fn extract_astro(text: &str) -> Result<Vec<String>> {
    let template = astro_template(text);
    let mut found = Found::default();
    for code in astro_code(text, &template, &LOADER_CALLEES) {
        collect_code(code, &mut found)?;
    }
    let sources = template.script_tags.iter();
    found
        .imports
        .extend(sources.filter_map(|tag| bundled_script_source(&attributes(tag))));
    finish(found.imports)
}

#[derive(Default)]
struct AstroTemplate<'a> {
    /// The page around the scripts, with its expressions.
    markup: Vec<&'a str>,
    script_tags: Vec<&'a str>,
    script_bodies: Vec<&'a str>,
}

fn astro_template(text: &str) -> AstroTemplate<'_> {
    let mut template = AstroTemplate::default();
    for part in template_of(text).split("</script") {
        let (markup, scripts) = part.split_once("<script").unwrap_or((part, ""));
        template.markup.push(markup);
        for script in scripts.split("<script") {
            let (tag, body) = script.split_once('>').unwrap_or((script, ""));
            template.script_tags.push(tag);
            if tag.ends_with('/') {
                template.markup.push(body);
            } else {
                template.script_bodies.push(body);
            }
        }
    }
    template
}

/// The parts of an Astro file to scan for the calls. A quote in the text of the page
/// can hide what follows from a scan of the whole file, so the scripts and the calls
/// in the markup are also parts on their own.
fn astro_code<'a>(
    text: &'a str,
    template: &AstroTemplate<'a>,
    callees: &[&[&str]],
) -> Vec<&'a str> {
    let calls = template
        .markup
        .iter()
        .flat_map(|markup| callees.iter().flat_map(|callee| calls(markup, callee)));
    std::iter::once(text)
        .chain(template.script_bodies.iter().copied())
        .chain(calls)
        .collect()
}

/// Type arguments can precede the `(` of `import.meta.glob`.
const LOADER_CALLEES: [&[&str]; 5] = [
    &["import", "("],
    &["import", ".", "defer", "("],
    &["import", ".", "source", "("],
    &["import", ".", "meta", ".", "glob"],
    &["require", "("],
];

/// The text after the frontmatter.
fn template_of(text: &str) -> &str {
    text.trim_start()
        .strip_prefix("---")
        .and_then(|rest| rest.split_once("\n---"))
        .map_or(text, |(_, template)| template)
}

/// Each call such as `import("./a")`, up to the next one. The callee is given as
/// the words and the punctuation that can have spaces in between.
fn calls<'a>(markup: &'a str, callee: &[&str]) -> Vec<&'a str> {
    let mut end = markup.len();
    let mut calls = Vec::new();
    for (start, _) in markup.rmatch_indices(callee[0]) {
        let (before, from_callee) = markup.split_at(start);
        let arguments = callee.iter().try_fold(from_callee, |rest, part| {
            rest.trim_start().strip_prefix(part)
        });
        if arguments.is_some() && !continues_name(before) {
            calls.push(&markup[start..end]);
            end = start;
        }
    }
    calls
}

/// Whether what follows is a member, as in `api.import(...)`, or the rest of a longer name.
fn continues_name(before: &str) -> bool {
    let line = before.trim_end_matches([' ', '\t']);
    before.ends_with(|last: char| last.is_alphanumeric() || matches!(last, '_' | '$'))
        || (line.ends_with('.') && !line.ends_with("..."))
        || (line.ends_with(['\n', '/']) && ends_with_member_access(before))
}

/// Whether a member access goes on after a line break or a comment. A period that
/// may belong to a comment does not count, so that the call stays a candidate.
fn ends_with_member_access(before: &str) -> bool {
    const NEARBY_BYTES: usize = 1024;
    let mut start = before.len().saturating_sub(NEARBY_BYTES);
    while !before.is_char_boundary(start) {
        start += 1;
    }
    let nearby = &before[start..];
    nearby.match_indices('.').any(|(index, _)| {
        is_blank(&nearby[index + 1..])
            && !nearby[..index].ends_with('.')
            && (start == 0 || nearby[..index].contains('\n'))
            && !may_be_in_comment(&nearby[..index])
    })
}

/// Whether a comment is open at the end of the text. The `//` of an address in quotes opens none.
fn may_be_in_comment(text: &str) -> bool {
    let line = text.rsplit('\n').next().unwrap_or(text);
    text.rfind("/*") > text.rfind("*/")
        || line
            .match_indices("//")
            .any(|(index, _)| !ends_with_quoted_scheme(&line[..index]))
}

fn ends_with_quoted_scheme(text: &str) -> bool {
    text.strip_suffix(':').is_some_and(|scheme| {
        let before = scheme.trim_end_matches(|part: char| part.is_ascii_alphanumeric());
        // In `"a"://`, the quote closes a string and no scheme follows it.
        before.len() < scheme.len() && before.ends_with(['"', '\'', '`'])
    })
}

/// Whether the text holds only spaces and comments.
fn is_blank(text: &str) -> bool {
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let after = if let Some(comment) = rest.strip_prefix("//") {
            comment.split_once('\n')
        } else if let Some(comment) = rest.strip_prefix("/*") {
            comment.split_once("*/")
        } else {
            None
        };
        let Some((_, after)) = after else {
            return false;
        };
        rest = after.trim_start();
    }
    true
}

/// The names and the values, without quotes, of the attributes in a tag.
fn attributes(tag: &str) -> Vec<(&str, &str)> {
    let mut attributes = Vec::new();
    let mut rest = tag.trim_end_matches('/').trim();
    while !rest.is_empty() {
        let end = rest
            .find(|character: char| character == '=' || character.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let (name, after) = rest.split_at(end);
        let (value, after) = match after.trim_start().strip_prefix('=') {
            Some(value) => attribute_value(value.trim_start()),
            None => ("", after),
        };
        attributes.push((name, value));
        rest = after.trim_start();
    }
    attributes
}

/// Splits a value, without its quotes, from what follows it.
fn attribute_value(text: &str) -> (&str, &str) {
    let quote = text.starts_with(['"', '\'']).then(|| &text[..1]);
    quote
        .and_then(|quote| text[1..].split_once(quote))
        .or_else(|| text.split_once(|character: char| character.is_ascii_whitespace()))
        .unwrap_or((text, ""))
}

/// The file that Astro bundles for a script. Another attribute makes it leave the
/// script alone, unless `hoist` is there. It bundles neither remote scripts, files
/// of `public/` nor computed sources.
fn bundled_script_source(attributes: &[(&str, &str)]) -> Option<String> {
    let has = |attribute: &str| attributes.iter().any(|(name, _)| *name == attribute);
    let is_processed = match attributes {
        [_] => true,
        _ => has("hoist") && !has("is:inline"),
    };
    let (_, source) = attributes.iter().find(|(name, _)| *name == "src")?;
    let source = source.trim_matches('`');
    let is_remote = ["http:", "https:", "data:"]
        .iter()
        .any(|scheme| source.starts_with(scheme));
    let is_public = source.starts_with('/') && !source.starts_with("/src/");
    let is_computed = source.starts_with('{') || source.contains("${");
    let is_bundled = is_processed && !(source.is_empty() || is_remote || is_public || is_computed);
    // Other entities stand for characters that paths do not contain.
    is_bundled.then(|| source.replace("&amp;", "&"))
}

fn collect_code(text: &str, found: &mut Found) -> Result<()> {
    let mut tokens = Vec::new();
    code_tokens(text, &mut 0, false, 0, &mut tokens, found, false)?;
    collect(&tokens, false, &mut found.imports);
    Ok(())
}

fn finish(mut imports: Vec<String>) -> Result<Vec<String>> {
    imports.sort();
    imports.dedup();
    if imports.len() > super::MAX_IMPORTS_PER_FILE {
        bail!("source import count exceeds the analysis planning limit");
    }
    Ok(imports)
}

/// The targets of the expressions that name a module or a file without loading
/// it. `extractModuleReferences` in the Web worker gives these an edge.
#[derive(Debug, Default)]
pub(super) struct ModuleReferences {
    /// From `require.resolve(x)` and `import.meta.resolve(x)`.
    pub(super) modules: BTreeSet<String>,
    /// From `new URL(x, import.meta.url)`, as relative paths.
    pub(super) urls: BTreeSet<String>,
}

pub(super) fn extract_module_references(text: &str) -> Result<ModuleReferences> {
    module_references_in([text])
}

/// Text between JSX tags can have a quote or a `//`, as Astro markup can, so it is
/// read apart from the code. Where that fails, a search of the whole text makes up
/// for what is hidden, though it also finds calls in comments and strings.
pub(super) fn extract_jsx_module_references(text: &str) -> Result<ModuleReferences> {
    if !text.contains("</") {
        return extract_module_references(text);
    }
    let mut references = ModuleReferences::default();
    if collect_module_references(text, true, &mut references).is_ok() {
        return Ok(references);
    }
    let calls = REFERENCE_CALLEES
        .iter()
        .flat_map(|callee| calls(text, callee));
    module_references_in(std::iter::once(text).chain(calls))
}

pub(super) fn extract_astro_module_references(text: &str) -> Result<ModuleReferences> {
    module_references_in(astro_code(text, &astro_template(text), &REFERENCE_CALLEES))
}

fn module_references_in<'a>(parts: impl IntoIterator<Item = &'a str>) -> Result<ModuleReferences> {
    let mut references = ModuleReferences::default();
    for part in parts {
        collect_module_references(part, false, &mut references)?;
    }
    Ok(references)
}

const REFERENCE_CALLEES: [&[&str]; 3] = [&NEW_URL, &IMPORT_META_RESOLVE, &REQUIRE_RESOLVE];
const NEW_URL: [&str; 3] = ["new", "URL", "("];
const IMPORT_META_RESOLVE: [&str; 6] = ["import", ".", "meta", ".", "resolve", "("];
const REQUIRE_RESOLVE: [&str; 4] = ["require", ".", "resolve", "("];

fn collect_module_references(
    text: &str,
    has_jsx: bool,
    references: &mut ModuleReferences,
) -> Result<()> {
    // Few sources need the second pass.
    let names_url = text.contains("URL") && text.contains("import");
    if !names_url && !text.contains("resolve") {
        return Ok(());
    }
    let mut tokens = Vec::new();
    code_tokens(
        text,
        &mut 0,
        false,
        0,
        &mut tokens,
        &mut Found::default(),
        has_jsx,
    )?;
    let starts = || {
        (0..tokens.len())
            .filter(|&index| !ends_with_member_dot(&tokens[..index]))
            .map(|index| &tokens[index..])
    };
    references
        .modules
        .extend(starts().filter_map(resolved_module));
    references.urls.extend(starts().filter_map(module_url));
    Ok(())
}

fn collect(tokens: &[Token<'_>], jsdoc: bool, imports: &mut Vec<String>) {
    for (index, token) in tokens.iter().enumerate() {
        if ends_with_member_dot(&tokens[..index]) {
            continue;
        }
        let mut rest = &tokens[index + 1..];
        let import = token.word("import");
        // `import.defer(...)` and `import.source(...)` load a module like `import(...)`.
        if import
            && !jsdoc
            && let [dot, phase, open, ..] = rest
            && dot.punct(b'.')
            && (phase.word("defer") || phase.word("source"))
            && open.punct(b'(')
        {
            rest = &rest[2..];
        }
        if import {
            imports.extend(glob_directories(rest));
        }
        let loader = import || (!jsdoc && (token.word("require") || token.word("dynamic")));
        if loader && rest.first().is_some_and(|token| token.punct(b'(')) {
            if let Some(Token::Literal(value)) = rest.get(1)
                && rest
                    .get(2)
                    .is_some_and(|token| token.punct(b')') || token.punct(b','))
            {
                imports.push(value.clone());
            }
            continue;
        }
        if jsdoc {
            continue;
        }
        if import && let Some(Token::Literal(value)) = rest.first() {
            imports.push(value.clone());
            continue;
        }
        let export = token.word("export")
            && rest
                .first()
                .is_some_and(|token| token.punct(b'{') || token.punct(b'*') || token.word("type"));
        if !import && !export {
            continue;
        }
        if rest
            .first()
            .is_some_and(|token| token.punct(b'.') || token.punct(b':'))
        {
            continue;
        }
        imports.extend(module_after_from(rest));
    }
}

/// Whether the next token is a member, as in `api.import`. The dots of a spread,
/// as in `...import.meta.glob("./*.ts")`, access none.
fn ends_with_member_dot(tokens: &[Token<'_>]) -> bool {
    let dots = tokens
        .iter()
        .rev()
        .take(3)
        .take_while(|token| token.punct(b'.'))
        .count();
    matches!(dots, 1 | 2)
}

/// The directories, up to the first special character, that hold the files of
/// `import.meta.glob`. Each ends with `/*`, which no module name does, and starts
/// with `/` when it is relative to the project root.
fn glob_directories(after_import: &[Token<'_>]) -> Vec<String> {
    let [dot, meta, second_dot, glob, rest @ ..] = after_import else {
        return Vec::new();
    };
    if !(dot.punct(b'.') && meta.word("meta") && second_dot.punct(b'.') && glob.word("glob")) {
        return Vec::new();
    }
    let mut depth = 0_i32;
    let mut before_arrow = false;
    // Type arguments, as in `glob<typeof import("./page")>("./*.ts")`, have calls too.
    let close = rest.iter().position(|token| {
        // The `>` of an arrow, as in `glob<() => void>("./*.ts")`, does not close them.
        let closes = token.punct(b'>') && !before_arrow;
        before_arrow = token.punct(b'=');
        depth += i32::from(token.punct(b'<')) - i32::from(closes);
        depth == 0
    });
    let arguments = match close {
        Some(0) | None => rest,
        Some(close) => &rest[close + 1..],
    };
    if !arguments.first().is_some_and(|token| token.punct(b'(')) {
        return Vec::new();
    }
    arguments[1..]
        .iter()
        .skip_while(|token| token.punct(b'['))
        .take_while(|token| matches!(token, Token::Literal(_)) || token.punct(b','))
        .filter_map(|token| match token {
            Token::Literal(pattern) => glob_directory(pattern),
            _ => None,
        })
        .collect()
}

fn glob_directory(pattern: &str) -> Option<String> {
    let from_root = pattern.starts_with('/') || pattern.starts_with("**");
    if !from_root && !pattern.starts_with("./") && !pattern.starts_with("../") {
        return None;
    }
    let path = normalized(pattern);
    let pattern = if from_root {
        format!("/{path}")
    } else if path.starts_with("../") {
        path
    } else {
        format!("./{path}")
    };
    let fixed = pattern.split(['*', '?', '[', '{', '(', '\\']).next()?;
    let (directory, _) = fixed.rsplit_once('/')?;
    Some(format!("{directory}/*"))
}

/// The path without `.` and `..`, except those at the start. The worker also reads
/// `./*/../a` as `./a` before it looks for special characters.
fn normalized(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|last| *last != "..") => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// The module that the clause after `import` or `export` names.
fn module_after_from(clause: &[Token<'_>]) -> Option<String> {
    // Only declaration-shaped tokens can precede `from`. In particular,
    // a method called `from` or a later quoted argument is not an import.
    let mut braces = 0_usize;
    for (offset, token) in clause.iter().enumerate() {
        if token.word("from") && braces == 0 {
            return match clause.get(offset + 1) {
                Some(Token::Literal(value)) => Some(value.clone()),
                _ => None,
            };
        }
        match token {
            Token::Word(word) if matches!(*word, "import" | "export" | "const" | "function") => {
                return None;
            }
            Token::Word(_) => {}
            Token::Punct(b'{') => braces += 1,
            Token::Punct(b'}') if braces > 0 => braces -= 1,
            Token::Punct(b',' | b'*') => {}
            _ => return None,
        }
    }
    None
}

/// The modules of the `@import` tags in a JSDoc comment. Each tag is read on its
/// own, because an apostrophe in the prose before it would open a string.
fn jsdoc_tag_modules(comment: &str, depth: usize) -> Result<Vec<String>> {
    let mut modules = Vec::new();
    let mut end = comment.len();
    for (start, tag) in comment.rmatch_indices("@import") {
        let clause = &comment[start + tag.len()..end];
        // A specifier such as "@import-tools/shared" holds the text but no tag.
        if !clause.starts_with(|ch: char| ch.is_whitespace() || matches!(ch, '{' | '*')) {
            continue;
        }
        end = start;
        let mut tokens = Vec::new();
        code_tokens(
            clause,
            &mut 0,
            false,
            depth,
            &mut tokens,
            &mut Found::default(),
            false,
        )?;
        modules.extend(module_after_from(&tokens));
    }
    Ok(modules)
}

/// The module that `require.resolve` or `import.meta.resolve` names.
fn resolved_module(tokens: &[Token<'_>]) -> Option<String> {
    if let Some(arguments) = after(tokens, &REQUIRE_RESOLVE) {
        return only_literal(arguments).map(str::to_owned);
    }
    let arguments = after(tokens, &IMPORT_META_RESOLVE)?;
    let specifier = only_literal(arguments)?;
    if specifier.starts_with('.') {
        return relative_url_path(specifier);
    }
    let is_url = specifier.starts_with("data:") || specifier.starts_with("blob:");
    (!is_url && specifier != "/").then(|| specifier.to_owned())
}

/// The only argument of a call. A second one changes where the search starts.
fn only_literal<'t>(arguments: &'t [Token<'_>]) -> Option<&'t str> {
    let [Token::Literal(specifier), end @ ..] = arguments else {
        return None;
    };
    ends_arguments(end).then_some(specifier)
}

fn ends_arguments(tokens: &[Token<'_>]) -> bool {
    after(tokens, &[")"]).is_some() || after(tokens, &[",", ")"]).is_some()
}

fn names_directory(path: &str) -> bool {
    matches!(path.rsplit('/').next(), Some("" | "." | ".."))
}

fn module_url(tokens: &[Token<'_>]) -> Option<String> {
    let [Token::Literal(url), base @ ..] = after(tokens, &NEW_URL)? else {
        return None;
    };
    let end = after(base, &[",", "import", ".", "meta", ".", "url"])?;
    ends_arguments(end).then(|| relative_url_path(url))?
}

/// The tokens that follow the given words and punctuation.
fn after<'t, 'a>(tokens: &'t [Token<'a>], expected: &[&str]) -> Option<&'t [Token<'a>]> {
    let (head, rest) = tokens.split_at_checked(expected.len())?;
    let matches = head
        .iter()
        .zip(expected)
        .all(|(token, text)| token.word(text) || text.bytes().eq(token.punctuation()));
    matches.then_some(rest)
}

/// The specifier that leads to the same file as a URL relative to the module. No
/// file has the name that a URL with a scheme gives.
fn relative_url_path(url: &str) -> Option<String> {
    let path = url.split(['?', '#']).next()?;
    if path.starts_with('/') || names_directory(path) {
        return None;
    }
    let path = percent_decode(path).unwrap_or_else(|_| path.to_owned());
    Some(if path.starts_with('.') {
        path
    } else {
        format!("./{path}")
    })
}

/// With `has_jsx`, fails where the code and the JSX text cannot be told apart.
fn code_tokens<'a>(
    text: &'a str,
    at: &mut usize,
    stop_at_brace: bool,
    depth: usize,
    tokens: &mut Vec<Token<'a>>,
    found: &mut Found,
    has_jsx: bool,
) -> Result<()> {
    if depth > 128 {
        bail!("template nesting exceeds the analysis planning limit");
    }
    let bytes = text.as_bytes();
    let mut braces = 0_usize;
    // An apostrophe in JSX text closes nowhere. In the rest of such a line, `src/*.ts`
    // can also be text, and a comment from there would hide the rest of the file.
    let mut text_until = 0_usize;
    while *at < bytes.len() {
        let start = *at;
        let byte = bytes[*at];
        *at += 1;
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'<' if has_jsx && bytes.get(*at) == Some(&b'/') => bail!("JSX end tag in code"),
            b'<' if has_jsx && opens_element(&text[*at..], tokens.last()) => {
                jsx_element(text, at, depth + 1, tokens, found)?;
            }
            b'/' if bytes.get(*at) == Some(&b'/') => {
                while *at < bytes.len() && bytes[*at] != b'\n' {
                    *at += 1;
                }
                // TypeScript reads a reference only before the first statement.
                if depth == 0 && tokens.is_empty() {
                    found.imports.extend(referenced_path(&text[start..*at]));
                }
            }
            b'/' if bytes.get(*at) == Some(&b'*') && start >= text_until => {
                *at += 1;
                let end = match text[*at..].find("*/") {
                    Some(length) => *at + length,
                    None if has_jsx => bail!("unclosed comment in code beside JSX"),
                    None => bytes.len(),
                };
                if bytes.get(*at) == Some(&b'*') {
                    let mut comment_tokens = Vec::new();
                    let comment = &text[*at..end];
                    code_tokens(
                        comment,
                        &mut 0,
                        false,
                        depth + 1,
                        &mut comment_tokens,
                        found,
                        false,
                    )?;
                    collect(&comment_tokens, true, &mut found.imports);
                    let tag_imports = jsdoc_tag_modules(comment, depth + 1)?;
                    found.tag_imports.extend(tag_imports);
                }
                *at = (end + 2).min(bytes.len());
            }
            b'\'' | b'"' => {
                // Only the value of a JSX attribute goes past a line break.
                let multiline = tokens.last().is_some_and(|token| token.punct(b'='));
                match literal(text, at, byte, multiline) {
                    Some(value) => tokens.push(Token::Literal(value)),
                    None if has_jsx => bail!("unclosed quote in code beside JSX"),
                    None => {
                        *at = start + 1;
                        text_until = text[start..]
                            .find('\n')
                            .map_or(text.len(), |length| start + length);
                    }
                }
            }
            // A backtick with no partner is JSX text or part of a misread regex, not a
            // template that hides the rest of the file.
            b'`' if text[*at..].contains('`') => {
                let mut value = String::new();
                let mut interpolated = false;
                while *at < bytes.len() {
                    if bytes[*at] == b'`' {
                        *at += 1;
                        break;
                    }
                    if bytes[*at] == b'$' && bytes.get(*at + 1) == Some(&b'{') {
                        interpolated = true;
                        tokens.push(Token::Punct(b'`'));
                        *at += 2;
                        if has_jsx {
                            // No value comes before the code in the braces.
                            tokens.push(Token::Punct(b'{'));
                        }
                        code_tokens(text, at, true, depth + 1, tokens, found, has_jsx)?;
                    } else if bytes[*at] == b'\\' {
                        *at += 1;
                        if let Some(ch) = escaped(text, at) {
                            value.push(ch);
                        }
                    } else {
                        let ch = text[*at..].chars().next().expect("character boundary");
                        *at += ch.len_utf8();
                        value.push(ch);
                    }
                }
                if has_jsx && !text[..*at].ends_with('`') {
                    bail!("unclosed template in code beside JSX");
                }
                tokens.push(if interpolated {
                    Token::Punct(b'`')
                } else {
                    Token::Literal(value)
                });
            }
            b'`' if has_jsx => bail!("unclosed template in code beside JSX"),
            b'/' if has_jsx && !has_slash(&text[*at..]) => tokens.push(Token::Punct(byte)),
            b'/' if has_jsx && !starts_only_regex(tokens) => {
                bail!("a regex or a division in code beside JSX");
            }
            b'/' if has_jsx || regex_can_start(tokens.last()) => {
                let mut class = false;
                while *at < bytes.len() {
                    let ch = bytes[*at];
                    *at += 1;
                    if ch == b'\\' {
                        *at = (*at + 1).min(bytes.len());
                    } else if ch == b'[' {
                        class = true;
                    } else if ch == b']' {
                        class = false;
                    } else if (ch == b'/' && !class) || ch == b'\n' {
                        break;
                    }
                }
                tokens.push(Token::Punct(b'/'));
            }
            b'{' => {
                braces += 1;
                tokens.push(Token::Punct(byte));
            }
            b'}' if stop_at_brace && braces == 0 => return Ok(()),
            b'}' => {
                braces = braces.saturating_sub(1);
                tokens.push(Token::Punct(byte));
            }
            byte if byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$') || byte >= 128 => {
                *at = start;
                while let Some(ch) = text[*at..].chars().next() {
                    if (ch.is_whitespace() || ch.is_ascii())
                        && !matches!(ch, '_' | '$')
                        && !ch.is_alphanumeric()
                    {
                        break;
                    }
                    *at += ch.len_utf8();
                }
                if *at == start {
                    *at += text[start..]
                        .chars()
                        .next()
                        .expect("character boundary")
                        .len_utf8();
                }
                tokens.push(Token::Word(&text[start..*at]));
            }
            _ => tokens.push(Token::Punct(byte)),
        }
    }
    if has_jsx && stop_at_brace {
        bail!("unclosed brace in code beside JSX");
    }
    Ok(())
}

/// Whether the line goes on to another `/`, without which the last one starts no regex.
fn has_slash(rest: &str) -> bool {
    rest.find(['/', '\n'])
        .is_some_and(|index| rest[index..].starts_with('/'))
}

/// Whether a `/` after these tokens cannot divide. Others, such as a `)`, a `!` or a
/// word, can also come after a value.
fn starts_only_regex(tokens: &[Token<'_>]) -> bool {
    match tokens {
        [.., Token::Punct(b'='), Token::Punct(b'>')] => true,
        [.., Token::Punct(byte)] => b"=([{,:;?&|*".contains(byte),
        [] => true,
        _ => false,
    }
}

/// Whether the `<` before `rest` starts a JSX element. After a value, it compares or
/// opens type arguments.
fn opens_element(rest: &str, previous: Option<&Token<'_>>) -> bool {
    let can_start = match previous {
        Some(Token::Word(word)) => matches!(
            *word,
            "return" | "case" | "yield" | "default" | "else" | "do" | "in" | "of" | "await"
        ),
        Some(Token::Literal(_)) => false,
        Some(Token::Punct(byte)) => !matches!(byte, b')' | b']' | b'`'),
        None => true,
    };
    let (_, after_name) = split_jsx_name(rest);
    let after_name = after_name.trim_start();
    // The type parameters of an arrow function, as in `<T,>() => {}`.
    let is_generic = after_name.starts_with(',') || after_name.starts_with("extends ");
    can_start && !is_generic
}

fn split_jsx_name(text: &str) -> (&str, &str) {
    text.split_at(text.find(|ch| !in_jsx_name(ch)).unwrap_or(text.len()))
}

fn in_jsx_name(ch: char) -> bool {
    ch.is_alphanumeric() || matches!(ch, '_' | '$' | '.' | ':' | '-')
}

/// Reads the element whose `<` is before `at`, and keeps only the code in its braces.
fn jsx_element<'a>(
    text: &'a str,
    at: &mut usize,
    depth: usize,
    tokens: &mut Vec<Token<'a>>,
    found: &mut Found,
) -> Result<()> {
    if depth > 128 {
        bail!("JSX nesting exceeds the analysis planning limit");
    }
    let (name, attributes) = split_jsx_name(&text[*at..]);
    *at = text.len() - attributes.len();
    loop {
        // The names of the attributes say nothing about the code.
        let rest = text[*at..]
            .trim_start_matches(|ch: char| ch.is_whitespace() || ch == '=' || in_jsx_name(ch));
        *at = text.len() - rest.len() + 1;
        match rest.as_bytes().first() {
            Some(b'{') => jsx_expression(text, at, depth, tokens, found)?,
            Some(quote @ (b'"' | b'\'')) => {
                let Some(length) = text[*at..].find(char::from(*quote)) else {
                    bail!("unclosed JSX attribute");
                };
                *at += length + 1;
            }
            Some(b'/') if rest.starts_with("/>") => {
                *at += 1;
                tokens.push(Token::Punct(b')'));
                return Ok(());
            }
            Some(b'>') => break,
            _ => bail!("unexpected text in a JSX tag"),
        }
    }
    while let Some(length) = text[*at..].find(['<', '{']) {
        *at += length + 1;
        let rest = &text[*at..];
        if text[..*at].ends_with('{') {
            jsx_expression(text, at, depth, tokens, found)?;
        } else if let Some(end_tag) = rest.strip_prefix('/') {
            let Some((end_name, after)) = end_tag.split_once('>') else {
                bail!("unclosed JSX end tag");
            };
            if end_name.trim() != name {
                bail!("JSX end tag of another element");
            }
            *at = text.len() - after.len();
            tokens.push(Token::Punct(b')'));
            return Ok(());
        } else {
            jsx_element(text, at, depth + 1, tokens, found)?;
        }
    }
    bail!("unclosed JSX element")
}

/// Reads the code up to the `}` that closes the `{` before `at`.
fn jsx_expression<'a>(
    text: &'a str,
    at: &mut usize,
    depth: usize,
    tokens: &mut Vec<Token<'a>>,
    found: &mut Found,
) -> Result<()> {
    tokens.push(Token::Punct(b'{'));
    code_tokens(text, at, true, depth + 1, tokens, found, true)?;
    tokens.push(Token::Punct(b'}'));
    Ok(())
}

/// The file that `/// <reference path="..." />` names, as a relative specifier.
fn referenced_path(comment: &str) -> Option<String> {
    let attributes = comment
        .strip_prefix("///")?
        .trim_start()
        .strip_prefix("<reference")?;
    let (_, value) = attributes.split_once("path")?;
    let path = super::quoted_value(value.trim_start().strip_prefix('=')?)?.replace('\\', "/");
    Some(if path.starts_with(['.', '/']) {
        path
    } else {
        format!("./{path}")
    })
}

fn regex_can_start(previous: Option<&Token<'_>>) -> bool {
    match previous {
        None => true,
        Some(Token::Punct(byte)) => matches!(
            byte,
            b'=' | b'('
                | b'['
                | b'{'
                | b','
                | b':'
                | b';'
                | b'!'
                | b'?'
                | b'&'
                | b'|'
                | b'+'
                | b'-'
                | b'*'
        ),
        Some(Token::Word(word)) => matches!(
            *word,
            "return" | "throw" | "case" | "yield" | "void" | "typeof" | "delete"
        ),
        _ => false,
    }
}

/// The value of a quoted string. An apostrophe in JSX text also looks like the
/// start of one, so a string that may not be `multiline` ends with its line.
fn literal(text: &str, at: &mut usize, quote: u8, multiline: bool) -> Option<String> {
    let mut value = String::new();
    while *at < text.len() {
        let ch = text[*at..].chars().next()?;
        if ch == '\n' && !multiline {
            return None;
        }
        *at += ch.len_utf8();
        if ch as u32 == quote as u32 {
            return Some(value);
        }
        if ch == '\\' {
            if let Some(ch) = escaped(text, at) {
                value.push(ch);
            }
        } else {
            value.push(ch);
        }
    }
    None
}

fn escaped(text: &str, at: &mut usize) -> Option<char> {
    let ch = text[*at..].chars().next()?;
    *at += ch.len_utf8();
    match ch {
        '\n' => None,
        '\r' => {
            if text.as_bytes().get(*at) == Some(&b'\n') {
                *at += 1;
            }
            None
        }
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        'u' | 'x' => {
            let len = if ch == 'u' { 4 } else { 2 };
            let digits = text.get(*at..*at + len)?;
            let value = u32::from_str_radix(digits, 16).ok()?;
            *at += len;
            char::from_u32(value)
        }
        _ => Some(ch),
    }
}

/// Modules a host runtime or a framework supplies instead of a package installation.
/// The Web worker keeps the same list in `RUNTIME_PROVIDED_MODULES`.
const RUNTIME_PROVIDED_MODULES: [&str; 30] = [
    "astro:actions",
    "astro:assets",
    "astro:components",
    "astro:config/client",
    "astro:config/server",
    "astro:container",
    "astro:content",
    "astro:db",
    "astro:env/client",
    "astro:env/server",
    "astro:i18n",
    "astro:middleware",
    "astro:prefetch",
    "astro:schema",
    "astro:static-paths",
    "astro:transitions",
    "astro:transitions/client",
    "bun:bundle",
    "bun:ffi",
    "bun:jsc",
    "bun:sqlite",
    "bun:test",
    "cloudflare:durable-objects",
    "cloudflare:email",
    "cloudflare:node",
    "cloudflare:pipelines",
    "cloudflare:sockets",
    "cloudflare:test",
    "cloudflare:workers",
    "cloudflare:workflows",
];

/// Only the exact specifier is recognized: a misspelling or another scheme
/// stays an unknown dependency rather than being promoted to a runtime boundary.
pub(super) fn runtime_provided_module(specifier: &str) -> bool {
    RUNTIME_PROVIDED_MODULES.contains(&specifier)
}

/// The scheme of `virtual:x` or `https://host/x`, and what follows its `:`.
fn split_scheme(specifier: &str) -> Option<(&str, &str)> {
    specifier.split_once(':').filter(|(scheme, _)| {
        scheme.starts_with(|first: char| first.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte))
    })
}

/// Whether the specifier names what a host or Deno loads, as `https://host/x`
/// and `npm:x` do. A virtual module can carry a URL in its query, as in
/// `virtual:x?base=https://host/`. The Web worker does the same in `isAddress`.
pub(super) fn address(specifier: &str) -> bool {
    split_scheme(specifier).is_some_and(|(scheme, rest)| {
        rest.starts_with("//")
            || ["blob", "data", "file", "jsr", "npm"]
                .iter()
                .any(|known| scheme.eq_ignore_ascii_case(known))
    })
}

/// Drops a bundler query such as `?raw`, or a fragment, which names no package.
/// A scheme reads its own query, and so does a loader in `loader?option!./x`.
/// The Web worker does the same in `withoutQuery`.
pub(super) fn without_query(specifier: &str) -> &str {
    if split_scheme(specifier).is_some() || specifier.contains('!') {
        return specifier;
    }
    // A `#` at the start names an import of the package itself.
    let end = specifier
        .match_indices(['?', '#'])
        .find(|(index, _)| *index > 0);
    end.map_or(specifier, |(index, _)| &specifier[..index])
}

/// Builtins that Node resolves without the `node:` prefix, in Node 24 or 26.
/// The Web worker keeps the same list in `UNPREFIXED_NODE_BUILTINS`.
const UNPREFIXED_NODE_BUILTINS: [&str; 68] = [
    "_http_agent",
    "_http_client",
    "_http_common",
    "_http_incoming",
    "_http_outgoing",
    "_http_server",
    "_stream_duplex",
    "_stream_passthrough",
    "_stream_readable",
    "_stream_transform",
    "_stream_wrap",
    "_stream_writable",
    "_tls_common",
    "_tls_wrap",
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "inspector/promises",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

pub(super) fn node_builtin(specifier: &str) -> bool {
    // Prefixed-only modules are handled by the node: namespace.
    specifier.starts_with("node:") || UNPREFIXED_NODE_BUILTINS.contains(&specifier)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker_list<'a>(worker: &'a str, name: &str) -> Vec<&'a str> {
        let (_, list) = worker
            .split_once(&format!("const {name} = ["))
            .expect("worker list");
        let (list, _) = list.split_once("] as const;").expect("end of worker list");
        list.lines()
            .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
            .collect()
    }

    #[test]
    fn unprefixed_node_builtins_match_the_web_worker() {
        let worker = include_str!("../../../../workers/web/src/node-builtins.ts");
        assert_eq!(
            worker_list(worker, "UNPREFIXED_NODE_BUILTINS"),
            UNPREFIXED_NODE_BUILTINS
        );
    }

    #[test]
    fn runtime_provided_modules_match_the_web_worker() {
        let worker = include_str!("../../../../workers/web/src/runtime-modules.ts");
        assert_eq!(
            worker_list(worker, "RUNTIME_PROVIDED_MODULES"),
            RUNTIME_PROVIDED_MODULES
        );
    }

    #[test]
    fn distinguishes_import_syntax_from_examples_and_method_names() -> Result<()> {
        let imports = extract(
            r#"
            // import missing from 'comment-only';
            /** @example await import.defer('jsdoc-example-only') */
            const example = "import missing from 'string-only'";
            const template = `import missing from 'template-only'`;
            const pattern = /import\("regex-only"\)/;
            dayjs.from(value).format('YYYY/MM/DD');
            object.require('method-only');
            import {
                first,
                second as renamed
            } from
                'actual-package';
            export { third }
                from './re-export';
            import './side-effect';
            const lazy = import('./lazy', { with: { type: 'json' } });
            const deferred = import.defer('./deferred');
            const source = import.source('./source.wasm', {});
            const notCalled = import.meta.glob; notCalled('./not-a-glob/*.ts');
            const meta = import.meta('./meta-is-not-a-loader');
            const pages = import.meta.glob<typeof import('./glob-types')>(['../shared/pages/**/*.ts', '!./excluded/*.ts', '/src/*.ts'], { eager: true });
            const spread = { ...import.meta.glob('./spread/*.ts') };
            const crossed = import.meta.glob(['./pages/*/../../../crossed/*.ts', '/a/*/../b/*.ts', './x/../.hidden/*.ts']);
            const loaders = import.meta.glob<(<T>(value: T) => () => void)>("./loaders/*.ts");
            const cjs = require('./commonjs');
            const nested = `${(await import('./template-expression')).value}`;
            const staticTemplate = import(`./static-template`);
            /** @type {import('type-package').Config} */
            const config = {};
            /**
             * Don't let an apostrophe hide the tag.
             * @import { Tagged } from './jsdoc-tag'
             * Prose such as import value from 'jsdoc-prose' is no tag.
             */
            /// <reference path="./after-the-first-statement.d.ts" />
        "#,
            true,
        )?;
        assert_eq!(
            imports,
            [
                "../crossed/*",
                "../shared/pages/*",
                "./.hidden/*",
                "./commonjs",
                "./deferred",
                "./glob-types",
                "./jsdoc-tag",
                "./lazy",
                "./loaders/*",
                "./re-export",
                "./side-effect",
                "./source.wasm",
                "./spread/*",
                "./static-template",
                "./template-expression",
                "/a/b/*",
                "/src/*",
                "actual-package",
                "type-package"
            ]
        );
        Ok(())
    }

    #[test]
    fn reads_import_tags_only_in_jsdoc_comments() -> Result<()> {
        for example in [
            r#"const example = '/** @import { T } from "./example" */';"#,
            r#"const example = `/** @import { T } from "./example" */`;"#,
            "const example = `\n  /** @import { T } from './example' */\n`;",
            r#"// /** @import { T } from "./example" */"#,
            r#"/* @import { T } from "./example" */"#,
            r#"/** @imported { T } from "./example" */"#,
        ] {
            assert_eq!(extract(example, true)?, Vec::<String>::new(), "{example}");
        }
        for (tags, modules) in [
            (
                r#"/** @import { T } from "@import-tools/shared" */"#,
                &["@import-tools/shared"][..],
            ),
            (
                r#"/** @import { T } from "@import/shared" */"#,
                &["@import/shared"],
            ),
            (r#"/**@import{ T } from "./a" */"#, &["./a"]),
            (
                "/**\n * It's one.\n * @import A from './a'\n * It's two.\n * @import * as B from './b'\n */",
                &["./a", "./b"],
            ),
            (
                r#"/** @import { A } from "./a"@import { B } from "./b" */"#,
                &["./a", "./b"],
            ),
            (
                "const a = <p>Don't</p>;\n/** @import { T } from './a' */",
                &["./a"],
            ),
            (
                "const a = <p>Don't</p>;\nfunction f() { /** @import { T } from './a' */ }",
                &["./a"],
            ),
            (
                "if (ok) /[\"]/.test(value);\n  /** @import { T } from \"./a\" */",
                &["./a"],
            ),
            (
                "const a = \"Don't, https://example.com\"; /** @import { T } from './a' */",
                &["./a"],
            ),
        ] {
            assert_eq!(extract(tags, true)?, modules, "{tags}");
        }
        Ok(())
    }

    #[test]
    fn an_unclosed_quote_or_backtick_hides_no_later_import() -> Result<()> {
        for line in [
            r#"const quoted = (s) => /["'`]/.test(s);"#,
            "const a = <p>Don't type ` here</p>;",
            // The template after the apostrophe is a real one.
            "const a = ok ? <p>Don't</p> : <style>{`\n  .a {}\n`}</style>;",
            "const a = <><p>Don't</p><input accept=\"image/png,\n  video/*\" /></>;",
            r#"const a = <p>Don't type =" here</p>;"#,
        ] {
            let source = format!("{line}\n/** @import {{ T }} from './a' */\nimport './b';");
            assert_eq!(extract(&source, true)?, ["./a", "./b"], "{line}");
        }
        Ok(())
    }

    #[test]
    fn a_quote_in_jsx_hides_no_later_import() -> Result<()> {
        for text in [
            "const a = <p>Don't</p>;\nconst b = () => import('./a');",
            "<div className=\"a\n  b\" onClick={() => import('./a')} />",
            "<input accept=\"image/png,\n  video/*\" />;\nconst b = () => import('./a');",
        ] {
            assert_eq!(extract(text, true)?, ["./a"], "{text}");
        }
        Ok(())
    }

    #[test]
    fn reads_referenced_paths_before_the_first_statement() -> Result<()> {
        assert_eq!(
            extract(
                r#"// A plain comment, as <reference path="./plain.d.ts" />
                /// <reference path="./globals.d.ts" />
                ///<reference  path = 'sub\sibling.d.ts'/>
                /// <reference types="node" />
                /// <reference lib="dom" />
                const value = 1;
                /// <reference path="./late.d.ts" />"#,
                false
            )?,
            ["./globals.d.ts", "./sub/sibling.d.ts"]
        );
        assert_eq!(
            extract("/** @import { T } from './a' */", false)?,
            Vec::<String>::new()
        );
        let reference = "/// <reference path=\"./globals.d.ts\" />\n";
        for prefix in ["\u{feff}", "#!/usr/bin/env node\n"] {
            assert_eq!(
                extract(&format!("{prefix}{reference}"), false)?,
                ["./globals.d.ts"],
                "{prefix:?}"
            );
        }
        Ok(())
    }

    fn jsx_modules(text: &str) -> Result<Vec<String>> {
        let ModuleReferences { modules, .. } = extract_jsx_module_references(text)?;
        Ok(modules.into_iter().collect())
    }

    #[test]
    fn a_call_in_a_comment_or_a_string_is_no_reference_beside_jsx() -> Result<()> {
        for text in [
            r#"// require.resolve("unused-package")"#,
            r#"const example = 'require.resolve("unused-package")';"#,
            "const view = <p>ok</p>;\n// require.resolve(\"unused-package\")",
            r#"const view = <p>it's</p>; /* require.resolve("unused-package") */"#,
            r#"const view = <p>{/* require.resolve("unused-package") */}</p>;"#,
            r#"const view = <p>{'require.resolve("unused-package")'}</p>;"#,
            r#"const view = <p title='require.resolve("unused-package")'>ok</p>;"#,
            r#"const view = <p>Call require.resolve("unused-package")</p>;"#,
            r#"const id = <T,>(x: T) => <b>{x}</b>; // require.resolve("unused-package")"#,
            r#"const id = <T extends A>(x: T) => <b>{x}</b>; // require.resolve("unused-package")"#,
            r#"const less = a <b && c; const view = <p>ok</p>; // require.resolve("unused-package")"#,
        ] {
            assert_eq!(jsx_modules(text)?, [""; 0], "{text}");
        }
        Ok(())
    }

    #[test]
    fn jsx_text_hides_no_reference() -> Result<()> {
        for text in [
            r#"const a = <p>https://example.com {require.resolve("lib")}</p>;"#,
            r#"const a = <p>src/*.ts {require.resolve("lib")}</p>;"#,
            "const a = <p>it's ` \"</p>;\nconst b = require.resolve('lib');",
            r#"const a = <>it's <img alt="it's" />{ok && <b.c d:e-f {...g}>'{require.resolve("lib")}</b.c>}</>;"#,
            r#"const a = <p on={() => <b>it's</b>}>'</p>, b = require.resolve("lib");"#,
            r#"const a = `${<p>it's {require.resolve("lib")}</p>}`;"#,
            r#"const a = `${<p>// {require.resolve("lib")}</p>}`;"#,
            r#"const a = < p>// {require.resolve("lib")}</p>;"#,
            r#"export default <p>// {require.resolve("lib")}</p>;"#,
            r#"const a = () => <p>// {require.resolve("lib")}</p >;"#,
            r#"const a = <p>ok</p>, b = (c) => /\/\//.test(c) ? require.resolve("lib") : d;"#,
            "const a = <p>ok</p>, b = (c) => /\\/*$/.test(c);\nrequire.resolve('lib');",
            r#"const a = <p>ok</p>, b = c! / 2, d = require.resolve("lib");"#,
            r#"const a = <p>ok</p>, b = (c + d) / 2, e = require.resolve("lib");"#,
        ] {
            assert_eq!(jsx_modules(text)?, ["lib"], "{text}");
        }
        Ok(())
    }

    /// What is no JSX to this reader must not hide a reference.
    #[test]
    fn a_reference_stays_where_the_jsx_cannot_be_read() -> Result<()> {
        for text in [
            r#"type F = <T>(x: T) => void; const a = <p>// {require.resolve("lib")}</p>;"#,
            r#"const a = <List<Item> x={1}>// {require.resolve("lib")}</List>;"#,
            r#"const a = <p /* it's */>// {require.resolve("lib")}</p>;"#,
            r#"if (a) /[`]/.test(b); const c = <p>ok</p>; require.resolve("lib");"#,
            r#"const a = <p>ok</p>; if (b) /\/\//.test(c) ? require.resolve("lib") : d;"#,
            "const a = <p>ok</p>; if (b) /\\/*$/.test(c);\nrequire.resolve('lib');",
            r#"const a = <p>ok</p>; const b = c! / 2, d = require.resolve("lib") / 2;"#,
            r#"const a = <p>ok</p>; if (b) c(); else /\/\//.test(d) ? require.resolve("lib") : e;"#,
            r#"const a = <p>ok</p>; const b = `${/\/\//.test(c) ? require.resolve("lib") : d}`;"#,
            r#"const a = <p>ok</p>; const b = c.yield / 100, d = require.resolve("lib"); // e"#,
        ] {
            assert_eq!(jsx_modules(text)?, ["lib"], "{text}");
        }
        Ok(())
    }

    #[test]
    fn finds_what_an_astro_file_loads_after_a_quote_in_the_text() -> Result<()> {
        let imports = extract_astro(
            r#"---
import Card from "./Card.astro";
// Don't use import("./in-comment").
---
<p>it's `</p>
{ready && import("./lazy")}{i<n && import( './compared' )}{import(/* the page's */ "./after-comment")}{import("./import-map")}{import.meta.glob<{ default: import("./glob-types").Page }>("./globbed/*.astro")}
<script src="./self-closing.ts" /><p>it's `</p>{import("./after-script")}
<script>import { track } from "./track"; import "./effect";</script>
<script src="./double.ts"></script><script src='./single.ts' /><script src=./unquoted.ts></script><script hoist defer src="./hoisted.ts"></script>
<script src="/src/root.ts?a=1&amp;b=2"></script>
<script>const text = "don't"; import(`./template`); import(`./${name}`);</script>
<script is:inline src="./inline.js"></script><script defer src="./deferred.js"></script>
<script src = "$ui/my client.ts"></script>
<script src="/public.js"></script><script src="https://example.com/remote.js"></script>
<script src={computed}></script><script src=`./${name}.ts`></script>
"#,
        )?;
        assert_eq!(
            imports,
            [
                "$ui/my client.ts",
                "./Card.astro",
                "./after-comment",
                "./after-script",
                "./compared",
                "./double.ts",
                "./effect",
                "./glob-types",
                "./globbed/*",
                "./hoisted.ts",
                "./import-map",
                "./lazy",
                "./self-closing.ts",
                "./single.ts",
                "./template",
                "./track",
                "./unquoted.ts",
                "/src/root.ts?a=1&b=2"
            ]
        );
        Ok(())
    }

    #[test]
    fn finds_what_an_astro_file_names_without_loading_it() -> Result<()> {
        let ModuleReferences { modules, urls } = extract_astro_module_references(
            r#"---
const worker = new URL("./frontmatter.ts", import.meta.url);
---
<p>it's `</p>
{loader.require.resolve("member")}{[...require.resolve("spread")]}
<img src={new URL("./new URL.png", import.meta.url).href} alt={new URL("/x", Astro.url)} />
{import.meta.resolve("./import.ts")}{require . resolve("required")}{import.meta
  .resolve("resolved")}
<script src="./self-closing.ts" />{new
  URL("./after-script.ts", import.meta.url)}
<script>const text = "don't"; new Worker(new URL("./worker.ts", import.meta.url));</script>
"#,
        )?;
        assert_eq!(
            modules.iter().collect::<Vec<_>>(),
            ["./import.ts", "required", "resolved", "spread"]
        );
        assert_eq!(
            urls.iter().collect::<Vec<_>>(),
            [
                "./after-script.ts",
                "./frontmatter.ts",
                "./new URL.png",
                "./worker.ts"
            ]
        );
        Ok(())
    }

    #[test]
    fn a_glob_after_an_apostrophe_in_jsx_text_opens_no_comment() -> Result<()> {
        let imports = extract(
            "const a = <p>Don't edit src/*.ts</p>;\nconst b = <p>it's generated</p>;\nimport('./lazy');\n/* import('./old'); */",
            true,
        )?;
        assert_eq!(imports, ["./lazy"]);
        Ok(())
    }

    #[test]
    fn reads_phase_imports_after_an_apostrophe_in_an_astro_template() -> Result<()> {
        let imports = extract_astro(
            r#"<p>Don't</p>{import.defer("./deferred")}{import.source('./source.wasm')}"#,
        )?;
        assert_eq!(imports, ["./deferred", "./source.wasm"]);
        Ok(())
    }

    #[test]
    fn a_method_in_an_astro_template_loads_nothing() -> Result<()> {
        for method in [
            r#"{api.import.defer("./a")}"#,
            r#"{api?.import.source("./a")}"#,
            "{api\n  .import(\"./a\")}",
            "{api.\n  import(\"./a\")}",
            r#"{api. /* a note. */ require("./a")}"#,
            "{api. // One.\n  // Two.\n  import(\"./a\")}",
            "{client(\"https://example.com\").\n  import(\"./a\")}",
            "{client(\"wss://example.com\").\n  import(\"./a\")}",
            r#"{client(`/api/${id}`).import("./a")}"#,
            r#"{ready ? <p>it's</p> : api.import("./a")}"#,
            r#"{/* Use api.import("./a") here. */ ready}"#,
            r#"{reimport("./a")}{$require("./a")}"#,
        ] {
            assert_eq!(extract_astro(method)?, Vec::<String>::new(), "{method}");
        }
        for loader in [
            r#"{[...import("./a")]}"#,
            r#"<p>it's</p>{ready && /* now. */ import("./a")}"#,
            r#"<p>it's</p>{/* Loads ./*.astro */ import("./a")}"#,
            "<p>it's</p>{ready && (\n  // Load {name}.\n  import.defer(\"./a\")\n)}",
            "<p>it's</p>{ready && (\n  // Load it. /* chunk */\n  import(\"./a\")\n)}",
            "<p>{name}, it's</p>{t('Saved.')}\n{ready && (\n  import(\"./a\")\n)}",
            "<p>{name}, it's</p>{ready && (\n  // Don't block the page.\n  import(\"./a\")\n)}",
            "<p>it's</p>{ready ? cached :// Load lazily.\n  import.defer(\"./a\")}",
            "<p>it's</p>{ready ? cached://Load lazily.\n  import.defer(\"./a\")}",
            "<p>it's</p>{ready ? \"cached\":// Load lazily.\n  import(\"./a\")}",
            "{[...\n  import(\"./a\")]}",
            r#"<p>it's</p>{load(".//b.js", import("./a"))}"#,
        ] {
            assert_eq!(extract_astro(loader)?, ["./a"], "{loader}");
        }
        let long_comment = format!(
            "<p>it's</p>{{ready && (\n  // {}.\n  import(\"./a\")\n)}}",
            "読み込み".repeat(200)
        );
        assert_eq!(extract_astro(&long_comment)?, ["./a"]);
        Ok(())
    }

    #[test]
    fn preserves_escaped_specifiers_and_does_not_invent_builtin_subpaths() -> Result<()> {
        assert_eq!(
            extract(
                r#"import '\u0040example/shared'; export * from "./a\u002fb";"#,
                false
            )?,
            ["./a/b", "@example/shared"]
        );
        assert_eq!(
            extract("import 日本語 from 'unicode-binding';", false)?,
            ["unicode-binding"]
        );
        assert!(node_builtin("fs/promises"));
        assert!(node_builtin("child_process"));
        assert!(!node_builtin("fs/missing"));
        assert!(!node_builtin("node_module_lookalike"));
        Ok(())
    }
}
