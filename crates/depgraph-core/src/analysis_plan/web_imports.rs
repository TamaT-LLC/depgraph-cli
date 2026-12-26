//! Bounded lexical discovery of static JavaScript/TypeScript imports.
//!
//! This is not a compiler or a name resolver. It keeps quoted examples and
//! comments out of the dependency plan while retaining multiline declarations,
//! literal loader calls, template expressions, and JSDoc import types.

use anyhow::{Result, bail};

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
        matches!(self, Self::Punct(punct) if *punct == value)
    }
}

pub(super) fn extract(text: &str) -> Result<Vec<String>> {
    let mut imports = Vec::new();
    code(text, &mut 0, CodeContext::default(), &mut imports)?;
    sorted_within_limit(imports)
}

/// Collects what an Astro file loads. Read as code, an apostrophe in the
/// markup would start a string and hide the imports after it.
pub(super) fn extract_astro(text: &str) -> Result<Vec<String>> {
    let mut imports = Vec::new();
    let mut at = frontmatter(text, &mut imports)?;
    markup(text, &mut at, false, 0, &mut imports)?;
    sorted_within_limit(imports)
}

/// Collects what the frontmatter loads, and returns where the template starts.
fn frontmatter(text: &str, imports: &mut Vec<String>) -> Result<usize> {
    let Some(mut at) = frontmatter_start(text) else {
        return Ok(0);
    };
    let context = CodeContext {
        end: CodeEnd::Fence,
        ..CodeContext::default()
    };
    code(text, &mut at, context, imports)?;
    Ok(at)
}

/// Where the code after the opening `---` starts. Text, comments and a doctype
/// can come before it, but no element and no expression.
fn frontmatter_start(text: &str) -> Option<usize> {
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        if rest.starts_with("---") {
            return Some(at + 3);
        }
        if rest.starts_with('{') || (rest.starts_with('<') && starts_element(rest)) {
            return None;
        }
        if rest.starts_with("<!--") {
            skip_past(text, &mut at, "-->");
        } else {
            at += rest.chars().next().map_or(1, char::len_utf8);
        }
    }
    None
}

/// Reads markup from `at`, up to the end of one element when `is_element`.
fn markup(
    text: &str,
    at: &mut usize,
    is_element: bool,
    depth: usize,
    imports: &mut Vec<String>,
) -> Result<()> {
    let bytes = text.as_bytes();
    let mut open_elements = 0_usize;
    let mut unprocessed_ancestors = Vec::new();
    while *at < bytes.len() {
        match bytes[*at] {
            // The expression around the element ends, as after `{ok && <option>A}`.
            b'}' if is_element => return Ok(()),
            b'{' => {
                *at += 1;
                expression(text, at, Elements::Anywhere, depth, imports)?;
                continue;
            }
            b'<' if text[*at..].starts_with("<!--") => {
                skip_past(text, at, "-->");
                continue;
            }
            b'<' if text[*at..].starts_with("</") => {
                *at += 2;
                let name = take_until(text, at, ends_name);
                skip_past(text, at, ">");
                open_elements = open_elements.saturating_sub(usize::from(!is_void(name)));
                if let Some(closed) = unprocessed_ancestors
                    .iter()
                    .rposition(|open: &&str| open.eq_ignore_ascii_case(name))
                {
                    unprocessed_ancestors.truncate(closed);
                }
            }
            b'<' if starts_element(&text[*at..]) => {
                let element = opening_tag(text, at, depth, imports)?;
                let start = *at;
                if element.has_raw_text() {
                    skip_to_closing_tag(text, at, element.name);
                } else if element.has_content() && matches!(element.name, "textarea" | "title") {
                    text_and_expressions(text, at, element.name, depth, imports)?;
                }
                if leaves_scripts_unprocessed(&element) {
                    unprocessed_ancestors.push(element.name);
                }
                if element.name == "script" && unprocessed_ancestors.is_empty() {
                    imports.extend(bundled_script_loads(&element, &text[start..*at])?);
                }
                open_elements += usize::from(element.has_content());
            }
            _ => {
                *at += 1;
                continue;
            }
        }
        if is_element && open_elements == 0 {
            return Ok(());
        }
    }
    Ok(())
}

/// Reads up to the closing tag of an element in which other tags are text.
fn text_and_expressions(
    text: &str,
    at: &mut usize,
    name: &str,
    depth: usize,
    imports: &mut Vec<String>,
) -> Result<()> {
    loop {
        let mut end = *at;
        skip_to_closing_tag(text, &mut end, name);
        take_until(&text[..end], at, |character| character == '{');
        if *at == end {
            return Ok(());
        }
        *at += 1;
        expression(text, at, Elements::Anywhere, depth, imports)?;
    }
}

/// Reads the code of an expression up to its closing brace.
fn expression(
    text: &str,
    at: &mut usize,
    elements: Elements,
    depth: usize,
    imports: &mut Vec<String>,
) -> Result<()> {
    let context = CodeContext {
        end: CodeEnd::Brace,
        elements,
        depth: depth + 1,
    };
    code(text, at, context, imports)
}

fn code(text: &str, at: &mut usize, context: CodeContext, imports: &mut Vec<String>) -> Result<()> {
    let mut tokens = Vec::new();
    code_tokens(text, at, context, &mut tokens, imports)?;
    collect(&tokens, false, imports);
    Ok(())
}

struct OpeningTag<'a> {
    name: &'a str,
    attributes: Vec<(&'a str, &'a str)>,
    is_self_closing: bool,
}

impl OpeningTag<'_> {
    /// Whether braces and tags in the content are text.
    fn has_raw_text(&self) -> bool {
        self.has_content()
            && (self.has("is:raw") || matches!(self.name, "iframe" | "script" | "style" | "xmp"))
    }

    fn has(&self, attribute: &str) -> bool {
        self.attributes.iter().any(|(name, _)| *name == attribute)
    }

    fn has_content(&self) -> bool {
        !(self.is_self_closing || is_void(self.name))
    }
}

/// Whether an element with this name has no content. A closing tag is ignored.
fn is_void(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

/// Whether `character` ends the name of a tag or of an attribute.
fn ends_name(character: char) -> bool {
    character.is_ascii_whitespace() || matches!(character, '=' | '>' | '/')
}

/// Whether `text`, which starts with `<`, opens an element or a fragment. The
/// Astro compiler decides by the next character alone, also after a value.
fn starts_element(text: &str) -> bool {
    text[1..].starts_with(|character: char| {
        character.is_ascii_alphabetic() || matches!(character, '_' | '$' | '>')
    })
}

fn opening_tag<'a>(
    text: &'a str,
    at: &mut usize,
    depth: usize,
    imports: &mut Vec<String>,
) -> Result<OpeningTag<'a>> {
    *at += 1;
    let mut tag = OpeningTag {
        name: take_until(text, at, ends_name),
        attributes: Vec::new(),
        is_self_closing: false,
    };
    loop {
        skip_white_space(text, at);
        match text.as_bytes().get(*at) {
            None => return Ok(tag),
            Some(b'>') => {
                // Also after `src=./a/`, whose value takes the slash.
                tag.is_self_closing = text[..*at].ends_with('/');
                *at += 1;
                return Ok(tag);
            }
            Some(b'/' | b'=') => {
                *at += 1;
            }
            Some(b'{') => {
                let value = attribute_value(text, at, depth, imports)?;
                tag.attributes.push(("", value));
            }
            Some(_) => {
                let name = take_until(text, at, ends_name);
                skip_white_space(text, at);
                let mut value = "";
                if text[*at..].starts_with('=') {
                    *at += 1;
                    skip_white_space(text, at);
                    value = attribute_value(text, at, depth, imports)?;
                }
                tag.attributes.push((name, value));
            }
        }
    }
}

/// Takes an attribute value as it is written, and collects what its code loads.
fn attribute_value<'a>(
    text: &'a str,
    at: &mut usize,
    depth: usize,
    imports: &mut Vec<String>,
) -> Result<&'a str> {
    let start = *at;
    match text.as_bytes().get(start) {
        Some(b'{') => {
            *at += 1;
            expression(text, at, Elements::OutsideValues, depth, imports)?;
            Ok(&text[start..*at])
        }
        Some(b'`') => {
            *at += 1;
            let context = CodeContext {
                elements: Elements::OutsideValues,
                depth: depth + 1,
                ..CodeContext::default()
            };
            let mut tokens = Vec::new();
            template_literal(text, at, context, &mut tokens, imports)?;
            collect(&tokens, false, imports);
            Ok(&text[start..*at])
        }
        Some(quote @ (b'"' | b'\'')) => {
            *at += 1;
            take_until(text, at, |character| character == char::from(*quote));
            *at = (*at + 1).min(text.len());
            Ok(&text[start..*at])
        }
        _ => Ok(take_until(text, at, |character| {
            character.is_ascii_whitespace() || character == '>'
        })),
    }
}

/// Whether Astro outputs the scripts in the element as they are, except those in
/// an expression.
fn leaves_scripts_unprocessed(element: &OpeningTag<'_>) -> bool {
    element.has_content() && matches!(element.name, "noscript" | "svg" | "template")
}

/// What Astro bundles for a script. Any attribute except one `src` makes Astro
/// leave the script alone, unless `hoist` asks to process it.
fn bundled_script_loads(script: &OpeningTag<'_>, body: &str) -> Result<Vec<String>> {
    let is_hoisted = script.attributes.iter().any(|(name, value)| {
        *name == "hoist"
            && (*value == "{true}"
                || !value.starts_with('`') && matches!(without_quotes(value), "" | "true"))
    });
    let is_processed = match script.attributes.as_slice() {
        [] | [("src", _)] => true,
        _ => is_hoisted && !script.has("is:inline"),
    };
    if !is_processed {
        return Ok(Vec::new());
    }
    let source = script.attributes.iter().find(|(name, _)| *name == "src");
    match source.map(|(_, value)| without_quotes(value)) {
        None => extract(body),
        // Other entities stand for characters that paths do not contain.
        Some(source) if is_bundled_source(source) => Ok(vec![source.replace("&amp;", "&")]),
        Some(_) => Ok(Vec::new()),
    }
}

fn without_quotes(value: &str) -> &str {
    value.trim_matches(['"', '\'', '`'])
}

/// Astro bundles neither remote scripts, files of `public/` nor computed sources.
fn is_bundled_source(source: &str) -> bool {
    let lower = source.to_ascii_lowercase();
    let is_remote = ["http:", "https:", "data:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme));
    let is_public = source.starts_with('/') && !lower.starts_with("/src/");
    let is_computed = source.starts_with('{') || source.contains("${");
    !(source.is_empty() || is_remote || is_public || is_computed)
}

fn take_until<'a>(text: &'a str, at: &mut usize, ends: impl Fn(char) -> bool) -> &'a str {
    let start = *at;
    *at = text[start..]
        .find(ends)
        .map_or(text.len(), |end| start + end);
    &text[start..*at]
}

fn skip_white_space(text: &str, at: &mut usize) {
    take_until(text, at, |character| !character.is_ascii_whitespace());
}

/// The Astro compiler ignores the case of the name here.
fn skip_to_closing_tag(text: &str, at: &mut usize, name: &str) {
    let rest = &text[*at..];
    let end = rest.match_indices("</").find(|(start, _)| {
        let tag = &rest[start + 2..];
        tag.split(ends_name)
            .next()
            .is_some_and(|closed| closed.eq_ignore_ascii_case(name))
    });
    *at = end.map_or(text.len(), |(start, _)| *at + start);
}

fn skip_past(text: &str, at: &mut usize, end: &str) {
    *at = text[*at..]
        .find(end)
        .map_or(text.len(), |found| *at + found + end.len());
}

fn sorted_within_limit(mut imports: Vec<String>) -> Result<Vec<String>> {
    imports.sort();
    imports.dedup();
    if imports.len() > super::MAX_IMPORTS_PER_FILE {
        bail!("source import count exceeds the analysis planning limit");
    }
    Ok(imports)
}

fn collect(tokens: &[Token<'_>], jsdoc: bool, imports: &mut Vec<String>) {
    for (index, token) in tokens.iter().enumerate() {
        if index > 0 && tokens[index - 1].punct(b'.') {
            continue;
        }
        let rest = &tokens[index + 1..];
        let import = token.word("import");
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
        // Only declaration-shaped tokens can precede `from`. In particular,
        // a method called `from` or a later quoted argument is not an import.
        let mut braces = 0_usize;
        for (offset, token) in rest.iter().enumerate() {
            if token.word("from") && braces == 0 {
                if let Some(Token::Literal(value)) = rest.get(offset + 1) {
                    imports.push(value.clone());
                }
                break;
            }
            match token {
                Token::Word(word)
                    if matches!(*word, "import" | "export" | "const" | "function") =>
                {
                    break;
                }
                Token::Word(_) => {}
                Token::Punct(b'{') => braces += 1,
                Token::Punct(b'}') if braces > 0 => braces -= 1,
                Token::Punct(b',' | b'*') => {}
                _ => break,
            }
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum CodeEnd {
    #[default]
    Text,
    /// A closing brace without an opening one.
    Brace,
    /// The `---` that closes the frontmatter of an Astro file.
    Fence,
}

/// Where a `<` before a name opens an element.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Elements {
    #[default]
    Nowhere,
    /// In an attribute, which the Astro compiler passes on as code. A `<` after
    /// a value compares it or opens type arguments.
    OutsideValues,
    /// In an expression between elements, where the Astro compiler does not
    /// look at what comes before the `<`.
    Anywhere,
}

impl Elements {
    /// Whether the `<` between `before` and `after` can open an element.
    fn can_start(self, before: &str, after: &str) -> bool {
        match self {
            Self::Nowhere => false,
            Self::OutsideValues => !ends_value(before) && is_closed_element(after),
            Self::Anywhere => true,
        }
    }
}

fn ends_value(code: &str) -> bool {
    let code = code.trim_end();
    let before_word = code.trim_end_matches(|character: char| {
        character.is_alphanumeric() || matches!(character, '_' | '$')
    });
    match &code[before_word.len()..] {
        "" => code.ends_with([')', ']']),
        "await" | "case" | "default" | "else" | "return" | "yield" => false,
        _ => true,
    }
}

/// Whether the tag whose name starts `code` closes itself or has a closing tag.
/// The type parameters of `<T>(value: T) => value` do neither.
fn is_closed_element(code: &str) -> bool {
    let end = code.find('>').unwrap_or(code.len());
    let name = code.split(ends_name).next().unwrap_or_default();
    code[..end].ends_with('/') || code[end..].contains(&format!("</{name}>"))
}

#[derive(Clone, Copy, Default)]
struct CodeContext {
    end: CodeEnd,
    elements: Elements,
    depth: usize,
}

fn code_tokens<'a>(
    text: &'a str,
    at: &mut usize,
    context: CodeContext,
    tokens: &mut Vec<Token<'a>>,
    imports: &mut Vec<String>,
) -> Result<()> {
    let CodeContext {
        end,
        elements,
        depth,
    } = context;
    if depth > 128 {
        bail!("template nesting exceeds the analysis planning limit");
    }
    let bytes = text.as_bytes();
    let first = tokens.len();
    let mut braces = 0_usize;
    while *at < bytes.len() {
        let start = *at;
        let byte = bytes[*at];
        *at += 1;
        match byte {
            b' ' | b'\t' | b'\r' | b'\n' => {}
            b'/' if bytes.get(*at) == Some(&b'/') => {
                while *at < bytes.len() && bytes[*at] != b'\n' {
                    *at += 1;
                }
            }
            b'/' if bytes.get(*at) == Some(&b'*') => {
                *at += 1;
                let end = text[*at..].find("*/").map_or(bytes.len(), |end| *at + end);
                if bytes.get(*at) == Some(&b'*') {
                    let mut comment_tokens = Vec::new();
                    let comment = &text[*at..end];
                    code_tokens(
                        comment,
                        &mut 0,
                        CodeContext {
                            depth: depth + 1,
                            ..CodeContext::default()
                        },
                        &mut comment_tokens,
                        imports,
                    )?;
                    collect(&comment_tokens, true, imports);
                }
                *at = (end + 2).min(bytes.len());
            }
            b'\'' | b'"' => {
                // The value of a JSX attribute, or text in double quotes such as `<p>"a`.
                let is_multiline = match tokens.last() {
                    Some(Token::Punct(b'=')) => true,
                    Some(Token::Punct(b'>')) => byte == b'"',
                    _ => false,
                };
                if let Some(value) = literal(text, at, byte, is_multiline) {
                    tokens.push(Token::Literal(value));
                } else {
                    // Not a string, so what follows is code.
                    *at = start + 1;
                }
            }
            b'`' => template_literal(text, at, context, tokens, imports)?,
            b'<' if elements.can_start(&text[..start], &text[*at..])
                && starts_element(&text[start..]) =>
            {
                *at = start;
                markup(text, at, true, depth + 1, imports)?;
                tokens.push(Token::Literal(String::new()));
            }
            b'<' if elements != Elements::Nowhere && text[start..].starts_with("<!--") => {
                skip_past(text, at, "-->");
            }
            b'-' if end == CodeEnd::Fence && text[start..].starts_with("---") => {
                *at = start + 3;
                return Ok(());
            }
            b'/' if regex_can_start(&tokens[first..], &text[..start], &text[*at..], elements) => {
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
            b'}' if end == CodeEnd::Brace && braces == 0 => return Ok(()),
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
    Ok(())
}

/// Reads a template literal after its opening backtick.
fn template_literal<'a>(
    text: &'a str,
    at: &mut usize,
    context: CodeContext,
    tokens: &mut Vec<Token<'a>>,
    imports: &mut Vec<String>,
) -> Result<()> {
    let bytes = text.as_bytes();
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
            code_tokens(
                text,
                at,
                CodeContext {
                    end: CodeEnd::Brace,
                    depth: context.depth + 1,
                    ..context
                },
                tokens,
                imports,
            )?;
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
    tokens.push(if interpolated {
        Token::Punct(b'`')
    } else {
        Token::Literal(value)
    });
    Ok(())
}

/// Whether a `/` between `before`, whose last tokens these are, and `after` starts
/// a regular expression.
fn regex_can_start(tokens: &[Token<'_>], before: &str, after: &str, elements: Elements) -> bool {
    match tokens.last() {
        None => true,
        Some(Token::Word(_)) if matches!(tokens, [.., Token::Punct(b'.'), _]) => false,
        // An operator, unless it is the last property of a tag such as `<Fade in />`.
        Some(Token::Word("in" | "instanceof")) => !after.starts_with(['>', ' ']),
        // An operator only in a `for` loop, where a binding or a member comes before it.
        Some(Token::Word("of")) => {
            !regex_can_start(&tokens[..tokens.len() - 1], before, after, elements)
        }
        Some(Token::Punct(b')')) => ends_statement_head(tokens),
        // A statement after a block, but not the end of a tag such as `<a b={c} />`.
        Some(Token::Punct(b'}')) => {
            before.trim_end_matches([' ', '\t']).ends_with('\n') && !after.starts_with('>')
        }
        Some(Token::Punct(b'!')) => !asserts_not_null(tokens, before, after, elements),
        // Where elements are not read, a `>` can also end a tag, whose text can
        // start with a slash. Only an arrow and a spaced ` > ` are operators there.
        Some(Token::Punct(b'>')) => {
            elements != Elements::Nowhere
                || matches!(tokens, [.., Token::Punct(b'='), _])
                || before.ends_with(" > ")
        }
        Some(Token::Punct(byte)) => matches!(
            byte,
            b'=' | b'('
                | b'['
                | b'{'
                | b','
                | b':'
                | b';'
                | b'?'
                | b'&'
                | b'|'
                | b'+'
                | b'-'
                | b'*'
                | b'%'
        ),
        Some(Token::Word(word)) => matches!(
            *word,
            "await"
                | "case"
                | "delete"
                | "do"
                | "else"
                | "return"
                | "throw"
                | "typeof"
                | "void"
                | "yield"
        ),
        _ => false,
    }
}

/// Whether the `!` at the end of `before` belongs to a value on the same line, as
/// in the TypeScript `total! / count`, and does not negate what follows.
fn asserts_not_null(tokens: &[Token<'_>], before: &str, after: &str, elements: Elements) -> bool {
    let value = before.trim_end().trim_end_matches('!');
    let value_tokens = tokens
        .iter()
        .rposition(|token| !token.punct(b'!'))
        .map_or(&[][..], |last| &tokens[..=last]);
    let line = value.trim_end_matches([' ', '\t']);
    !line.ends_with(|last: char| last == '}' || last.is_whitespace())
        && !regex_can_start(value_tokens, value, after, elements)
}

/// Whether the last token closes the parentheses of a statement such as `if (a)`.
fn ends_statement_head(tokens: &[Token<'_>]) -> bool {
    let mut depth = 0_usize;
    let opening = tokens.iter().rposition(|token| {
        depth += usize::from(token.punct(b')'));
        depth -= usize::from(token.punct(b'('));
        depth == 0
    });
    let before = opening.map_or(&[][..], |opening| &tokens[..opening]);
    matches!(before, [.., Token::Word("for" | "if" | "while" | "with")])
        && !matches!(before, [.., Token::Punct(b'.'), _])
}

/// The value of a string whose opening quote is before `at`, or `None` when its
/// line has no closing quote, as after an apostrophe in a pattern or in JSX text.
/// It can go on over a line break when `is_multiline`.
fn literal(text: &str, at: &mut usize, quote: u8, is_multiline: bool) -> Option<String> {
    let mut value = String::new();
    while *at < text.len() {
        let ch = text[*at..].chars().next()?;
        *at += ch.len_utf8();
        if ch as u32 == quote as u32 {
            return Some(value);
        }
        if ch == '\n' && !is_multiline {
            return None;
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

/// Modules a host runtime supplies instead of a package installation. Only the
/// exact specifier is recognized: a misspelling or another scheme stays an
/// unknown dependency rather than being promoted to a runtime boundary.
pub(super) fn runtime_provided_module(specifier: &str) -> bool {
    specifier == "cloudflare:workers"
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

    #[test]
    fn unprefixed_node_builtins_match_the_web_worker() {
        let worker = include_str!("../../../../workers/web/src/node-builtins.ts");
        let (_, list) = worker
            .split_once("const UNPREFIXED_NODE_BUILTINS = [")
            .expect("worker list");
        let (list, _) = list.split_once("] as const;").expect("end of worker list");
        let worker_names: Vec<_> = list
            .lines()
            .filter_map(|line| line.trim().strip_prefix('"')?.strip_suffix("\","))
            .collect();
        assert_eq!(worker_names, UNPREFIXED_NODE_BUILTINS);
    }

    #[test]
    fn distinguishes_import_syntax_from_examples_and_method_names() -> Result<()> {
        let imports = extract(
            r#"
            // import missing from 'comment-only';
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
            const cjs = require('./commonjs');
            const nested = `${(await import('./template-expression')).value}`;
            const staticTemplate = import(`./static-template`);
            /** @type {import('type-package').Config} */
            const config = {};
        "#,
        )?;
        assert_eq!(
            imports,
            [
                "./commonjs",
                "./lazy",
                "./re-export",
                "./side-effect",
                "./static-template",
                "./template-expression",
                "actual-package",
                "type-package"
            ]
        );
        Ok(())
    }

    #[test]
    fn an_expression_ends_an_element_without_a_closing_tag() -> Result<()> {
        let options = "{ok && <option>A}\n".repeat(200);
        let text =
            format!("<select>{options}</select> it's <script src=\"./after-options.ts\"></script>");
        assert_eq!(extract_astro(&text)?, ["./after-options.ts"]);
        Ok(())
    }

    #[test]
    fn a_quote_without_an_end_hides_no_import() -> Result<()> {
        let text = "<Fade a={b}\n// last\n/>; <Fade in />; import(\"./after-property\");\n<p>/ {load(() => import(\"./after-slash\"))}</p>;\n<p>Don't</p>;\nimport(\"./after-text\");\n<p className=\"a\n b\">{import(\"./after-value\")}</p>;\n<p>\"a\n b\" {load(() => import(\"./after-quotation\"))}</p>;\n<p>Don't {load(() => import(\"./on-the-same-line\"))}</p>;\n";
        assert_eq!(
            extract(text)?,
            [
                "./after-property",
                "./after-quotation",
                "./after-slash",
                "./after-text",
                "./after-value",
                "./on-the-same-line"
            ]
        );
        Ok(())
    }

    #[test]
    fn finds_what_an_astro_template_loads_after_an_apostrophe() -> Result<()> {
        let text = r#"<p>Don't panic</p>
<script src="./double.ts"></script>
<script
  src = './single.ts'></script>
<script src=`./template.ts`></script>
<script src=./unquoted.ts></script>
<script src="./self-closing.ts" />
<script src="./r&amp;d.ts"></script>
<script>
if (ready) { start() }!/'/.test(a) && import("./after-block");
if (ready) { start() }
/'/.test(a) && import("./after-block-line");
start()
!/'/.test(a) && import("./after-line");
if (ready) !/'/.test(a) && import("./after-negation");
const html = "</SCRIPTING>"; import "./after-closing-text";
for (const c of /'/.exec(d)) f(c); for (e.f of /'/.exec(d)) f(e); const half = of/2; const has = "a" in /'/; import("./after-operator");
const ok = a > /'/.exec(b), share = stats.of / 2, part = box.in / 2; import("./after-member");
</script>
<style>a { content: "{" }</STYLE>
<template><template></template><script src="./in-nested-template.js"></script></template>
{total! / count + (from / to)}{!/'/.test(a) && import("./after-assertion")}
<script src=./unquoted-directory/>
<script src="./after-directory.ts"></script>
{`${/'/.test(a)}`}{a > /'/.exec(b)}{a % /'/.exec(b)}{import("./after-pattern")}
{(() => { if (a) /'/.test(b); })()}
{(() => { while (f(a)) /'/.exec(b); })()}{import("./after-condition")}
<template><p>unclosed<script src="./in-template.js"></script><svg><script hoist defer src="./in-svg.js"></script></svg></template>
<svg><path d="M0"></SVG><script src="./after-unclosed.ts"></script>
<noscript>{ok && <script src="./in-expression.ts"></script>}</noscript><svg /><script src="./after-template.ts"></script>
{fn(`a ${<b>Don't</b>} b`, import("./after-interpolation"))}
<title>The <template> element {import("./in-title")}</title><textarea><svg></textarea><script src="./after-title.ts"></script>
{fn(<object><param name="a"></object>, import("./after-param"))}
{names.map((name) => /'s$/.test(name) ? name : import("./after-regex"))}
<script hoist src="./hoisted.ts"></script>
<script hoist="" src="./hoisted-empty.ts"></script>
<script hoist=true src="./hoisted-true.ts"></script>
<script hoist src="./hoisted-deferred.ts" defer></script>
<script hoist={true} src="./hoisted-expression.ts"></script>
<script hoist is:inline src="./hoisted-inline.js"></script>
<script hoist={false} src="./hoisted-false.js"></script>
<script hoist="{true}" src="./hoisted-braces.js"></script>
<script hoist=`true` src="./hoisted-template.js"></script>
<script src="./repeated.js" src="./repeated-again.js"></script>
<script is:inline src="./inline.js"></script>
<script src="./deferred.js" defer></script>
<script type="module">import "./typed";</script>
<script src="https://example.com/remote.js"></script>
<script src="/public.js"></script>
<script src={computed}></script>
<script src="/src/root.ts"></script>
<!-- <script src="./commented.ts"></script> {import("./commented")} -->
<Code code={`const sample = await import('./sample')`} title="{" />
{fn("}", import("./after-brace"))}
{items.map((item) => <li title="it's">Don't <br> {import("./nested")}</li>)}
{a < b ? import("./compared") : <Icon {...await import("./spread")} />}
<Card label=`a ${import("./label")}`>Don't call import("./prose")</Card>
<script>const tag = "<script>"; import("./after-tag");</script>
{ok && <p>a</p><p>Don't</p> <script src="./sibling.ts"></script>}
{(async () => await <p>it's</p>)()} {import("./after-await")}
{ok && <_Icon>Don't</_Icon>} {(() => { if (ok) { return <b/>; } else <b>Don't</b> })()}
<img is:raw src="x"><xmp>{</xmp>
<A f={(a: Array<string>) => import("./after-type")} g={i<n ? import("./after-less") : null} h={<T,>(x: T) => import("./after-parameter")} j={<T>(x: T) => i <n ? import("./after-space") : null} k={() => { return<b>Don't</b> }} i={ok ? null : <b>Don't</b>} />
{ok && <div><input></input>Don't {import("./after-void")}</div>}
{ <!-- Don't show twice --> import("./after-comment") }
<script-list src="./element.ts"></script-list>
{(await import("./expression")).value}
{import ("./spaced")}
{require("./required.cjs").label}
{import(/* import later */ "./important")}
<script>
  import { track } from "./track";
  import './effect';
</script>
"#;
        assert_eq!(
            extract_astro(text)?,
            [
                "./after-assertion",
                "./after-await",
                "./after-block",
                "./after-block-line",
                "./after-brace",
                "./after-closing-text",
                "./after-comment",
                "./after-condition",
                "./after-directory.ts",
                "./after-interpolation",
                "./after-less",
                "./after-line",
                "./after-member",
                "./after-negation",
                "./after-operator",
                "./after-param",
                "./after-parameter",
                "./after-pattern",
                "./after-regex",
                "./after-space",
                "./after-tag",
                "./after-template.ts",
                "./after-title.ts",
                "./after-type",
                "./after-unclosed.ts",
                "./after-void",
                "./compared",
                "./double.ts",
                "./effect",
                "./expression",
                "./hoisted-deferred.ts",
                "./hoisted-empty.ts",
                "./hoisted-expression.ts",
                "./hoisted-true.ts",
                "./hoisted.ts",
                "./important",
                "./in-expression.ts",
                "./in-title",
                "./label",
                "./nested",
                "./r&d.ts",
                "./required.cjs",
                "./self-closing.ts",
                "./sibling.ts",
                "./single.ts",
                "./spaced",
                "./spread",
                "./template.ts",
                "./track",
                "./unquoted-directory/",
                "./unquoted.ts",
                "/src/root.ts"
            ]
        );
        Ok(())
    }

    #[test]
    fn separates_the_frontmatter_of_an_astro_file_from_its_template() -> Result<()> {
        let script = "<script src=\"./a.ts\"></script>";
        let page = "import \"./b\"; const text = '--- <script>';";
        for frontmatter in [
            format!("---\n{page}\n---\n"),
            format!("<!-- Header -->\n---\r\n{page}\r\n---\r\n"),
            format!("---\n{page}\n  ---\n"),
            format!("--- {page} ---"),
            format!("\u{feff}---\n{page}\n---\n"),
            format!("<!doctype html>\n---\n{page}\n---\n"),
        ] {
            let text = format!("{frontmatter}{script}");
            assert_eq!(extract_astro(&text)?, ["./a.ts", "./b"], "{text}");
        }
        let without = format!("<!-- Header -->\n{script}\n<pre>\n---\ntitle: x\n---\n</pre>");
        assert_eq!(extract_astro(&without)?, ["./a.ts"]);
        Ok(())
    }

    #[test]
    fn preserves_escaped_specifiers_and_does_not_invent_builtin_subpaths() -> Result<()> {
        assert_eq!(
            extract(r#"import '\u0040example/shared'; export * from "./a\u002fb";"#)?,
            ["./a/b", "@example/shared"]
        );
        assert_eq!(
            extract("import 日本語 from 'unicode-binding';")?,
            ["unicode-binding"]
        );
        assert!(node_builtin("fs/promises"));
        assert!(node_builtin("child_process"));
        assert!(!node_builtin("fs/missing"));
        assert!(!node_builtin("node_module_lookalike"));
        Ok(())
    }
}
