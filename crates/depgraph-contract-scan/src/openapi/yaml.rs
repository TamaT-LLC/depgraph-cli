use std::{borrow::Cow, cell::Cell, collections::BTreeMap, rc::Rc};

use saphyr_parser::{BufferedInput, Event, Parser, ScalarStyle, Tag};
use serde_json::{Map, Number, Value};

use super::{
    MAX_OPENAPI_DEPTH, MAX_OPENAPI_DOCUMENT_BYTES, MAX_OPENAPI_SCALAR_BYTES, MAX_OPENAPI_VALUES,
    bounded_scalar_text, bounded_text,
};

const INVALID_YAML: &str = "invalid-yaml";
const DEPTH_LIMIT_EXCEEDED: &str = "yaml-depth-limit-exceeded";
/// The characters the parser may read before it returns the next event. It
/// queues every token of a flow collection that could be a mapping key, so the
/// value limit alone would come too late.
const MAX_LOOKAHEAD_CHARACTERS: usize = 1024 * 1024;

/// The size of one tree. A scalar has no height.
#[derive(Clone, Copy, Debug)]
struct TreeSize {
    values: usize,
    bytes: usize,
    height: usize,
}

struct AnchoredNode {
    value: Value,
    size: TreeSize,
}

/// Characters of the source, which end early at the lookahead limit.
struct BoundedCharacters<I> {
    characters: I,
    /// Shared with the reader, which resets it at every event.
    read_since_event: Rc<Cell<usize>>,
}

impl<I: Iterator<Item = char>> Iterator for BoundedCharacters<I> {
    type Item = char;

    fn next(&mut self) -> Option<char> {
        let read = self.read_since_event.get();
        if read > MAX_LOOKAHEAD_CHARACTERS {
            return None;
        }
        self.read_since_event.set(read + 1);
        self.characters.next()
    }
}

struct YamlReader<'a, I: Iterator<Item = char>> {
    events: Parser<'a, BufferedInput<BoundedCharacters<I>>>,
    read_since_event: Rc<Cell<usize>>,
    anchors: BTreeMap<usize, AnchoredNode>,
    read_values: usize,
    /// Anchors and aliases each copy the tree they name.
    copied_values: usize,
    copied_bytes: usize,
}

/// Reads one YAML 1.2 document as JSON data. Tags are limited to those of the
/// JSON schema, mapping keys to scalars, and the copies made by aliases are
/// bounded.
pub(super) fn parse_bounded_yaml(source: &str) -> Result<Value, String> {
    let result = read_document(source);
    // Outside double quotes the same text is literal, so a document that is
    // already valid must not be rewritten.
    if result.as_ref().is_err_and(|reason| reason == INVALID_YAML)
        && let Cow::Owned(joined) = join_surrogate_escapes(source)
    {
        return read_document(&joined);
    }
    result
}

fn read_document(source: &str) -> Result<Value, String> {
    let read_since_event = Rc::new(Cell::new(0));
    let characters = BoundedCharacters {
        characters: source.chars(),
        read_since_event: Rc::clone(&read_since_event),
    };
    let mut reader = YamlReader {
        events: Parser::new_from_iter(characters),
        read_since_event,
        anchors: BTreeMap::new(),
        read_values: 0,
        copied_values: 0,
        copied_bytes: 0,
    };
    let mut document = None;
    loop {
        match next_event(&mut reader)? {
            Event::StreamEnd => break,
            Event::DocumentStart(_) => {
                let root_event = next_event(&mut reader)?;
                let root = read_node(&mut reader, root_event, 0)?;
                match document {
                    // `---` at either end of the file adds a document without content.
                    None | Some(Value::Null) => document = Some(root),
                    Some(_) if root.is_null() => {}
                    Some(_) => return Err("yaml-has-multiple-documents".to_owned()),
                }
            }
            _ => {}
        }
    }
    document.ok_or_else(|| "yaml-document-is-empty".to_owned())
}

/// JSON writers escape a character outside the basic plane as two surrogates,
/// which the YAML parser would reject one by one.
fn join_surrogate_escapes(source: &str) -> Cow<'_, str> {
    let mut joined = String::new();
    let mut copied_until = 0;
    for (index, _) in source.match_indices("\\u") {
        let preceding_backslashes = source.as_bytes()[..index]
            .iter()
            .rev()
            .take_while(|byte| **byte == b'\\')
            .count();
        if preceding_backslashes % 2 == 1 {
            continue;
        }
        if let Some(character) = source
            .get(index..index + 12)
            .and_then(decode_surrogate_escapes)
        {
            joined.push_str(&source[copied_until..index]);
            joined.push(character);
            copied_until = index + 12;
        }
    }
    if copied_until == 0 {
        return Cow::Borrowed(source);
    }
    joined.push_str(&source[copied_until..]);
    Cow::Owned(joined)
}

/// Decodes `\uD83D\uDE00`.
fn decode_surrogate_escapes(escapes: &str) -> Option<char> {
    let (high, low) = escapes.strip_prefix("\\u")?.split_once("\\u")?;
    let units = [
        u16::from_str_radix(high, 16).ok()?,
        u16::from_str_radix(low, 16).ok()?,
    ];
    let mut characters = char::decode_utf16(units);
    let character = characters.next()?.ok()?;
    characters.next().is_none().then_some(character)
}

fn next_event<'a, I: Iterator<Item = char>>(
    reader: &mut YamlReader<'a, I>,
) -> Result<Event<'a>, String> {
    let event = reader.events.next_event();
    if reader.read_since_event.replace(0) > MAX_LOOKAHEAD_CHARACTERS {
        return Err("yaml-lookahead-limit-exceeded".to_owned());
    }
    match event {
        Some(Ok((event, _))) => Ok(event),
        Some(Err(_)) | None => Err(INVALID_YAML.to_owned()),
    }
}

fn read_node<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    event: Event<'_>,
    depth: usize,
) -> Result<Value, String> {
    if depth > MAX_OPENAPI_DEPTH {
        return Err(DEPTH_LIMIT_EXCEEDED.to_owned());
    }
    reader.read_values += 1;
    if reader.read_values > MAX_OPENAPI_VALUES {
        return Err("yaml-value-count-limit-exceeded".to_owned());
    }
    let (anchor, value) = match event {
        Event::Alias(anchor) => return copy_anchored_node(reader, anchor, depth),
        Event::Scalar(text, style, anchor, tag) => {
            (anchor, scalar_value(text, style, tag.as_deref())?)
        }
        Event::SequenceStart(anchor, tag) => {
            json_schema_tag(tag.as_deref())?;
            (anchor, read_sequence(reader, depth)?)
        }
        Event::MappingStart(anchor, tag) => {
            json_schema_tag(tag.as_deref())?;
            (anchor, read_mapping(reader, depth)?)
        }
        _ => return Err(INVALID_YAML.to_owned()),
    };
    remember_anchor(reader, anchor, &value)?;
    Ok(value)
}

fn remember_anchor<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    anchor: usize,
    value: &Value,
) -> Result<(), String> {
    // The parser numbers anchors from one and uses zero for "no anchor".
    if anchor == 0 {
        return Ok(());
    }
    let size = tree_size(value);
    charge_copy(reader, size)?;
    let node = AnchoredNode {
        value: value.clone(),
        size,
    };
    reader.anchors.insert(anchor, node);
    Ok(())
}

fn copy_anchored_node<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    anchor: usize,
    depth: usize,
) -> Result<Value, String> {
    // The parser rejects unknown names, so a missing node is still being read.
    let size = reader
        .anchors
        .get(&anchor)
        .ok_or_else(|| "yaml-alias-is-recursive".to_owned())?
        .size;
    if depth + size.height > MAX_OPENAPI_DEPTH {
        return Err(DEPTH_LIMIT_EXCEEDED.to_owned());
    }
    charge_copy(reader, size)?;
    Ok(reader.anchors[&anchor].value.clone())
}

fn charge_copy<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    size: TreeSize,
) -> Result<(), String> {
    reader.copied_values += size.values;
    reader.copied_bytes += size.bytes;
    if reader.copied_values > MAX_OPENAPI_VALUES || reader.copied_bytes > MAX_OPENAPI_DOCUMENT_BYTES
    {
        return Err("yaml-alias-expansion-limit-exceeded".to_owned());
    }
    Ok(())
}

fn tree_size(value: &Value) -> TreeSize {
    let (own_bytes, children) = match value {
        Value::String(text) => (text.len(), Vec::new()),
        Value::Array(items) => (0, items.iter().collect()),
        Value::Object(object) => (
            object.keys().map(String::len).sum(),
            object.values().collect::<Vec<_>>(),
        ),
        Value::Null | Value::Bool(_) | Value::Number(_) => (0, Vec::new()),
    };
    children.into_iter().map(tree_size).fold(
        TreeSize {
            values: 1,
            bytes: own_bytes,
            height: 0,
        },
        |parent, child| TreeSize {
            values: parent.values + child.values,
            bytes: parent.bytes + child.bytes,
            height: parent.height.max(child.height + 1),
        },
    )
}

fn read_sequence<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    depth: usize,
) -> Result<Value, String> {
    let mut items = Vec::new();
    loop {
        let event = next_event(reader)?;
        if event == Event::SequenceEnd {
            return Ok(Value::Array(items));
        }
        items.push(read_node(reader, event, depth + 1)?);
    }
}

fn read_mapping<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    depth: usize,
) -> Result<Value, String> {
    let mut object = Map::new();
    loop {
        let event = next_event(reader)?;
        if event == Event::MappingEnd {
            return Ok(Value::Object(object));
        }
        let key = read_mapping_key(reader, event)?;
        if object.contains_key(&key) {
            return Err("duplicate-yaml-mapping-key".to_owned());
        }
        let value_event = next_event(reader)?;
        let value = read_node(reader, value_event, depth + 1)?;
        object.insert(key, value);
    }
}

/// A scalar key is its source text, so an unquoted `200` or `1.10` is not
/// reformatted as a number.
fn read_mapping_key<I: Iterator<Item = char>>(
    reader: &mut YamlReader<'_, I>,
    event: Event<'_>,
) -> Result<String, String> {
    let key = match event {
        Event::Scalar(text, ScalarStyle::Plain, ..) if text == "<<" => {
            return Err("yaml-merge-keys-are-not-supported".to_owned());
        }
        Event::Scalar(text, _, anchor, tag) => {
            json_schema_tag(tag.as_deref())?;
            let key = text.into_owned();
            if anchor != 0 {
                remember_anchor(reader, anchor, &Value::String(key.clone()))?;
            }
            key
        }
        Event::Alias(anchor) => match copy_anchored_node(reader, anchor, 0)? {
            Value::String(key) => key,
            Value::Number(key) => key.to_string(),
            _ => return Err("yaml-mapping-key-must-be-a-scalar".to_owned()),
        },
        _ => return Err("yaml-mapping-key-must-be-a-scalar".to_owned()),
    };
    bounded_text(&key, MAX_OPENAPI_SCALAR_BYTES)
        .then_some(key)
        .ok_or_else(|| "yaml-mapping-key-is-empty-or-unbounded".to_owned())
}

/// Returns the name of a tag of the JSON schema, such as `str` for `!!str`.
fn json_schema_tag(tag: Option<&Tag>) -> Result<Option<String>, String> {
    let Some(tag) = tag else {
        return Ok(None);
    };
    // `!<tag:yaml.org,2002:str>` has the whole tag in its suffix.
    let tag = format!("{}{}", tag.handle, tag.suffix);
    match tag.strip_prefix("tag:yaml.org,2002:") {
        Some(name @ ("bool" | "float" | "int" | "map" | "null" | "seq" | "str")) => {
            Ok(Some(name.to_owned()))
        }
        _ => Err("yaml-tag-is-not-supported".to_owned()),
    }
}

fn scalar_value(
    text: Cow<'_, str>,
    style: ScalarStyle,
    tag: Option<&Tag>,
) -> Result<Value, String> {
    let is_string = json_schema_tag(tag)?.map_or(style != ScalarStyle::Plain, |name| name == "str");
    if !bounded_scalar_text(&text, MAX_OPENAPI_SCALAR_BYTES) {
        return Err("yaml-scalar-limit-exceeded".to_owned());
    }
    if is_string {
        Ok(Value::String(text.into_owned()))
    } else {
        plain_scalar_value(text)
    }
}

fn plain_scalar_value(text: Cow<'_, str>) -> Result<Value, String> {
    match text.as_ref() {
        "" | "null" | "Null" | "NULL" | "~" => return Ok(Value::Null),
        "true" | "True" | "TRUE" => return Ok(Value::Bool(true)),
        "false" | "False" | "FALSE" => return Ok(Value::Bool(false)),
        ".nan" | ".NaN" | ".NAN" | ".inf" | ".Inf" | ".INF" | "-.inf" | "-.Inf" | "-.INF"
        | "+.inf" | "+.Inf" | "+.INF" => return Err("non-finite-yaml-number".to_owned()),
        _ => {}
    }
    if let Ok(integer) = text.parse::<i64>() {
        return Ok(Value::Number(integer.into()));
    }
    if let Ok(unsigned) = text.parse::<u64>() {
        return Ok(Value::Number(unsigned.into()));
    }
    let float = text.parse::<f64>().ok().and_then(Number::from_f64);
    Ok(float.map_or_else(|| Value::String(text.into_owned()), Value::Number))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn scalars_keep_their_json_types_and_keys_keep_their_source_text() {
        let source = r#"
200: 1
1.10: 1.5
"quoted": "1"
single: 'It''s'
empty:
~: true
tagged: !!str 1
verbatim: !<tag:yaml.org,2002:str> 1
integer: !!int "1"
literal: |
  It's a *bold* word
  # kept
folded: >-
  one
  two
apostrophe: The pet's owner
"#;
        assert_eq!(
            parse_bounded_yaml(source).unwrap(),
            json!({
                "200": 1,
                "1.10": 1.5,
                "quoted": "1",
                "single": "It's",
                "empty": null,
                "~": true,
                "tagged": "1",
                "verbatim": "1",
                "integer": 1,
                "literal": "It's a *bold* word\n# kept\n",
                "folded": "one two",
                "apostrophe": "The pet's owner",
            })
        );
    }

    #[test]
    fn aliases_copy_collections_scalars_and_keys() {
        let source = "a: &a {x: [1, 2]}\nb: *a\n&k key: &v text\nc: {*k : *v}\n";
        assert_eq!(
            parse_bounded_yaml(source).unwrap(),
            json!({
                "a": {"x": [1, 2]},
                "b": {"x": [1, 2]},
                "key": "text",
                "c": {"key": "text"},
            })
        );
    }

    #[test]
    fn unsupported_yaml_is_rejected_with_its_reason() {
        for (source, reason) in [
            ("", "yaml-document-is-empty"),
            ("a: 1\n---\nb: 1\n", "yaml-has-multiple-documents"),
            ("a: 1\na: 2\n", "duplicate-yaml-mapping-key"),
            ("a: !custom 1\n", "yaml-tag-is-not-supported"),
            ("a: !custom {}\n", "yaml-tag-is-not-supported"),
            ("a: !!binary eA==\n", "yaml-tag-is-not-supported"),
            (
                "a: &a {}\nb: {!!merge <<: *a}\n",
                "yaml-merge-keys-are-not-supported",
            ),
            (
                "a: &a {}\nb: {<<: *a}\n",
                "yaml-merge-keys-are-not-supported",
            ),
            ("a: &a [*a]\n", "yaml-alias-is-recursive"),
            ("a: *missing\n", "invalid-yaml"),
            ("a: 'open\n", "invalid-yaml"),
            ("? [a]\n: 1\n", "yaml-mapping-key-must-be-a-scalar"),
            ("'': 1\n", "yaml-mapping-key-is-empty-or-unbounded"),
            ("a: .inf\n", "non-finite-yaml-number"),
        ] {
            assert_eq!(parse_bounded_yaml(source).unwrap_err(), reason, "{source}");
        }
    }

    #[test]
    fn json_surrogate_escapes_are_read_as_one_character() {
        assert_eq!(
            parse_bounded_yaml(r#"{"a": "\uD83D\uDE00\u0041", "b": "\\uD83D\\uDE00"}"#).unwrap(),
            json!({"a": "\u{1f600}A", "b": r"\uD83D\uDE00"})
        );
        assert_eq!(
            parse_bounded_yaml(r"a: '\uD83D\uDE00'").unwrap(),
            json!({"a": r"\uD83D\uDE00"})
        );
        assert_eq!(
            parse_bounded_yaml(r#"a: "\uD83D""#).unwrap_err(),
            "invalid-yaml"
        );
    }

    #[test]
    fn csv_text_in_a_block_scalar_is_not_a_flow_collection() {
        let row = format!("    {}\n", "1,".repeat(20_000));
        let source = (0..30)
            .map(|index| format!("x-{index}: |\n{row}"))
            .collect::<String>();
        assert!(parse_bounded_yaml(&source).is_ok());
    }

    #[test]
    fn documents_without_content_are_ignored() {
        for source in [
            "---\n# start\n---\na: 1\n",
            "a: 1\n---\n",
            "---\na: 1\n...\n",
            "a: 1\n---\n# end\n",
        ] {
            assert_eq!(
                parse_bounded_yaml(source).unwrap(),
                json!({"a": 1}),
                "{source}"
            );
        }
    }

    #[test]
    fn nesting_values_and_alias_expansion_are_bounded() {
        let nested = format!(
            "{}{}",
            "[".repeat(MAX_OPENAPI_DEPTH + 2),
            "]".repeat(MAX_OPENAPI_DEPTH + 2)
        );
        assert_eq!(
            parse_bounded_yaml(&nested).unwrap_err(),
            "yaml-depth-limit-exceeded"
        );

        let tall = format!("{}x{}", "[".repeat(60), "]".repeat(60));
        let taller = format!("{}*a{}", "[".repeat(60), "]".repeat(60));
        assert_eq!(
            parse_bounded_yaml(&format!("a: &a {tall}\nb: {taller}\n")).unwrap_err(),
            "yaml-depth-limit-exceeded"
        );

        let values = format!("[{}]", "1,".repeat(MAX_OPENAPI_VALUES));
        assert_eq!(
            parse_bounded_yaml(&values).unwrap_err(),
            "yaml-value-count-limit-exceeded"
        );

        for buffered in ["1,", "&a ", "'',"] {
            let repetitions = MAX_LOOKAHEAD_CHARACTERS / buffered.len() + 1;
            let source = format!("- [{}]", buffered.repeat(repetitions));
            assert_eq!(
                parse_bounded_yaml(&source).unwrap_err(),
                "yaml-lookahead-limit-exceeded",
                "{buffered}"
            );
        }

        let truncated = format!("a: 1\n{}b: 2\n", "#\n".repeat(MAX_LOOKAHEAD_CHARACTERS));
        assert_eq!(
            parse_bounded_yaml(&truncated).unwrap_err(),
            "yaml-lookahead-limit-exceeded"
        );

        let mut many_values = "a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n".to_owned();
        for level in 1..=9 {
            let alias = format!("*a{}", level - 1);
            many_values.push_str(&format!(
                "a{level}: &a{level} [{}]\n",
                vec![alias; 10].join(", ")
            ));
        }
        assert_eq!(
            parse_bounded_yaml(&many_values).unwrap_err(),
            "yaml-alias-expansion-limit-exceeded"
        );

        let scalar = "x".repeat(MAX_OPENAPI_SCALAR_BYTES);
        let copies = vec!["*a"; MAX_OPENAPI_DOCUMENT_BYTES / MAX_OPENAPI_SCALAR_BYTES].join(", ");
        assert_eq!(
            parse_bounded_yaml(&format!("a: &a {scalar}\nb: [{copies}]\n")).unwrap_err(),
            "yaml-alias-expansion-limit-exceeded"
        );
    }
}
