use std::{borrow::Cow, collections::BTreeMap};

use saphyr_parser::{Event, Parser, ScalarStyle, StrInput, Tag};
use serde_json::{Map, Number, Value};

use super::{
    MAX_OPENAPI_DEPTH, MAX_OPENAPI_DOCUMENT_BYTES, MAX_OPENAPI_SCALAR_BYTES, MAX_OPENAPI_VALUES,
    bounded_scalar_text, bounded_text,
};

const DEPTH_LIMIT_EXCEEDED: &str = "yaml-depth-limit-exceeded";
/// The parser reads a whole flow collection before its first event, so the
/// value limit alone would come too late.
const MAX_FLOW_INDICATORS: usize = 5 * MAX_OPENAPI_VALUES;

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

struct YamlReader<'a> {
    events: Parser<'a, StrInput<'a>>,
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
    let flow_indicators = source
        .bytes()
        .filter(|byte| matches!(byte, b'[' | b'{' | b','))
        .count();
    if flow_indicators > MAX_FLOW_INDICATORS {
        return Err("yaml-flow-indicator-limit-exceeded".to_owned());
    }
    let mut reader = YamlReader {
        events: Parser::new_from_str(source),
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
                    None => document = Some(root),
                    // A closing `---` starts another document without content.
                    Some(_) if root.is_null() => {}
                    Some(_) => return Err("yaml-has-multiple-documents".to_owned()),
                }
            }
            _ => {}
        }
    }
    document.ok_or_else(|| "yaml-document-is-empty".to_owned())
}

fn next_event<'a>(reader: &mut YamlReader<'a>) -> Result<Event<'a>, String> {
    match reader.events.next_event() {
        Some(Ok((event, _))) => Ok(event),
        Some(Err(_)) | None => Err("invalid-yaml".to_owned()),
    }
}

fn read_node(reader: &mut YamlReader<'_>, event: Event<'_>, depth: usize) -> Result<Value, String> {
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
        _ => return Err("invalid-yaml".to_owned()),
    };
    remember_anchor(reader, anchor, &value)?;
    Ok(value)
}

fn remember_anchor(
    reader: &mut YamlReader<'_>,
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

fn copy_anchored_node(
    reader: &mut YamlReader<'_>,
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

fn charge_copy(reader: &mut YamlReader<'_>, size: TreeSize) -> Result<(), String> {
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

fn read_sequence(reader: &mut YamlReader<'_>, depth: usize) -> Result<Value, String> {
    let mut items = Vec::new();
    loop {
        let event = next_event(reader)?;
        if event == Event::SequenceEnd {
            return Ok(Value::Array(items));
        }
        items.push(read_node(reader, event, depth + 1)?);
    }
}

fn read_mapping(reader: &mut YamlReader<'_>, depth: usize) -> Result<Value, String> {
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
fn read_mapping_key(reader: &mut YamlReader<'_>, event: Event<'_>) -> Result<String, String> {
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
    fn a_closing_document_marker_does_not_start_a_second_document() {
        for source in ["a: 1\n---\n", "---\na: 1\n...\n", "a: 1\n---\n# end\n"] {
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

        let buffered = format!("- [{}]", "1,".repeat(MAX_FLOW_INDICATORS));
        assert_eq!(
            parse_bounded_yaml(&buffered).unwrap_err(),
            "yaml-flow-indicator-limit-exceeded"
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
