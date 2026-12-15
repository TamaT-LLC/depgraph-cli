use crate::Condition;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::io::{self, Write as _};

/// Canonical identity components used by graph producers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StableIdInput {
    pub repository_identity: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_identity: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_locator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relative_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language_identity: Option<String>,
}

/// An [`io::Write`] adapter that feeds bytes directly into a [`Sha256`] hasher
/// without allocating an intermediate buffer.
#[derive(Clone, Debug, Default)]
pub struct Sha256Writer {
    hasher: Sha256,
}

impl Sha256Writer {
    #[must_use]
    pub fn new() -> Self {
        Self {
            hasher: Sha256::new(),
        }
    }

    /// Consumes the writer and returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }

    /// Consumes the writer and returns the lowercase 64-character hex digest.
    #[must_use]
    pub fn finish_hex(self) -> String {
        let digest = self.finish();
        let hex = encode_hex_lower(&digest);
        String::from_utf8(hex.to_vec()).expect("hex encoding is always valid UTF-8")
    }
}

impl io::Write for Sha256Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.hasher.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Produces `<namespace>:sha256:<lowercase hex>` from a typed identity.
#[must_use]
pub fn stable_id(namespace: &str, input: &StableIdInput) -> String {
    let mut writer = Sha256Writer::new();
    // Fields must remain in strictly sorted ASCII key order to match
    // `canonical_json(&serde_json::to_value(input))`.
    let fields: [(&str, Option<&str>); 6] = [
        ("language_identity", input.language_identity.as_deref()),
        ("package_locator", input.package_locator.as_deref()),
        ("profile_id", input.profile_id.as_deref()),
        ("relative_path", input.relative_path.as_deref()),
        (
            "repository_identity",
            Some(input.repository_identity.as_str()),
        ),
        ("workspace_identity", input.workspace_identity.as_deref()),
    ];
    writer.write_all(b"{").expect("hashing cannot fail");
    let mut first = true;
    for (key, value) in fields {
        if let Some(value) = value {
            if !first {
                writer.write_all(b",").expect("hashing cannot fail");
            }
            first = false;
            writer.write_all(b"\"").expect("hashing cannot fail");
            writer
                .write_all(key.as_bytes())
                .expect("hashing cannot fail");
            writer.write_all(b"\":").expect("hashing cannot fail");
            write_json_str(&mut writer, value).expect("hashing cannot fail");
        }
    }
    writer.write_all(b"}").expect("hashing cannot fail");
    format_stable_id(namespace, &writer.finish())
}

/// Produces a stable ID from arbitrary canonicalizable JSON data.
#[must_use]
pub fn stable_id_from_value(namespace: &str, input: &Value) -> String {
    format_stable_id(namespace, &canonical_json_sha256(input))
}

/// Computes the raw SHA-256 digest of `input`'s canonical JSON encoding without
/// cloning the [`Value`] tree or allocating an intermediate JSON string.
#[must_use]
pub fn canonical_json_sha256(input: &Value) -> [u8; 32] {
    let mut writer = Sha256Writer::new();
    write_canonical_json(input, &mut writer).expect("hashing canonical JSON cannot fail");
    writer.finish()
}

/// Serializes JSON with recursively sorted object keys, preserved array order,
/// no insignificant whitespace, and UTF-8 string content.
#[must_use]
pub fn canonical_json(input: &Value) -> String {
    match input {
        Value::Null => return "null".to_owned(),
        Value::Bool(true) => return "true".to_owned(),
        Value::Bool(false) => return "false".to_owned(),
        _ => {}
    }
    let capacity = match input {
        Value::String(text) => text.len().saturating_add(2),
        Value::Object(object) => object.len().saturating_mul(32).clamp(2, 4096),
        Value::Array(values) => values.len().saturating_mul(16).clamp(2, 4096),
        _ => 16,
    };
    let mut bytes = Vec::with_capacity(capacity);
    write_canonical_json(input, &mut bytes).expect("writing canonical JSON to Vec cannot fail");
    String::from_utf8(bytes).expect("canonical JSON is always valid UTF-8")
}

/// Streams canonical JSON (recursively sorted object keys, preserved array
/// order, no insignificant whitespace, and UTF-8 string content) into `writer`
/// without cloning the [`Value`] tree.
pub fn write_canonical_json<W: io::Write + ?Sized>(
    value: &Value,
    writer: &mut W,
) -> io::Result<()> {
    match value {
        Value::Null => writer.write_all(b"null"),
        Value::Bool(true) => writer.write_all(b"true"),
        Value::Bool(false) => writer.write_all(b"false"),
        Value::Number(number) => {
            serde_json::to_writer(&mut *writer, number).map_err(io::Error::from)
        }
        Value::String(text) => write_json_str(writer, text),
        Value::Array(values) => {
            writer.write_all(b"[")?;
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                write_canonical_json(item, writer)?;
            }
            writer.write_all(b"]")
        }
        Value::Object(object) => {
            writer.write_all(b"{")?;
            if object.len() <= 1 || is_sorted_object(object) {
                for (index, (key, val)) in object.iter().enumerate() {
                    if index > 0 {
                        writer.write_all(b",")?;
                    }
                    write_json_str(writer, key)?;
                    writer.write_all(b":")?;
                    write_canonical_json(val, writer)?;
                }
            } else {
                let mut entries: Vec<(&str, &Value)> = object
                    .iter()
                    .map(|(key, val)| (key.as_str(), val))
                    .collect();
                entries.sort_unstable_by_key(|(key, _)| *key);
                for (index, (key, val)) in entries.into_iter().enumerate() {
                    if index > 0 {
                        writer.write_all(b",")?;
                    }
                    write_json_str(writer, key)?;
                    writer.write_all(b":")?;
                    write_canonical_json(val, writer)?;
                }
            }
            writer.write_all(b"}")
        }
    }
}

fn is_sorted_object(object: &Map<String, Value>) -> bool {
    let mut keys = object.keys();
    let Some(mut previous) = keys.next() else {
        return true;
    };
    for key in keys {
        if previous.as_str() > key.as_str() {
            return false;
        }
        previous = key;
    }
    true
}

pub(crate) fn write_json_str<W: io::Write + ?Sized>(writer: &mut W, value: &str) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::from)
}

pub(crate) fn encode_hex_lower(digest: &[u8; 32]) -> [u8; 64] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0_u8; 64];
    for (index, &byte) in digest.iter().enumerate() {
        out[index * 2] = HEX[(byte >> 4) as usize];
        out[index * 2 + 1] = HEX[(byte & 0x0f) as usize];
    }
    out
}

pub(crate) fn format_stable_id(namespace: &str, digest: &[u8; 32]) -> String {
    let hex = encode_hex_lower(digest);
    let hex_str = std::str::from_utf8(&hex).expect("hex encoding is valid ASCII");
    let mut out = String::with_capacity(namespace.len() + ":sha256:".len() + hex.len());
    out.push_str(namespace);
    out.push_str(":sha256:");
    out.push_str(hex_str);
    out
}

pub(crate) fn matches_stable_id(actual_id: &str, namespace: &str, digest: &[u8; 32]) -> bool {
    let hex = encode_hex_lower(digest);
    actual_id
        .strip_prefix(namespace)
        .and_then(|rest| rest.strip_prefix(":sha256:"))
        .is_some_and(|actual_hex| actual_hex.as_bytes() == hex.as_slice())
}

pub(crate) fn write_canonical_condition<W: io::Write + ?Sized>(
    condition: &Condition,
    writer: &mut W,
) -> io::Result<()> {
    match condition {
        Condition::All { conditions } if conditions.is_empty() => {
            writer.write_all(b"{\"conditions\":[],\"op\":\"all\"}")
        }
        Condition::Any { conditions } if conditions.is_empty() => {
            writer.write_all(b"{\"conditions\":[],\"op\":\"any\"}")
        }
        Condition::Eq { key, value } => {
            writer.write_all(b"{\"key\":")?;
            write_json_str(writer, key)?;
            writer.write_all(b",\"op\":\"eq\",\"value\":")?;
            write_canonical_json(value, writer)?;
            writer.write_all(b"}")
        }
        Condition::Defined { key } => {
            writer.write_all(b"{\"key\":")?;
            write_json_str(writer, key)?;
            writer.write_all(b",\"op\":\"defined\"}")
        }
        _ => {
            let canonical = condition.canonicalized();
            write_already_canonical_condition(&canonical, writer)
        }
    }
}

fn write_already_canonical_condition<W: io::Write + ?Sized>(
    condition: &Condition,
    writer: &mut W,
) -> io::Result<()> {
    match condition {
        Condition::All { conditions } => {
            writer.write_all(b"{\"conditions\":[")?;
            for (index, item) in conditions.iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                write_already_canonical_condition(item, writer)?;
            }
            writer.write_all(b"],\"op\":\"all\"}")
        }
        Condition::Any { conditions } => {
            writer.write_all(b"{\"conditions\":[")?;
            for (index, item) in conditions.iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                write_already_canonical_condition(item, writer)?;
            }
            writer.write_all(b"],\"op\":\"any\"}")
        }
        Condition::Not { condition } => {
            writer.write_all(b"{\"condition\":")?;
            write_already_canonical_condition(condition, writer)?;
            writer.write_all(b",\"op\":\"not\"}")
        }
        Condition::Eq { key, value } => {
            writer.write_all(b"{\"key\":")?;
            write_json_str(writer, key)?;
            writer.write_all(b",\"op\":\"eq\",\"value\":")?;
            write_canonical_json(value, writer)?;
            writer.write_all(b"}")
        }
        Condition::In { key, values } => {
            writer.write_all(b"{\"key\":")?;
            write_json_str(writer, key)?;
            writer.write_all(b",\"op\":\"in\",\"values\":[")?;
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    writer.write_all(b",")?;
                }
                write_canonical_json(value, writer)?;
            }
            writer.write_all(b"]}")
        }
        Condition::Defined { key } => {
            writer.write_all(b"{\"key\":")?;
            write_json_str(writer, key)?;
            writer.write_all(b",\"op\":\"defined\"}")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Sha256Writer, StableIdInput, canonical_json, canonical_json_sha256, format_stable_id,
        matches_stable_id, stable_id, stable_id_from_value, write_canonical_condition,
        write_canonical_json,
    };
    use crate::Condition;
    use serde_json::{Map, Value, json};
    use sha2::{Digest, Sha256};
    use std::io;

    /// Reference deep-cloning implementation used to verify 100% byte-for-byte
    /// equivalence of the streaming encoder and hasher.
    fn reference_canonical_value(value: &Value) -> Value {
        match value {
            Value::Object(object) => {
                let mut keys: Vec<_> = object.keys().collect();
                keys.sort_unstable();
                let mut canonical = Map::with_capacity(object.len());
                for key in keys {
                    canonical.insert(key.clone(), reference_canonical_value(&object[key]));
                }
                Value::Object(canonical)
            }
            Value::Array(values) => {
                Value::Array(values.iter().map(reference_canonical_value).collect())
            }
            other => other.clone(),
        }
    }

    fn reference_canonical_json(value: &Value) -> String {
        serde_json::to_string(&reference_canonical_value(value))
            .expect("JSON Value is always serializable")
    }

    #[test]
    fn canonical_json_recursively_sorts_object_keys_but_not_arrays() {
        let first = json!({"z": [{"b": 2, "a": 1}, 3], "a": true});
        let second = json!({"a": true, "z": [{"a": 1, "b": 2}, 3]});
        assert_eq!(canonical_json(&first), canonical_json(&second));
        assert_eq!(
            canonical_json(&first),
            r#"{"a":true,"z":[{"a":1,"b":2},3]}"#
        );
    }

    #[test]
    fn stable_id_has_known_sha256() {
        let id = stable_id_from_value("file", &json!({"path": "src/lib.rs"}));
        assert_eq!(
            id,
            "file:sha256:54047b442992a19c4f9c11c7c70f2fe9a8344276b07cdbe6b65c218cffa37ecd"
        );
    }

    #[test]
    fn streaming_canonical_json_and_hash_match_reference_across_all_json_shapes() {
        let mut sorted_map = Map::new();
        sorted_map.insert("a".to_owned(), json!(1));
        sorted_map.insert("b".to_owned(), json!(2));
        sorted_map.insert("c".to_owned(), json!(3));

        let mut unsorted_unicode_map = Map::new();
        unsorted_unicode_map.insert("日本語".to_owned(), json!("値\n\t\"\\"));
        unsorted_unicode_map.insert("😀".to_owned(), json!({"β": 2, "α": 1}));
        unsorted_unicode_map.insert("a\u{0000}\u{001f}".to_owned(), json!(null));
        unsorted_unicode_map.insert("".to_owned(), json!([false, true, null, {}]));
        unsorted_unicode_map.insert("Z".to_owned(), json!("slash/kept"));
        unsorted_unicode_map.insert(
            "a".to_owned(),
            json!("backslash\\quote\"bs\u{0008}ff\u{000c}"),
        );

        let samples = vec![
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            json!(0),
            json!(-1),
            json!(i64::MIN),
            json!(i64::MAX),
            json!(u64::MAX),
            json!(0.0_f64),
            json!(-0.0_f64),
            json!(1.25_f64),
            json!(-1e20_f64),
            json!(1e-10_f64),
            json!(""),
            json!("plain ascii"),
            json!("escapes: \" \\ \n \r \t \u{0000} \u{0008} \u{000c} \u{001f} / 日本語 🚀"),
            json!([]),
            json!({}),
            json!({"only": 42}),
            Value::Object(sorted_map),
            Value::Object(unsorted_unicode_map),
            json!({
                "z": [
                    {"d": [3, 2, 1], "a": {"y": true, "x": false}},
                    {"": null, "nested": [{"k2": "v2", "k1": "v1"}, []]}
                ],
                "m": {"single": {"b": -42, "a": 42}},
                "a": "top"
            }),
        ];

        assert!(!samples.is_empty());
        for sample in &samples {
            let expected = reference_canonical_json(sample);
            let actual = canonical_json(sample);
            assert_eq!(actual, expected, "canonical_json mismatch for {sample:?}");

            let mut streamed = Vec::new();
            write_canonical_json(sample, &mut streamed).expect("writing to Vec must succeed");
            assert_eq!(
                streamed,
                expected.as_bytes(),
                "write_canonical_json mismatch for {sample:?}"
            );

            let mut dyn_streamed = Vec::new();
            let dyn_writer: &mut dyn io::Write = &mut dyn_streamed;
            write_canonical_json(sample, dyn_writer)
                .expect("writing through dyn Write must succeed");
            assert_eq!(dyn_streamed, expected.as_bytes());

            let expected_digest: [u8; 32] = Sha256::digest(expected.as_bytes()).into();
            let actual_digest = canonical_json_sha256(sample);
            assert_eq!(actual_digest, expected_digest);

            let mut sha_writer = Sha256Writer::new();
            write_canonical_json(sample, &mut sha_writer).expect("hashing must succeed");
            let expected_hex = format_stable_id("test", &expected_digest)
                .strip_prefix("test:sha256:")
                .expect("stable id must carry prefix")
                .to_owned();
            assert_eq!(sha_writer.finish_hex(), expected_hex);

            let id = stable_id_from_value("node", sample);
            assert_eq!(id, format!("node:sha256:{expected_hex}"));
            assert!(matches_stable_id(&id, "node", &expected_digest));
            assert!(!matches_stable_id(&id, "other", &expected_digest));
            let mut wrong_digest = expected_digest;
            wrong_digest[0] ^= 0xff;
            assert!(!matches_stable_id(&id, "node", &wrong_digest));
        }
    }

    #[test]
    fn write_canonical_json_propagates_io_errors() {
        struct FailingWriter {
            fail_after: usize,
            written: usize,
        }
        impl io::Write for FailingWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.written >= self.fail_after {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "boom"));
                }
                let allowed = (self.fail_after - self.written).min(buf.len());
                self.written += allowed;
                Ok(allowed)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let value = json!({"b": "hello\nworld", "a": [1, true, null]});
        let mut writer = FailingWriter {
            fail_after: 5,
            written: 0,
        };
        let error = write_canonical_json(&value, &mut writer)
            .expect_err("failing writer must surface an IO error");
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn streaming_stable_id_input_matches_value_encoding_for_all_field_combinations() {
        let mut checked = 0_usize;
        for mask in 0_u8..32 {
            let input = StableIdInput {
                repository_identity: "repo:\"main\"\n日本語".to_owned(),
                workspace_identity: (mask & 1 != 0).then(|| "ws/alpha\\beta".to_owned()),
                package_locator: (mask & 2 != 0).then(|| "pkg:crates/core".to_owned()),
                relative_path: (mask & 4 != 0).then(|| "src/lib.rs".to_owned()),
                profile_id: (mask & 8 != 0).then(|| "rust:default".to_owned()),
                language_identity: (mask & 16 != 0).then(|| "rust::sym".to_owned()),
            };
            let via_value = stable_id_from_value(
                "symbol",
                &serde_json::to_value(&input).expect("StableIdInput is serializable"),
            );
            let via_stream = stable_id("symbol", &input);
            assert_eq!(via_stream, via_value, "mismatch for mask {mask:#07b}");
            checked += 1;
        }
        assert_eq!(checked, 32);
    }

    #[test]
    fn write_canonical_condition_matches_canonical_json_for_all_variants() {
        let conditions = vec![
            Condition::default(),
            Condition::Any {
                conditions: Vec::new(),
            },
            Condition::Eq {
                key: "environment".to_owned(),
                value: json!("server"),
            },
            Condition::Eq {
                key: "quote\"key\\日本語".to_owned(),
                value: json!(42),
            },
            Condition::Defined {
                key: "feature:ssr".to_owned(),
            },
            Condition::In {
                key: "os".to_owned(),
                values: vec![json!("windows"), json!("linux"), json!("linux")],
            },
            Condition::In {
                key: "target".to_owned(),
                values: vec![json!("wasm32")],
            },
            Condition::Not {
                condition: Box::new(Condition::Not {
                    condition: Box::new(Condition::Defined {
                        key: "debug".to_owned(),
                    }),
                }),
            },
            Condition::Not {
                condition: Box::new(Condition::Eq {
                    key: "mode".to_owned(),
                    value: json!("dev"),
                }),
            },
            Condition::All {
                conditions: vec![
                    Condition::Eq {
                        key: "z".to_owned(),
                        value: json!("last"),
                    },
                    Condition::default(),
                    Condition::All {
                        conditions: vec![
                            Condition::Defined {
                                key: "a".to_owned(),
                            },
                            Condition::Eq {
                                key: "z".to_owned(),
                                value: json!("last"),
                            },
                        ],
                    },
                ],
            },
            Condition::Any {
                conditions: vec![
                    Condition::Eq {
                        key: "env".to_owned(),
                        value: json!("client"),
                    },
                    Condition::Any {
                        conditions: vec![Condition::Eq {
                            key: "env".to_owned(),
                            value: json!("server"),
                        }],
                    },
                ],
            },
            Condition::Any {
                conditions: vec![
                    Condition::Eq {
                        key: "env".to_owned(),
                        value: json!("client"),
                    },
                    Condition::default(),
                ],
            },
        ];

        assert_eq!(conditions.len(), 12);
        for condition in &conditions {
            let expected = reference_canonical_json(
                &serde_json::to_value(condition.canonicalized())
                    .expect("Condition is always serializable"),
            );
            let mut streamed = Vec::new();
            write_canonical_condition(condition, &mut streamed)
                .expect("writing canonical condition cannot fail");
            let actual = String::from_utf8(streamed).expect("valid UTF-8");
            assert_eq!(actual, expected, "mismatch for condition {condition:?}");
        }
    }
}
