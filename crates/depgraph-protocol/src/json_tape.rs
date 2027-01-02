//! Reading JSON text without building a value tree.
//!
//! The events the core keeps and the JSON columns of the store are written by
//! serde_json, so parsing one and writing it again gives the same text. For
//! such text a flat list of member positions is enough: every part of it can
//! be copied from the text itself.
//!
//! [`JsonTape::parse`] accepts exactly the text that serde_json writes, apart
//! from a few rare forms (floating-point numbers, very large integers, very
//! deep nesting) that it refuses although serde_json could write them. The
//! caller then parses the text into a [`serde_json::Value`] instead, so
//! refusing text costs time and never changes a result.

use std::{borrow::Cow, ops::Range};

/// Deeper text is left to serde_json, which refuses it at 128 levels.
const MAX_DEPTH: usize = 100;
/// Integers with more digits may not fit in 64 bits.
const MAX_INTEGER_DIGITS: usize = 18;
/// Objects with more unsorted members than this are left to serde_json, as
/// finding a repeated key compares every pair.
const MAX_UNSORTED_MEMBERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JsonKind {
    Object,
    Array,
    String,
    /// A number, a boolean or null.
    Literal,
}

/// A value, and the key it belongs to in its object.
#[derive(Clone, Debug)]
struct TapeEntry {
    /// Between the quotes; empty for the root and for array items.
    key: Range<u32>,
    value: Range<u32>,
    /// The index after the last entry inside this value.
    end: u32,
    kind: JsonKind,
    /// Whether every object inside this value has its keys in order.
    sorted: bool,
}

/// The values of one JSON text in the order they start.
#[derive(Default)]
pub struct JsonTape {
    entries: Vec<TapeEntry>,
}

/// One value of a parsed text.
#[derive(Clone, Copy)]
pub struct JsonRef<'text, 'tape> {
    text: &'text str,
    entries: &'tape [TapeEntry],
    index: usize,
}

struct Refused;

impl JsonTape {
    /// Reads `text`, or returns `None` when serde_json has to read it.
    pub fn parse<'text>(&mut self, text: &'text str) -> Option<JsonRef<'text, '_>> {
        self.entries.clear();
        if u32::try_from(text.len()).is_err() {
            return None;
        }
        let end = self.value(text.as_bytes(), 0, 0..0, 0).ok()?;
        (end == text.len()).then_some(JsonRef {
            text,
            entries: &self.entries,
            index: 0,
        })
    }

    /// Reads the value at `from` and returns where it ends.
    fn value(
        &mut self,
        text: &[u8],
        from: usize,
        key: Range<u32>,
        depth: usize,
    ) -> Result<usize, Refused> {
        let index = self.entries.len();
        self.entries.push(TapeEntry {
            key,
            value: position(from)..0,
            end: 0,
            kind: JsonKind::Literal,
            sorted: true,
        });
        let (kind, end) = match text.get(from).ok_or(Refused)? {
            b'{' => (JsonKind::Object, self.object(text, from, depth)?),
            b'[' => (JsonKind::Array, self.array(text, from, depth)?),
            b'"' => (JsonKind::String, string_end(text, from + 1)?.0 + 1),
            _ => (JsonKind::Literal, literal_end(text, from)?),
        };
        let after = self.entries.len();
        let entry = &mut self.entries[index];
        entry.kind = kind;
        entry.value.end = position(end);
        entry.end = position(after);
        Ok(end)
    }

    fn array(&mut self, text: &[u8], from: usize, depth: usize) -> Result<usize, Refused> {
        if depth >= MAX_DEPTH {
            return Err(Refused);
        }
        let array = self.entries.len() - 1;
        let mut at = from + 1;
        if text.get(at) == Some(&b']') {
            return Ok(at + 1);
        }
        loop {
            let item = self.entries.len();
            at = self.value(text, at, 0..0, depth + 1)?;
            self.entries[array].sorted &= self.entries[item].sorted;
            match text.get(at) {
                Some(b',') => at += 1,
                Some(b']') => return Ok(at + 1),
                _ => return Err(Refused),
            }
        }
    }

    fn object(&mut self, text: &[u8], from: usize, depth: usize) -> Result<usize, Refused> {
        if depth >= MAX_DEPTH {
            return Err(Refused);
        }
        let object = self.entries.len() - 1;
        let mut at = from + 1;
        if text.get(at) == Some(&b'}') {
            return Ok(at + 1);
        }
        let mut previous_key: Option<&[u8]> = None;
        let mut in_order = true;
        loop {
            if text.get(at) != Some(&b'"') {
                return Err(Refused);
            }
            let (key_end, escaped) = string_end(text, at + 1)?;
            // The order of keys is that of the unescaped text.
            if escaped || text.get(key_end + 1) != Some(&b':') {
                return Err(Refused);
            }
            let key = &text[at + 1..key_end];
            in_order &= previous_key.is_none_or(|previous| previous < key);
            previous_key = Some(key);
            let member = self.entries.len();
            at = self.value(
                text,
                key_end + 2,
                position(at + 1)..position(key_end),
                depth + 1,
            )?;
            self.entries[object].sorted &= self.entries[member].sorted;
            match text.get(at) {
                Some(b',') => at += 1,
                Some(b'}') => break,
                _ => return Err(Refused),
            }
        }
        if !in_order {
            self.entries[object].sorted = false;
            self.refuse_repeated_keys(text, object + 1)?;
        }
        Ok(at + 1)
    }

    /// serde_json keeps the last of several members with one key. `first` is
    /// the first member of the object read last.
    fn refuse_repeated_keys(&self, text: &[u8], first: usize) -> Result<(), Refused> {
        let mut keys = Vec::with_capacity(16);
        let mut member = first;
        while let Some(entry) = self.entries.get(member) {
            keys.push(&text[range(&entry.key)]);
            member = entry.end as usize;
        }
        if keys.len() > MAX_UNSORTED_MEMBERS {
            return Err(Refused);
        }
        let repeats = keys
            .iter()
            .enumerate()
            .any(|(at, key)| keys[..at].contains(key));
        if repeats { Err(Refused) } else { Ok(()) }
    }
}

fn position(at: usize) -> u32 {
    u32::try_from(at).expect("the text length was checked to fit")
}

fn range(range: &Range<u32>) -> Range<usize> {
    range.start as usize..range.end as usize
}

/// Where the string whose content starts at `at` closes, and whether it has
/// escapes. Refuses escapes that serde_json does not write.
fn string_end(text: &[u8], mut at: usize) -> Result<(usize, bool), Refused> {
    let mut escaped = false;
    loop {
        at += plain_length(&text[at..]);
        match text.get(at) {
            Some(b'"') => return Ok((at, escaped)),
            Some(b'\\') => {
                escaped = true;
                at += match text.get(at + 1..) {
                    Some([b'"' | b'\\' | b'b' | b'f' | b'n' | b'r' | b't', ..]) => 2,
                    Some([b'u', b'0', b'0', high, low, ..]) if is_written_as_hex(*high, *low) => 6,
                    _ => return Err(Refused),
                };
            }
            _ => return Err(Refused),
        }
    }
}

/// Whether serde_json writes the control character with these hexadecimal
/// digits as `\u00XX`, and not with a shorter escape.
fn is_written_as_hex(high: u8, low: u8) -> bool {
    match (high, low) {
        (b'0', b'8' | b'9' | b'a' | b'c' | b'd') => false,
        (b'0' | b'1', b'0'..=b'9' | b'a'..=b'f') => true,
        _ => false,
    }
}

/// The number of bytes before the first quote, backslash or control character.
#[must_use]
pub fn plain_length(text: &[u8]) -> usize {
    let is_special = |byte: &u8| *byte < 0x20 || *byte == b'"' || *byte == b'\\';
    let mut length = 0;
    // Testing a whole block without leaving early lets the compiler use
    // vector instructions.
    for block in text.as_chunks::<32>().0 {
        if block
            .iter()
            .fold(false, |found, byte| found | is_special(byte))
        {
            break;
        }
        length += block.len();
    }
    length
        + text[length..]
            .iter()
            .position(is_special)
            .unwrap_or(text.len() - length)
}

fn literal_end(text: &[u8], from: usize) -> Result<usize, Refused> {
    for word in [&b"true"[..], b"false", b"null"] {
        if text[from..].starts_with(word) {
            return Ok(from + word.len());
        }
    }
    let digits_from = from + usize::from(text[from] == b'-');
    let digits = text[digits_from..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let end = digits_from + digits;
    let is_written_integer = match &text[digits_from..end] {
        [] => false,
        [b'0'] => digits_from == from,
        [b'0', ..] => false,
        digits => digits.len() <= MAX_INTEGER_DIGITS,
    };
    let continues = matches!(text.get(end), Some(b'.' | b'e' | b'E'));
    if is_written_integer && !continues {
        Ok(end)
    } else {
        Err(Refused)
    }
}

impl<'text, 'tape> JsonRef<'text, 'tape> {
    fn entry(&self) -> &'tape TapeEntry {
        &self.entries[self.index]
    }

    pub fn kind(&self) -> JsonKind {
        self.entry().kind
    }

    /// The JSON text of this value.
    pub fn text(&self) -> &'text str {
        &self.text[range(&self.entry().value)]
    }

    /// Where the text of this value lies in the parsed text.
    pub fn range(&self) -> Range<usize> {
        range(&self.entry().value)
    }

    /// The key of this value in its object.
    pub fn key(&self) -> &'text str {
        &self.text[range(&self.entry().key)]
    }

    /// The value of a string.
    pub fn as_str(&self) -> Option<Cow<'text, str>> {
        if self.kind() != JsonKind::String {
            return None;
        }
        let text = self.text();
        if text.contains('\\') {
            serde_json::from_str(text).ok().map(Cow::Owned)
        } else {
            Some(Cow::Borrowed(&text[1..text.len() - 1]))
        }
    }

    /// The members of an object or the items of an array.
    pub fn children(&self) -> impl Iterator<Item = JsonRef<'text, 'tape>> + use<'text, 'tape> {
        let (text, entries) = (self.text, self.entries);
        let end = self.entry().end as usize;
        let mut next = self.index + 1;
        std::iter::from_fn(move || {
            let index = next;
            (index < end).then(|| {
                next = entries[index].end as usize;
                JsonRef {
                    text,
                    entries,
                    index,
                }
            })
        })
    }

    /// Passes the text of this value with the keys of every object in order,
    /// piece by piece, to `write`.
    pub fn write_canonical(&self, write: &mut impl FnMut(&str)) {
        if self.entry().sorted {
            write(self.text());
            return;
        }
        let mut children = self.children().collect::<Vec<_>>();
        let is_object = self.kind() == JsonKind::Object;
        if is_object {
            children.sort_unstable_by_key(JsonRef::key);
        }
        write(if is_object { "{" } else { "[" });
        for (at, child) in children.iter().enumerate() {
            if at > 0 {
                write(",");
            }
            if is_object {
                let key = &child.entry().key;
                let value = &child.entry().value;
                // From the quote before the key to the start of the value.
                write(&self.text[key.start as usize - 1..value.start as usize]);
            }
            child.write_canonical(write);
        }
        write(if is_object { "}" } else { "]" });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn canonical(value: &Value) -> Value {
        match value {
            Value::Array(items) => items.iter().map(canonical).collect(),
            Value::Object(members) => {
                let mut members = members.iter().collect::<Vec<_>>();
                members.sort_by_key(|(key, _)| *key);
                members
                    .into_iter()
                    .map(|(key, value)| (key.clone(), canonical(value)))
                    .collect()
            }
            scalar => scalar.clone(),
        }
    }

    /// Checks that `text` is either refused or read exactly as serde_json
    /// reads it, and returns whether it was accepted.
    fn agrees_with_serde_json(text: &str) -> bool {
        let mut tape = JsonTape::default();
        let Some(root) = tape.parse(text) else {
            return false;
        };
        let value: Value = serde_json::from_str(text).expect("accepted text is valid JSON");
        assert_eq!(value.to_string(), text);
        let mut written = String::new();
        root.write_canonical(&mut |piece| written.push_str(piece));
        assert_eq!(written, canonical(&value).to_string());
        assert_same(root, &value);
        true
    }

    fn assert_same(read: JsonRef<'_, '_>, value: &Value) {
        assert_eq!(read.text(), value.to_string());
        match value {
            Value::Object(members) => {
                assert_eq!(read.kind(), JsonKind::Object);
                assert_eq!(read.children().count(), members.len());
                for (child, (key, value)) in read.children().zip(members) {
                    assert_eq!(child.key(), key);
                    assert_same(child, value);
                }
            }
            Value::Array(items) => {
                assert_eq!(read.kind(), JsonKind::Array);
                assert_eq!(read.children().count(), items.len());
                for (child, value) in read.children().zip(items) {
                    assert_same(child, value);
                }
            }
            Value::String(_) => assert_eq!(read.kind(), JsonKind::String),
            _ => assert_eq!(read.kind(), JsonKind::Literal),
        }
    }

    #[test]
    fn written_json_is_read_like_serde_json() {
        for value in [
            json!({}),
            json!([]),
            json!({"b":1,"a":{"d":[{"z":1,"y":[]}],"c":null}}),
            json!({"text":"quote \" back \\ slash / tab \t unit \u{1f} del \u{7f} 雪 \u{2028}"}),
            json!(["a string that is much longer than one block of the vectorized scan, 雪"]),
            json!([0, -1, 999_999_999_999_999_999_i64, true, false, null, ""]),
        ] {
            assert!(agrees_with_serde_json(&value.to_string()), "{value}");
        }
    }

    #[test]
    fn text_that_serde_json_writes_differently_is_refused() {
        for text in [
            "",
            " {}",
            "{} ",
            "{\"a\": 1}",
            "[1 ,2]",
            "[1,]",
            "{\"a\":1,}",
            "{\"a\"}",
            "{a:1}",
            "{\"a\":1,\"a\":2}",
            "{\"b\":1,\"a\":1,\"b\":2}",
            "{\"\\u0061\":1}",
            "{\"\\n\":1}",
            "[\"\\/\"]",
            "[\"\\u0041\"]",
            "[\"\\u0009\"]",
            "[\"\\u001F\"]",
            "[\"\\ud83d\\ude00\"]",
            "[\"\t\"]",
            "[\"open",
            "[\"open\\",
            "[\"open\\u00",
            "[01]",
            "[-0]",
            "[-]",
            "[+1]",
            "[1.0]",
            "[1e3]",
            "[1234567890123456789]",
            "[tru]",
            "[nullx]",
            "[",
            "{",
            "{}{}",
        ] {
            assert!(!agrees_with_serde_json(text), "{text}");
        }
        let deep = "[".repeat(MAX_DEPTH + 1) + &"]".repeat(MAX_DEPTH + 1);
        assert!(!agrees_with_serde_json(&deep));
    }

    /// Damages written JSON at random, so the reader sees text that is almost
    /// what serde_json writes.
    #[test]
    fn damaged_json_is_refused_or_read_like_serde_json() {
        let seeds = [
            json!({"event":"edge_upsert","edge":{"id":"edge:a","site_id":null,"condition":
                {"op":"all","conditions":[]},"generated":false,"evidence":[{"start_line":12,
                "path":"src/a b.ts","detail":"\"x\" \\ \n \u{1}"}]}})
            .to_string(),
            json!({"z":[1,-20,{"y":{"x":[[],{}]}}],"b":"雪","a":true}).to_string(),
        ];
        let alphabet = b"{}[]\",:\\u01 -.eabnt\n9";
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        let mut accepted = 0;
        for round in 0..40_000 {
            let mut bytes = seeds[round % seeds.len()].clone().into_bytes();
            for _ in 0..=random(2) {
                let at = random(bytes.len());
                let byte = alphabet[random(alphabet.len())];
                match random(3) {
                    0 => bytes[at] = byte,
                    1 => bytes.insert(at, byte),
                    _ => drop(bytes.remove(at)),
                }
            }
            if let Ok(text) = String::from_utf8(bytes) {
                accepted += usize::from(agrees_with_serde_json(&text));
            }
        }
        assert!(accepted > 1_000, "{accepted}");
    }
}
