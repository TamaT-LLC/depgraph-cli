//! The stored columns of the records in graph events.

use std::borrow::Cow;

use anyhow::{Context, Result, ensure};
use depgraph_protocol::{GraphEventKind, JsonKind, JsonRef, JsonTape};
use serde::{Serialize, Serializer, ser::SerializeMap};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    default_condition_json,
    snapshot::{CanonicalJsonSink, Sha256BufferedWriter},
};

/// A JSON value, either parsed or still as the text serde_json wrote. Both
/// answer every question alike.
#[derive(Clone, Copy)]
pub(crate) enum JsonView<'a, 'tape> {
    Parsed(&'a Value),
    Written(JsonRef<'a, 'tape>),
}

impl<'a, 'tape> JsonView<'a, 'tape> {
    /// Reads JSON text through `tape`, or through `parsed` where the tape
    /// refuses it.
    pub(crate) fn read(
        text: &'a str,
        tape: &'tape mut JsonTape,
        parsed: &'a mut Value,
    ) -> serde_json::Result<Self> {
        Ok(match tape.parse(text) {
            Some(json) => Self::Written(json),
            None => {
                *parsed = serde_json::from_str(text)?;
                Self::Parsed(parsed)
            }
        })
    }

    pub(crate) fn get(self, key: &str) -> Option<Self> {
        match self {
            Self::Parsed(value) => value.get(key).map(Self::Parsed),
            Self::Written(json) if json.kind() == JsonKind::Object => json
                .children()
                .find(|member| member.key() == key)
                .map(Self::Written),
            Self::Written(_) => None,
        }
    }

    pub(crate) fn as_str(self) -> Option<Cow<'a, str>> {
        match self {
            Self::Parsed(value) => value.as_str().map(Cow::Borrowed),
            Self::Written(json) => json.as_str(),
        }
    }

    fn as_u64(self) -> Option<u64> {
        match self {
            Self::Parsed(value) => value.as_u64(),
            Self::Written(json) => json.text().parse().ok(),
        }
    }

    fn as_bool(self) -> Option<bool> {
        match self {
            Self::Parsed(value) => value.as_bool(),
            Self::Written(json) => json.text().parse().ok(),
        }
    }

    fn is_object(self) -> bool {
        match self {
            Self::Parsed(value) => value.is_object(),
            Self::Written(json) => json.kind() == JsonKind::Object,
        }
    }

    fn items(self) -> Vec<Self> {
        match self {
            Self::Parsed(value) => value
                .as_array()
                .into_iter()
                .flatten()
                .map(Self::Parsed)
                .collect(),
            Self::Written(json) if json.kind() == JsonKind::Array => {
                json.children().map(Self::Written).collect()
            }
            Self::Written(_) => Vec::new(),
        }
    }

    fn to_json(self) -> Result<Cow<'a, str>> {
        Ok(match self {
            Self::Parsed(value) => Cow::Owned(serde_json::to_string(value)?),
            Self::Written(json) => Cow::Borrowed(json.text()),
        })
    }

    /// Writes the value with the keys of every object in order.
    pub(crate) fn write_canonical(self, writer: &mut impl CanonicalJsonSink) {
        match self {
            Self::Parsed(value) => writer.write_canonical_json_value(value),
            Self::Written(json) => {
                json.write_canonical(&mut |piece| writer.write_bytes(piece.as_bytes()));
            }
        }
    }

    fn json_or(self, key: &str, missing: &'static str) -> Result<Cow<'a, str>> {
        self.get(key)
            .map_or(Ok(Cow::Borrowed(missing)), Self::to_json)
    }

    pub(crate) fn required_str(self, key: &str) -> Result<Cow<'a, str>> {
        self.get(key)
            .and_then(Self::as_str)
            .with_context(|| format!("event is missing string field {key}"))
    }

    pub(crate) fn required_object(self, key: &str) -> Result<Self> {
        let object = self
            .get(key)
            .with_context(|| format!("event is missing object field {key}"))?;
        ensure!(object.is_object(), "event field {key} must be an object");
        Ok(object)
    }

    fn str_or(self, key: &str, missing: &'static str) -> Cow<'a, str> {
        self.get(key)
            .and_then(Self::as_str)
            .unwrap_or(Cow::Borrowed(missing))
    }

    fn position(self, key: &str) -> u64 {
        self.get(key).and_then(Self::as_u64).unwrap_or(1)
    }
}

/// The object as JSON with an empty `evidence` array. Evidence is
/// authoritative in the normalized evidence table. Keeping an empty wire field
/// preserves typed raw-record decoding without storing every multi-kilobyte
/// payload a second time inside sites and edges.
fn json_without_evidence(object: JsonView<'_, '_>) -> Result<String> {
    let json = match object {
        JsonView::Parsed(value) => {
            let object = value
                .as_object()
                .context("graph record must be a JSON object")?;
            return Ok(serde_json::to_string(&GraphObjectWithoutEvidence(object))?);
        }
        JsonView::Written(json) => json,
    };
    let text = json.text();
    let evidence = json.children().find(|member| member.key() == "evidence");
    // Everything before and after the evidence, or before the closing brace.
    let (before, evidence_json, after) = match evidence {
        Some(evidence) => {
            let object_start = json.range().start;
            let evidence = evidence.range();
            (
                &text[..evidence.start - object_start],
                "[]",
                &text[evidence.end - object_start..],
            )
        }
        None => (&text[..text.len() - 1], ",\"evidence\":[]", "}"),
    };
    Ok([before, evidence_json, after].concat())
}

struct GraphObjectWithoutEvidence<'a>(&'a serde_json::Map<String, Value>);

impl Serialize for GraphObjectWithoutEvidence<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let has_evidence = self.0.contains_key("evidence");
        let mut map = serializer.serialize_map(Some(self.0.len() + usize::from(!has_evidence)))?;
        for (key, value) in self.0 {
            if key == "evidence" {
                map.serialize_entry(key, &[] as &[Value])?;
            } else {
                map.serialize_entry(key, value)?;
            }
        }
        if !has_evidence {
            map.serialize_entry("evidence", &[] as &[Value])?;
        }
        map.end()
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct NodeRow<'a> {
    pub(crate) id: Cow<'a, str>,
    pub(crate) kind: Cow<'a, str>,
    pub(crate) locator: Cow<'a, str>,
    pub(crate) display_name: Cow<'a, str>,
    pub(crate) properties_json: Cow<'a, str>,
    pub(crate) raw_json: Cow<'a, str>,
}

impl<'a> NodeRow<'a> {
    pub(crate) fn of(node: JsonView<'a, '_>) -> Result<Self> {
        let id = node.required_str("id")?;
        let kind = node.required_str("kind")?;
        let locator = node.required_str("locator")?;
        Ok(Self {
            display_name: node
                .get("display_name")
                .and_then(JsonView::as_str)
                .unwrap_or_else(|| locator.clone()),
            id,
            kind,
            locator,
            properties_json: node.json_or("properties", "{}")?,
            raw_json: node.to_json()?,
        })
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct SiteRow<'a> {
    pub(crate) id: Cow<'a, str>,
    pub(crate) source: Cow<'a, str>,
    pub(crate) kind: Cow<'a, str>,
    pub(crate) specifier: Option<Cow<'a, str>>,
    pub(crate) profile_id: Cow<'a, str>,
    pub(crate) resolution_status: Cow<'a, str>,
    pub(crate) precision: Cow<'a, str>,
    pub(crate) condition_json: Cow<'a, str>,
    pub(crate) target_ids_json: Cow<'a, str>,
    pub(crate) reason: Option<Cow<'a, str>>,
    pub(crate) raw_json: String,
    pub(crate) evidence: Vec<EvidenceRow<'a>>,
}

impl<'a> SiteRow<'a> {
    pub(crate) fn of(site: JsonView<'a, '_>) -> Result<Self> {
        Ok(Self {
            id: site.required_str("id")?,
            source: site.required_str("source")?,
            kind: site.required_str("kind")?,
            specifier: site.get("specifier").and_then(JsonView::as_str),
            profile_id: site.required_str("profile_id")?,
            resolution_status: site.required_str("resolution_status")?,
            precision: site.str_or("precision", "heuristic"),
            condition_json: site.json_or("condition", default_condition_json())?,
            target_ids_json: site.json_or("target_ids", "[]")?,
            reason: site.get("reason").and_then(JsonView::as_str),
            raw_json: json_without_evidence(site)?,
            evidence: EvidenceRow::all_of(site)?,
        })
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct EdgeRow<'a> {
    pub(crate) id: Cow<'a, str>,
    pub(crate) site_id: Option<Cow<'a, str>>,
    pub(crate) source: Cow<'a, str>,
    pub(crate) target: Cow<'a, str>,
    pub(crate) kind: Cow<'a, str>,
    pub(crate) phase: Cow<'a, str>,
    pub(crate) environment: Cow<'a, str>,
    pub(crate) profile_id: Cow<'a, str>,
    pub(crate) resolution_status: Cow<'a, str>,
    pub(crate) precision: Cow<'a, str>,
    pub(crate) condition_json: Cow<'a, str>,
    pub(crate) generated: bool,
    pub(crate) raw_json: String,
    pub(crate) evidence: Vec<EvidenceRow<'a>>,
}

impl<'a> EdgeRow<'a> {
    pub(crate) fn of(edge: JsonView<'a, '_>) -> Result<Self> {
        Ok(Self {
            id: edge.required_str("id")?,
            site_id: edge.get("site_id").and_then(JsonView::as_str),
            source: edge.required_str("source")?,
            target: edge.required_str("target")?,
            kind: edge.required_str("kind")?,
            phase: edge.str_or("phase", "source"),
            environment: edge.str_or("environment", "any"),
            profile_id: edge.required_str("profile_id")?,
            resolution_status: edge.required_str("resolution_status")?,
            precision: edge.required_str("precision")?,
            condition_json: edge.json_or("condition", default_condition_json())?,
            generated: edge
                .get("generated")
                .and_then(JsonView::as_bool)
                .unwrap_or(false),
            raw_json: json_without_evidence(edge)?,
            evidence: EvidenceRow::all_of(edge)?,
        })
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct EvidenceRow<'a> {
    pub(crate) kind: Cow<'a, str>,
    pub(crate) extractor: Cow<'a, str>,
    pub(crate) extractor_version: Cow<'a, str>,
    pub(crate) path: Cow<'a, str>,
    pub(crate) start_line: u64,
    pub(crate) start_column: u64,
    pub(crate) end_line: u64,
    pub(crate) end_column: u64,
    pub(crate) raw_json: Cow<'a, str>,
}

impl<'a> EvidenceRow<'a> {
    fn all_of(owner: JsonView<'a, '_>) -> Result<Vec<Self>> {
        owner
            .get("evidence")
            .map_or_else(Vec::new, JsonView::items)
            .into_iter()
            .map(|evidence| {
                Ok(Self {
                    kind: evidence.str_or("kind", "source"),
                    extractor: evidence.str_or("extractor", "unknown"),
                    extractor_version: evidence.str_or("extractor_version", "0.0.0"),
                    path: evidence.str_or("path", ""),
                    start_line: evidence.position("start_line"),
                    start_column: evidence.position("start_column"),
                    end_line: evidence.position("end_line"),
                    end_column: evidence.position("end_column"),
                    raw_json: evidence.to_json()?,
                })
            })
            .collect()
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct DiagnosticRow<'a> {
    pub(crate) id: Option<Cow<'a, str>>,
    pub(crate) severity: Cow<'a, str>,
    pub(crate) code: Cow<'a, str>,
    pub(crate) message: Cow<'a, str>,
    pub(crate) path: Option<Cow<'a, str>>,
    pub(crate) adapter: Cow<'a, str>,
    pub(crate) raw_json: Cow<'a, str>,
    pub(crate) evidence: Vec<EvidenceRow<'a>>,
}

impl<'a> DiagnosticRow<'a> {
    fn of(diagnostic: JsonView<'a, '_>, adapter: Cow<'a, str>) -> Result<Self> {
        Ok(Self {
            id: diagnostic.get("id").and_then(JsonView::as_str),
            severity: diagnostic.str_or("severity", "warning"),
            code: diagnostic.str_or("code", "unknown"),
            message: diagnostic.str_or("message", "unknown diagnostic"),
            path: diagnostic.get("path").and_then(JsonView::as_str),
            adapter,
            raw_json: diagnostic.to_json()?,
            evidence: EvidenceRow::all_of(diagnostic)?,
        })
    }
}

/// The record of a graph event.
#[derive(Debug, PartialEq)]
pub(crate) enum GraphRow<'a> {
    Node(NodeRow<'a>),
    Site(SiteRow<'a>),
    Edge(EdgeRow<'a>),
    Diagnostic(DiagnosticRow<'a>),
}

impl<'a> GraphRow<'a> {
    /// The record of `event`, or `None` when the event is not a graph event.
    pub(crate) fn of_event(event: JsonView<'a, '_>) -> Result<Option<Self>> {
        let Some(kind) = GraphEventKind::of_event_name(&event.required_str("event")?) else {
            return Ok(None);
        };
        let record = event.required_object(kind.record_key())?;
        let row = match kind {
            GraphEventKind::Node => Self::Node(NodeRow::of(record)?),
            GraphEventKind::Site => Self::Site(SiteRow::of(record)?),
            GraphEventKind::Edge => Self::Edge(EdgeRow::of(record)?),
            GraphEventKind::Diagnostic => {
                let adapter = event.str_or("adapter", "unknown");
                Self::Diagnostic(DiagnosticRow::of(record, adapter)?)
            }
        };
        Ok(Some(row))
    }
}

/// What tells whether two workers upsert the same record alike.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GraphRecordIdentity {
    pub id: Option<String>,
    /// SHA-256 of the canonical JSON of the record.
    pub digest: [u8; 32],
}

impl GraphRecordIdentity {
    /// The identity of the record in a graph event, given as JSON text.
    pub fn of_event(event_json: &str, tape: &mut JsonTape) -> Result<Self> {
        let mut parsed = Value::Null;
        let event = JsonView::read(event_json, tape, &mut parsed)
            .context("graph event is not valid JSON")?;
        let name = event.required_str("event")?;
        let kind = GraphEventKind::of_event_name(&name)
            .with_context(|| format!("{name} is not a graph event"))?;
        let record = event.required_object(kind.record_key())?;
        let mut hash = Sha256::new();
        let mut writer = Sha256BufferedWriter::new(&mut hash);
        record.write_canonical(&mut writer);
        writer.finish();
        Ok(Self {
            id: record
                .get("id")
                .and_then(JsonView::as_str)
                .map(Cow::into_owned),
            digest: hash.finalize().into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Store, defer_graph_indexes};
    use depgraph_protocol::canonical_json_sha256;
    use rusqlite::types::Value as Cell;
    use serde_json::json;
    use std::path::Path;

    fn events() -> Vec<Value> {
        let evidence = json!([
            {"kind":"semantic","extractor":"x","extractor_version":"1","path":"src/雪.ts",
             "start_line":3,"start_column":1,"end_line":3,"end_column":9,"detail":"\"a\\b\"",
             "properties":{"z":1,"a":[true,null,-5]}},
            {}
        ]);
        vec![
            json!({"event":"node_upsert","scan_id":"scan","adapter":"web","node":{
                "id":"node:a","kind":"file","locator":"src/a.ts","display_name":"a",
                "properties":{"language":"typescript","b":{"d":1,"c":2}}}}),
            json!({"event":"dependency_site","scan_id":"scan","adapter":"web","site":{
                "id":"site:a","source":"node:a","kind":"import","specifier":"./b\n",
                "profile_id":"p","resolution_status":"resolved","precision":"exact",
                "condition":{"op":"all","conditions":[]},"target_ids":["node:a"],
                "reason":"why","evidence":evidence,"extra":1}}),
            json!({"event":"edge_upsert","scan_id":"scan","adapter":"web","edge":{
                "id":"edge:a","evidence":evidence,"site_id":"site:a","source":"node:a",
                "target":"node:a","kind":"imports","phase":"static","environment":"node",
                "profile_id":"p","resolution_status":"resolved","precision":"exact",
                "condition":{"op":"all","conditions":[]},"generated":true}}),
            json!({"event":"diagnostic","scan_id":"scan","adapter":"web","diagnostic":{
                "id":"diagnostic:a","severity":"error","code":"C","message":"m \u{1}",
                "path":"src/a.ts","evidence":evidence}}),
            json!({"event":"file_completed","scan_id":"scan","path":"src/a.ts"}),
        ]
    }

    /// `event` with every member of it and of its record missing, null and of
    /// other types.
    fn variants(event: &Value) -> Vec<Value> {
        let record = event
            .as_object()
            .and_then(|event| event.iter().find(|(_, value)| value.is_object()))
            .map(|(key, _)| key.clone());
        let mut found = vec![event.clone()];
        for within in [None, record.as_deref()] {
            let object = within.map_or(event, |record| &event[record]);
            for key in object
                .as_object()
                .into_iter()
                .flat_map(serde_json::Map::keys)
            {
                for value in [
                    None,
                    Some(json!(null)),
                    Some(json!([1])),
                    Some(json!("7")),
                    Some(json!(7)),
                    Some(json!(false)),
                    Some(json!({"k":{}})),
                ] {
                    let mut changed = event.clone();
                    let object = match within {
                        Some(record) => &mut changed[record],
                        None => &mut changed,
                    }
                    .as_object_mut()
                    .expect("object");
                    match value {
                        Some(value) => drop(object.insert(key.clone(), value)),
                        None => drop(object.shift_remove(key)),
                    }
                    found.push(changed);
                }
            }
        }
        found
    }

    #[test]
    fn rows_of_json_text_equal_those_of_the_parsed_value() {
        let mut tape = JsonTape::default();
        let (mut rows, mut failures) = (0, 0);
        for event in events().iter().flat_map(variants) {
            let text = event.to_string();
            let written = JsonView::Written(tape.parse(&text).expect("written by serde_json"));
            let of_text = GraphRow::of_event(written).map_err(|error| error.to_string());
            let of_value =
                GraphRow::of_event(JsonView::Parsed(&event)).map_err(|error| error.to_string());
            assert_eq!(of_text, of_value, "{text}");
            rows += usize::from(of_value.is_ok());
            failures += usize::from(of_value.is_err());
        }
        assert!(
            rows > 100 && failures > 50,
            "{rows} rows, {failures} failures"
        );
    }

    #[test]
    fn a_record_identity_is_the_canonical_digest_of_the_record() -> Result<()> {
        let mut tape = JsonTape::default();
        for (event, key) in events().iter().zip(["node", "site", "edge", "diagnostic"]) {
            let expected = GraphRecordIdentity {
                id: event[key]["id"].as_str().map(str::to_owned),
                digest: canonical_json_sha256(&event[key]),
            };
            // Spaces make the reader fall back to a parsed value.
            for text in [event.to_string(), serde_json::to_string_pretty(event)?] {
                assert_eq!(GraphRecordIdentity::of_event(&text, &mut tape)?, expected);
            }
        }
        let other = events().remove(4).to_string();
        assert!(GraphRecordIdentity::of_event(&other, &mut tape).is_err());
        Ok(())
    }

    fn graph_rows(store: &Store) -> Result<Vec<Vec<Cell>>> {
        let mut rows = Vec::new();
        for table in ["nodes", "sites", "edges", "evidence", "diagnostics"] {
            let mut statement = store
                .connection
                .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))?;
            let columns = statement.column_count();
            let mut found = statement.query([])?;
            while let Some(row) = found.next()? {
                rows.push(
                    (0..columns)
                        .map(|at| row.get(at))
                        .collect::<rusqlite::Result<_>>()?,
                );
            }
        }
        Ok(rows)
    }

    fn indexes(store: &Store) -> Result<Vec<(String, String)>> {
        Ok(store
            .connection
            .prepare("SELECT name, sql FROM sqlite_schema WHERE type='index' AND sql IS NOT NULL ORDER BY name")?
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Whether `store` builds its indexes after ingesting `events` events.
    fn defers_indexes(store: &mut Store, events: usize) -> Result<bool> {
        let rolled_back = store.connection.transaction()?;
        Ok(!defer_graph_indexes(&rolled_back, events)?.is_empty())
    }

    #[test]
    fn events_as_text_are_stored_like_events_as_values() -> Result<()> {
        // Enough events for several threads, with repeated and changed records.
        let mut graph_events = Vec::new();
        for (kind, event) in events().into_iter().take(4).enumerate() {
            let key = ["node", "site", "edge", "diagnostic"][kind];
            for number in 0..1_500 {
                let mut event = event.clone();
                event[key]["id"] = json!(format!("{key}:{}", number * 3 % 1_400));
                event[key]["kind"] = json!(format!("kind {}", number % 5));
                if key == "site" || key == "edge" {
                    event[key]["evidence"][0]["start_line"] = json!(number);
                }
                if key == "edge" {
                    event[key]["site_id"] = json!(format!("site:{}", number % 1_400));
                }
                graph_events.push(event);
            }
        }
        let store = || -> Result<Store> {
            let mut store = Store::open_in_memory()?;
            store.start_scan("scan", Path::new("/fixture"), false)?;
            Ok(store)
        };
        let before = [json!({"event":"profile_declared","scan_id":"scan","profile":{"id":"p"}})];
        let after = [
            json!({"event":"file_completed","scan_id":"scan","adapter":"web",
            "path":"a.ts","discovered_sites":0,"emitted_sites":0,"skipped":false}),
        ];

        let mut by_value = store()?;
        by_value.ingest_events(
            &before
                .iter()
                .chain(&graph_events)
                .chain(&after)
                .collect::<Vec<_>>(),
        )?;
        let mut by_text = store()?;
        let texts = graph_events
            .iter()
            .enumerate()
            .map(|(at, event)| match at % 97 {
                0 => serde_json::to_string_pretty(event),
                _ => serde_json::to_string(event),
            })
            .map(|text| Ok(text?.into_boxed_str()))
            .collect::<Result<Vec<_>>>()?;
        let expected_indexes = indexes(&by_text)?;
        assert!(defers_indexes(&mut by_text, texts.len())?);
        by_text.ingest_graph_events("scan", &before, texts.clone(), &after, None)?;
        assert_eq!(indexes(&by_text)?, expected_indexes);
        let expected = graph_rows(&by_value)?;
        // A repeated record replaces the row and the three evidence entries.
        assert_eq!(expected.len(), 4 * 1_400 + 2 * 3 * 1_400);
        assert!(graph_rows(&by_text)? == expected);

        for (text, message) in [
            (
                texts[0].replace("\"scan\"", "\"other\""),
                "multiple scan IDs",
            ),
            (after[0].to_string(), "not a graph event"),
            ("{".to_owned(), "EOF"),
        ] {
            assert!(defers_indexes(&mut by_text, texts.len() + 1)?);
            let failing = [&texts[..3_000], &[text.into_boxed_str()], &texts[3_000..]].concat();
            let error = by_text
                .ingest_graph_events("scan", &before, failing, &after, None)
                .expect_err("invalid event");
            assert!(error.to_string().contains(message), "{error:#}");
            assert_eq!(indexes(&by_text)?, expected_indexes);
        }
        assert!(
            graph_rows(&by_text)? == expected,
            "a failure stores nothing"
        );
        Ok(())
    }

    /// A node, a site, an edge and a diagnostic for each of `numbers`, in that
    /// order, as text.
    fn numbered_events(numbers: std::ops::Range<usize>) -> Vec<String> {
        let events = events();
        let of_kind = |(event, key): (&Value, &str)| {
            let event = event.clone();
            let key = key.to_owned();
            numbers.clone().map(move |number| {
                let mut event = event.clone();
                event[&key]["id"] = json!(format!("{key}:{number:05}"));
                if key == "edge" {
                    event[&key]["site_id"] = json!(format!("site:{number:05}"));
                }
                event.to_string()
            })
        };
        (events.iter().zip(["node", "site", "edge", "diagnostic"]))
            .flat_map(of_kind)
            .collect()
    }

    #[test]
    fn rows_stored_ahead_are_like_those_of_a_complete_result() -> Result<()> {
        let before = [json!({"event":"profile_declared","scan_id":"scan","profile":{"id":"p"}})];
        let after = [
            json!({"event":"file_completed","scan_id":"scan","adapter":"web",
            "path":"a.ts","discovered_sites":0,"emitted_sites":0,"skipped":false}),
        ];
        let few = numbered_events(0..1_000);
        let many = numbered_events(1_000..3_000);
        let store = || -> Result<Store> {
            let mut store = Store::open_in_memory()?;
            store.start_scan("scan", Path::new("/fixture"), false)?;
            store.ingest_graph_events("scan", &before, few.clone(), &[], None)?;
            Ok(store)
        };
        let mut complete = store()?;
        let earlier = graph_rows(&complete)?;
        let expected_indexes = indexes(&complete)?;
        complete.ingest_graph_events("scan", &before, many.clone(), &after, None)?;
        let expected = graph_rows(&complete)?;

        // The indexes are dropped when the 3,000 rows of the store with an index
        // are no more than twice the new ones: at the first batch, at the second,
        // or never.
        for (expected_events, batch, events, dropped_after) in [
            (many.len(), 1_000, &many[..], 1),
            (0, 1_000, &many[..], 2),
            (0, 500, &many[..1_000], usize::MAX),
        ] {
            let mut ahead = store()?;
            ahead.start_rows_ahead("scan", expected_events)?;
            for (at, batch) in events.chunks(batch).enumerate() {
                ahead.ingest_rows_ahead(batch)?;
                assert_eq!(
                    indexes(&ahead)? != expected_indexes,
                    at + 1 >= dropped_after,
                    "batch {at} of {expected_events} expected events"
                );
            }
            // What was stored ahead goes back as a whole.
            ahead.discard_rows_ahead()?;
            assert!(!ahead.has_rows_ahead() && ahead.connection.is_autocommit());
            assert!(graph_rows(&ahead)? == earlier);
            assert_eq!(indexes(&ahead)?, expected_indexes);

            // Starting again also takes back what was left.
            ahead.start_rows_ahead("scan", 0)?;
            ahead.ingest_rows_ahead(&few[..10])?;
            ahead.start_rows_ahead("scan", expected_events)?;
            for batch in many.chunks(batch) {
                ahead.ingest_rows_ahead(batch)?;
            }
            ahead.finish_rows_ahead(&before, &after, None)?;
            assert!(!ahead.has_rows_ahead() && ahead.connection.is_autocommit());
            assert!(graph_rows(&ahead)? == expected);
            assert_eq!(indexes(&ahead)?, expected_indexes);
        }
        Ok(())
    }

    #[test]
    fn rows_ahead_need_a_scan_in_progress_and_a_valid_end() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        assert!(store.start_rows_ahead("unknown", 0).is_err());
        store.discard_rows_ahead()?;
        assert!(store.connection.is_autocommit());
        assert!(store.ingest_rows_ahead(&["{}"]).is_err());
        assert!(store.finish_rows_ahead(&[], &[], None).is_err());

        store.start_scan("scan", Path::new("/fixture"), false)?;
        store.start_rows_ahead("scan", 0)?;
        store.ingest_rows_ahead(&numbered_events(0..10))?;
        let other = json!({"event":"scan_started","scan_id":"other"});
        assert!(store.finish_rows_ahead(&[other], &[], None).is_err());
        // The rows still wait, so they can be taken back.
        assert!(store.has_rows_ahead());
        store.discard_rows_ahead()?;
        assert_eq!(graph_rows(&store)?.len(), 0);

        // SQLite ends the transaction itself when the disk is full.
        store.start_rows_ahead("scan", 0)?;
        store.connection.execute_batch("ROLLBACK")?;
        store.discard_rows_ahead()?;
        assert!(!store.has_rows_ahead());
        Ok(())
    }
}
