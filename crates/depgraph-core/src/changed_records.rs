//! Tells which records of a stored graph no longer follow from the results of
//! the units.
//!
//! Every node, site and edge of a graph follows from the events that carry its
//! ID, in the order of the units. So once some units return something else,
//! only the records whose events differ have to be written again, and only from
//! the events with their IDs.

use std::{
    borrow::Cow,
    collections::{HashMap, HashSet, hash_map::Entry},
};

use anyhow::{Context, Result, ensure};
use depgraph_protocol::{GraphEventKind, ProtocolEvent, parallel::map_all};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    analysis_canonical::SourceBatchAliases,
    scan::finish_graph_events,
    worker::{EncodedEvent, WorkerEvents, encoded_event_name, set_protocol_event_scan_id},
};

pub(crate) type RecordId = (GraphEventKind, Box<str>);

/// What the events of one unit say of each node, site and edge.
#[derive(Default)]
pub(crate) struct ResultRecords {
    /// One digest of all events of a record, in their order.
    digests: HashMap<RecordId, [u8; 32]>,
    profiles: Vec<Value>,
    aliases: Option<SourceBatchAliases>,
}

impl ResultRecords {
    /// Adds the events that follow, given as JSON text.
    pub(crate) fn add(&mut self, events: &[&str]) -> Result<()> {
        let mut records = Vec::with_capacity(events.len());
        for &json in events {
            match encoded_event_name(json) {
                Some("profile_declared") => {
                    // Its aliases would come too late for the events before it.
                    ensure!(
                        records.is_empty() && self.digests.is_empty(),
                        "a profile is declared after graph events"
                    );
                    self.profiles.push(serde_json::from_str(json)?);
                    self.aliases = SourceBatchAliases::collect(&self.profiles)?;
                }
                Some(name) => {
                    let kind = GraphEventKind::of_event_name(name);
                    let kind = kind.filter(|kind| *kind != GraphEventKind::Diagnostic);
                    records.extend(kind.map(|kind| (kind, json)));
                }
                None => {}
            }
        }
        match &self.aliases {
            Some(aliases) => {
                let events =
                    (records.iter()).map(|(_, json)| EncodedEvent::from_json((*json).into()));
                let (events, finished) =
                    finish_graph_events(events, Some(aliases), &HashMap::new());
                finished?;
                for event in events {
                    let kind = event.kind().context("event is not a graph event")?;
                    let id = event.record.id.context("a graph record has no ID")?;
                    self.add_digest((kind, id.into()), event.record.digest);
                }
            }
            // Such events are stored as they are written.
            None => {
                let digests = map_all(
                    &records,
                    || (),
                    |(), (kind, json)| {
                        let digest = Sha256::digest(record_text(json, *kind)).into();
                        record_id(json, *kind).map(|id| ((*kind, id.into()), digest))
                    },
                );
                for digest in digests {
                    let (record, digest) = digest?;
                    self.add_digest(record, digest);
                }
            }
        }
        Ok(())
    }

    fn add_digest(&mut self, record: RecordId, digest: [u8; 32]) {
        match self.digests.entry(record) {
            Entry::Vacant(entry) => {
                entry.insert(digest);
            }
            Entry::Occupied(mut entry) => {
                let before = Sha256::new().chain_update(entry.get());
                entry.insert(before.chain_update(digest).finalize().into());
            }
        }
    }

    /// The records of which `self` and `after` do not say the same.
    pub(crate) fn difference(self, mut after: Self) -> impl Iterator<Item = RecordId> {
        let mut differing = Vec::new();
        for (record, before) in self.digests {
            if after.digests.remove(&record) != Some(before) {
                differing.push(record);
            }
        }
        differing.into_iter().chain(after.digests.into_keys())
    }
}

/// Records that have to be written again, by their kind.
#[derive(Default)]
pub(crate) struct ChangedRecords(HashMap<GraphEventKind, HashSet<Box<str>>>);

impl ChangedRecords {
    pub(crate) fn len(&self) -> usize {
        self.0.values().map(HashSet::len).sum()
    }

    /// In an order in which rows with neighboring IDs follow each other.
    pub(crate) fn sorted(&self) -> Vec<(GraphEventKind, &str)> {
        let mut records = Vec::with_capacity(self.len());
        for (kind, ids) in &self.0 {
            let start = records.len();
            records.extend(ids.iter().map(|id| (*kind, &**id)));
            records[start..].sort_unstable_by_key(|(_, id)| *id);
        }
        records
    }

    /// Whether an event has to be ingested: it carries one of the records, or
    /// something else than a node, site or edge.
    fn needs(&self, event_json: &str) -> Result<bool> {
        match encoded_event_name(event_json).and_then(GraphEventKind::of_event_name) {
            None | Some(GraphEventKind::Diagnostic) => Ok(true),
            Some(kind) => match self.0.get(&kind) {
                Some(ids) => Ok(ids.contains(&*record_id(event_json, kind)?)),
                None => Ok(false),
            },
        }
    }

    /// Adds to `selected` the events that have to be ingested, as the scan
    /// `scan_id` returns them.
    pub(crate) fn select(
        &self,
        events: &[&str],
        scan_id: &str,
        selected: &mut WorkerEvents,
    ) -> Result<()> {
        let needed = map_all(events, || (), |(), json| self.needs(json));
        for (is_needed, json) in needed.into_iter().zip(events) {
            if is_needed? {
                let mut event = serde_json::from_str::<ProtocolEvent>(json)?;
                set_protocol_event_scan_id(&mut event, scan_id);
                selected.push_protocol(&event);
            }
        }
        Ok(())
    }
}

impl Extend<RecordId> for ChangedRecords {
    fn extend<T: IntoIterator<Item = RecordId>>(&mut self, records: T) {
        for (kind, id) in records {
            self.0.entry(kind).or_default().insert(id);
        }
    }
}

/// What stands before the ID of the record in a graph event. The protocol types
/// have the ID first, and no text before the record can hold a bare quotation
/// mark.
fn record_start(kind: GraphEventKind) -> &'static str {
    match kind {
        GraphEventKind::Node => r#","node":{"id":""#,
        GraphEventKind::Site => r#","site":{"id":""#,
        GraphEventKind::Edge => r#","edge":{"id":""#,
        GraphEventKind::Diagnostic => r#","diagnostic":{"id":""#,
    }
}

/// The part of a graph event that starts with its record, without what tells
/// one scan from another. All of the event if the ID does not come first.
fn record_text(event_json: &str, kind: GraphEventKind) -> &str {
    let start = event_json.find(record_start(kind)).unwrap_or_default();
    &event_json[start..]
}

/// The ID of the record in a graph event.
fn record_id(event_json: &str, kind: GraphEventKind) -> Result<Cow<'_, str>> {
    let written_first = event_json
        .split_once(record_start(kind))
        .and_then(|(_, id)| id.split_once('"'))
        .map(|(id, _)| id)
        .filter(|id| !id.contains('\\'));
    if let Some(id) = written_first {
        return Ok(Cow::Borrowed(id));
    }
    let event: Value = serde_json::from_str(event_json)?;
    let id = event[kind.record_key()]["id"].as_str();
    Ok(Cow::Owned(
        id.context("a graph record has no ID")?.to_owned(),
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn node(id: &str, name: &str) -> String {
        json!({
            "event": "node_upsert", "protocol_version": "1.0", "scan_id": "scan",
            "adapter": "web", "adapter_version": "0.1.0", "seq": 1,
            "node": {
                "id": id, "kind": "file", "locator": name, "display_name": name,
                "properties": {},
            },
        })
        .to_string()
    }

    fn records(events: &[String]) -> Result<ResultRecords> {
        let mut records = ResultRecords::default();
        // The way in which the events come does not count.
        for events in events.chunks(3) {
            records.add(&events.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
        Ok(records)
    }

    fn difference(before: &[String], after: &[String]) -> Result<Vec<String>> {
        let mut changed = ChangedRecords::default();
        changed.extend(records(before)?.difference(records(after)?));
        let ids = changed
            .sorted()
            .into_iter()
            .map(|(kind, id)| {
                assert_eq!(kind, GraphEventKind::Node);
                id.to_owned()
            })
            .collect::<Vec<_>>();
        assert_eq!(ids.len(), changed.len());
        Ok(ids)
    }

    #[test]
    fn records_differ_when_their_events_do() -> Result<()> {
        let before = ["a", "b", "c", "d", "e"].map(|id| node(id, id));
        assert_eq!(difference(&before, &before)?, Vec::<String>::new());

        let mut after = before.to_vec();
        after[1] = node("b", "other");
        after.remove(3);
        after.push(node("f", "f"));
        assert_eq!(difference(&before, &after)?, ["b", "d", "f"]);

        // Events of other records may come in between.
        after = before.to_vec();
        after.reverse();
        assert_eq!(difference(&before, &after)?, Vec::<String>::new());

        // The order of the events of one record counts, and so does their number.
        let twice = [node("a", "1"), node("b", "b"), node("a", "2")];
        let swapped = [node("a", "2"), node("b", "b"), node("a", "1")];
        assert_eq!(difference(&twice, &swapped)?, ["a"]);
        assert_eq!(difference(&twice, &twice[..2])?, ["a"]);
        Ok(())
    }

    #[test]
    fn only_changed_records_and_other_events_are_selected() -> Result<()> {
        let diagnostic = json!({
            "event": "diagnostic", "protocol_version": "1.0", "scan_id": "scan",
            "adapter": "web", "adapter_version": "0.1.0", "seq": 2,
            "diagnostic": {
                "id": "a", "severity": "warning", "code": "code", "message": "message",
            },
        })
        .to_string();
        let events = [node("a", "a"), diagnostic, node("b", "b")];
        let events = events.iter().map(String::as_str).collect::<Vec<_>>();
        let select = |changed: &ChangedRecords| -> Result<Vec<(String, String)>> {
            let mut selected = WorkerEvents::default();
            changed.select(&events, "this scan", &mut selected)?;
            let text = |value: &Value| value.as_str().unwrap_or_default().to_owned();
            let of_event = |event: Value| {
                assert_eq!(event["scan_id"], "this scan");
                (text(&event["event"]), text(&event["node"]["id"]))
            };
            Ok(selected.to_values().into_iter().map(of_event).collect())
        };
        let pair = |event: &str, id: &str| (event.to_owned(), id.to_owned());
        let mut changed = ChangedRecords::default();
        assert_eq!(select(&changed)?, [pair("diagnostic", "")]);
        changed.extend([(GraphEventKind::Node, "b".into())]);
        assert_eq!(
            select(&changed)?,
            [pair("diagnostic", ""), pair("node_upsert", "b")]
        );
        Ok(())
    }

    #[test]
    fn the_id_of_a_record_is_read_wherever_it_stands() -> Result<()> {
        let kind = GraphEventKind::Node;
        for (event, id) in [
            (
                r#"{"event":"node_upsert","node":{"id":"a","kind":"b"}}"#,
                "a",
            ),
            (
                r#"{"event":"node_upsert","node":{"kind":"b","id":"a"}}"#,
                "a",
            ),
            (
                r#"{"event":"node_upsert","node":{"id":"a\"b","kind":"b"}}"#,
                "a\"b",
            ),
        ] {
            assert_eq!(record_id(event, kind)?, id, "{event}");
        }
        assert!(record_id(r#"{"event":"node_upsert","node":{}}"#, kind).is_err());
        Ok(())
    }
}
