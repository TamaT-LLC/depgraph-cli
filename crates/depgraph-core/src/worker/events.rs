//! Compact retention of one worker's validated event stream (#598).

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, BufWriter, Lines, Seek, Write},
    sync::{Arc, PoisonError, RwLock},
};

use anyhow::{Context, Result, ensure};
use depgraph_protocol::{
    CompactEvidenceDecoder, CompactProfiles, ExpandedEvidence, GraphEventKind, GraphObject,
    ProtocolError, ProtocolEvent, ProtocolValidator, evidence_site, normalize_conditions,
};
use serde::de::IgnoredAny;
use serde_json::Value;
use tempfile::NamedTempFile;

use super::arriving::{Handover, LargeStreams};

/// Every protocol 1.0 event name, so an encoded event can carry its name
/// without owning a copy of it.
const EVENT_NAMES: [&str; 9] = [
    "scan_started",
    "profile_declared",
    "node_upsert",
    "dependency_site",
    "edge_upsert",
    "diagnostic",
    "file_completed",
    "profile_completed",
    "scan_completed",
];

/// How many events of a file are in memory while they are visited.
const VISITED_EVENTS: usize = if cfg!(test) { 2 } else { 4_096 };

/// The validated events of one worker stream, each kept as its compact JSON
/// text in stream order.
///
/// A `serde_json::Value` tree costs several times the bytes of its JSON, so a
/// large HIR stream held as values dominated the core's memory (#598).
/// Readers parse one event at a time. The event name is kept beside the text,
/// so selecting events by name parses only the selected events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WorkerEvents {
    events: Vec<EncodedEvent>,
}

/// One event of a [`WorkerEvents`] stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EncodedEvent {
    name: Option<&'static str>,
    /// Shared with the thread that stores the event while others still arrive.
    json: Arc<str>,
}

impl EncodedEvent {
    pub(crate) fn from_value(event: &Value) -> Self {
        Self {
            name: event_name(event),
            json: serde_json::to_string(event)
                .expect("JSON values always serialize")
                .into(),
        }
    }

    /// The kind of its record. `None` for an event that is no graph event.
    pub(crate) fn kind(&self) -> Option<GraphEventKind> {
        self.name().and_then(GraphEventKind::of_event_name)
    }

    /// An event that was written as `json` before.
    pub(crate) fn from_json(json: Arc<str>) -> Self {
        Self {
            name: encoded_event_name(&json),
            json,
        }
    }

    /// Writes the event through `buffer`. The text is then allocated once, at
    /// its size: threads that each grow many texts wait for the allocator.
    fn write(
        buffer: &mut Vec<u8>,
        name: &'static str,
        write_json: impl FnOnce(&mut Vec<u8>),
    ) -> Self {
        buffer.clear();
        write_json(buffer);
        Self {
            name: Some(name),
            json: str::from_utf8(buffer).expect("JSON is valid UTF-8").into(),
        }
    }

    fn from_protocol(event: &ProtocolEvent) -> Self {
        Self::from_protocol_through(&mut Vec::new(), event)
    }

    fn from_protocol_through(buffer: &mut Vec<u8>, event: &ProtocolEvent) -> Self {
        Self::write(buffer, event.event_name(), |json| {
            serde_json::to_writer(json, event).expect("typed protocol events always serialize");
        })
    }

    /// The protocol event name, or `None` when the event has no known name.
    pub(crate) fn name(&self) -> Option<&'static str> {
        self.name
    }

    /// The compact JSON text of this event.
    pub(crate) fn as_json(&self) -> &str {
        &self.json
    }

    /// Replaces the text of this event with one of the same name.
    pub(crate) fn replace_json(&mut self, json: String) {
        self.json = json.into();
    }

    /// Whether both are copies of one event, not only equal.
    pub(crate) fn is_copy_of(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.json, &other.json)
    }

    /// Takes the text out and leaves only the name.
    pub(crate) fn take_json(&mut self) -> Arc<str> {
        std::mem::take(&mut self.json)
    }

    pub(crate) fn into_json(self) -> Arc<str> {
        self.json
    }

    /// Parses the event into a JSON value.
    pub(crate) fn value(&self) -> Result<Value> {
        serde_json::from_str(&self.json).context("retained worker event is not valid JSON")
    }
}

/// The name of an event that an [`EncodedEvent`] holds as `json`.
pub(crate) fn encoded_event_name(json: &str) -> Option<&'static str> {
    let first_field = json.strip_prefix(r#"{"event":""#);
    let Some((name, _)) = first_field.and_then(|name| name.split_once('"')) else {
        return event_name(&serde_json::from_str(json).ok()?);
    };
    EVENT_NAMES.into_iter().find(|known| *known == name)
}

fn event_name(event: &Value) -> Option<&'static str> {
    let name = event.get("event")?.as_str()?;
    EVENT_NAMES.into_iter().find(|known| *known == name)
}

impl WorkerEvents {
    #[must_use]
    pub fn len(&self) -> usize {
        self.events.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.events = Vec::new();
    }

    /// The memory that the events hold.
    pub(crate) fn memory_bytes(&self) -> usize {
        size_of_val(self.events.as_slice())
            + self
                .events
                .iter()
                .map(|event| event.json.len())
                .sum::<usize>()
    }

    /// Parses every event in stream order.
    pub fn iter(&self) -> impl Iterator<Item = Value> + '_ {
        self.events.iter().map(|event| {
            event
                .value()
                .expect("worker events retain the JSON they serialized")
        })
    }

    /// Parses, in stream order, only the events whose name `keep` selects.
    pub fn select<'a>(
        &'a self,
        keep: impl Fn(&str) -> bool + 'a,
    ) -> impl Iterator<Item = Value> + 'a {
        self.events
            .iter()
            .filter(move |event| event.name.is_some_and(&keep))
            .map(|event| {
                event
                    .value()
                    .expect("worker events retain the JSON they serialized")
            })
    }

    /// Parses, in stream order, only the events named `name`.
    pub fn named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = Value> + 'a {
        self.select(move |event| event == name)
    }

    /// Materializes every event. Use this only for streams known to be small.
    #[must_use]
    pub fn to_values(&self) -> Vec<Value> {
        self.iter().collect()
    }

    /// Rewrites each event named `name` in place with `update`.
    pub fn update_named(
        &mut self,
        name: &str,
        mut update: impl FnMut(&mut Value) -> Result<()>,
    ) -> Result<()> {
        for event in &mut self.events {
            if event.name != Some(name) {
                continue;
            }
            let mut value = event.value()?;
            update(&mut value)?;
            *event = EncodedEvent::from_value(&value);
        }
        Ok(())
    }

    pub fn push_value(&mut self, event: &Value) {
        self.events.push(EncodedEvent::from_value(event));
    }

    pub(crate) fn push_protocol(&mut self, event: &ProtocolEvent) {
        self.events.push(EncodedEvent::from_protocol(event));
    }

    /// Encodes typed events, on several threads when there are many.
    pub(crate) fn from_protocol(events: &[ProtocolEvent]) -> Self {
        Self {
            events: depgraph_protocol::parallel::map_all(
                events,
                Vec::new,
                EncodedEvent::from_protocol_through,
            ),
        }
    }

    pub(crate) fn as_encoded(&self) -> &[EncodedEvent] {
        &self.events
    }

    /// The JSON texts of the events, in stream order.
    pub(crate) fn texts(&self) -> Vec<&str> {
        self.events.iter().map(EncodedEvent::as_json).collect()
    }

    pub(crate) fn into_encoded(self) -> Vec<EncodedEvent> {
        self.events
    }

    /// Writes the stream as a count line followed by one event per line, so a
    /// truncated file is detected when it is read back.
    pub(crate) fn write_to(&self, mut writer: impl Write) -> Result<()> {
        writeln!(writer, "{}", self.events.len())?;
        for event in &self.events {
            writeln!(writer, "{}", event.json)?;
        }
        Ok(())
    }

    /// Reads a stream written by [`Self::write_to`].
    pub(crate) fn read_from(reader: impl BufRead) -> Result<Self> {
        let (count, lines) = counted_lines(reader)?;
        let mut events = Vec::new();
        for line in lines {
            let json = Arc::from(line?);
            serde_json::from_str::<IgnoredAny>(&json)
                .context("retained worker event is not valid JSON")?;
            events.push(EncodedEvent::from_json(json));
        }
        ensure_all_read(events.len(), count)?;
        Ok(Self { events })
    }

    /// Writes the stream to a private file, which is removed with the handle.
    pub(crate) fn spill(&self) -> Result<NamedTempFile> {
        let file = NamedTempFile::new()?;
        let mut writer = BufWriter::new(file.as_file());
        self.write_to(&mut writer)?;
        writer.flush()?;
        drop(writer);
        Ok(file)
    }

    /// Appends an event that was written as `json` before.
    pub(crate) fn push_json(&mut self, json: &str) {
        self.events.push(EncodedEvent::from_json(json.into()));
    }

    /// Calls `visit` with the JSON texts of the events in the file of
    /// [`Self::spill`], some at a time and in order.
    pub(crate) fn visit_spilled(
        file: &NamedTempFile,
        mut visit: impl FnMut(&[&str]) -> Result<()>,
    ) -> Result<()> {
        let (count, mut lines) = counted_lines(BufReader::new(file.reopen()?))?;
        let mut visited = 0;
        loop {
            let events = (lines.by_ref())
                .take(VISITED_EVENTS)
                .collect::<std::io::Result<Vec<_>>>()?;
            if events.is_empty() {
                break;
            }
            visited += events.len();
            visit(&events.iter().map(String::as_str).collect::<Vec<_>>())?;
        }
        ensure_all_read(visited, count)
    }

    /// Reads a stream back from the file of [`Self::spill`].
    pub(crate) fn unspill(mut file: NamedTempFile) -> Result<Self> {
        file.as_file_mut().rewind()?;
        Self::read_from(BufReader::new(file.as_file()))
    }
}

/// The lines of a file of [`WorkerEvents::spill`] after the first, which tells
/// how many there are.
fn counted_lines<R: BufRead>(reader: R) -> Result<(usize, Lines<R>)> {
    let mut lines = reader.lines();
    let count = lines
        .next()
        .context("retained worker events have no count")??
        .parse()
        .context("retained worker event count is invalid")?;
    Ok((count, lines))
}

fn ensure_all_read(read: usize, count: usize) -> Result<()> {
    ensure!(
        read == count,
        "retained worker events hold {read} of {count} events"
    );
    Ok(())
}

/// How the events of a stream are completed and written on other threads than
/// the one that checks them.
pub(crate) struct EventPreparation {
    /// The profiles declared so far, when the worker may leave out evidence.
    profiles: Option<RwLock<CompactProfiles>>,
    /// Whether graph events are kept as text.
    writes_text: bool,
}

/// An event with its own evidence, and its text.
pub(crate) struct PreparedEvent {
    pub(crate) event: ProtocolEvent,
    /// `None` when its profile was not declared yet, or when completing it adds
    /// much.
    evidence: Option<ExpandedEvidence>,
    text: Option<GraphEventText>,
    /// The place among the accepted sites of the one whose evidence the event
    /// stands for.
    site: Option<usize>,
}

/// The text of a graph event, as [`EncodedEvent::from_protocol`] writes it. An
/// edge that stands for the evidence of its site has none.
#[derive(Clone)]
struct GraphEventText {
    event: EncodedEvent,
    /// Where the evidence of a dependency site starts.
    evidence_start: usize,
}

/// How many times its size an event may grow by before that is counted.
const MAX_AHEAD_EXPANSION: usize = 4;

/// How the text of an event ends after its evidence.
const EVENT_END: &str = "}}";

impl EventPreparation {
    pub(crate) fn new(compact_evidence: bool, writes_text: bool) -> Self {
        Self {
            profiles: compact_evidence.then(RwLock::default),
            writes_text,
        }
    }

    /// Makes the declared profiles known to the threads that prepare events.
    pub(crate) fn declare(&self, declared: &CompactProfiles) {
        if let Some(profiles) = &self.profiles {
            *profiles.write().unwrap_or_else(PoisonError::into_inner) = declared.clone();
        }
    }

    /// Completes `event`, which was read from `json_len` bytes, and writes it
    /// through `buffer`.
    pub(crate) fn prepare(
        &self,
        buffer: &mut Vec<u8>,
        event: ProtocolEvent,
        json_len: usize,
    ) -> PreparedEvent {
        // Many events are prepared before the thread that checks them counts what
        // that added to the stream. So an event that could grow much is left to
        // that thread.
        self.prepare_within(buffer, event, json_len.saturating_mul(MAX_AHEAD_EXPANSION))
    }

    fn prepare_within(
        &self,
        buffer: &mut Vec<u8>,
        mut event: ProtocolEvent,
        most_added: usize,
    ) -> PreparedEvent {
        let evidence = match &self.profiles {
            None => Some(ExpandedEvidence::COMPLETE),
            Some(profiles) => {
                let profiles = profiles.read().unwrap_or_else(PoisonError::into_inner);
                profiles.expand(&mut event, most_added)
            }
        };
        let text = if self.writes_text && evidence.is_some() {
            normalize_conditions(&mut event);
            GraphEventText::write(buffer, &mut event)
        } else {
            None
        };
        PreparedEvent {
            event,
            evidence,
            text,
            site: None,
        }
    }
}

impl GraphEventText {
    /// `None` for an event that is no graph event.
    fn write(buffer: &mut Vec<u8>, event: &mut ProtocolEvent) -> Option<Self> {
        let name = event.event_name();
        if let ProtocolEvent::DependencySite(site) = event {
            let evidence = std::mem::take(&mut site.site.evidence);
            let mut evidence_start = 0;
            let event = EncodedEvent::write(buffer, name, |json| {
                GraphObject::Site(&site.site).write_event_json(json, &site.common, site.common.seq);
                evidence_start = json.len() - NO_EVIDENCE_END.len();
                json.truncate(evidence_start);
                serde_json::to_writer(&mut *json, &evidence).expect("evidence always serializes");
                json.extend_from_slice(EVENT_END.as_bytes());
            });
            site.site.evidence = evidence;
            return Some(Self {
                event,
                evidence_start,
            });
        }
        let object = match &*event {
            ProtocolEvent::NodeUpsert(event) => GraphObject::Node(&event.node),
            ProtocolEvent::EdgeUpsert(event) => GraphObject::Edge(&event.edge),
            ProtocolEvent::Diagnostic(event) => GraphObject::Diagnostic(&event.diagnostic),
            _ => return None,
        };
        let common = event.common();
        Some(Self {
            event: EncodedEvent::write(buffer, name, |json| {
                object.write_event_json(json, common, common.seq);
            }),
            evidence_start: 0,
        })
    }

    /// The evidence of a dependency site.
    fn site_evidence(&self) -> &str {
        let json = self.event.as_json();
        &json[self.evidence_start..json.len() - EVENT_END.len()]
    }
}

/// How the text of a site or edge without evidence ends.
const NO_EVIDENCE_END: &str = "[]}}";

impl PreparedEvent {
    /// Completes the event with what the events before it tell, and counts what
    /// that adds to the stream. `decoder` reads what the worker leaves out.
    pub(crate) fn complete(
        mut self,
        buffer: &mut Vec<u8>,
        preparation: &EventPreparation,
        decoder: &mut CompactEvidenceDecoder,
        validator: &ProtocolValidator,
        accepted: &AcceptedEvents,
    ) -> Result<Self, ProtocolError> {
        if let ProtocolEvent::ProfileDeclared(declared) = &mut self.event {
            decoder.declare(&mut declared.profile)?;
            preparation.declare(decoder.profiles());
        } else if self.evidence.is_none() {
            // Its profile may have been declared while it was prepared.
            self = preparation.prepare_within(buffer, self.event, usize::MAX);
        }
        match (self.evidence, &self.event) {
            (Some(ExpandedEvidence::Complete { added }), _) => decoder.account(added)?,
            (Some(ExpandedEvidence::OfSite), ProtocolEvent::EdgeUpsert(event)) => {
                let site = evidence_site(&event.edge, |id| validator.dependency_site(id))?;
                let place = accepted.site_places.get(&site.id).copied();
                let place = place.expect("the validator knows only accepted sites");
                decoder.account(accepted.sites[place].site_evidence().len())?;
                self.site = Some(place);
            }
            // Validating the event refuses its profile.
            _ => {}
        }
        Ok(self)
    }

    /// Validates the event, and adds it to `accepted` if that keeps it as text.
    pub(crate) fn validate(
        self,
        validator: &mut ProtocolValidator,
        accepted: Option<&mut AcceptedEvents>,
    ) -> Result<(), ProtocolError> {
        let Self {
            event,
            evidence,
            text,
            site,
        } = self;
        let evidence = evidence.unwrap_or(ExpandedEvidence::COMPLETE);
        validator.push_expanded(event, evidence, |event| {
            if let Some(accepted) = accepted {
                accepted.push(event, text, site);
            }
        })
    }
}

/// The accepted events of a stream, as text.
#[derive(Default)]
pub(crate) struct AcceptedEvents {
    events: Vec<AcceptedEvent>,
    sites: Vec<GraphEventText>,
    /// Where the first event of each dependency site is in `sites`.
    site_places: HashMap<String, usize>,
    /// Who takes the events of a large stream before it ends.
    handover: Option<Handover>,
}

/// An event with the site whose evidence it stands for, if it is an edge that
/// lacks its own.
#[derive(Clone)]
pub(crate) struct AcceptedEvent {
    event: EncodedEvent,
    evidence_of: Option<GraphEventText>,
}

impl AcceptedEvent {
    /// The kind of its record. `None` for an event that is no graph event.
    pub(crate) fn kind(&self) -> Option<GraphEventKind> {
        self.event.kind()
    }

    /// The event with its own evidence, which is written through `buffer`.
    pub(crate) fn whole(&self, buffer: &mut String) -> EncodedEvent {
        let Some(site) = &self.evidence_of else {
            return self.event.clone();
        };
        let start = self.event.as_json().strip_suffix(NO_EVIDENCE_END);
        buffer.clear();
        buffer.push_str(start.expect("the edge was written without evidence"));
        buffer.push_str(site.site_evidence());
        buffer.push_str(EVENT_END);
        EncodedEvent {
            name: self.event.name,
            json: buffer.as_str().into(),
        }
    }
}

impl From<EncodedEvent> for AcceptedEvent {
    fn from(event: EncodedEvent) -> Self {
        Self {
            event,
            evidence_of: None,
        }
    }
}

impl AcceptedEvents {
    /// Accepted events that `streams` learns of early when there are many.
    pub(crate) fn handed_to(streams: Option<LargeStreams>) -> Self {
        Self {
            handover: streams.map(Handover::new),
            ..Self::default()
        }
    }

    fn push(&mut self, event: &ProtocolEvent, text: Option<GraphEventText>, site: Option<usize>) {
        let accepted = match text {
            None => EncodedEvent::from_protocol(event).into(),
            Some(text) => {
                if let ProtocolEvent::DependencySite(event) = event {
                    let place = self.sites.len();
                    (self.site_places.entry(event.site.id.clone())).or_insert(place);
                    self.sites.push(text.clone());
                }
                AcceptedEvent {
                    event: text.event,
                    evidence_of: site.map(|site| self.sites[site].clone()),
                }
            }
        };
        if let Some(handover) = &mut self.handover {
            handover.push(accepted.clone());
        }
        self.events.push(accepted);
    }

    /// Hands on the last events of a stream that nothing was refused of.
    pub(crate) fn finish_handover(&mut self) {
        if let Some(handover) = self.handover.take() {
            handover.finish();
        }
    }

    /// Gives every edge the evidence that it stands for.
    pub(crate) fn finish(self) -> WorkerEvents {
        let mut events = self.events;
        depgraph_protocol::parallel::update_all(&mut events, String::new, |buffer, event| {
            if event.evidence_of.is_some() {
                *event = event.whole(buffer).into();
            }
        });
        let mut events = (events.into_iter().map(|event| event.event)).collect::<Vec<_>>();
        // Collecting may keep the room of the larger elements.
        events.shrink_to_fit();
        WorkerEvents { events }
    }
}

impl From<Vec<Value>> for WorkerEvents {
    fn from(events: Vec<Value>) -> Self {
        events.into_iter().collect()
    }
}

impl FromIterator<Value> for WorkerEvents {
    fn from_iter<I: IntoIterator<Item = Value>>(events: I) -> Self {
        Self {
            events: events
                .into_iter()
                .map(|event| EncodedEvent::from_value(&event))
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::bail;
    use serde_json::json;

    fn stream() -> Vec<Value> {
        vec![
            json!({"event":"scan_started","seq":1,"ratio":0.5,"big":u64::MAX,"neg":-3}),
            json!({"event":"profile_declared","profile":{"id":"p","properties":{"z":"1","a":"2"}}}),
            json!({"event":"node_upsert","node":{"id":"n","properties":{"text":"\u{2028}\"\\"}}}),
            json!({"event":"custom","value":[1,2.25,null,true]}),
            json!({"no_event":true}),
        ]
    }

    #[test]
    fn encoded_events_parse_back_to_the_same_values() {
        let events = WorkerEvents::from(stream());
        assert_eq!(events.len(), 5);
        assert_eq!(events.to_values(), stream());
        assert_eq!(
            events.named("profile_declared").collect::<Vec<_>>(),
            vec![stream()[1].clone()]
        );
        assert_eq!(
            events
                .select(|name| matches!(name, "scan_started" | "node_upsert"))
                .collect::<Vec<_>>(),
            vec![stream()[0].clone(), stream()[2].clone()]
        );
        // An unknown or missing event name is retained but never selected.
        assert_eq!(events.select(|_| true).count(), 3);
    }

    #[test]
    fn a_spilled_stream_is_visited_in_order() -> Result<()> {
        let file = WorkerEvents::from(stream()).spill()?;
        let mut visited = Vec::new();
        WorkerEvents::visit_spilled(&file, |texts| {
            assert!(texts.len() <= VISITED_EVENTS);
            for text in texts {
                visited.push(serde_json::from_str::<Value>(text)?);
            }
            Ok(())
        })?;
        assert_eq!(visited, stream());

        let text = std::fs::read_to_string(file.path())?;
        let shorter = text.trim_end().rsplit_once('\n').context("one line")?.0;
        std::fs::write(file.path(), shorter)?;
        assert!(WorkerEvents::visit_spilled(&file, |_| Ok(())).is_err());
        Ok(())
    }

    /// The core used to hold `serde_json::to_value` of each typed event; the
    /// retained text must parse back to exactly that value, including key
    /// order and number representation.
    #[test]
    fn typed_events_round_trip_like_to_value() {
        let fixture = include_str!(
            "../../../depgraph-protocol/tests/fixtures/protocol-v1.rust-semantic.golden.ndjson"
        );
        let mut events = WorkerEvents::default();
        let mut expected = Vec::new();
        for line in fixture.lines().filter(|line| !line.trim().is_empty()) {
            let event: ProtocolEvent = serde_json::from_str(line).expect("fixture event");
            events.push_protocol(&event);
            expected.push(serde_json::to_value(&event).expect("typed event"));
        }
        let actual = events.to_values();
        assert_eq!(actual, expected);
        for (actual, expected) in actual.iter().zip(&expected) {
            assert_eq!(
                serde_json::to_string(actual).expect("value"),
                serde_json::to_string(expected).expect("value")
            );
        }
    }

    /// Prepares and validates the events like a scan, and returns their text.
    fn accepted_texts(events: Vec<ProtocolEvent>, compact: bool) -> WorkerEvents {
        let preparation = EventPreparation::new(compact, true);
        let mut decoder = CompactEvidenceDecoder::new();
        let mut validator = ProtocolValidator::for_safe_scan().without_graph_event_retention();
        let mut accepted = AcceptedEvents::default();
        let mut buffer = Vec::new();
        for event in events {
            let mut prepared = preparation.prepare(&mut buffer, event, usize::MAX);
            if compact {
                prepared = prepared
                    .complete(
                        &mut buffer,
                        &preparation,
                        &mut decoder,
                        &validator,
                        &accepted,
                    )
                    .expect("complete event");
            }
            prepared
                .validate(&mut validator, Some(&mut accepted))
                .expect("valid fixture stream");
        }
        accepted.finish()
    }

    #[test]
    fn prepared_events_match_encoding_each_event() {
        let fixture =
            include_str!("../../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson");
        let mut typed = Vec::<ProtocolEvent>::new();
        for line in fixture.lines().filter(|line| !line.trim().is_empty()) {
            let mut event: Value = serde_json::from_str(line).expect("fixture event");
            // An object may be repeated under a new sequence number.
            for _ in 0..=usize::from(event["event"] == "node_upsert") {
                event["seq"] = json!(typed.len() + 1);
                typed.push(serde_json::from_value(event.clone()).expect("fixture event"));
            }
        }
        for name in [
            "node_upsert",
            "dependency_site",
            "edge_upsert",
            "diagnostic",
        ] {
            assert!(
                typed.iter().any(|event| event.event_name() == name),
                "{name}"
            );
        }
        let events = typed.clone();
        typed.iter_mut().for_each(normalize_conditions);
        let expected = WorkerEvents {
            events: typed.iter().map(EncodedEvent::from_protocol).collect(),
        };
        assert_eq!(WorkerEvents::from_protocol(&typed), expected);
        assert_eq!(accepted_texts(events, false), expected);
    }

    #[test]
    fn compact_events_are_completed_to_the_text_of_whole_events() {
        let fixture = include_str!(
            "../../../depgraph-protocol/tests/fixtures/protocol-v1.semantic.golden.ndjson"
        );
        let mut site_evidence = HashMap::new();
        let mut whole = Vec::new();
        let mut compact = Vec::new();
        let mut shared = 0;
        for line in fixture.lines() {
            let mut event = serde_json::from_str::<ProtocolEvent>(line).expect("fixture event");
            let mut without = event.clone();
            match (&mut event, &mut without) {
                (_, ProtocolEvent::ProfileDeclared(event)) => {
                    let encoding = json!("compact-evidence-v1");
                    let properties = &mut event.profile.properties;
                    properties.insert("evidence_encoding".into(), encoding);
                }
                (ProtocolEvent::DependencySite(event), _) => {
                    let site = &event.site;
                    site_evidence.insert(site.id.clone(), site.evidence.clone());
                }
                (ProtocolEvent::EdgeUpsert(event), ProtocolEvent::EdgeUpsert(without)) => {
                    let site = event.edge.site_id.as_ref();
                    if let Some(evidence) = site.and_then(|id| site_evidence.get(id)) {
                        event.edge.evidence.clone_from(evidence);
                        without.edge.evidence.clear();
                        shared += 1;
                    }
                }
                _ => {}
            }
            whole.push(event);
            compact.push(without);
        }
        assert!(shared > 0);
        let expected = accepted_texts(whole, false);
        assert_eq!(accepted_texts(compact, true), expected);
    }

    #[test]
    fn update_named_rewrites_only_the_named_events() -> Result<()> {
        let mut events = WorkerEvents::from(stream());
        events.update_named("profile_declared", |event| {
            event["profile"]["properties"]["added"] = json!("yes");
            Ok(())
        })?;
        let mut expected = stream();
        expected[1]["profile"]["properties"]["added"] = json!("yes");
        assert_eq!(events.to_values(), expected);
        assert!(
            events
                .update_named("node_upsert", |_| bail!("rejected"))
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn written_events_read_back_and_truncation_is_detected() -> Result<()> {
        let events = WorkerEvents::from(stream());
        let mut bytes = Vec::new();
        events.write_to(&mut bytes)?;
        assert_eq!(WorkerEvents::read_from(bytes.as_slice())?, events);

        let mut empty = Vec::new();
        WorkerEvents::default().write_to(&mut empty)?;
        assert!(WorkerEvents::read_from(empty.as_slice())?.is_empty());

        let truncated = &bytes[..bytes.len() - 10];
        assert!(WorkerEvents::read_from(truncated).is_err());
        assert!(WorkerEvents::read_from(&b""[..]).is_err());
        Ok(())
    }
}
