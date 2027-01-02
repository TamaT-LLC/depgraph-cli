use crate::{
    Coverage, DependencySite, Diagnostic, GraphEdge, GraphNode, Profile, known_fields::KnownFields,
};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{Error, MapAccess, Visitor},
    ser::SerializeMap,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommonFields {
    pub protocol_version: String,
    pub scan_id: String,
    pub adapter: String,
    pub adapter_version: String,
    pub seq: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProtocolEvent {
    ScanStarted(ScanStarted),
    ProfileDeclared(ProfileDeclared),
    NodeUpsert(NodeUpsert),
    EdgeUpsert(EdgeUpsert),
    DependencySite(DependencySiteEvent),
    Diagnostic(DiagnosticEvent),
    FileCompleted(FileCompleted),
    ProfileCompleted(ProfileCompleted),
    ScanCompleted(ScanCompleted),
}

macro_rules! event_struct {
    ($(#[$meta:meta])* $name:ident { $($fields:tt)* }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
        pub struct $name {
            #[serde(flatten)]
            pub common: CommonFields,
            $($fields)*
        }
    };
}

event_struct!(ScanStarted {
    pub root: String,
    pub project_code_executed: bool,
    pub safe_mode: bool,
});

event_struct!(ProfileDeclared {
    pub profile: Profile,
});

event_struct!(NodeUpsert {
    pub node: GraphNode,
});

event_struct!(EdgeUpsert {
    pub edge: GraphEdge,
});

event_struct!(DependencySiteEvent {
    pub site: DependencySite,
});

event_struct!(DiagnosticEvent {
    pub diagnostic: Diagnostic,
});

event_struct!(FileCompleted {
    pub path: String,
    pub discovered_sites: u64,
    pub emitted_sites: u64,
    /// Recognized sites that could not be emitted. Missing in older v1.0
    /// producers and therefore defaults to zero.
    #[serde(default)]
    pub skipped_sites: u64,
    pub skipped: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
});

event_struct!(ProfileCompleted {
    pub profile_id: String,
    pub coverage: Coverage,
});

event_struct!(ScanCompleted {
    pub coverage: Coverage,
});

impl ProtocolEvent {
    /// Reads an event as `serde_json::from_slice` does.
    ///
    /// The derived reader first holds the whole event as a tree: once to find
    /// its name, and again to find the common fields. A graph event with only
    /// known fields needs no tree. The derived reader decides about every other
    /// text.
    pub fn from_json(json: &[u8]) -> serde_json::Result<Self> {
        Self::graph_event_from_json(json).or_else(|_| serde_json::from_slice(json))
    }

    fn graph_event_from_json(json: &[u8]) -> serde_json::Result<Self> {
        let mut deserializer = serde_json::Deserializer::from_slice(json);
        let event = KnownFields(&mut deserializer).deserialize_map(GraphEventVisitor)?;
        deserializer.end()?;
        Ok(event)
    }

    #[must_use]
    pub fn common(&self) -> &CommonFields {
        match self {
            Self::ScanStarted(event) => &event.common,
            Self::ProfileDeclared(event) => &event.common,
            Self::NodeUpsert(event) => &event.common,
            Self::EdgeUpsert(event) => &event.common,
            Self::DependencySite(event) => &event.common,
            Self::Diagnostic(event) => &event.common,
            Self::FileCompleted(event) => &event.common,
            Self::ProfileCompleted(event) => &event.common,
            Self::ScanCompleted(event) => &event.common,
        }
    }

    #[must_use]
    pub fn event_name(&self) -> &'static str {
        match self {
            Self::ScanStarted(_) => "scan_started",
            Self::ProfileDeclared(_) => "profile_declared",
            Self::NodeUpsert(_) => "node_upsert",
            Self::EdgeUpsert(_) => "edge_upsert",
            Self::DependencySite(_) => "dependency_site",
            Self::Diagnostic(_) => "diagnostic",
            Self::FileCompleted(_) => "file_completed",
            Self::ProfileCompleted(_) => "profile_completed",
            Self::ScanCompleted(_) => "scan_completed",
        }
    }
}

/// The kinds of event that add an object to the graph, in the order in which
/// their objects need each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GraphEventKind {
    Node,
    Site,
    Edge,
    Diagnostic,
}

impl GraphEventKind {
    /// The kind of the event with this name, or `None` when it is not the name
    /// of a graph event.
    #[must_use]
    pub fn of_event_name(name: &str) -> Option<Self> {
        [Self::Node, Self::Site, Self::Edge, Self::Diagnostic]
            .into_iter()
            .find(|kind| kind.event_name() == name)
    }

    #[must_use]
    pub const fn event_name(self) -> &'static str {
        match self {
            Self::Node => "node_upsert",
            Self::Site => "dependency_site",
            Self::Edge => "edge_upsert",
            Self::Diagnostic => "diagnostic",
        }
    }

    /// The field of the event that holds the object.
    #[must_use]
    pub const fn record_key(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Site => "site",
            Self::Edge => "edge",
            Self::Diagnostic => "diagnostic",
        }
    }
}

/// Reads a graph event whose fields are all known and appear once.
struct GraphEventVisitor;

impl<'de> Visitor<'de> for GraphEventVisitor {
    type Value = ProtocolEvent;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a graph event")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut fields: A) -> Result<ProtocolEvent, A::Error> {
        let mut name = None::<&str>;
        let mut protocol_version = None;
        let mut scan_id = None;
        let mut adapter = None;
        let mut adapter_version = None;
        let mut seq = None;
        let (mut node, mut site, mut edge, mut diagnostic) = (None, None, None, None);
        while let Some(key) = fields.next_key::<&str>()? {
            match key {
                "event" => read_once(&mut name, &mut fields),
                "protocol_version" => read_once(&mut protocol_version, &mut fields),
                "scan_id" => read_once(&mut scan_id, &mut fields),
                "adapter" => read_once(&mut adapter, &mut fields),
                "adapter_version" => read_once(&mut adapter_version, &mut fields),
                "seq" => read_once(&mut seq, &mut fields),
                "node" => read_once(&mut node, &mut fields),
                "site" => read_once(&mut site, &mut fields),
                "edge" => read_once(&mut edge, &mut fields),
                "diagnostic" => read_once(&mut diagnostic, &mut fields),
                _ => Err(A::Error::custom("not a field of a graph event")),
            }?;
        }
        let event = (|| {
            let common = CommonFields {
                protocol_version: protocol_version?,
                scan_id: scan_id?,
                adapter: adapter?,
                adapter_version: adapter_version?,
                seq: seq?,
            };
            Some(match (node, site, edge, diagnostic) {
                (Some(node), None, None, None) => {
                    ProtocolEvent::NodeUpsert(NodeUpsert { common, node })
                }
                (None, Some(site), None, None) => {
                    ProtocolEvent::DependencySite(DependencySiteEvent { common, site })
                }
                (None, None, Some(edge), None) => {
                    ProtocolEvent::EdgeUpsert(EdgeUpsert { common, edge })
                }
                (None, None, None, Some(diagnostic)) => {
                    ProtocolEvent::Diagnostic(DiagnosticEvent { common, diagnostic })
                }
                _ => return None,
            })
        })();
        event
            .filter(|event| name == Some(event.event_name()))
            .ok_or_else(|| A::Error::custom("not a graph event"))
    }
}

/// Reads the value of a field that had none yet.
fn read_once<'de, T: Deserialize<'de>, A: MapAccess<'de>>(
    field: &mut Option<T>,
    fields: &mut A,
) -> Result<(), A::Error> {
    match field.replace(fields.next_value()?) {
        None => Ok(()),
        Some(_) => Err(A::Error::custom("a field appears twice")),
    }
}

/// The object that an event adds to the graph.
#[derive(Clone, Copy, Debug)]
pub enum GraphObject<'a> {
    Node(&'a GraphNode),
    Site(&'a DependencySite),
    Edge(&'a GraphEdge),
    Diagnostic(&'a Diagnostic),
}

impl GraphObject<'_> {
    /// Appends the JSON text of the event that adds this object to `json`, as
    /// serde_json writes the [`ProtocolEvent`] with the fields of `common` and
    /// with `seq`.
    pub fn write_event_json(self, json: &mut Vec<u8>, common: &CommonFields, seq: u64) {
        match self {
            Self::Node(node) => write_event(json, GraphEventKind::Node, common, seq, node),
            Self::Site(site) => write_event(json, GraphEventKind::Site, common, seq, site),
            Self::Edge(edge) => write_event(json, GraphEventKind::Edge, common, seq, edge),
            Self::Diagnostic(diagnostic) => {
                write_event(json, GraphEventKind::Diagnostic, common, seq, diagnostic);
            }
        }
    }
}

fn write_event(
    json: &mut Vec<u8>,
    kind: GraphEventKind,
    common: &CommonFields,
    seq: u64,
    record: &impl Serialize,
) {
    let mut serializer = serde_json::Serializer::new(json);
    let written = serializer.serialize_map(None).and_then(|mut fields| {
        fields.serialize_entry("event", kind.event_name())?;
        fields.serialize_entry("protocol_version", &common.protocol_version)?;
        fields.serialize_entry("scan_id", &common.scan_id)?;
        fields.serialize_entry("adapter", &common.adapter)?;
        fields.serialize_entry("adapter_version", &common.adapter_version)?;
        fields.serialize_entry("seq", &seq)?;
        fields.serialize_entry(kind.record_key(), record)?;
        fields.end()
    });
    written.expect("typed protocol objects always serialize");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_read_like_the_derived_reader_reads_them() {
        let read_bytes = |json: &[u8]| {
            let read = ProtocolEvent::from_json(json);
            let derived = serde_json::from_slice::<ProtocolEvent>(json);
            let json = String::from_utf8_lossy(json);
            match (read, derived) {
                (Ok(read), Ok(derived)) => assert_eq!(read, derived, "{json}"),
                (Err(read), Err(derived)) => assert_eq!(read.to_string(), derived.to_string()),
                (read, derived) => panic!("{json}: {read:?} instead of {derived:?}"),
            }
        };
        let read = |json: &str| read_bytes(json.as_bytes());
        let fixture = include_str!("../tests/fixtures/protocol-v1.golden.ndjson");
        let mut kinds = 0;
        for line in fixture.lines().filter(|line| !line.trim().is_empty()) {
            let event = serde_json::from_str::<ProtocolEvent>(line).expect("fixture event");
            let written = serde_json::to_string(&event).expect("typed event");
            // An object of serde_json keeps the order of its fields.
            let mut fields = serde_json::to_value(&event).expect("typed event");
            fields.as_object_mut().expect("event").sort_keys();
            let sorted = fields.to_string();
            read(line);
            for json in [&written, &format!(" {written} "), &sorted] {
                read(json);
                assert_eq!(
                    ProtocolEvent::graph_event_from_json(json.as_bytes()).is_ok(),
                    GraphEventKind::of_event_name(event.event_name()).is_some()
                );
            }
            for (from, to) in [
                (r#""seq":"#, r#""later":[1],"seq":"#),
                (r#""seq":"#, r#""seq":0,"seq":"#),
                (r#""seq":"#, r#""seq":-"#),
                (r#""event":""#, r#""event":"un"#),
                (r#""event":""#, r#""event":"\u0065","event":""#),
                (r#""adapter":"#, r#""adapted":"#),
                (r#""evidence":["#, r#""evidence":[null,"#),
                (
                    r#""properties":{"#,
                    r#""properties":{"twice":1.50,"twice":{"b":1,"a":2},"#,
                ),
                (r#""id":""#, r#""id":"\u00e9\n"#),
                (r#""kind":"#, r#""later":{"a":[1.5,"b"]},"kind":"#),
                (r#""kind":"#, r#""later":1e999,"kind":"#),
                (r#""kind":"#, r#""later":"\ud800","kind":"#),
                (
                    r#""kind":"#,
                    &format!(r#""later":{},"kind":"#, "[".repeat(200)),
                ),
                ("}", "} {}"),
                ("}", ""),
            ] {
                read(&written.replacen(from, to, 1));
                read(&written.replace(from, to));
            }
            if let Some((start, end)) = written.split_once(r#""kind":"#) {
                kinds += 1;
                let later = b"\"later\":\"\xff\",\"kind\":";
                read_bytes(&[start.as_bytes(), later, end.as_bytes()].concat());
            }
        }
        // Two nodes, a site and an edge.
        assert_eq!(kinds, 4);
    }

    #[test]
    fn a_graph_object_is_written_like_its_event() {
        let fixture = include_str!("../tests/fixtures/protocol-v1.golden.ndjson");
        let mut graph_events = std::collections::BTreeSet::new();
        for line in fixture.lines().filter(|line| !line.trim().is_empty()) {
            let event = serde_json::from_str::<ProtocolEvent>(line).expect("fixture event");
            let object = match &event {
                ProtocolEvent::NodeUpsert(event) => GraphObject::Node(&event.node),
                ProtocolEvent::DependencySite(event) => GraphObject::Site(&event.site),
                ProtocolEvent::EdgeUpsert(event) => GraphObject::Edge(&event.edge),
                ProtocolEvent::Diagnostic(event) => GraphObject::Diagnostic(&event.diagnostic),
                _ => {
                    assert_eq!(GraphEventKind::of_event_name(event.event_name()), None);
                    continue;
                }
            };
            graph_events.insert(event.event_name());
            let mut json = Vec::new();
            object.write_event_json(&mut json, event.common(), event.common().seq);
            assert_eq!(json, serde_json::to_vec(&event).expect("typed event"));
        }
        assert_eq!(
            Vec::from_iter(graph_events),
            [
                "dependency_site",
                "diagnostic",
                "edge_upsert",
                "node_upsert"
            ]
        );
    }
}
