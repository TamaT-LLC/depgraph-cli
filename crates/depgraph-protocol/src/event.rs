use crate::{Coverage, DependencySite, Diagnostic, GraphEdge, GraphNode, Profile};
use serde::{Deserialize, Serialize, Serializer, ser::SerializeMap};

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

/// The kinds of event that add an object to the graph.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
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
