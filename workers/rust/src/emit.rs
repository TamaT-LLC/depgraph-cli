use crate::{ADAPTER, ADAPTER_VERSION, ScanResult};
use anyhow::{Context, Result};
#[cfg(debug_assertions)]
use depgraph_protocol::ProtocolValidator;
use depgraph_protocol::{
    COMPACT_EVIDENCE_ENCODING_V1, CommonFields, Coverage, DependencySite, DependencySiteEvent,
    DiagnosticEvent, EVIDENCE_ENCODING_PROPERTY, EVIDENCE_PROPERTY_DEFAULTS_PROPERTY, EdgeUpsert,
    Evidence, EvidencePropertyDefaults, FileCompleted, GraphObject, NodeUpsert, Profile,
    ProfileCompleted, ProfileDeclared, ProtocolEvent, ScanCompleted, ScanStarted,
    apply_evidence_property_defaults, parallel::map_chunks_ahead,
};
use std::{collections::HashMap, io::Write};

/// How the evidence of a scan result is written to the event stream.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum EvidenceEncoding {
    /// Every evidence item is written in full on every site, edge, and
    /// diagnostic: the ordinary protocol 1.0 stream.
    #[default]
    Full,
    /// `compact-evidence-v1`: an edge that shares its site's evidence writes
    /// `"evidence": []`, and the result's evidence property defaults are
    /// declared once on the profile instead of on each item (#578). Only a
    /// consumer that asked for it can read this stream.
    Compact,
}

/// Stream a complete typed v1.0 event stream into `sink`, one event at a time,
/// and return how many events were emitted.
///
/// The scan result is consumed: each node, site, edge, and diagnostic moves
/// into its event, so the result and the event stream are never both resident.
/// A site-linked edge with empty `evidence` shares its site's evidence (see
/// `scan_with_options_for_emit`) and is emitted with a copy of it, so the
/// stream is the same whether or not the result shares site evidence.
/// This does not validate; `ProtocolValidator` retains every event it checks,
/// so validating callers wrap the sink themselves (see `build_events`).
/// Release builds rely on the core, which always validates the worker stream at
/// its process trust boundary.
pub fn emit_events(
    scan_id: &str,
    result: ScanResult,
    mut sink: impl FnMut(ProtocolEvent) -> Result<()>,
) -> Result<u64> {
    stream_events(
        scan_id,
        result,
        EvidenceEncoding::Full,
        EventSink::Owned(&mut sink),
    )
}

/// Stream the same event stream as [`emit_events`] to a sink that only
/// borrows each event, such as a serializer.
///
/// Because the sink hands each event back, the evidence of a site whose
/// edges share it moves from the site event to those edges after the site is
/// written, instead of being copied while every site is written (#578).
pub fn write_events(
    scan_id: &str,
    result: ScanResult,
    sink: impl FnMut(&ProtocolEvent) -> Result<()>,
) -> Result<u64> {
    write_events_with_encoding(scan_id, result, EvidenceEncoding::Full, sink)
}

/// Stream the result like [`write_events`] in the given evidence encoding.
pub fn write_events_with_encoding(
    scan_id: &str,
    result: ScanResult,
    encoding: EvidenceEncoding,
    mut sink: impl FnMut(&ProtocolEvent) -> Result<()>,
) -> Result<u64> {
    stream_events(scan_id, result, encoding, EventSink::Borrowed(&mut sink))
}

/// Writes the lines of the event stream that [`write_events`] streams, and
/// returns how many events it wrote. Debug builds validate every line before
/// it is written.
pub fn write_ndjson(scan_id: &str, result: ScanResult, writer: impl Write) -> Result<u64> {
    let mut writer = LineWriter::new(writer, EvidenceEncoding::Full);
    let event_count = write_events(scan_id, result, |event| writer.write_event(event))?;
    writer.finish()?;
    Ok(event_count)
}

/// Writes the result like [`write_ndjson`] in the compact encoding, which
/// holds every object as it is in the result. So the objects are serialized on
/// several threads, and the lines are written in order.
pub fn write_compact_ndjson(scan_id: &str, result: &ScanResult, writer: impl Write) -> Result<u64> {
    let mut writer = LineWriter::new(writer, EvidenceEncoding::Compact);
    let mut fields = EventFields::new(scan_id);
    let mut profile = result.profile.clone();
    declare_compact_evidence(&mut profile, &result.evidence_property_defaults)?;
    for event in opening_events(&mut fields, result.root.clone(), profile) {
        writer.write_event(&event)?;
    }
    let objects = (result.nodes.iter().map(GraphObject::Node))
        .chain(result.sites.iter().map(GraphObject::Site))
        .chain(result.edges.iter().map(GraphObject::Edge))
        .chain(result.diagnostics.iter().map(GraphObject::Diagnostic))
        .collect::<Vec<_>>();
    let first_seq = fields.seq + 1;
    let common = fields.with_seq(first_seq);
    let lines_of = |last_len: &mut usize, position: usize, objects: &[GraphObject<'_>]| {
        // Chunks are alike, so this one needs about as much room as the last.
        let mut lines = Vec::with_capacity(*last_len);
        for (seq, object) in (first_seq + position as u64..).zip(objects) {
            object.write_event_json(&mut lines, &common, seq);
            lines.push(b'\n');
        }
        *last_len = lines.len();
        lines
    };
    map_chunks_ahead(
        &objects,
        || 0,
        lines_of,
        |chunks| {
            for lines in chunks {
                writer.write_lines(&lines)?;
            }
            Ok::<_, anyhow::Error>(())
        },
    )?;
    fields.seq += objects.len() as u64;
    let files = result.files.clone();
    let coverage = result.coverage.clone();
    for event in closing_events(&mut fields, files, result.profile.id.clone(), coverage) {
        writer.write_event(&event)?;
    }
    writer.finish()?;
    Ok(fields.seq)
}

/// Writes whole lines, which debug builds validate first.
struct LineWriter<W> {
    writer: W,
    /// The buffer of [`Self::write_event`], kept for the next event.
    line: Vec<u8>,
    #[cfg(debug_assertions)]
    validator: ProtocolValidator,
    /// Only for lines in the compact encoding.
    #[cfg(debug_assertions)]
    decoder: Option<depgraph_protocol::CompactEvidenceDecoder>,
}

impl<W: Write> LineWriter<W> {
    #[cfg_attr(not(debug_assertions), expect(unused_variables))]
    fn new(writer: W, encoding: EvidenceEncoding) -> Self {
        Self {
            writer,
            line: Vec::new(),
            #[cfg(debug_assertions)]
            validator: ProtocolValidator::new(),
            #[cfg(debug_assertions)]
            decoder: (encoding == EvidenceEncoding::Compact)
                .then(depgraph_protocol::CompactEvidenceDecoder::new),
        }
    }

    fn write_event(&mut self, event: &ProtocolEvent) -> Result<()> {
        let mut line = std::mem::take(&mut self.line);
        line.clear();
        serde_json::to_writer(&mut line, event).context("serialize protocol event")?;
        line.push(b'\n');
        self.write_lines(&line)?;
        self.line = line;
        Ok(())
    }

    fn write_lines(&mut self, lines: &[u8]) -> Result<()> {
        #[cfg(debug_assertions)]
        for line in lines.split_inclusive(|byte| *byte == b'\n') {
            let event = serde_json::from_slice(line).context("parse a written protocol event")?;
            match &mut self.decoder {
                None => self.validator.push(event),
                Some(decoder) => self.validator.push_compact(decoder, event),
            }
            .context("Rust worker generated an invalid protocol event")?;
        }
        self.writer.write_all(lines).context("write protocol event")
    }

    fn finish(self) -> Result<()> {
        #[cfg(debug_assertions)]
        self.validator
            .finish()
            .context("Rust worker generated an incomplete protocol stream")?;
        Ok(())
    }
}

enum EventSink<'a> {
    Owned(&'a mut dyn FnMut(ProtocolEvent) -> Result<()>),
    Borrowed(&'a mut dyn FnMut(&ProtocolEvent) -> Result<()>),
}

impl EventSink<'_> {
    fn send(&mut self, event: ProtocolEvent) -> Result<()> {
        match self {
            Self::Owned(sink) => sink(event),
            Self::Borrowed(sink) => sink(&event),
        }
    }

    /// Sends a site event and returns the site's evidence for its edges.
    fn send_site_keeping_evidence(
        &mut self,
        common: CommonFields,
        site: DependencySite,
    ) -> Result<Vec<Evidence>> {
        match self {
            Self::Owned(sink) => {
                let evidence = site.evidence.clone();
                sink(ProtocolEvent::DependencySite(DependencySiteEvent {
                    common,
                    site,
                }))?;
                Ok(evidence)
            }
            Self::Borrowed(sink) => {
                let event = DependencySiteEvent { common, site };
                let event = ProtocolEvent::DependencySite(event);
                sink(&event)?;
                let ProtocolEvent::DependencySite(event) = event else {
                    unreachable!("the site event is returned unchanged");
                };
                Ok(event.site.evidence)
            }
        }
    }
}

/// The fields that every event of one stream carries.
struct EventFields<'a> {
    scan_id: &'a str,
    /// The `seq` of the last event.
    seq: u64,
}

impl<'a> EventFields<'a> {
    fn new(scan_id: &'a str) -> Self {
        Self { scan_id, seq: 0 }
    }

    fn next(&mut self) -> CommonFields {
        self.seq += 1;
        self.with_seq(self.seq)
    }

    fn with_seq(&self, seq: u64) -> CommonFields {
        CommonFields {
            protocol_version: depgraph_protocol::PROTOCOL_VERSION.into(),
            scan_id: self.scan_id.into(),
            adapter: ADAPTER.into(),
            adapter_version: ADAPTER_VERSION.into(),
            seq,
        }
    }
}

/// Declares the compact encoding, with the evidence property defaults of the
/// result, on its profile.
fn declare_compact_evidence(
    profile: &mut Profile,
    defaults: &[EvidencePropertyDefaults],
) -> Result<()> {
    profile.properties.insert(
        EVIDENCE_ENCODING_PROPERTY.into(),
        COMPACT_EVIDENCE_ENCODING_V1.into(),
    );
    if !defaults.is_empty() {
        profile.properties.insert(
            EVIDENCE_PROPERTY_DEFAULTS_PROPERTY.into(),
            serde_json::to_value(defaults)?,
        );
    }
    Ok(())
}

/// The events before the graph objects.
fn opening_events(
    fields: &mut EventFields<'_>,
    root: String,
    profile: Profile,
) -> [ProtocolEvent; 2] {
    [
        ProtocolEvent::ScanStarted(ScanStarted {
            common: fields.next(),
            root,
            project_code_executed: false,
            safe_mode: true,
        }),
        ProtocolEvent::ProfileDeclared(ProfileDeclared {
            common: fields.next(),
            profile,
        }),
    ]
}

/// The events after the graph objects.
fn closing_events(
    fields: &mut EventFields<'_>,
    files: Vec<crate::FileCoverage>,
    profile_id: String,
    coverage: Coverage,
) -> Vec<ProtocolEvent> {
    let mut events = Vec::with_capacity(files.len() + 2);
    events.extend(files.into_iter().map(|file| {
        ProtocolEvent::FileCompleted(FileCompleted {
            common: fields.next(),
            skipped_sites: file.discovered_sites.saturating_sub(file.emitted_sites),
            path: file.path,
            discovered_sites: file.discovered_sites,
            emitted_sites: file.emitted_sites,
            skipped: file.skipped,
            reason: file.reason,
        })
    }));
    events.push(ProtocolEvent::ProfileCompleted(ProfileCompleted {
        common: fields.next(),
        profile_id,
        coverage: coverage.clone(),
    }));
    events.push(ProtocolEvent::ScanCompleted(ScanCompleted {
        common: fields.next(),
        coverage,
    }));
    events
}

fn stream_events(
    scan_id: &str,
    result: ScanResult,
    encoding: EvidenceEncoding,
    mut sink: EventSink<'_>,
) -> Result<u64> {
    let ScanResult {
        root,
        mut profile,
        nodes,
        sites,
        edges,
        diagnostics,
        files,
        coverage,
        performance: _,
        evidence_property_defaults,
    } = result;
    // Defaults applied to each item as it is emitted: all of them in the full
    // encoding, none in the compact one, which declares them on the profile.
    let defaults: &[EvidencePropertyDefaults] = match encoding {
        EvidenceEncoding::Full => &evidence_property_defaults,
        EvidenceEncoding::Compact => {
            declare_compact_evidence(&mut profile, &evidence_property_defaults)?;
            &[]
        }
    };
    let mut fields = EventFields::new(scan_id);
    let profile_id = profile.id.clone();
    for event in opening_events(&mut fields, root, profile) {
        sink.send(event)?;
    }
    for node in nodes {
        sink.send(ProtocolEvent::NodeUpsert(NodeUpsert {
            common: fields.next(),
            node,
        }))?;
    }
    // Sites whose edges share their evidence, with the number of such edges.
    let mut shared_edges = HashMap::<String, usize>::new();
    // The compact encoding leaves these edges' evidence empty on the wire.
    if encoding == EvidenceEncoding::Full {
        for edge in &edges {
            if edge.evidence.is_empty()
                && let Some(site_id) = &edge.site_id
            {
                *shared_edges.entry(site_id.clone()).or_default() += 1;
            }
        }
    }
    let mut shared_evidence = HashMap::<String, (Vec<Evidence>, usize)>::new();
    for mut site in sites {
        apply_evidence_property_defaults(defaults, &mut site.evidence);
        if let Some(edge_count) = shared_edges.remove(&site.id) {
            let site_id = site.id.clone();
            let evidence = sink.send_site_keeping_evidence(fields.next(), site)?;
            shared_evidence.insert(site_id, (evidence, edge_count));
        } else {
            sink.send(ProtocolEvent::DependencySite(DependencySiteEvent {
                common: fields.next(),
                site,
            }))?;
        }
    }
    for mut edge in edges {
        apply_evidence_property_defaults(defaults, &mut edge.evidence);
        if edge.evidence.is_empty()
            && let Some(site_id) = &edge.site_id
            && let Some((evidence, remaining)) = shared_evidence.get_mut(site_id)
        {
            *remaining -= 1;
            if *remaining == 0 {
                edge.evidence = shared_evidence
                    .remove(site_id)
                    .map(|(evidence, _)| evidence)
                    .unwrap_or_default();
            } else {
                edge.evidence.clone_from(evidence);
            }
        }
        sink.send(ProtocolEvent::EdgeUpsert(EdgeUpsert {
            common: fields.next(),
            edge,
        }))?;
    }
    for mut diagnostic in diagnostics {
        apply_evidence_property_defaults(defaults, &mut diagnostic.evidence);
        sink.send(ProtocolEvent::Diagnostic(DiagnosticEvent {
            common: fields.next(),
            diagnostic,
        }))?;
    }
    for event in closing_events(&mut fields, files, profile_id, coverage) {
        sink.send(event)?;
    }
    Ok(fields.seq)
}

/// Build a complete typed v1.0 event stream in memory.
///
/// Debug and test builds validate the producer contract here. The worker
/// binary writes with [`write_ndjson`] or [`write_compact_ndjson`] instead, so
/// it never holds the stream.
pub fn build_events(scan_id: &str, result: ScanResult) -> Result<Vec<ProtocolEvent>> {
    let mut events = Vec::new();
    #[cfg(debug_assertions)]
    let mut validator = ProtocolValidator::new();
    emit_events(scan_id, result, |event| {
        #[cfg(debug_assertions)]
        validator
            .push(event.clone())
            .context("Rust worker generated an invalid protocol event")?;
        events.push(event);
        Ok(())
    })?;
    #[cfg(debug_assertions)]
    validator
        .finish()
        .context("Rust worker generated an incomplete protocol stream")?;
    Ok(events)
}
