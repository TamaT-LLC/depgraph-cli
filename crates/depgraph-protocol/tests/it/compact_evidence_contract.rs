//! The opt-in `compact-evidence-v1` encoding (#578): a compact stream decodes
//! to the full protocol 1.0 stream it encodes, and the decoder rejects
//! streams it cannot decode exactly.

use depgraph_protocol::{
    COMPACT_EVIDENCE_ENCODING_V1, CompactEvidenceDecoder, EVIDENCE_ENCODING_PROPERTY,
    EVIDENCE_PROPERTY_DEFAULTS_PROPERTY, Evidence, EvidencePropertyDefaults, ExpandedEvidence,
    ProtocolError, ProtocolEvent, ProtocolValidator, ValidatedProtocol, evidence_site,
    has_cross_language_claim,
};
use pretty_assertions::assert_eq;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const SOURCE_GOLDEN: &str = include_str!("../fixtures/protocol-v1.golden.ndjson");
const SEMANTIC_GOLDEN: &str = include_str!("../fixtures/protocol-v1.semantic.golden.ndjson");
const RUST_SEMANTIC_GOLDEN: &str =
    include_str!("../fixtures/protocol-v1.rust-semantic.golden.ndjson");

/// The fixture's events, with every site-linked edge given its site's
/// evidence, as the Rust worker emits them.
fn events(fixture: &str) -> Vec<ProtocolEvent> {
    let mut events: Vec<ProtocolEvent> = fixture
        .lines()
        .map(|line| serde_json::from_str(line).expect("fixture line is a protocol event"))
        .collect();
    let mut site_evidence = BTreeMap::new();
    for event in &mut events {
        match event {
            ProtocolEvent::DependencySite(event) => {
                site_evidence.insert(event.site.id.clone(), event.site.evidence.clone());
            }
            ProtocolEvent::EdgeUpsert(event) => {
                if let Some(evidence) = event
                    .edge
                    .site_id
                    .as_ref()
                    .and_then(|site_id| site_evidence.get(site_id))
                {
                    event.edge.evidence.clone_from(evidence);
                }
            }
            _ => {}
        }
    }
    events
}

/// Validates a full stream and returns its canonical events.
fn validate_full(events: Vec<ProtocolEvent>) -> Vec<ProtocolEvent> {
    let mut validator = ProtocolValidator::for_safe_scan();
    for event in events {
        validator.push(event).expect("full stream is valid");
    }
    validator.finish().expect("full stream completes").events
}

/// Decodes and validates a compact stream.
fn decode(events: Vec<ProtocolEvent>) -> Result<Vec<ProtocolEvent>, String> {
    let mut validator = ProtocolValidator::for_safe_scan();
    let mut decoder = CompactEvidenceDecoder::new();
    for event in events {
        validator
            .push_compact(&mut decoder, event)
            .map_err(|error| error.to_string())?;
    }
    validator
        .finish()
        .map(|protocol| protocol.events)
        .map_err(|error| error.to_string())
}

/// Encodes a full stream: declares the encoding on every profile, moves the
/// properties every evidence item of one extractor shares to the profile, and
/// empties the evidence of every edge that equals its site's evidence.
fn encode(mut events: Vec<ProtocolEvent>) -> (Vec<ProtocolEvent>, usize, usize) {
    let mut groups = BTreeMap::<(String, String), Option<BTreeMap<String, Value>>>::new();
    for event in &events {
        let evidence = match event {
            ProtocolEvent::DependencySite(event) => &event.site.evidence,
            ProtocolEvent::EdgeUpsert(event) => &event.edge.evidence,
            ProtocolEvent::Diagnostic(event) => &event.diagnostic.evidence,
            _ => continue,
        };
        for item in evidence {
            let shared = groups
                .entry((item.extractor.clone(), item.extractor_version.clone()))
                .or_insert_with(|| Some(item.properties.clone()));
            if let Some(shared) = shared {
                shared.retain(|key, value| item.properties.get(key) == Some(value));
            }
        }
    }
    let defaults: Vec<_> = groups
        .into_iter()
        .filter_map(|((extractor, extractor_version), properties)| {
            let properties = properties?;
            (!properties.is_empty()).then_some(EvidencePropertyDefaults {
                extractor,
                extractor_version,
                properties,
            })
        })
        .collect();
    let mut site_evidence = BTreeMap::new();
    let mut omitted_edges = 0;
    let mut omitted_properties = 0;
    for event in &mut events {
        let evidence = match event {
            ProtocolEvent::ProfileDeclared(declared) => {
                let properties = &mut declared.profile.properties;
                properties.insert(
                    EVIDENCE_ENCODING_PROPERTY.into(),
                    COMPACT_EVIDENCE_ENCODING_V1.into(),
                );
                properties.insert(
                    EVIDENCE_PROPERTY_DEFAULTS_PROPERTY.into(),
                    serde_json::to_value(&defaults).unwrap(),
                );
                continue;
            }
            ProtocolEvent::DependencySite(event) => {
                site_evidence.insert(event.site.id.clone(), event.site.evidence.clone());
                &mut event.site.evidence
            }
            ProtocolEvent::EdgeUpsert(event) => {
                if event
                    .edge
                    .site_id
                    .as_ref()
                    .and_then(|site_id| site_evidence.get(site_id))
                    == Some(&event.edge.evidence)
                {
                    event.edge.evidence.clear();
                    omitted_edges += 1;
                }
                &mut event.edge.evidence
            }
            ProtocolEvent::Diagnostic(event) => &mut event.diagnostic.evidence,
            _ => continue,
        };
        for item in evidence {
            for entry in &defaults {
                if entry.extractor == item.extractor
                    && entry.extractor_version == item.extractor_version
                {
                    for key in entry.properties.keys() {
                        omitted_properties += usize::from(item.properties.remove(key).is_some());
                    }
                }
            }
        }
    }
    (events, omitted_edges, omitted_properties)
}

#[test]
fn compact_stream_decodes_to_the_full_stream() {
    for (name, fixture) in [
        ("source", SOURCE_GOLDEN),
        ("semantic", SEMANTIC_GOLDEN),
        ("rust-semantic", RUST_SEMANTIC_GOLDEN),
    ] {
        let expected = validate_full(events(fixture));
        let (compact, _, _) = encode(events(fixture));
        assert_eq!(decode(compact).unwrap(), expected, "{name}");
    }
    let (_, omitted_edges, omitted_properties) = encode(events(SEMANTIC_GOLDEN));
    assert!(omitted_edges > 0 && omitted_properties > 0);
}

#[test]
fn a_stream_without_the_encoding_passes_through_unchanged() {
    for fixture in [SOURCE_GOLDEN, SEMANTIC_GOLDEN, RUST_SEMANTIC_GOLDEN] {
        assert_eq!(
            decode(events(fixture)).unwrap(),
            validate_full(events(fixture))
        );
    }
}

#[test]
fn only_a_consumer_that_decodes_accepts_omitted_edge_evidence() {
    let (compact, _, _) = encode(events(SEMANTIC_GOLDEN));
    let mut validator = ProtocolValidator::for_safe_scan();
    let error = compact
        .into_iter()
        .find_map(|event| validator.push(event).err())
        .expect("the full-stream validator rejects the compact stream");
    assert!(
        error
            .to_string()
            .contains("must include at least one evidence item"),
        "{error}"
    );
}

#[test]
fn a_declared_default_never_replaces_a_property_the_item_carries() {
    let defaults = EvidencePropertyDefaults {
        extractor: "x".into(),
        extractor_version: "1".into(),
        properties: BTreeMap::from([
            ("backend".into(), json!("declared")),
            ("revision".into(), json!("declared")),
        ]),
    };
    let mut evidence: Evidence = serde_json::from_value(json!({
        "kind": "semantic", "extractor": "x", "extractor_version": "1",
        "properties": {"revision": "own"},
    }))
    .unwrap();
    let mut other_version = evidence.clone();
    other_version.extractor_version = "2".into();
    defaults.apply(&mut evidence);
    defaults.apply(&mut other_version);
    assert_eq!(evidence.properties["backend"], "declared");
    assert_eq!(evidence.properties["revision"], "own");
    // Defaults apply only to their extractor and version.
    assert!(!other_version.properties.contains_key("backend"));
}

#[test]
fn the_decoder_removes_the_encoding_from_the_profile() {
    let (compact, _, _) = encode(events(SEMANTIC_GOLDEN));
    for event in decode(compact).unwrap() {
        if let ProtocolEvent::ProfileDeclared(declared) = event {
            assert!(
                !declared
                    .profile
                    .properties
                    .contains_key(EVIDENCE_ENCODING_PROPERTY)
            );
            assert!(
                !declared
                    .profile
                    .properties
                    .contains_key(EVIDENCE_PROPERTY_DEFAULTS_PROPERTY)
            );
        }
    }
}

fn decode_error(mutate: impl FnOnce(&mut Vec<ProtocolEvent>)) -> String {
    let (mut compact, _, _) = encode(events(SEMANTIC_GOLDEN));
    mutate(&mut compact);
    decode(compact).expect_err("the decoder rejects the stream")
}

fn profile_properties(events: &mut [ProtocolEvent]) -> &mut BTreeMap<String, Value> {
    events
        .iter_mut()
        .find_map(|event| match event {
            ProtocolEvent::ProfileDeclared(declared) => Some(&mut declared.profile.properties),
            _ => None,
        })
        .unwrap()
}

#[test]
fn the_decoder_rejects_streams_it_cannot_decode_exactly() {
    // An edge that omits its evidence must follow its dependency site.
    let error = decode_error(|events| {
        let edge = events
            .iter()
            .position(|event| {
                matches!(event, ProtocolEvent::EdgeUpsert(upsert) if upsert.edge.evidence.is_empty())
            })
            .unwrap();
        let ProtocolEvent::EdgeUpsert(upsert) = &events[edge] else {
            unreachable!()
        };
        let site_id = upsert.edge.site_id.clone().unwrap();
        let site = events
            .iter()
            .position(|event| {
                matches!(event, ProtocolEvent::DependencySite(site) if site.site.id == site_id)
            })
            .unwrap();
        let moved = events.remove(edge);
        events.insert(site, moved);
    });
    assert!(error.contains("was not declared before it"), "{error}");

    // Without a site there is no evidence to copy.
    let error = decode_error(|events| {
        for event in events.iter_mut() {
            if let ProtocolEvent::EdgeUpsert(upsert) = event
                && upsert.edge.evidence.is_empty()
            {
                upsert.edge.site_id = None;
                break;
            }
        }
    });
    assert!(error.contains("has no dependency site"), "{error}");

    // Defaults need the encoding declaration.
    let error = decode_error(|events| {
        profile_properties(events).remove(EVIDENCE_ENCODING_PROPERTY);
    });
    assert!(error.contains("without evidence_encoding"), "{error}");

    // An unknown encoding fails closed.
    let error = decode_error(|events| {
        profile_properties(events).insert(
            EVIDENCE_ENCODING_PROPERTY.into(),
            json!("compact-evidence-v2"),
        );
    });
    assert!(error.contains("unsupported evidence_encoding"), "{error}");

    // One extractor and version has one set of defaults.
    let error = decode_error(|events| {
        let defaults = profile_properties(events)
            .get_mut(EVIDENCE_PROPERTY_DEFAULTS_PROPERTY)
            .unwrap()
            .as_array_mut()
            .unwrap();
        let first = defaults[0].clone();
        defaults.push(first);
    });
    assert!(error.contains("more than once"), "{error}");

    // Malformed and empty defaults.
    let error = decode_error(|events| {
        profile_properties(events).insert(
            EVIDENCE_PROPERTY_DEFAULTS_PROPERTY.into(),
            json!([{"extractor": "x", "extractor_version": "1", "properties": {}, "extra": 1}]),
        );
    });
    assert!(
        error.contains("malformed evidence_property_defaults"),
        "{error}"
    );
    let error = decode_error(|events| {
        profile_properties(events).insert(
            EVIDENCE_PROPERTY_DEFAULTS_PROPERTY.into(),
            json!([{"extractor": "x", "extractor_version": "1", "properties": {}}]),
        );
    });
    assert!(
        error.contains("empty evidence property defaults"),
        "{error}"
    );

    // A redeclared profile cannot switch encodings.
    let error = decode_error(|events| {
        let declared = events
            .iter()
            .position(|event| matches!(event, ProtocolEvent::ProfileDeclared(_)))
            .unwrap();
        let mut plain = events[declared].clone();
        let ProtocolEvent::ProfileDeclared(profile) = &mut plain else {
            unreachable!()
        };
        profile
            .profile
            .properties
            .remove(EVIDENCE_ENCODING_PROPERTY);
        profile
            .profile
            .properties
            .remove(EVIDENCE_PROPERTY_DEFAULTS_PROPERTY);
        events.insert(declared + 1, plain);
    });
    assert!(error.contains("changed its evidence encoding"), "{error}");
}

#[test]
fn a_bounded_decoder_stops_before_the_restored_evidence_outgrows_its_limit() {
    let decode_with_limit = |limit: usize| {
        let (compact, _, _) = encode(events(SEMANTIC_GOLDEN));
        let mut validator = ProtocolValidator::for_safe_scan();
        let mut decoder = CompactEvidenceDecoder::with_expansion_limit(limit);
        for event in compact {
            validator.push_compact(&mut decoder, event)?;
        }
        validator.finish().map(|protocol| protocol.events)
    };
    let error = decode_with_limit(1).unwrap_err();
    assert!(
        matches!(error, ProtocolError::ExpansionLimit { limit: 1 }),
        "{error}"
    );
    assert_eq!(
        decode_with_limit(SEMANTIC_GOLDEN.len()).unwrap(),
        validate_full(events(SEMANTIC_GOLDEN))
    );
}

/// Validates `events`, with edges that stand for the evidence of their site
/// where they have the same evidence.
fn validate_sharing(events: Vec<ProtocolEvent>) -> Result<(ValidatedProtocol, usize), String> {
    let mut validator = ProtocolValidator::for_safe_scan();
    let mut shared = 0;
    for mut event in events {
        let mut evidence = ExpandedEvidence::COMPLETE;
        if let ProtocolEvent::EdgeUpsert(upsert) = &mut event
            && let Ok(site) = evidence_site(&upsert.edge, |id| validator.dependency_site(id))
            && site.evidence == upsert.edge.evidence
        {
            upsert.edge.evidence.clear();
            evidence = ExpandedEvidence::OfSite;
            shared += 1;
        }
        validator
            .push_expanded(event, evidence, |_| {})
            .map_err(|error| error.to_string())?;
    }
    let protocol = validator.finish().map_err(|error| error.to_string())?;
    Ok((protocol, shared))
}

#[test]
fn edges_that_stand_for_the_evidence_of_their_site_are_validated_like_whole_edges() {
    let cross_language = include_str!("../fixtures/protocol-v1.cross-language.golden.ndjson");
    for (fixture, links) in [
        (SOURCE_GOLDEN, 0),
        (SEMANTIC_GOLDEN, 4),
        (RUST_SEMANTIC_GOLDEN, 0),
        (cross_language, 2),
    ] {
        let events = events(fixture);
        let mut whole = ProtocolValidator::for_safe_scan();
        for event in events.clone() {
            whole.push(event).expect("full stream is valid");
        }
        let whole = whole.finish().expect("full stream completes");
        let (mut sharing, shared) = validate_sharing(events).expect("valid stream");
        assert_eq!(shared, links);
        // The checks of a cross-language contract need whole edges.
        let without = sharing
            .edges
            .values()
            .filter(|edge| edge.evidence.is_empty());
        let restored = has_cross_language_claim(&whole);
        assert_eq!(without.count(), if restored { 0 } else { shared });
        for edge in sharing.edges.values_mut() {
            if edge.evidence.is_empty() {
                let site = &sharing.sites[edge.site_id.as_ref().expect("site of the edge")];
                edge.evidence.clone_from(&site.evidence);
            }
        }
        assert_eq!(sharing.nodes, whole.nodes);
        assert_eq!(sharing.sites, whole.sites);
        assert_eq!(sharing.edges, whole.edges);
        assert_eq!(sharing.diagnostics, whole.diagnostics);
    }
}

#[test]
fn an_edge_may_be_repeated_with_or_without_the_evidence_of_its_site() {
    let events = events(SEMANTIC_GOLDEN);
    let edge_at = |event: &ProtocolEvent| matches!(event, ProtocolEvent::EdgeUpsert(event) if event.edge.site_id.is_some());
    let first = events.iter().position(edge_at).expect("site-linked edge");
    let push = |variants: [(bool, &str); 2]| {
        let mut validator = ProtocolValidator::for_safe_scan();
        for event in &events[..first] {
            validator.push(event.clone()).expect("valid prefix");
        }
        for (place, (whole, detail)) in variants.into_iter().enumerate() {
            let mut event = events[first].clone();
            let ProtocolEvent::EdgeUpsert(upsert) = &mut event else {
                unreachable!("the event is an edge");
            };
            upsert.common.seq += place as u64;
            let mut evidence = ExpandedEvidence::COMPLETE;
            if !whole {
                upsert.edge.evidence.clear();
                evidence = ExpandedEvidence::OfSite;
            } else if !detail.is_empty() {
                upsert.edge.evidence[0].detail = Some(detail.into());
            }
            validator
                .push_expanded(event, evidence, |_| {})
                .map_err(|error| error.to_string())?;
        }
        Ok::<_, String>(())
    };
    for variants in [
        [(true, ""), (false, "")],
        [(false, ""), (true, "")],
        [(false, ""), (false, "")],
    ] {
        assert_eq!(push(variants), Ok(()));
    }
    for variants in [
        [(true, "other"), (false, "")],
        [(false, ""), (true, "other")],
        [(true, ""), (true, "other")],
    ] {
        let error = push(variants).expect_err("the edges differ");
        assert!(error.contains("conflicting"), "{error}");
    }
}

#[test]
fn an_expansion_beyond_the_given_bytes_leaves_the_event_as_it_is() {
    let (compact, ..) = encode(events(RUST_SEMANTIC_GOLDEN));
    let mut decoder = CompactEvidenceDecoder::new();
    let mut expanded = 0;
    for mut event in compact {
        if let ProtocolEvent::ProfileDeclared(declared) = &mut event {
            decoder
                .declare(&mut declared.profile)
                .expect("valid profile");
            continue;
        }
        let mut whole = event.clone();
        let Some(ExpandedEvidence::Complete { added }) =
            decoder.profiles().expand(&mut whole, usize::MAX)
        else {
            continue;
        };
        if added > 0 {
            let compact = event.clone();
            assert_eq!(decoder.profiles().expand(&mut event, added / 2), None);
            assert_eq!(event, compact);
            expanded += 1;
        }
    }
    assert!(expanded > 0);
}
