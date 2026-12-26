use depgraph_protocol::{
    COMPACT_EVIDENCE_ENCODING_V1, CompactEvidenceDecoder, CompletenessLevel,
    EVIDENCE_ENCODING_PROPERTY, EVIDENCE_PROPERTY_DEFAULTS_PROPERTY, EvidenceKind,
    EvidencePropertyDefaults, Phase, Precision, ProtocolEvent, ProtocolValidator, ResolutionStatus,
    stable_id_from_value, validate_ndjson, validate_safe_semantic_ndjson,
    validate_semantic_graph_maps, validate_semantic_graph_maps_with_shared_site_evidence,
};
use depgraph_rust_worker::{
    ADAPTER_VERSION, EvidenceEncoding, HirMode, RUST_ANALYZER_CRATE_VERSION,
    RUST_ANALYZER_REVISION, RUST_ANALYZER_SALSA_VERSION, RUST_SYSROOT_COMPONENT_VERSION,
    RUST_SYSROOT_CONTRACT_VERSION, RUST_SYSROOT_LICENSE_EXPRESSION, RUST_SYSROOT_SOURCE_LAYOUT,
    RUST_TOOLCHAIN_BASELINE, RUSTC_BASELINE_COMMIT, build_events, emit_events, scan,
    scan_with_options, scan_with_options_for_emit, write_events, write_events_with_encoding,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    process::Command,
};

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/workspace")
}

fn security_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/security")
}

fn semantic_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/semantic")
}

#[test]
fn typed_output_validates_and_contains_all_nine_events() {
    let result = scan(&fixture()).unwrap();
    let events = build_events("rust-fixture", result.clone()).unwrap();
    let mut ndjson = Vec::new();
    for event in &events {
        serde_json::to_writer(&mut ndjson, event).unwrap();
        ndjson.push(b'\n');
    }
    let validated = validate_safe_semantic_ndjson(Cursor::new(&ndjson)).unwrap();
    let names: BTreeSet<_> = validated
        .events
        .iter()
        .map(ProtocolEvent::event_name)
        .collect();
    assert_eq!(
        names,
        BTreeSet::from([
            "scan_started",
            "profile_declared",
            "node_upsert",
            "edge_upsert",
            "dependency_site",
            "diagnostic",
            "file_completed",
            "profile_completed",
            "scan_completed",
        ])
    );
    assert!(
        validated
            .edges
            .values()
            .any(|edge| edge.phase == Phase::Source)
    );
    assert!(
        validated
            .edges
            .values()
            .any(|edge| edge.phase == Phase::Semantic)
    );
    assert!(validated.edges.values().all(|edge| match edge.phase {
        Phase::Source => edge.evidence.iter().all(|evidence| {
            evidence.kind == EvidenceKind::Source
                && evidence.extractor == "rust-static"
                && evidence.extractor_version == ADAPTER_VERSION
        }),
        Phase::Semantic => {
            edge.evidence.first().is_some_and(|evidence| {
                evidence.kind == EvidenceKind::Semantic
                    && evidence.extractor == "rust-analyzer-hir"
                    && evidence.extractor_version == RUST_ANALYZER_CRATE_VERSION
            }) && edge.evidence.iter().skip(1).all(|evidence| {
                (evidence.kind == EvidenceKind::Semantic
                    && evidence.extractor == "rust-analyzer-hir"
                    && evidence.extractor_version == RUST_ANALYZER_CRATE_VERSION)
                    || (evidence.kind == EvidenceKind::Source
                        && evidence.extractor == "rust-static"
                        && evidence.extractor_version == ADAPTER_VERSION)
            })
        }
        Phase::Build | Phase::Runtime => false,
    }));
    assert!(
        validated
            .diagnostics
            .keys()
            .all(|id| id.starts_with("diagnostic:sha256:"))
    );
    assert!(result.coverage.unsupported_syntax > 0);
    assert!(result.coverage.completeness.is_empty());
}

#[test]
fn hir_import_type_call_graph_emits_exact_nodes_sites_and_relations() {
    let result = scan(&semantic_fixture()).unwrap();
    let events = build_events("rust-semantic-fixture", result.clone()).unwrap();
    let mut ndjson = Vec::new();
    for event in &events {
        serde_json::to_writer(&mut ndjson, event).unwrap();
        ndjson.push(b'\n');
    }
    validate_safe_semantic_ndjson(Cursor::new(ndjson)).unwrap();

    assert_eq!(
        result.profile.properties["analysis"],
        "syntax+hir-imports-types-calls"
    );
    assert_eq!(
        result.profile.properties["analysis_backend"],
        "static-syntax+rust-analyzer-hir"
    );
    assert_eq!(
        result.profile.properties["rust_hir_status"],
        "import-type-call-graph-emitted"
    );
    assert_eq!(
        result.profile.properties["rust_hir_semantic_issue_count"],
        0
    );
    let active_cfg_by_crate = result.profile.properties["rust_hir_active_cfg_by_crate"]
        .as_object()
        .expect("HIR profile records active cfg once per crate");
    assert!(!active_cfg_by_crate.is_empty());
    assert!(
        active_cfg_by_crate
            .values()
            .all(|cfg| cfg.as_array().is_some_and(|cfg| !cfg.is_empty()))
    );
    assert!(
        result
            .sites
            .iter()
            .flat_map(|site| &site.evidence)
            .filter(|evidence| evidence.extractor == "rust-analyzer-hir")
            .all(|evidence| {
                !evidence.properties.contains_key("active_cfg")
                    && evidence.properties["active_cfg_source"]
                        == "profile.rust_hir_active_cfg_by_crate"
            })
    );
    assert!(
        !result
            .coverage
            .completeness
            .contains(&CompletenessLevel::SemanticComplete)
    );

    let semantic_nodes: Vec<_> = result
        .nodes
        .iter()
        .filter(|node| matches!(node.kind.as_str(), "symbol" | "type"))
        .collect();
    assert!(!semantic_nodes.is_empty());
    for node in &semantic_nodes {
        let identity = &node.properties["canonical_identity"];
        assert_eq!(node.id, stable_id_from_value(&node.kind, identity));
        assert_eq!(node.properties["language"], "rust");
        if let Some(path) = node
            .properties
            .get("source_path")
            .and_then(|path| path.as_str())
        {
            assert!(!Path::new(path).is_absolute());
        } else {
            assert!(matches!(
                node.properties
                    .get("symbol_kind")
                    .or_else(|| node.properties.get("type_kind"))
                    .and_then(serde_json::Value::as_str),
                Some("function_instance" | "generic_instance")
            ));
        }
        let serialized = serde_json::to_string(identity).unwrap();
        assert!(!serialized.contains(semantic_fixture().to_string_lossy().as_ref()));
        assert!(!serialized.contains("external:"));
    }

    let symbol_kinds: BTreeSet<_> = semantic_nodes
        .iter()
        .filter(|node| node.kind == "symbol")
        .filter_map(|node| node.properties["symbol_kind"].as_str())
        .collect();
    assert!(
        [
            "function",
            "method",
            "associated_function",
            "associated_constant",
            "field",
            "enum_variant",
            "impl",
            "parameter",
            "local_variable",
            "function_instance",
        ]
        .into_iter()
        .all(|kind| symbol_kinds.contains(kind))
    );
    let type_kinds: BTreeSet<_> = semantic_nodes
        .iter()
        .filter(|node| node.kind == "type")
        .filter_map(|node| node.properties["type_kind"].as_str())
        .collect();
    assert!(
        [
            "struct",
            "enum",
            "trait",
            "type_alias",
            "associated_type",
            "type_parameter",
            "generic_instance",
        ]
        .into_iter()
        .all(|kind| type_kinds.contains(kind))
    );
    assert!(!semantic_nodes.iter().any(|node| {
        node.kind == "symbol"
            && node.properties["symbol_kind"] == "function_instance"
            && node.properties["resolver_identity"]
                .as_str()
                .is_some_and(|resolver| resolver.contains("Envelope::value"))
    }));
    assert!(semantic_nodes.iter().any(|node| {
        node.kind == "type"
            && node.properties["type_kind"] == "generic_instance"
            && node.properties["type_arguments"]
                .as_array()
                .is_some_and(|arguments| {
                    arguments.iter().any(|argument| argument == "T=builtin:u32")
                })
    }));

    let semantic_edges: Vec<_> = result
        .edges
        .iter()
        .filter(|edge| edge.phase == Phase::Semantic)
        .collect();
    assert!(!semantic_edges.is_empty());
    let structural_edges: Vec<_> = semantic_edges
        .iter()
        .copied()
        .filter(|edge| edge.site_id.is_none())
        .collect();
    for edge in &structural_edges {
        assert!(matches!(
            edge.kind.as_str(),
            "declares" | "extends" | "implements" | "instantiates"
        ));
        assert_eq!(edge.site_id, None);
        assert_eq!(edge.resolution_status, ResolutionStatus::Resolved);
        assert_eq!(edge.precision, Precision::Exact);
        assert!(edge.condition.render().contains("rust.crate_instance"));
        let primary = edge.evidence.first().expect("semantic evidence");
        assert_eq!(primary.kind, EvidenceKind::Semantic);
        assert_eq!(primary.extractor, "rust-analyzer-hir");
        assert_eq!(primary.extractor_version, RUST_ANALYZER_CRATE_VERSION);
        assert!(
            primary
                .path
                .as_deref()
                .is_some_and(|path| !Path::new(path).is_absolute())
        );
        assert!(primary.start_line.is_some_and(|line| line > 0));
        assert!(primary.start_column.is_some_and(|column| column > 0));
        assert!(primary.end_line.is_some_and(|line| line > 0));
        assert!(primary.end_column.is_some_and(|column| column > 0));
        assert_eq!(
            primary.properties["rust_analyzer_revision"],
            RUST_ANALYZER_REVISION
        );
        let span = serde_json::json!({
            "start_line": primary.start_line.unwrap(),
            "start_column": primary.start_column.unwrap(),
            "end_line": primary.end_line.unwrap(),
            "end_column": primary.end_column.unwrap(),
        });
        assert_eq!(
            edge.id,
            stable_id_from_value(
                "edge",
                &serde_json::json!({
                    "condition": edge.condition,
                    "kind": edge.kind,
                    "profile_id": edge.profile_id,
                    "source": edge.source,
                    "target": edge.target,
                    "path": primary.path.as_deref().unwrap(),
                    "span": span,
                }),
            )
        );
    }

    let node_id = |resolver: &str| {
        semantic_nodes
            .iter()
            .find(|node| {
                node.properties
                    .get("resolver_identity")
                    .and_then(serde_json::Value::as_str)
                    == Some(resolver)
            })
            .map(|node| node.id.as_str())
            .unwrap_or_else(|| panic!("missing semantic node {resolver}"))
    };
    let crate_key = "Cargo.toml#lib:rust_semantic_fixture:src/lib.rs";
    let identified = node_id(&format!("{crate_key}::crate::domain::Identified"));
    let named = node_id(&format!("{crate_key}::crate::domain::Named"));
    let record = node_id(&format!("{crate_key}::crate::domain::Record"));
    assert!(semantic_edges.iter().any(|edge| {
        edge.kind == "extends" && edge.source == named && edge.target == identified
    }));
    assert!(semantic_edges.iter().any(|edge| {
        edge.kind == "implements" && edge.source == record && edge.target == identified
    }));
    assert!(semantic_edges.iter().any(|edge| {
        edge.kind == "implements" && edge.source == record && edge.target == named
    }));
    assert!(
        semantic_edges
            .iter()
            .any(|edge| edge.kind == "instantiates")
    );
    let dependency_sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| {
            matches!(
                site.kind.as_str(),
                "rust_use" | "rust_reexport" | "type_use" | "call"
            ) && site
                .evidence
                .first()
                .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic)
        })
        .collect();
    assert!(!dependency_sites.is_empty());
    assert_eq!(
        result.profile.properties["rust_hir_semantic_site_count"],
        dependency_sites.len() as u64
    );
    for site in &dependency_sites {
        let primary = site.evidence.first().expect("semantic site evidence");
        assert_eq!(primary.kind, EvidenceKind::Semantic);
        assert_eq!(primary.extractor, "rust-analyzer-hir");
        assert_eq!(primary.extractor_version, RUST_ANALYZER_CRATE_VERSION);
        assert!(
            primary
                .path
                .as_deref()
                .is_some_and(|path| !Path::new(path).is_absolute())
        );
        assert!(primary.start_line.is_some_and(|line| line > 0));
        assert!(primary.start_column.is_some_and(|column| column > 0));
        assert!(primary.end_line.is_some_and(|line| line > 0));
        assert!(primary.end_column.is_some_and(|column| column > 0));
        if site.kind == "call" && primary.properties["call_syntax"] == "macro_boundary" {
            assert_eq!(
                primary.properties["macro_provenance"],
                "declarative-expansion-boundary"
            );
        } else {
            assert_eq!(primary.properties["macro_provenance"], "direct-source");
        }
        assert!(site.target_ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(
            site.id,
            stable_id_from_value(
                "site",
                &serde_json::json!({
                    "condition": site.condition,
                    "kind": site.kind,
                    "path": primary.path.as_deref().unwrap(),
                    "profile_id": site.profile_id,
                    "source": site.source,
                    "span": {
                        "start_line": primary.start_line.unwrap(),
                        "start_column": primary.start_column.unwrap(),
                        "end_line": primary.end_line.unwrap(),
                        "end_column": primary.end_column.unwrap(),
                    }
                }),
            )
        );
        let linked_edges: Vec<_> = semantic_edges
            .iter()
            .copied()
            .filter(|edge| edge.site_id.as_deref() == Some(site.id.as_str()))
            .collect();
        assert_eq!(linked_edges.len(), site.target_ids.len());
        for edge in linked_edges {
            assert_eq!(edge.source, site.source);
            assert_eq!(edge.resolution_status, site.resolution_status);
            assert_eq!(edge.precision, site.precision);
            assert_eq!(edge.condition, site.condition);
            assert_eq!(edge.evidence[0], site.evidence[0]);
            assert_eq!(
                edge.id,
                stable_id_from_value(
                    "edge",
                    &serde_json::json!({
                        "kind": edge.kind,
                        "site_id": site.id,
                        "target": edge.target,
                    }),
                )
            );
        }
    }

    let import = dependency_sites
        .iter()
        .find(|site| site.kind == "rust_use" && site.specifier == "domain::Named as NameContract")
        .expect("resolved alias import");
    assert_eq!(import.resolution_status, ResolutionStatus::Resolved);
    assert_eq!(import.precision, Precision::Exact);
    assert_eq!(import.target_ids, [named]);
    assert!(import.evidence.iter().skip(1).any(|evidence| {
        evidence.kind == EvidenceKind::Source && evidence.extractor == "rust-static"
    }));

    let reexport = dependency_sites
        .iter()
        .find(|site| {
            site.kind == "rust_reexport" && site.specifier == "domain::Envelope as PublicEnvelope"
        })
        .expect("resolved alias re-export");
    assert_eq!(reexport.resolution_status, ResolutionStatus::Resolved);
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "rust_reexport"
            && site.specifier == "domain::*"
            && site.resolution_status == ResolutionStatus::Resolved
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "rust_use"
            && site.specifier == "std::path::PathBuf"
            && site.resolution_status == ResolutionStatus::External
            && site.precision == Precision::Heuristic
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "rust_use"
            && site.specifier == "missing::BrokenImport as MissingImport"
            && site.resolution_status == ResolutionStatus::Unresolved
            && site.reason.is_some()
    }));

    let record_type_use = dependency_sites
        .iter()
        .find(|site| site.kind == "type_use" && site.specifier == "domain::Record")
        .expect("resolved signature type use");
    assert_eq!(
        record_type_use.resolution_status,
        ResolutionStatus::Resolved
    );
    assert_eq!(record_type_use.target_ids, [record]);
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "type_use"
            && site.specifier == "std::path::PathBuf"
            && site.resolution_status == ResolutionStatus::External
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "type_use"
            && site.specifier == "PathBuf"
            && site.resolution_status == ResolutionStatus::External
            && site.precision == Precision::Heuristic
            && site.evidence[0].properties["heuristic_basis"]
                .as_str()
                .is_some_and(|reason| reason.contains("std::path::PathBuf"))
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "type_use"
            && site.specifier == "MissingImport"
            && site.resolution_status == ResolutionStatus::Unresolved
            && site.evidence[0].properties["type_use_context"] == "body"
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "type_use"
            && site.specifier == "Sized"
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "type_use"
            && site.specifier == "missing::Thing"
            && site.resolution_status == ResolutionStatus::Unresolved
            && site.reason.is_some()
    }));
    assert!(dependency_sites.iter().any(|site| {
        site.kind == "type_use"
            && site.specifier == "PublicEnvelope"
            && site.condition.render().contains("rust.cfg")
    }));
}

#[test]
fn hir_call_graph_classifies_exact_candidate_external_and_unresolved_dispatch() {
    let result = scan(&semantic_fixture()).unwrap();
    let call_sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| {
            site.kind == "call"
                && site
                    .evidence
                    .first()
                    .is_some_and(|evidence| evidence.path.as_deref() == Some("src/calls.rs"))
        })
        .collect();
    assert_eq!(
        result.profile.properties["rust_hir_semantic_call_site_count"],
        result
            .sites
            .iter()
            .filter(|site| site.kind == "call")
            .count() as u64
    );

    let site_at = |line: u32, specifier: &str| {
        call_sites
            .iter()
            .copied()
            .find(|site| site.specifier == specifier && site.evidence[0].start_line == Some(line))
            .unwrap_or_else(|| panic!("missing call site {specifier:?} at src/calls.rs:{line}"))
    };
    let node = |id: &str| {
        result
            .nodes
            .iter()
            .find(|node| node.id == id)
            .unwrap_or_else(|| panic!("missing call target node {id}"))
    };
    let target = |line: u32, specifier: &str| {
        let site = site_at(line, specifier);
        assert_eq!(site.target_ids.len(), 1, "{specifier} at line {line}");
        node(&site.target_ids[0])
    };

    let direct = site_at(91, "direct_target");
    assert_eq!(direct.resolution_status, ResolutionStatus::Resolved);
    assert_eq!(direct.precision, Precision::Exact);
    assert_eq!(direct.evidence[0].properties["dispatch"], "static");
    assert_eq!(
        target(91, "direct_target").display_name.as_deref(),
        Some("direct_target")
    );

    let generic = target(92, "generic_target");
    assert_eq!(generic.properties["symbol_kind"], "function_instance");
    assert!(
        generic.properties["resolver_identity"]
            .as_str()
            .is_some_and(|identity| identity.ends_with("generic_target::<T=builtin:u32>"))
    );
    for (line, specifier) in [(102, "GenericWorker::create"), (103, "copied")] {
        let generic_impl = target(line, specifier);
        assert_eq!(generic_impl.properties["symbol_kind"], "function_instance");
        assert_eq!(
            generic_impl.properties["type_arguments"],
            serde_json::json!(["T=builtin:u32"])
        );
    }

    assert_eq!(
        target(90, "Worker::new").properties["symbol_kind"],
        "associated_function"
    );
    assert_eq!(target(94, "inherent").properties["symbol_kind"], "method");
    assert_eq!(
        site_at(94, "inherent").evidence[0].properties["dispatch"],
        "method_static"
    );
    let concrete_trait = target(95, "dispatch");
    assert!(
        concrete_trait.properties["resolver_identity"]
            .as_str()
            .is_some_and(
                |identity| identity.contains("Worker as") && identity.ends_with("::dispatch")
            )
    );
    assert_eq!(
        site_at(95, "dispatch").evidence[0].properties["dispatch"],
        "method_static"
    );
    let default_method = target(96, "defaulted");
    assert_eq!(
        default_method.properties["symbol_kind"],
        "function_instance"
    );
    assert_eq!(
        site_at(96, "defaulted").evidence[0].properties["dispatch"],
        "trait_default_static"
    );
    let associated = target(97, "ClosedDispatch::associated");
    assert_eq!(associated.properties["symbol_kind"], "associated_function");
    assert!(
        associated.properties["resolver_identity"]
            .as_str()
            .is_some_and(
                |identity| identity.contains("Worker as") && identity.ends_with("::associated")
            )
    );
    let associated_default = target(98, "ClosedDispatch::associated_default");
    assert_eq!(
        associated_default.properties["symbol_kind"],
        "function_instance"
    );
    assert_eq!(
        site_at(98, "ClosedDispatch::associated_default").evidence[0].properties["dispatch"],
        "trait_associated_default_static"
    );

    let dynamic = site_at(107, "dispatch");
    let generic_dispatch = site_at(111, "dispatch");
    for candidate_site in [dynamic, generic_dispatch] {
        assert_eq!(
            candidate_site.resolution_status,
            ResolutionStatus::Candidates
        );
        assert_eq!(candidate_site.precision, Precision::Overapprox);
        assert_eq!(candidate_site.target_ids.len(), 2);
        assert_eq!(
            candidate_site.evidence[0].properties["algorithm"],
            "rust-analyzer-local-trait-impls-v1"
        );
        assert!(
            candidate_site
                .target_ids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
        let identities: Vec<_> = candidate_site
            .target_ids
            .iter()
            .map(|id| node(id).properties["resolver_identity"].as_str().unwrap())
            .collect();
        assert!(
            identities
                .iter()
                .any(|identity| identity.contains("Worker as"))
        );
        assert!(
            identities
                .iter()
                .any(|identity| identity.contains("Backup as"))
        );
    }
    assert_eq!(dynamic.target_ids, generic_dispatch.target_ids);
    let dynamic_default = site_at(107, "defaulted");
    assert_eq!(
        dynamic_default.resolution_status,
        ResolutionStatus::Candidates
    );
    assert_eq!(dynamic_default.precision, Precision::Overapprox);
    assert_eq!(dynamic_default.target_ids.len(), 1);
    assert_eq!(
        dynamic_default.evidence[0].properties["algorithm"],
        "rust-analyzer-local-trait-impls-v1"
    );

    let single_pointer = site_at(136, "single");
    let multiple_pointers = site_at(136, "alias");
    for candidate_site in [single_pointer, multiple_pointers] {
        assert_eq!(
            candidate_site.resolution_status,
            ResolutionStatus::Candidates
        );
        assert_eq!(candidate_site.precision, Precision::Overapprox);
        assert_eq!(
            candidate_site.evidence[0].properties["algorithm"],
            "rust-immutable-fn-pointer-flow-v1"
        );
        assert!(
            candidate_site
                .target_ids
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }
    assert_eq!(single_pointer.target_ids.len(), 1);
    assert_eq!(multiple_pointers.target_ids.len(), 2);
    assert!(
        multiple_pointers
            .target_ids
            .contains(&single_pointer.target_ids[0])
    );

    let closure_call = site_at(125, "closure");
    assert_eq!(
        node(&closure_call.source).display_name.as_deref(),
        Some("closure_calls")
    );
    assert_eq!(
        node(&closure_call.target_ids[0]).properties["symbol_kind"],
        "closure"
    );
    assert_eq!(closure_call.evidence[0].properties["dispatch"], "closure");
    let closure_body_call = site_at(124, "direct_target");
    assert_eq!(
        node(&closure_body_call.source).properties["symbol_kind"],
        "closure"
    );
    let inline_closure_call = site_at(125, "<closure>");
    assert_eq!(
        node(&inline_closure_call.target_ids[0]).properties["symbol_kind"],
        "closure"
    );
    let inline_closure_body = site_at(125, "alternate_target");
    assert_eq!(
        inline_closure_body.source,
        inline_closure_call.target_ids[0]
    );

    let external = site_at(144, "std::mem::size_of");
    assert_eq!(external.resolution_status, ResolutionStatus::External);
    assert_eq!(external.precision, Precision::Heuristic);
    assert_eq!(node(&external.target_ids[0]).kind, "external_system");
    let external_alias = site_at(148, "external_size");
    assert_eq!(external_alias.resolution_status, ResolutionStatus::External);
    assert_eq!(external_alias.precision, Precision::Heuristic);
    assert_eq!(
        external_alias.evidence[0].properties["dispatch"],
        "external"
    );
    let unresolved = site_at(152, "missing_call");
    assert_eq!(unresolved.resolution_status, ResolutionStatus::Unresolved);
    assert_eq!(unresolved.precision, Precision::Heuristic);
    assert_eq!(node(&unresolved.target_ids[0]).kind, "unknown_target");
    assert!(
        unresolved
            .reason
            .as_deref()
            .is_some_and(|reason| !reason.is_empty())
    );
    let unknown_pointer = site_at(140, "callback");
    assert_eq!(
        unknown_pointer.resolution_status,
        ResolutionStatus::Unresolved
    );
    assert_eq!(
        unknown_pointer.evidence[0].properties["dispatch"],
        "function_pointer"
    );
    let open_trait = site_at(120, "open_dispatch");
    assert_eq!(open_trait.resolution_status, ResolutionStatus::Unresolved);
    assert!(
        open_trait
            .reason
            .as_deref()
            .is_some_and(|reason| reason.contains("public trait"))
    );

    let macro_boundary = site_at(156, "generated_call!");
    assert_eq!(
        macro_boundary.resolution_status,
        ResolutionStatus::Unresolved
    );
    assert_eq!(
        macro_boundary.evidence[0].properties["dispatch"],
        "macro_boundary"
    );
    assert_eq!(
        macro_boundary.evidence[0].properties["macro_provenance"],
        "declarative-expansion-boundary"
    );
    assert_eq!(
        macro_boundary.evidence[0].properties["generated_call_count"],
        1
    );
    let macro_edges: Vec<_> = result
        .edges
        .iter()
        .filter(|edge| edge.site_id.as_deref() == Some(macro_boundary.id.as_str()))
        .collect();
    assert_eq!(macro_edges.len(), 1);
    assert!(macro_edges[0].generated);

    let conditioned = site_at(161, "direct_target");
    let rendered_condition = conditioned.condition.render();
    assert!(rendered_condition.contains("rust.cfg.unix"));
    assert!(rendered_condition.contains("rust.cfg.windows"));
    let match_arm_conditioned = site_at(174, "direct_target");
    assert!(
        match_arm_conditioned
            .condition
            .render()
            .contains("rust.cfg.unix")
    );
    assert!(!call_sites.iter().any(|site| {
        site.specifier == "TupleConstructor" || site.evidence[0].start_line == Some(167)
    }));

    for site in call_sites {
        assert!(site.target_ids.windows(2).all(|pair| pair[0] < pair[1]));
        let linked_edges: Vec<_> = result
            .edges
            .iter()
            .filter(|edge| edge.site_id.as_deref() == Some(site.id.as_str()))
            .collect();
        assert_eq!(linked_edges.len(), site.target_ids.len());
        let expected_kind = if site.resolution_status == ResolutionStatus::Candidates {
            "may_call"
        } else {
            "calls"
        };
        assert!(linked_edges.iter().all(|edge| edge.kind == expected_kind));
    }
}

#[test]
fn external_aliases_follow_lexical_module_paths_and_narrower_cfg() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("external-alias-scope");
    write_minimal_crate(
        &root,
        "external-alias-scope",
        r#"#[cfg(any(unix, windows))]
use std::path::PathBuf;

#[cfg(any(unix, windows))]
mod nested {
    use std::path::PathBuf as LocalBuf;

    #[cfg(target_pointer_width = "64")]
    pub fn accepts(_: super::PathBuf, _: self::LocalBuf) {}
}
"#,
    );

    let result = scan(&root).unwrap();
    for specifier in ["super::PathBuf", "self::LocalBuf"] {
        let site = result
            .sites
            .iter()
            .find(|site| site.kind == "type_use" && site.specifier == specifier)
            .unwrap_or_else(|| panic!("missing type-use site {specifier}"));
        assert_eq!(site.resolution_status, ResolutionStatus::External);
        assert_eq!(site.precision, Precision::Heuristic);
        assert_eq!(site.evidence[0].kind, EvidenceKind::Semantic);
        assert!(site.condition.render().contains("rust.cfg"));
        assert!(
            site.evidence[0].properties["heuristic_basis"]
                .as_str()
                .is_some_and(|reason| reason.contains("std::path::PathBuf"))
        );
    }
}

#[test]
fn external_aliases_follow_cross_file_crate_and_super_paths() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("external-alias-cross-file");
    write_minimal_crate(
        &root,
        "external-alias-cross-file",
        "use std::path::PathBuf;\npub mod child;\n",
    );
    fs::write(
        root.join("src/child.rs"),
        "pub fn accepts(_: crate::PathBuf, _: super::PathBuf) {}\n",
    )
    .unwrap();

    let result = scan(&root).unwrap();
    for specifier in ["crate::PathBuf", "super::PathBuf"] {
        let site = result
            .sites
            .iter()
            .find(|site| site.kind == "type_use" && site.specifier == specifier)
            .unwrap_or_else(|| panic!("missing type-use site {specifier}"));
        assert_eq!(site.resolution_status, ResolutionStatus::External);
        assert_eq!(site.precision, Precision::Heuristic);
        assert_eq!(site.evidence[0].kind, EvidenceKind::Semantic);
        assert!(
            site.evidence[0].properties["heuristic_basis"]
                .as_str()
                .is_some_and(|reason| reason.contains("std::path::PathBuf"))
        );
    }
}

#[test]
fn extern_crate_alias_resolves_external_type_use() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("extern-crate-alias");
    write_minimal_crate(
        &root,
        "extern-crate-alias",
        "extern crate std as sys;\npub fn accepts(_: sys::path::PathBuf) {}\n",
    );

    let result = scan(&root).unwrap();
    assert!(result.sites.iter().any(|site| {
        site.kind == "extern_crate"
            && site.specifier == "std as sys"
            && site.resolution_status == ResolutionStatus::External
    }));
    let type_use = result
        .sites
        .iter()
        .find(|site| site.kind == "type_use" && site.specifier == "sys::path::PathBuf")
        .expect("extern crate alias type use");
    assert_eq!(type_use.resolution_status, ResolutionStatus::External);
    assert_eq!(type_use.precision, Precision::Heuristic);
    assert_eq!(type_use.evidence[0].kind, EvidenceKind::Semantic);
    assert!(
        type_use.evidence[0].properties["heuristic_basis"]
            .as_str()
            .is_some_and(|reason| reason.contains("std"))
    );
}

#[test]
fn hir_import_type_graph_is_repeatable_and_checkout_independent() {
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    let first_root = first_temp.path().join("one");
    let second_root = second_temp.path().join("two");
    copy_tree(&semantic_fixture(), &first_root);
    copy_tree(&semantic_fixture(), &second_root);

    let first = scan(&first_root).unwrap();
    let repeated = scan(&first_root).unwrap();
    let second = scan(&second_root).unwrap();
    let semantic_nodes = |result: &depgraph_rust_worker::ScanResult| {
        result
            .nodes
            .iter()
            .filter(|node| matches!(node.kind.as_str(), "symbol" | "type"))
            .cloned()
            .collect::<Vec<_>>()
    };
    let semantic_edges = |result: &depgraph_rust_worker::ScanResult| {
        result
            .edges
            .iter()
            .filter(|edge| edge.phase == Phase::Semantic)
            .cloned()
            .collect::<Vec<_>>()
    };
    let semantic_sites = |result: &depgraph_rust_worker::ScanResult| {
        result
            .sites
            .iter()
            .filter(|site| {
                site.evidence
                    .first()
                    .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic)
            })
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(semantic_nodes(&first), semantic_nodes(&repeated));
    assert_eq!(semantic_edges(&first), semantic_edges(&repeated));
    assert_eq!(semantic_sites(&first), semantic_sites(&repeated));
    assert_eq!(first.profile, repeated.profile);
    assert_eq!(first.nodes, repeated.nodes);
    assert_eq!(first.edges, repeated.edges);
    assert_eq!(first.sites, repeated.sites);
    assert_eq!(first.diagnostics, repeated.diagnostics);
    assert_eq!(first.coverage, repeated.coverage);
    assert_eq!(first.files, repeated.files);
    assert_eq!(semantic_nodes(&first), semantic_nodes(&second));
    assert_eq!(semantic_edges(&first), semantic_edges(&second));
    assert_eq!(semantic_sites(&first), semantic_sites(&second));
    assert_eq!(first.profile, second.profile);
    assert_eq!(first.nodes, second.nodes);
    assert_eq!(first.edges, second.edges);
    assert_eq!(first.sites, second.sites);
    assert_eq!(first.diagnostics, second.diagnostics);
    assert_eq!(first.coverage, second.coverage);
    assert_eq!(first.files, second.files);

    let deterministic_events = |result: &depgraph_rust_worker::ScanResult| {
        build_events("deterministic-rust-scan", result.clone())
            .unwrap()
            .into_iter()
            .skip(1)
            .map(|event| serde_json::to_value(event).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        deterministic_events(&first),
        deterministic_events(&repeated)
    );
    assert_eq!(deterministic_events(&first), deterministic_events(&second));
}

#[test]
fn ambiguous_shared_module_use_remains_one_candidate_site() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("candidate-use");
    write_minimal_crate(
        &root,
        "candidate-use",
        r#"#[path = "shared.rs"]
pub mod left;
#[path = "shared.rs"]
pub mod right;
"#,
    );
    fs::write(
        root.join("src/shared.rs"),
        "pub mod child { pub struct Item; }\nuse self::child::Item;\n",
    )
    .unwrap();

    let result = scan(&root).unwrap();
    let sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.kind == "rust_use" && site.specifier == "self::child::Item")
        .collect();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    assert_eq!(site.resolution_status, ResolutionStatus::Candidates);
    assert_eq!(site.precision, Precision::Overapprox);
    assert_eq!(site.target_ids.len(), 2);
    assert!(site.target_ids.windows(2).all(|pair| pair[0] < pair[1]));
    let linked: Vec<_> = result
        .edges
        .iter()
        .filter(|edge| edge.site_id.as_deref() == Some(site.id.as_str()))
        .collect();
    assert_eq!(linked.len(), 2);
    assert!(linked.iter().all(|edge| {
        edge.phase == Phase::Source
            && edge.resolution_status == ResolutionStatus::Candidates
            && edge.precision == Precision::Overapprox
    }));
    assert_eq!(result.coverage.candidates, 1);
}

#[test]
fn hir_use_with_distinct_namespace_targets_is_semantic_candidates() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("namespace-candidates");
    write_minimal_crate(
        &root,
        "namespace-candidates",
        r#"pub mod defs {
    pub mod dual {}
    pub fn dual() {}
}
use defs::dual;
"#,
    );

    let result = scan(&root).unwrap();
    let sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.kind == "rust_use" && site.specifier == "defs::dual")
        .collect();
    assert_eq!(sites.len(), 2);
    let site = sites
        .iter()
        .find(|site| site.evidence[0].kind == EvidenceKind::Semantic)
        .expect("HIR-refined use site");
    let source_site = sites
        .iter()
        .find(|site| site.evidence[0].kind == EvidenceKind::Source)
        .expect("source-phase use site");
    assert_eq!(site.resolution_status, ResolutionStatus::Candidates);
    assert_eq!(site.precision, Precision::Overapprox);
    assert_eq!(site.target_ids.len(), 2);
    assert_eq!(site.evidence[0].kind, EvidenceKind::Semantic);
    assert_eq!(source_site.resolution_status, ResolutionStatus::Resolved);
    assert_eq!(source_site.target_ids.len(), 1);
    let linked: Vec<_> = result
        .edges
        .iter()
        .filter(|edge| edge.site_id.as_deref() == Some(site.id.as_str()))
        .collect();
    assert_eq!(linked.len(), 2);
    assert!(linked.iter().all(|edge| {
        edge.phase == Phase::Semantic
            && edge.kind == "imports"
            && edge.resolution_status == ResolutionStatus::Candidates
            && edge.precision == Precision::Overapprox
    }));
}

#[test]
fn ambiguous_type_use_is_preserved_once_as_candidate_source_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("ambiguous-type-fallback");
    write_minimal_crate(
        &root,
        "ambiguous-type-fallback",
        r#"#[path = "shared.rs"]
pub mod left;
#[path = "shared.rs"]
pub mod right;
"#,
    );
    fs::write(
        root.join("src/shared.rs"),
        "pub struct Local;\npub fn accepts(_: Local, _: std::path::PathBuf) {}\n",
    )
    .unwrap();

    let result = scan(&root).unwrap();
    let sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.kind == "type_use" && site.specifier == "Local")
        .collect();
    assert_eq!(sites.len(), 1);
    let site = sites[0];
    assert_eq!(site.resolution_status, ResolutionStatus::Candidates);
    assert_eq!(site.precision, Precision::Heuristic);
    assert_eq!(site.evidence[0].kind, EvidenceKind::Source);
    assert_eq!(
        site.evidence[0].properties["semantic_refinement"],
        "unavailable"
    );
    assert_eq!(site.target_ids.len(), 2);
    assert!(site.target_ids.iter().all(|target_id| {
        result.nodes.iter().any(|node| {
            node.id == *target_id
                && node.kind == "type"
                && node.properties["resolution_provenance"] == "static-syntax"
        })
    }));
    let linked: Vec<_> = result
        .edges
        .iter()
        .filter(|edge| edge.site_id.as_deref() == Some(site.id.as_str()))
        .collect();
    assert_eq!(linked.len(), 2);
    assert!(linked.iter().all(|edge| {
        edge.phase == Phase::Source
            && edge.kind == "type_uses"
            && edge.resolution_status == ResolutionStatus::Candidates
            && edge.precision == Precision::Heuristic
    }));
    let external = result
        .sites
        .iter()
        .find(|site| site.kind == "type_use" && site.specifier == "std::path::PathBuf")
        .expect("source fallback external type use");
    assert_eq!(external.resolution_status, ResolutionStatus::External);
    assert_eq!(external.precision, Precision::Heuristic);
    assert_eq!(external.evidence[0].kind, EvidenceKind::Source);
    assert!(result.files.iter().any(|file| {
        file.path == "src/shared.rs" && file.discovered_sites == file.emitted_sites
    }));
}

#[test]
fn test_mode_skips_ambiguous_source_bound_locals_and_instances() {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(semantic_fixture())
        .arg("--scan-id")
        .arg("semantic-test-mode")
        .env("DEPGRAPH_PROFILE_CONFIG", r#"{"rust_mode":"test"}"#)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "test-mode worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout)).unwrap();
    let profile = validated.profiles.values().next().unwrap();
    assert_eq!(
        profile.properties["rust_hir_status"],
        "import-type-call-graph-partial"
    );
    assert_eq!(profile.properties["rust_hir_semantic_issue_count"], 3);
    assert_eq!(
        validated
            .diagnostics
            .values()
            .filter(|diagnostic| diagnostic.code == "RUST_HIR_SOURCE_CONTEXT_AMBIGUOUS")
            .count(),
        3
    );
    assert!(
        validated
            .nodes
            .values()
            .any(|node| { node.kind == "symbol" && node.properties["symbol_kind"] == "function" })
    );
    assert!(!validated.nodes.values().any(|node| {
        node.kind == "symbol"
            && matches!(
                node.properties["symbol_kind"].as_str(),
                Some("parameter" | "local_variable" | "function_instance")
            )
    }));
    assert!(
        !validated.nodes.values().any(|node| {
            node.kind == "type" && node.properties["type_kind"] == "generic_instance"
        })
    );
}

#[test]
fn invalid_source_discards_the_hir_delta_and_preserves_syntax_output() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("broken");
    copy_tree(&semantic_fixture(), &root);
    fs::write(
        root.join("src/lib.rs"),
        "pub mod domain;\npub fn broken( {\n",
    )
    .unwrap();

    let result = scan(&root).unwrap();
    assert!(result.nodes.iter().all(|node| node.kind != "symbol"));
    assert!(
        result
            .nodes
            .iter()
            .filter(|node| node.kind == "type")
            .all(|node| {
                node.properties["resolution_provenance"] == "static-syntax"
                    && !node.properties.contains_key("hir_provenance")
            })
    );
    assert!(result.edges.iter().all(|edge| edge.phase == Phase::Source));
    assert_eq!(
        result.profile.properties["analysis_backend"],
        "static-syntax"
    );
    assert_eq!(
        result.profile.properties["rust_hir_project_model"],
        "unavailable"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_CRATE_GRAPH_UNAVAILABLE" })
    );
    assert!(result.nodes.iter().any(|node| node.kind == "module"));
}

#[test]
fn external_and_unresolved_types_do_not_become_fake_exact_semantic_nodes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unresolved");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='unresolved-types'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.join("Cargo.lock"),
        "version = 4\n\n[[package]]\nname = \"unresolved-types\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"pub struct Local;
pub trait LocalTrait {}
pub fn accepts(_: std::path::PathBuf, _: missing::Thing) {}
impl missing::Trait for Local {}
impl LocalTrait for std::path::PathBuf {}
"#,
    )
    .unwrap();

    let result = scan(&root).unwrap();
    assert!(result.nodes.iter().any(|node| {
        node.kind == "type"
            && node.properties["resolver_identity"]
                .as_str()
                .is_some_and(|resolver| resolver.ends_with("::Local"))
    }));
    assert!(result.nodes.iter().any(|node| {
        node.kind == "symbol"
            && node
                .properties
                .get("resolver_identity")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|resolver| resolver.ends_with("::accepts"))
    }));
    assert!(!result.nodes.iter().any(|node| {
        matches!(node.kind.as_str(), "symbol" | "type")
            && node
                .properties
                .get("resolver_identity")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|identity| {
                    identity.contains("PathBuf") || identity.contains("missing::Thing")
                })
    }));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_IMPL_TRAIT_TARGET_UNAVAILABLE" })
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_IMPL_SELF_TYPE_UNREPRESENTABLE" })
    );
    assert_eq!(
        result.profile.properties["rust_hir_status"],
        "import-type-call-graph-partial"
    );
}

#[test]
fn generated_derive_definitions_are_not_promoted_to_ordinary_exact_nodes() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("derive");
    write_minimal_crate(
        &root,
        "derive-fixture",
        r#"#[derive(Clone)]
pub struct Derived { pub value: u32 }
macro_rules! generated_impl {
    () => { impl Derived { pub fn generated(&self) {} } };
}
generated_impl!();
"#,
    );

    let result = scan(&root).unwrap();
    assert!(result.nodes.iter().any(|node| {
        node.kind == "type"
            && node.properties["resolver_identity"]
                .as_str()
                .is_some_and(|resolver| resolver.ends_with("::Derived"))
    }));
    assert!(
        !result
            .nodes
            .iter()
            .any(|node| { node.kind == "symbol" && node.properties["symbol_kind"] == "impl" })
    );
    assert!(result.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "RUST_HIR_GENERATED_IMPL_SKIPPED"
            || diagnostic.code == "RUST_HIR_GENERATED_DEFINITION_SKIPPED"
    }));
}

#[test]
fn const_generic_instances_are_skipped_instead_of_collapsing_exact_ids() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("const-generics");
    write_minimal_crate(
        &root,
        "const-generic-fixture",
        r#"pub struct Inner<T, const N: usize> { pub value: T }
pub struct Outer<T> { pub value: T }
pub fn first(value: u8) -> Outer<Inner<u8, 1>> {
    Outer::<Inner<u8, 1>> { value: Inner::<u8, 1> { value } }
}
pub fn second(value: u8) -> Outer<Inner<u8, 2>> {
    Outer::<Inner<u8, 2>> { value: Inner::<u8, 2> { value } }
}
"#,
    );

    let result = scan(&root).unwrap();
    assert!(
        !result.nodes.iter().any(|node| {
            node.kind == "type" && node.properties["type_kind"] == "generic_instance"
        })
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_CONST_GENERIC_INSTANCE_SKIPPED" })
    );
    assert_eq!(
        result.profile.properties["rust_hir_status"],
        "import-type-call-graph-partial"
    );
}

#[test]
fn closure_bodies_have_exact_owners_while_unrepresented_anonymous_bodies_are_skipped() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("local-boundaries");
    write_minimal_crate(
        &root,
        "local-boundary-fixture",
        r#"pub struct Boxed<T> { pub value: T }
pub struct ConstDefault<const N: usize = { let signature_local = 1; signature_local }>;

pub fn signature(_: [u8; { let signature_fn_local = 1; signature_fn_local }]) {}

pub fn patterns(value: Option<(u32, u32)>) {
    let (Some((chosen, _)) | Some((_, chosen))) = value else { return; };
    let closure_value = |closure_input: u32| {
        let inside_closure = closure_input;
        Boxed::<u32> { value: inside_closure }
    };
    let _ = (chosen, closure_value);
}

pub fn target() {}
pub fn anonymous_future() {
    let _future = async { target() };
}
"#,
    );

    let result = scan(&root).unwrap();
    assert_ne!(result.profile.properties["rust_hir_status"], "failed");
    assert!(result.nodes.iter().any(|node| {
        node.kind == "symbol"
            && node.properties["symbol_kind"] == "function"
            && node.display_name.as_deref() == Some("patterns")
    }));
    assert_eq!(
        result
            .nodes
            .iter()
            .filter(|node| {
                node.kind == "symbol"
                    && node.properties["symbol_kind"] == "local_variable"
                    && node.display_name.as_deref() == Some("chosen")
            })
            .count(),
        1
    );
    assert!(!result.nodes.iter().any(|node| {
        node.kind == "symbol"
            && matches!(
                node.display_name.as_deref(),
                Some("signature_local" | "signature_fn_local")
            )
    }));
    let closure = result
        .nodes
        .iter()
        .find(|node| node.kind == "symbol" && node.properties["symbol_kind"] == "closure")
        .expect("closure node");
    for name in ["closure_input", "inside_closure"] {
        let local = result
            .nodes
            .iter()
            .find(|node| node.kind == "symbol" && node.display_name.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("closure local {name}"));
        assert_eq!(
            local.properties["canonical_identity"]["enclosing_symbol"],
            closure.id
        );
    }
    let closure_instance = result
        .nodes
        .iter()
        .find(|node| {
            node.kind == "type"
                && node.properties["type_kind"] == "generic_instance"
                && node
                    .properties
                    .get("resolver_identity")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|resolver| resolver.contains("Boxed::<T=builtin:u32>"))
        })
        .expect("generic instance inside closure");
    assert!(result.edges.iter().any(|edge| {
        edge.kind == "instantiates"
            && edge.source == closure.id
            && edge.target == closure_instance.id
    }));
    assert!(
        !result
            .sites
            .iter()
            .any(|site| { site.kind == "call" && site.specifier == "target" })
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_ANONYMOUS_CALLER_UNREPRESENTED" })
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_ANONYMOUS_BODY_DEFINITION_SKIPPED" })
    );
}

#[test]
fn implicit_self_and_partial_dyn_bounds_do_not_collapse_generic_instances() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("implicit-types");
    write_minimal_crate(
        &root,
        "implicit-type-fixture",
        r#"pub struct Wrap<T> { pub value: T }
pub struct Borrowed<'a, T> { pub value: &'a T }
pub trait Marker {}
pub trait First { fn wrapped() -> Wrap<Self> where Self: Sized; }
pub trait Second { fn wrapped() -> Wrap<Self> where Self: Sized; }
pub fn dynamic(value: &dyn Marker) -> Wrap<&dyn Marker> { Wrap { value } }
pub fn borrowed<'a>(value: &'a u8) -> Borrowed<'a, u8> {
    Borrowed::<u8> { value }
}
"#,
    );

    let result = scan(&root).unwrap();
    assert!(
        !result.nodes.iter().any(|node| {
            node.kind == "type" && node.properties["type_kind"] == "generic_instance"
        })
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_GENERIC_INSTANCE_UNREPRESENTABLE" })
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_LIFETIME_GENERIC_INSTANCE_SKIPPED" })
    );
    assert_eq!(
        result.profile.properties["rust_hir_status"],
        "import-type-call-graph-partial"
    );
}

#[test]
fn extracts_cargo_targets_conditions_modules_and_safe_mode_sites() {
    let result = scan(&fixture()).unwrap();
    assert!(
        result
            .nodes
            .iter()
            .filter(|node| node.kind == "package_instance")
            .all(|node| node.properties["cargo_model"] == "metadata")
    );
    assert!(!result.nodes.iter().any(|node| {
        node.display_name.as_deref() == Some("ignored-non-member")
            || node.locator.contains("ignored/")
    }));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CARGO_METADATA_FROZEN")
    );
    assert_eq!(result.profile.properties["rust_hir_project_model"], "ready");
    assert_eq!(
        result.profile.properties["rust_hir_enable_gate"],
        "release-gate-pending"
    );
    assert_eq!(
        result.profile.properties["rust_hir_backend"],
        "rust-analyzer-hir"
    );
    assert!(matches!(
        result.profile.properties["rust_hir_status"].as_str(),
        Some("import-type-call-graph-emitted" | "import-type-call-graph-partial")
    ));
    assert_eq!(
        result.profile.properties["crate_graph_source"],
        "confined-cargo-metadata"
    );
    assert!(
        result.profile.properties["rust_hir_project_file_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert!(
        result.profile.properties["rust_hir_project_crate_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert!(
        result.profile.properties["rust_hir_project_external_count"]
            .as_u64()
            .is_some_and(|count| count > 0)
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_PROJECT_MODEL_READY")
    );
    assert_eq!(
        result
            .diagnostics
            .iter()
            .filter(|diagnostic| { diagnostic.code == "RUST_HIR_EXTERNAL_DEFINITION_UNAVAILABLE" })
            .count(),
        1
    );
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-external-definition-unavailable")
    );
    assert!(result.nodes.iter().any(|node| {
        node.kind == "build_unit" && node.properties["target_kind"] == "custom-build"
    }));
    assert!(result.nodes.iter().any(|node| node.kind == "module"));
    assert!(result.sites.iter().any(|site| {
        site.kind == "cargo_dependency"
            && site.specifier == "unix_local"
            && site.condition.render().contains("rust.cfg.unix")
    }));
    assert!(result.sites.iter().any(|site| {
        site.kind == "cargo_dependency"
            && site.specifier == "dev_local"
            && site.condition.render().contains("cargo.dependency_kind")
    }));
    assert!(result.sites.iter().any(|site| site.kind == "rust_reexport"));
    assert!(result.sites.iter().any(|site| site.kind == "extern_crate"));
    assert!(result.sites.iter().any(|site| site.kind == "include_str"));
    assert!(result.sites.iter().any(|site| {
        site.kind == "include"
            && site.specifier.contains("OUT_DIR")
            && site.resolution_status == ResolutionStatus::Unresolved
            && site
                .reason
                .as_deref()
                .is_some_and(|reason| reason.contains("OUT_DIR"))
    }));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_OUT_DIR_UNAVAILABLE")
    );
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-out-dir-unavailable")
    );
    assert!(result.sites.iter().any(|site| {
        site.kind == "build_script_execution"
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    assert!(result.sites.iter().any(|site| {
        site.kind == "proc_macro_execution"
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    assert!(
        result
            .nodes
            .iter()
            .any(|node| node.kind == "external_system")
    );
    assert!(
        result
            .nodes
            .iter()
            .any(|node| node.kind == "unknown_target")
    );
}

#[test]
fn safe_scan_never_executes_config_build_script_or_proc_macro() {
    let temp = tempfile::tempdir().unwrap();
    let copied = temp.path().join("workspace");
    copy_tree(&fixture(), &copied);
    let result = scan(&copied).unwrap();
    assert!(!copied.join("BUILD_SCRIPT_EXECUTED").exists());
    assert!(!copied.join("PROC_MACRO_EXECUTED").exists());
    assert!(!copied.join("CONFIG_EXECUTED").exists());
    assert!(!result.coverage.project_code_executed);
}

#[test]
fn macro_and_build_environment_boundaries_are_explicitly_ledgered() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("macro-boundaries");
    write_minimal_crate(
        &root,
        "macro-boundaries",
        r#"#![doc = include_str!(concat!(env!("OUT_DIR"), "/crate.md"))]
#[derive(Debug, ExternalDerive)]
#[external::marker]
pub struct Item;

#[derive(Foo + Bar)]
pub struct InvalidAttribute;

#[unsafe(export_name = env!("SYMBOL"))]
pub extern "C" fn exported() {}

external::expand!();
pub const GENERATED: &str = env!("OUT_DIR");
"#,
    );

    let result = scan(&root).unwrap();

    let proc_macro_sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.kind == "proc_macro_expansion")
        .collect();
    assert!(proc_macro_sites.len() >= 3, "sites: {:?}", result.sites);
    assert!(proc_macro_sites.iter().all(|site| {
        site.resolution_status == ResolutionStatus::Unresolved && !site.target_ids.is_empty()
    }));
    assert!(result.sites.iter().any(|site| {
        site.kind == "macro_expansion"
            && site.specifier == "external::expand!"
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    let out_dir = result
        .sites
        .iter()
        .find(|site| site.kind == "build_environment" && site.specifier == "OUT_DIR")
        .expect("OUT_DIR build environment boundary");
    assert_eq!(out_dir.resolution_status, ResolutionStatus::Unresolved);
    assert!(result.sites.iter().any(|site| {
        site.kind == "build_environment"
            && site.specifier == "SYMBOL"
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    assert!(result.sites.iter().any(|site| {
        site.kind == "include_str"
            && site.specifier.contains("OUT_DIR")
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    assert!(result.sites.iter().any(|site| {
        site.kind == "unsupported_attribute"
            && site.specifier.starts_with("derive(")
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "PROC_MACRO_EXPANSION_NOT_EXECUTED")
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "MACRO_EXPANSION_NOT_EVALUATED")
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_OUT_DIR_UNAVAILABLE")
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "RUST_ATTRIBUTE_UNSUPPORTED")
    );
    assert!(result.coverage.unsupported_syntax > 0);
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "proc-macro-expansion-not-executed")
    );
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "macro-expansion-not-evaluated")
    );
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-out-dir-unavailable")
    );
    assert!(
        !result
            .coverage
            .completeness
            .contains(&CompletenessLevel::SemanticComplete)
    );
    assert!(!result.coverage.project_code_executed);
}

#[test]
fn armed_security_fixture_proves_safe_scan_does_not_execute_project_code() {
    let temp = tempfile::tempdir().unwrap();
    let safe_copy = temp.path().join("safe");
    copy_tree(&security_fixture(), &safe_copy);
    let result = scan(&safe_copy).unwrap();
    for marker in [
        "BUILD_SCRIPT_EXECUTED",
        "PROC_MACRO_EXECUTED",
        "CONFIG_EXECUTED",
    ] {
        assert!(
            !safe_copy.join(marker).exists(),
            "safe scan created {marker}"
        );
    }
    assert!(!result.coverage.project_code_executed);
    assert_eq!(result.profile.properties["rust_hir_backend"], "disabled");
    assert_eq!(result.profile.properties["rust_hir_status"], "not-invoked");
    assert_eq!(
        result.profile.properties["rust_hir_toolchain_status"],
        "unsupported"
    );
    assert_eq!(
        result.profile.properties["rust_toolchain_declaration_status"],
        "valid"
    );
    assert_eq!(
        result.profile.properties["rust_toolchain_probe_status"],
        result.profile.properties["rust_toolchain_observed"]["status"]
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_TOOLCHAIN_UNSUPPORTED")
    );
    assert_eq!(result.profile.properties["build_script_policy"], "disabled");
    assert_eq!(result.profile.properties["proc_macro_policy"], "disabled");
    assert_eq!(result.profile.properties["project_code_executed"], false);
    assert_eq!(
        result.profile.properties["project_toolchain_executed"],
        false
    );
    assert!(result.edges.iter().all(|edge| edge.phase == Phase::Source));
    assert!(result.sites.iter().any(|site| {
        site.kind == "macro_expansion"
            && site.specifier == "security_macro::touch!"
            && site.resolution_status == ResolutionStatus::Unresolved
    }));
    for (site_kind, diagnostic_code, coverage_reason) in [
        (
            "build_script_execution",
            "BUILD_SCRIPT_NOT_EXECUTED",
            "build-script-not-executed",
        ),
        (
            "proc_macro_execution",
            "PROC_MACRO_NOT_EXECUTED",
            "proc-macro-not-executed",
        ),
    ] {
        let site = result
            .sites
            .iter()
            .find(|site| site.kind == site_kind)
            .unwrap_or_else(|| panic!("missing {site_kind} site"));
        assert_eq!(site.resolution_status, ResolutionStatus::Unresolved);
        assert!(
            site.reason
                .as_deref()
                .is_some_and(|reason| reason.contains("does not execute"))
        );
        assert!(!site.target_ids.is_empty());
        assert!(site.target_ids.iter().all(|target| {
            result
                .nodes
                .iter()
                .any(|node| node.id == *target && node.kind == "unknown_target")
        }));
        assert!(
            result
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == diagnostic_code)
        );
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == coverage_reason)
        );
    }
    assert!(
        !result
            .coverage
            .completeness
            .contains(&CompletenessLevel::SemanticComplete)
    );

    let armed_copy = temp.path().join("armed");
    copy_tree(&security_fixture(), &armed_copy);
    let status = Command::new("cargo")
        .args(["check", "--offline", "--locked"])
        .current_dir(&armed_copy)
        .env_remove("RUSTC_WRAPPER")
        .env("RUSTUP_TOOLCHAIN", "1.93.1")
        .env("CARGO_TARGET_DIR", temp.path().join("armed-target"))
        .status()
        .unwrap();
    assert!(status.success(), "security fixture must remain buildable");
    for marker in [
        "BUILD_SCRIPT_EXECUTED",
        "PROC_MACRO_EXECUTED",
        "CONFIG_EXECUTED",
    ] {
        assert!(
            armed_copy.join(marker).exists(),
            "fixture did not arm {marker}"
        );
    }
}

#[test]
fn missing_cargo_preserves_static_syntax_graph_without_semantic_completeness() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("simple-crate");
    let empty_path = temp.path().join("empty-path");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(&empty_path).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='simple-crate'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub mod model;\npub use model::Thing;\n",
    )
    .unwrap();
    fs::write(root.join("src/model.rs"), "pub struct Thing;\n").unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("missing-cargo-fallback")
        .env("PATH", &empty_path)
        .env_remove("DEPGRAPH_PROFILE_CONFIG")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "fallback worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let validated = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    assert!(
        validated
            .diagnostics
            .values()
            .any(|diagnostic| diagnostic.code == "CARGO_METADATA_FALLBACK")
    );
    let profile = validated.profiles.values().next().unwrap();
    assert_eq!(profile.properties["analysis_backend"], "static-syntax");
    assert_eq!(profile.properties["rust_hir_backend"], "disabled");
    assert_eq!(profile.properties["rust_hir_status"], "not-invoked");
    assert_eq!(profile.properties["rust_hir_project_model"], "not-invoked");
    assert_eq!(
        profile.properties["rust_hir_enable_gate"],
        "toolchain-unsupported"
    );
    assert_eq!(
        profile.properties["crate_graph_source"],
        "static-manifest-fallback"
    );
    assert_eq!(
        profile.properties["rust_toolchain_probe_status"],
        "unavailable"
    );
    assert_eq!(
        profile.properties["rust_hir_toolchain_status"],
        "unavailable"
    );
    assert_eq!(
        profile.properties["rust_hir_toolchain_selection"],
        "unavailable"
    );
    assert_eq!(
        profile.properties["rust_hir_toolchain_remediation"],
        "rustup toolchain install 1.93.1 --profile minimal --component rust-src"
    );
    assert!(validated.diagnostics.values().any(|diagnostic| {
        diagnostic.code == "RUST_HIR_TOOLCHAIN_UNSUPPORTED"
            && diagnostic
                .message
                .contains("rustup toolchain install 1.93.1 --profile minimal --component rust-src")
    }));
    assert_eq!(profile.properties["syntax_fallback"], "enabled");
    assert!(validated.nodes.values().any(|node| node.kind == "module"));
    assert!(validated.sites.values().any(|site| {
        site.kind == "rust_reexport"
            && site.specifier == "model::Thing"
            && site.resolution_status == ResolutionStatus::Resolved
    }));
    assert!(
        validated
            .edges
            .values()
            .all(|edge| edge.phase == Phase::Source)
    );

    let coverage = validated
        .events
        .iter()
        .find_map(|event| match event {
            ProtocolEvent::ScanCompleted(completed) => Some(&completed.coverage),
            _ => None,
        })
        .expect("scan coverage");
    assert!(!coverage.project_code_executed);
    assert!(
        coverage
            .reasons
            .iter()
            .any(|reason| reason == "cargo-metadata-fallback")
    );
    assert!(
        coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-unsupported")
    );
    assert!(
        coverage
            .completeness
            .contains(&CompletenessLevel::SyntaxComplete)
    );
    assert!(
        !coverage
            .completeness
            .contains(&CompletenessLevel::SemanticComplete)
    );
}

#[cfg(unix)]
#[test]
fn newer_host_without_project_declaration_uses_installed_verified_baseline() {
    use std::os::unix::fs::PermissionsExt as _;

    let installed = |tool: &str| {
        let output = Command::new("rustup")
            .args(["which", "--toolchain", RUST_TOOLCHAIN_BASELINE, tool])
            .env("RUSTUP_AUTO_INSTALL", "0")
            .output()
            .ok()?;
        output.status.success().then(|| {
            PathBuf::from(
                String::from_utf8(output.stdout)
                    .expect("UTF-8 rustup path")
                    .trim(),
            )
        })
    };
    let Some(rustc) = installed("rustc") else {
        eprintln!("verified baseline is not installed; fixture is not applicable");
        return;
    };
    let Some(cargo) = installed("cargo") else {
        eprintln!("verified baseline Cargo is not installed; fixture is not applicable");
        return;
    };
    let rustup_home = rustc
        .parent()
        .and_then(Path::parent)
        .and_then(Path::parent)
        .and_then(Path::parent)
        .expect("Rustup home");
    let quote = |path: &Path| format!("'{}'", path.to_string_lossy().replace('\'', "'\"'\"'"));

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("newer-host-repository");
    let tools = temp.path().join("host-tools");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(&tools).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='newer-host'\nversion='0.1.0'\nedition='2024'\nbuild='build.rs'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub struct Input;\npub fn transform(_: Input) {}\n",
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        "fn main() { std::fs::write(\"PROJECT_CODE_EXECUTED\", \"bad\").unwrap(); }\n",
    )
    .unwrap();
    for (tool, commit) in [
        ("rustc", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        ("cargo", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
    ] {
        let path = tools.join(tool);
        fs::write(
            &path,
            format!(
                "#!/bin/sh\nprintf '%s\\n' '{tool} 1.97.1 (fixture)' 'release: 1.97.1' 'commit-hash: {commit}' 'host: fixture-host'\n"
            ),
        )
        .unwrap();
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).unwrap();
    }
    let fake_rustup = tools.join("rustup");
    fs::write(
        &fake_rustup,
        format!(
            "#!/bin/sh\n[ \"$RUSTUP_AUTO_INSTALL\" = 0 ] || exit 90\n[ \"$1\" = which ] || exit 91\n[ \"$2\" = --toolchain ] || exit 92\n[ \"$3\" = {RUST_TOOLCHAIN_BASELINE} ] || exit 93\ncase \"$4\" in rustc) printf '%s\\n' {};; cargo) printf '%s\\n' {};; *) exit 94;; esac\n",
            quote(&rustc),
            quote(&cargo),
        ),
    )
    .unwrap();
    let mut permissions = fs::metadata(&fake_rustup).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&fake_rustup, permissions).unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("newer-host-installed-baseline")
        .env("PATH", &tools)
        .env("RUSTUP_HOME", rustup_home)
        .env_remove("DEPGRAPH_PROFILE_CONFIG")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    let profile = validated.profiles.values().next().unwrap();
    assert_eq!(
        profile.properties["rust_toolchain_probe_status"],
        "unsupported"
    );
    assert_eq!(
        profile.properties["rust_toolchain_observed"]["rustc"]["release"],
        "1.97.1"
    );
    assert_eq!(
        profile.properties["rust_hir_toolchain_status"],
        "compatible"
    );
    assert_eq!(
        profile.properties["rust_hir_toolchain_selection"],
        "installed-verified-baseline"
    );
    assert_eq!(profile.properties["rust_hir_backend"], "rust-analyzer-hir");
    assert_eq!(profile.properties["rust_hir_project_model"], "ready");
    assert_eq!(
        profile.properties["crate_graph_source"],
        "confined-cargo-metadata"
    );
    for tool in ["rustc", "cargo"] {
        let identity = &profile.properties["rust_hir_toolchain_attestation"][tool];
        assert_eq!(identity["release"], RUST_TOOLCHAIN_BASELINE);
        assert!(
            identity["sha256"]
                .as_str()
                .is_some_and(|digest| digest.len() == "sha256:".len() + 64)
        );
    }
    assert!(
        !validated
            .diagnostics
            .values()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_TOOLCHAIN_UNSUPPORTED")
    );
    assert!(!root.join("PROJECT_CODE_EXECUTED").exists());
}

#[test]
fn ready_project_model_keeps_missing_modules_in_the_unresolved_ledger() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("missing-module");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='missing-module'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "pub mod missing;\n").unwrap();

    let result = scan(&root).unwrap();
    let site = result
        .sites
        .iter()
        .find(|site| site.kind == "module_declaration" && site.specifier == "missing")
        .unwrap();
    assert_eq!(site.resolution_status, ResolutionStatus::Unresolved);
    assert!(result.coverage.unresolved > 0);
    assert!(
        !result
            .coverage
            .completeness
            .contains(&CompletenessLevel::SemanticComplete)
    );
    if result.profile.properties["rust_hir_toolchain_status"] == "compatible" {
        assert_eq!(result.profile.properties["rust_hir_project_model"], "ready");
    }
}

#[test]
fn static_fallback_respects_members_exclude_and_lock_versions() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/fallback");
    let result = scan(&root).unwrap();
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CARGO_METADATA_FALLBACK")
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| { diagnostic.code == "RUST_HIR_CRATE_GRAPH_UNAVAILABLE" })
    );
    assert_eq!(
        result.profile.properties["rust_hir_project_model"],
        "unavailable"
    );
    assert_eq!(
        result.profile.properties["rust_hir_enable_gate"],
        "crate-graph-unavailable"
    );
    assert_eq!(
        result.profile.properties["crate_graph_source"],
        "static-manifest-fallback"
    );
    assert_eq!(result.profile.properties["rust_hir_project_file_count"], 0);
    assert_eq!(result.profile.properties["rust_hir_project_crate_count"], 0);
    assert_eq!(
        result.profile.properties["rust_hir_project_external_count"],
        0
    );
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-crate-graph-unavailable")
    );
    let package_names: BTreeSet<_> = result
        .nodes
        .iter()
        .filter(|node| node.kind == "package_instance")
        .filter_map(|node| node.display_name.as_deref())
        .collect();
    assert_eq!(
        package_names,
        BTreeSet::from(["auto-member", "included", "member"])
    );
    assert!(
        !result
            .nodes
            .iter()
            .any(|node| { node.locator.contains("excluded") || node.locator.contains("ignored") })
    );
    assert!(result.nodes.iter().any(|node| {
        node.kind == "external_system" && node.locator == "cargo:registry-dep@9.8.7"
    }));
    assert!(result.sites.iter().any(|site| {
        site.specifier == "registry-dep"
            && site.evidence.iter().any(|evidence| {
                evidence.properties["lock_resolved"] == true
                    && evidence.properties["lock_path"] == "Cargo.lock"
            })
    }));
}

#[test]
fn outside_path_dependency_is_anonymized_in_graph_and_diagnostic() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let outside = temp.path().join("outside-secret-name");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(outside.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "root-package"
version = "0.1.0"
edition = "2024"

[dependencies]
outside_alias = { package = "outside-package", version = "4.5.6", path = "../outside-secret-name" }
"#,
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), "use outside_alias::Thing;\n").unwrap();
    fs::write(
        root.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "root-package"
version = "0.1.0"
dependencies = ["outside-package 4.5.6"]

[[package]]
name = "outside-package"
version = "4.5.6"
"#,
    )
    .unwrap();
    fs::write(
        outside.join("Cargo.toml"),
        "[package]\nname='outside-package'\nversion='4.5.6'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(outside.join("src/lib.rs"), "pub struct Thing;\n").unwrap();

    let result = scan(&root).unwrap();
    let external = result
        .nodes
        .iter()
        .find(|node| {
            node.kind == "external_system"
                && node.display_name.as_deref() == Some("outside-package")
        })
        .unwrap();
    assert!(
        external
            .locator
            .starts_with("cargo-path:outside-package@4.5.6#outside-")
    );
    assert!(!external.locator.contains("outside-secret-name"));
    let diagnostic = result
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "EXTERNAL_PATH_DEPENDENCY")
        .unwrap();
    assert!(!diagnostic.message.contains("outside-secret-name"));
    let graph_payload = serde_json::to_string(&(&result.nodes, &result.diagnostics)).unwrap();
    assert!(!graph_payload.contains(&outside.to_string_lossy().to_string()));
}

#[cfg(unix)]
#[test]
fn include_symlink_cannot_resolve_outside_the_scan_root() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("root");
    let outside = temp.path().join("outside-secret.txt");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='confined-include'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "pub const DATA: &str = include_str!(\"secret.txt\");\n",
    )
    .unwrap();
    fs::write(&outside, "must not be inventoried").unwrap();
    symlink(&outside, root.join("src/secret.txt")).unwrap();

    let result = scan(&root).unwrap();
    let site = result
        .sites
        .iter()
        .find(|site| site.kind == "include_str")
        .unwrap();
    assert_eq!(site.resolution_status, ResolutionStatus::Unresolved);
    assert!(!result.nodes.iter().any(|node| {
        node.locator.contains("outside-secret")
            || node
                .properties
                .values()
                .any(|value| value == "must not be inventoried")
    }));
}

#[test]
fn configured_rust_profile_is_canonical() {
    let first = worker_profile(
        r#"{"rust_features":[" serde ","fast","serde",""] ,"rust_targets":["wasm32-unknown-unknown"," aarch64-apple-darwin "]}"#,
    );
    let second = worker_profile(
        r#"{"rust_features":["fast","serde"],"rust_targets":["aarch64-apple-darwin","wasm32-unknown-unknown"]}"#,
    );
    assert_eq!(first, second);
    assert!(first.id.starts_with("profile:sha256:"));
    assert_eq!(first.features, ["default", "fast", "serde"]);
    assert_eq!(
        first.target.as_deref(),
        Some("aarch64-apple-darwin,wasm32-unknown-unknown")
    );
    if first.properties["rust_hir_toolchain_status"] == "compatible" {
        assert_eq!(first.properties["rust_hir_project_model"], "unsupported");
        assert_eq!(
            first.properties["rust_hir_enable_gate"],
            "input-unsupported"
        );
    }

    let different_target = worker_profile(
        r#"{"rust_features":["fast","serde"],"rust_targets":["x86_64-unknown-linux-gnu"]}"#,
    );
    assert_ne!(first.id, different_target.id);
}

#[test]
fn configured_rust_mode_reaches_the_safe_project_builder() {
    let check = worker_profile(r#"{"rust_mode":"check"}"#);
    let test = worker_profile(r#"{"rust_mode":"test"}"#);

    assert_eq!(check.command.as_deref(), Some("check"));
    assert_eq!(test.command.as_deref(), Some("test"));
    assert_eq!(test.properties["rust_mode"], "test");
    assert_ne!(check.id, test.id);
    if test.properties["rust_hir_toolchain_status"] == "compatible" {
        assert_eq!(test.properties["rust_hir_project_model"], "ready");
        assert!(
            test.properties["rust_hir_project_crate_count"]
                .as_u64()
                .zip(check.properties["rust_hir_project_crate_count"].as_u64())
                .is_some_and(|(test_count, check_count)| test_count > check_count)
        );
    }
}

#[test]
fn default_rust_profile_has_stable_hashed_host_identity() {
    let first = worker_profile("{}");
    let second = worker_profile("{}");
    assert_eq!(first.id, second.id);
    assert!(first.id.starts_with("profile:sha256:"));
    let target = first.target.as_deref().expect("default host target");
    assert!(!target.is_empty());
    assert_eq!(first.environment["rust.host_target"], target);
    assert_eq!(first.properties["effective_target"], target);
    assert_eq!(
        first.properties["rust_hir_integration_policy"],
        "pinned-rust-analyzer-library"
    );
    assert_eq!(
        first.properties["rust_analyzer_version"],
        RUST_ANALYZER_CRATE_VERSION
    );
    assert_eq!(
        first.properties["rust_analyzer_revision"],
        RUST_ANALYZER_REVISION
    );
    assert_eq!(
        first.properties["rust_analyzer_salsa_version"],
        RUST_ANALYZER_SALSA_VERSION
    );
    let probe_status = first.properties["rust_toolchain_probe_status"]
        .as_str()
        .expect("toolchain probe status");
    let hir_toolchain_status = first.properties["rust_hir_toolchain_status"]
        .as_str()
        .expect("effective HIR toolchain status");
    assert!(matches!(
        probe_status,
        "compatible" | "unsupported" | "unavailable"
    ));
    assert!(matches!(
        hir_toolchain_status,
        "compatible" | "unsupported" | "unavailable"
    ));
    if hir_toolchain_status == "compatible" {
        assert_eq!(
            first.properties["analysis"],
            "syntax+hir-imports-types-calls"
        );
        assert_eq!(
            first.properties["analysis_backend"],
            "static-syntax+rust-analyzer-hir"
        );
        assert_eq!(first.properties["rust_hir_backend"], "rust-analyzer-hir");
        assert!(matches!(
            first.properties["rust_hir_status"].as_str(),
            Some("import-type-call-graph-emitted" | "import-type-call-graph-partial")
        ));
    } else {
        assert_eq!(first.properties["analysis"], "syntax");
        assert_eq!(first.properties["analysis_backend"], "static-syntax");
        assert_eq!(first.properties["rust_hir_backend"], "disabled");
        assert_eq!(first.properties["rust_hir_status"], "not-invoked");
    }
    assert_eq!(
        first.properties["rust_toolchain_observed"]["status"],
        probe_status
    );
    if first.properties["rust_hir_toolchain_selection"] == "installed-verified-baseline" {
        assert_eq!(hir_toolchain_status, "compatible");
        assert_eq!(
            first.properties["rust_hir_toolchain_attestation"]["contract"],
            "installed-verified-rust-toolchain-v1"
        );
        for tool in ["rustc", "cargo"] {
            assert_eq!(
                first.properties["rust_hir_toolchain_attestation"][tool]["release"],
                "1.93.1"
            );
            assert!(
                first.properties["rust_hir_toolchain_attestation"][tool]["sha256"]
                    .as_str()
                    .is_some_and(|digest| digest.starts_with("sha256:"))
            );
        }
        assert_eq!(
            first.properties["rust_hir_toolchain_remediation"],
            serde_json::Value::Null
        );
    }
    if hir_toolchain_status == "compatible" {
        assert_eq!(first.properties["rust_hir_project_model"], "ready");
        assert_eq!(
            first.properties["rust_hir_enable_gate"],
            "release-gate-pending"
        );
        assert!(
            first.properties["rust_hir_project_file_count"]
                .as_u64()
                .is_some_and(|count| count > 0)
        );
        assert!(
            first.properties["rust_hir_project_crate_count"]
                .as_u64()
                .is_some_and(|count| count > 0)
        );
        assert!(
            first.properties["rust_hir_project_external_count"]
                .as_u64()
                .is_some_and(|count| count > 0)
        );
    } else {
        assert_eq!(first.properties["rust_hir_project_model"], "not-invoked");
        assert_eq!(
            first.properties["rust_hir_enable_gate"],
            "toolchain-unsupported"
        );
    }
    assert_eq!(
        first.properties["rust_toolchain_declaration_status"],
        "absent"
    );
    assert_eq!(first.properties["rust_hir_scaffold"], "available");
    assert_eq!(first.properties["rust_toolchain_baseline"], "1.93.1");
    assert_eq!(
        first.properties["crate_graph_source_policy"],
        "confined-cargo-metadata-or-static-manifest"
    );
    assert_eq!(first.properties["cargo_metadata_input"], "confined-mirror");
    assert_eq!(first.properties["syntax_fallback"], "enabled");
    assert_eq!(first.properties["build_script_policy"], "disabled");
    assert_eq!(first.properties["proc_macro_policy"], "disabled");
    assert_eq!(first.properties["project_code_executed"], false);
    assert_eq!(first.properties["project_toolchain_executed"], false);
    assert_eq!(first.properties["build_scripts_executed"], false);
    assert_eq!(first.properties["proc_macros_executed"], false);
}

#[test]
fn unsupported_target_is_explicitly_ledgered_for_the_hir_project_model() {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(fixture())
        .arg("--scan-id")
        .arg("unsupported-hir-target")
        .env(
            "DEPGRAPH_PROFILE_CONFIG",
            r#"{"rust_targets":["wasm32-unknown-unknown"]}"#,
        )
        .output()
        .unwrap();
    assert!(output.status.success());
    let validated = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    let profile = validated.profiles.values().next().unwrap();
    if profile.properties["rust_hir_toolchain_status"] != "compatible" {
        assert_eq!(profile.properties["rust_hir_project_model"], "not-invoked");
        return;
    }
    assert_eq!(profile.properties["rust_hir_project_model"], "unsupported");
    assert_eq!(
        profile.properties["rust_hir_enable_gate"],
        "input-unsupported"
    );
    assert_eq!(
        profile.properties["crate_graph_source"],
        "confined-cargo-metadata"
    );
    assert!(
        validated
            .diagnostics
            .values()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_INPUT_UNSUPPORTED")
    );
    let coverage = validated
        .events
        .iter()
        .find_map(|event| match event {
            ProtocolEvent::ScanCompleted(completed) => Some(&completed.coverage),
            _ => None,
        })
        .expect("scan coverage");
    assert!(
        coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-unsupported")
    );
}

#[test]
fn unsupported_edition_is_explicit_and_preserves_the_syntax_graph() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("unsupported-edition");
    write_minimal_crate(&root, "unsupported-edition", "pub struct SyntaxOnly;\n");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname='unsupported-edition'\nversion='0.1.0'\nedition='2099'\n",
    )
    .unwrap();

    let result = scan(&root).unwrap();
    if result.profile.properties["rust_hir_toolchain_status"] != "compatible" {
        assert_eq!(
            result.profile.properties["rust_hir_project_model"],
            "not-invoked"
        );
        return;
    }

    assert_eq!(
        result.profile.properties["rust_hir_project_model"],
        "unsupported"
    );
    assert_eq!(
        result.profile.properties["rust_hir_enable_gate"],
        "input-unsupported"
    );
    assert!(
        result
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_INPUT_UNSUPPORTED")
    );
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-unsupported")
    );
    assert!(result.nodes.iter().any(|node| node.kind == "file"));
    assert!(
        result
            .edges
            .iter()
            .all(|edge| edge.phase != Phase::Semantic)
    );
    assert!(
        !result
            .coverage
            .completeness
            .contains(&CompletenessLevel::SemanticComplete)
    );
}

#[test]
fn resolves_canonical_nested_modules_cfg_attr_paths_and_unlocked_ranges() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("module-resolution");
    for directory in ["src/left", "src/right"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "module-resolution"
version = "0.1.0"
edition = "2024"

[dependencies]
range-only = ">=1, <2"
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"mod left;
mod right;
#[cfg_attr(unix, path = "unix_impl.rs")]
mod platform;
pub use crate::left::common::Left;
pub use crate::right::common::Right;
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/left.rs"),
        r#"pub mod common;
pub use self::common::Left;
pub mod nested {
    pub use super::common::Left;
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/right.rs"),
        "pub mod common;\npub use self::common::Right;\n",
    )
    .unwrap();
    fs::write(root.join("src/left/common.rs"), "pub struct Left;\n").unwrap();
    fs::write(root.join("src/right/common.rs"), "pub struct Right;\n").unwrap();
    fs::write(
        root.join("src/unix_impl.rs"),
        "pub const KIND: &str = \"unix\";\n",
    )
    .unwrap();
    fs::write(
        root.join("src/platform.rs"),
        "pub const KIND: &str = \"default\";\n",
    )
    .unwrap();

    let result = scan(&root).unwrap();
    let assert_target_path =
        |specifier: &str, evidence_path: &str, module_path: &str, item: &str| {
            let site = result
                .sites
                .iter()
                .find(|site| {
                    site.specifier == specifier
                        && site.evidence[0].kind == EvidenceKind::Semantic
                        && site
                            .evidence
                            .iter()
                            .any(|evidence| evidence.path.as_deref() == Some(evidence_path))
                })
                .unwrap_or_else(|| panic!("missing {specifier} in {evidence_path}"));
            assert_eq!(site.resolution_status, ResolutionStatus::Resolved);
            assert_eq!(site.precision, Precision::Exact);
            assert_eq!(site.target_ids.len(), 1);
            let target = result
                .nodes
                .iter()
                .find(|node| node.id == site.target_ids[0])
                .expect("resolved import target");
            if let Some(resolver) = target.properties["resolver_identity"].as_str() {
                assert!(
                    resolver.ends_with(&format!("::crate::{module_path}::{item}")),
                    "unexpected semantic resolver {resolver}"
                );
            } else {
                assert_eq!(
                    target.properties["canonical_module_path"].as_str(),
                    Some(module_path)
                );
            }
        };
    assert_target_path("self::common::Left", "src/left.rs", "left::common", "Left");
    assert_target_path(
        "self::common::Right",
        "src/right.rs",
        "right::common",
        "Right",
    );
    assert_target_path("super::common::Left", "src/left.rs", "left::common", "Left");
    assert_target_path(
        "crate::left::common::Left",
        "src/lib.rs",
        "left::common",
        "Left",
    );
    assert_target_path(
        "crate::right::common::Right",
        "src/lib.rs",
        "right::common",
        "Right",
    );

    let platform_sites: Vec<_> = result
        .sites
        .iter()
        .filter(|site| {
            site.kind == "module_declaration"
                && site
                    .evidence
                    .iter()
                    .any(|evidence| evidence.path.as_deref() == Some("src/lib.rs"))
                && matches!(site.specifier.as_str(), "platform" | "unix_impl.rs")
        })
        .collect();
    assert_eq!(platform_sites.len(), 2);
    assert!(platform_sites.iter().all(|site| {
        site.resolution_status == ResolutionStatus::Resolved
            && site.condition.render().contains("rust.cfg.unix")
    }));
    assert!(
        platform_sites
            .iter()
            .any(|site| site.condition.render().contains("!("))
    );

    let range = result
        .sites
        .iter()
        .find(|site| site.kind == "cargo_dependency" && site.specifier == "range-only")
        .unwrap();
    assert_eq!(range.resolution_status, ResolutionStatus::External);
    assert_eq!(range.precision, Precision::Heuristic);
    assert!(
        range
            .reason
            .as_deref()
            .unwrap()
            .contains("not lock-resolved")
    );
}

#[test]
fn expands_default_feature_aliases_consistently_for_metadata_and_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("feature-profile");
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("optional-dep/src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        r#"[package]
name = "feature-profile"
version = "0.1.0"
edition = "2024"

[features]
default = ["full"]
full = ["json"]
json = ["dep:optional_dep"]

[dependencies]
optional_dep = { package = "optional-dep", path = "optional-dep", optional = true }
anyhow = "=1.0.103"
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        "#[cfg(feature = \"json\")] pub fn enabled() {}\n",
    )
    .unwrap();
    fs::write(
        root.join("optional-dep/Cargo.toml"),
        "[package]\nname='optional-dep'\nversion='0.1.0'\nedition='2024'\n",
    )
    .unwrap();
    fs::write(root.join("optional-dep/src/lib.rs"), "pub struct Value;\n").unwrap();
    fs::write(
        root.join("Cargo.lock"),
        r#"version = 4

[[package]]
name = "feature-profile"
version = "0.1.0"
dependencies = ["anyhow", "optional-dep"]

[[package]]
name = "anyhow"
version = "1.0.103"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "2a4385e2e34eb35d6b3efe798b9eb88096925d87726c0798709bf56d9ed84af3"

[[package]]
name = "optional-dep"
version = "0.1.0"
"#,
    )
    .unwrap();

    let metadata = scan(&root).unwrap();
    assert!(
        metadata
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "CARGO_METADATA_FROZEN")
    );
    assert_eq!(metadata.profile.features, ["default", "full", "json"]);
    assert!(metadata.profile.id.starts_with("profile:sha256:"));
    assert_eq!(
        metadata.profile.properties["requested_features"],
        serde_json::json!([])
    );
    assert_eq!(
        metadata.profile.properties["expanded_features"],
        serde_json::json!(["default", "full", "json"])
    );
    let metadata_condition = metadata
        .sites
        .iter()
        .find(|site| site.kind == "cargo_dependency" && site.specifier == "optional_dep")
        .unwrap()
        .condition
        .clone();
    assert!(metadata_condition.render().contains("rust.feature"));
    assert!(metadata_condition.render().contains("json"));

    fs::write(root.join("Cargo.lock"), "[[package").unwrap();
    let empty_path = temp.path().join("empty-path");
    fs::create_dir_all(&empty_path).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("feature-fallback")
        .env("PATH", &empty_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "fallback worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let fallback = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    assert!(
        fallback
            .diagnostics
            .values()
            .any(|diagnostic| diagnostic.code == "CARGO_METADATA_FALLBACK"),
        "diagnostics: {:?}",
        fallback
            .diagnostics
            .values()
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>()
    );
    let fallback_profile = fallback.profiles.values().next().unwrap();
    assert_eq!(fallback_profile.features, metadata.profile.features);
    assert_eq!(fallback_profile.id, metadata.profile.id);
    let fallback_condition = fallback
        .sites
        .values()
        .find(|site| site.kind == "cargo_dependency" && site.specifier == "optional_dep")
        .unwrap()
        .condition
        .clone();
    assert_eq!(fallback_condition, metadata_condition);
}

#[test]
fn graph_ids_are_independent_of_checkout_and_regenerated_lockfile() {
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    let first_root = first_temp.path().join("one");
    let second_root = second_temp.path().join("two");
    copy_tree(&fixture(), &first_root);
    copy_tree(&fixture(), &second_root);
    let first = scan(&first_root).unwrap();
    fs::remove_file(second_root.join("Cargo.lock")).unwrap();
    let second = scan(&second_root).unwrap();

    assert_eq!(
        first.profile.properties["crate_graph_source"],
        "confined-cargo-metadata"
    );
    assert_eq!(
        second.profile.properties["crate_graph_source"],
        "confined-cargo-metadata"
    );
    assert!(first.edges.iter().any(|edge| edge.phase == Phase::Semantic));
    assert!(
        second
            .edges
            .iter()
            .any(|edge| edge.phase == Phase::Semantic)
    );
    assert_eq!(
        first.nodes.iter().map(|node| &node.id).collect::<Vec<_>>(),
        second.nodes.iter().map(|node| &node.id).collect::<Vec<_>>()
    );
    assert_eq!(
        first.sites.iter().map(|site| &site.id).collect::<Vec<_>>(),
        second.sites.iter().map(|site| &site.id).collect::<Vec<_>>()
    );
    assert_eq!(
        first.edges.iter().map(|edge| &edge.id).collect::<Vec<_>>(),
        second.edges.iter().map(|edge| &edge.id).collect::<Vec<_>>()
    );
}

#[test]
fn metadata_fallback_is_explicit_and_checkout_stable() {
    let metadata_temp = tempfile::tempdir().unwrap();
    let first_temp = tempfile::tempdir().unwrap();
    let second_temp = tempfile::tempdir().unwrap();
    let metadata_root = metadata_temp.path().join("metadata");
    let first_root = first_temp.path().join("fallback-one");
    let second_root = second_temp.path().join("fallback-two");
    copy_tree(&fixture(), &metadata_root);
    copy_tree(&fixture(), &first_root);
    copy_tree(&fixture(), &second_root);
    fs::write(first_root.join("Cargo.lock"), "[[package").unwrap();
    fs::write(second_root.join("Cargo.lock"), "[[package").unwrap();

    let metadata = scan(&metadata_root).unwrap();
    let first = scan(&first_root).unwrap();
    let repeated = scan(&first_root).unwrap();
    let second = scan(&second_root).unwrap();
    assert!(
        metadata
            .edges
            .iter()
            .any(|edge| edge.phase == Phase::Semantic)
    );

    for fallback in [&first, &repeated, &second] {
        assert_eq!(
            fallback.profile.properties["crate_graph_source"],
            "static-manifest-fallback"
        );
        assert_eq!(
            fallback.profile.properties["rust_hir_status"],
            "not-invoked"
        );
        assert!(
            fallback
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "CARGO_METADATA_FALLBACK")
        );
        assert!(
            fallback
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "rust-hir-crate-graph-unavailable")
        );
        assert!(
            !fallback
                .nodes
                .iter()
                .any(|node| matches!(node.kind.as_str(), "symbol" | "type"))
        );
        assert!(
            !fallback
                .edges
                .iter()
                .any(|edge| edge.phase == Phase::Semantic)
        );
    }

    let graph_ids = |result: &depgraph_rust_worker::ScanResult| {
        let node_ids = result
            .nodes
            .iter()
            .map(|node| node.id.clone())
            .collect::<BTreeSet<_>>();
        let site_ids = result
            .sites
            .iter()
            .map(|site| site.id.clone())
            .collect::<BTreeSet<_>>();
        let edge_ids = result
            .edges
            .iter()
            .map(|edge| edge.id.clone())
            .collect::<BTreeSet<_>>();
        (node_ids, site_ids, edge_ids)
    };
    assert_eq!(graph_ids(&first), graph_ids(&repeated));
    assert_eq!(graph_ids(&first), graph_ids(&second));
    for candidate in [&repeated, &second] {
        assert_eq!(first.profile, candidate.profile);
        assert_eq!(first.nodes, candidate.nodes);
        assert_eq!(first.sites, candidate.sites);
        assert_eq!(first.edges, candidate.edges);
        assert_eq!(first.diagnostics, candidate.diagnostics);
        assert_eq!(first.files, candidate.files);
        assert_eq!(first.coverage, candidate.coverage);
    }
    let deterministic_events = |result: &depgraph_rust_worker::ScanResult| {
        build_events("deterministic-fallback-scan", result.clone())
            .unwrap()
            .into_iter()
            .skip(1)
            .map(|event| serde_json::to_value(event).unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        deterministic_events(&first),
        deterministic_events(&repeated)
    );
    assert_eq!(deterministic_events(&first), deterministic_events(&second));
}

#[test]
fn real_worker_stdout_passes_the_shared_validator() {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(fixture())
        .arg("--scan-id")
        .arg("cli-fixture")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    assert!(!validated.nodes.is_empty());
    assert!(!validated.sites.is_empty());
}

#[test]
fn binary_reports_protocol_version() {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        stdout.trim(),
        format!(
            "depgraph-rust-worker {ADAPTER_VERSION} (protocol 1.0; rust-analyzer {RUST_ANALYZER_CRATE_VERSION}; rust-analyzer-revision {RUST_ANALYZER_REVISION}; salsa {RUST_ANALYZER_SALSA_VERSION})"
        )
    );
}

#[test]
fn release_gate_environment_requires_the_exact_verified_value() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("release-gate");
    write_minimal_crate(&root, "release-gate", "pub struct Thing;\n");
    let sysroot = temp.path().join("rust-sysroot");
    write_attested_sysroot(&sysroot, |crate_name| format!("pub struct {crate_name};\n"));

    for (value, expected_gate, expected_sysroot, semantic_complete) in [
        (
            "release-gate-verified",
            "release-gate-verified",
            "attested",
            true,
        ),
        ("verified", "release-gate-pending", "unavailable", false),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
            .arg("--root")
            .arg(&root)
            .arg("--scan-id")
            .arg(format!("release-gate-{value}"))
            .env_remove("DEPGRAPH_PROFILE_CONFIG")
            .env("DEPGRAPH_RUST_RELEASE_GATE", value)
            .env("DEPGRAPH_RUST_SYSROOT_ROOT", &sysroot)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "release-gate worker failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout)).unwrap();
        let profile = validated.profiles.values().next().unwrap();
        assert_eq!(profile.properties["rust_hir_enable_gate"], expected_gate);
        assert_eq!(
            profile.properties["rust_hir_sysroot_status"],
            expected_sysroot
        );
        assert_eq!(
            profile.properties["rust_analyzer_version"],
            RUST_ANALYZER_CRATE_VERSION
        );
        assert_eq!(
            profile.properties["rust_analyzer_revision"],
            RUST_ANALYZER_REVISION
        );
        assert_eq!(
            profile.properties["rust_analyzer_salsa_version"],
            RUST_ANALYZER_SALSA_VERSION
        );
        assert_eq!(
            validated
                .events
                .iter()
                .find_map(|event| match event {
                    ProtocolEvent::ScanCompleted(completed) => Some(&completed.coverage),
                    _ => None,
                })
                .is_some_and(|coverage| coverage
                    .completeness
                    .contains(&CompletenessLevel::SemanticComplete)),
            semantic_complete
        );
    }
}

#[test]
fn hir_analyzes_a_repository_that_declares_another_rust_release_without_claiming_completeness() {
    let temp = tempfile::tempdir().unwrap();
    let sysroot = temp.path().join("rust-sysroot");
    write_attested_sysroot(&sysroot, |crate_name| format!("pub struct {crate_name};\n"));
    let root = temp.path().join("declared-toolchain");
    write_minimal_crate(
        &root,
        "declared-toolchain",
        "fn callee() {}\npub fn caller() { callee(); }\n",
    );

    // The first case shows whether this host has the verified toolchain.
    for (channel, semantic_complete) in [
        ("1.93.1", true),
        ("stable", false),
        ("1.93", false),
        ("1.94.0", false),
        ("1.101.0", false),
        ("nightly-2026-12-01", false),
    ] {
        // Rustup reads the same TOML from either file name.
        fs::write(
            root.join("rust-toolchain"),
            format!("[toolchain]\nchannel = \"{channel}\"\n"),
        )
        .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
            .arg("--root")
            .arg(&root)
            .arg("--scan-id")
            .arg("declared-toolchain")
            .env_remove("DEPGRAPH_PROFILE_CONFIG")
            .env("DEPGRAPH_RUST_RELEASE_GATE", "release-gate-verified")
            .env("DEPGRAPH_RUST_SYSROOT_ROOT", &sysroot)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{channel}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout))
            .unwrap_or_else(|error| panic!("{channel} stream must validate: {error}"));
        let profile = validated.profiles.values().next().unwrap();
        if channel == "1.93.1" && profile.properties["rust_hir_toolchain_status"] != "compatible" {
            // Hosts without the verified toolchain never reach the HIR backend.
            return;
        }
        assert_eq!(
            validated
                .edges
                .values()
                .filter(|edge| edge.kind == "calls")
                .count(),
            1,
            "{channel}"
        );
        let coverage = validated
            .events
            .iter()
            .find_map(|event| match event {
                ProtocolEvent::ProfileCompleted(completed) => Some(&completed.coverage),
                _ => None,
            })
            .unwrap();
        assert_eq!(
            coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete),
            semantic_complete,
            "{channel}"
        );
        let expected_reasons: &[&str] = if semantic_complete {
            &[]
        } else {
            &["rust-toolchain-differs-from-baseline"]
        };
        assert_eq!(coverage.reasons, expected_reasons, "{channel}");
    }
}

#[test]
fn semantic_complete_profile_keeps_syntax_sites_of_hir_refined_imports() {
    // A crate whose only `use` stays inside the crate reaches semantic-complete
    // with an attested sysroot. The syntax graph still holds the file-level
    // `rust_use` / `rust_reexport` site of each import that HIR refined, and
    // the validator used to reject that site as a leftover source fallback,
    // so `depgraph scan` failed with exit 3.
    let temp = tempfile::tempdir().unwrap();
    let sysroot = temp.path().join("rust-sysroot");
    write_attested_sysroot(&sysroot, |crate_name| format!("pub struct {crate_name};\n"));
    let reexport = temp.path().join("local-reexport");
    copy_tree(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/semantic-complete-local-use"),
        &reexport,
    );
    fs::write(
        reexport.join("src/lib.rs"),
        "pub mod config;\npub use config::Config as Settings;\npub fn z(_c: Settings) {}\n",
    )
    .unwrap();

    for (root, site_kind) in [
        (
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/semantic-complete-local-use"),
            "rust_use",
        ),
        (reexport, "rust_reexport"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
            .arg("--root")
            .arg(&root)
            .arg("--scan-id")
            .arg(format!("semantic-complete-{site_kind}"))
            .env_remove("DEPGRAPH_PROFILE_CONFIG")
            .env("DEPGRAPH_RUST_RELEASE_GATE", "release-gate-verified")
            .env("DEPGRAPH_RUST_SYSROOT_ROOT", &sysroot)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "worker failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout))
            .unwrap_or_else(|error| panic!("{site_kind} stream must validate: {error}"));
        let profile = validated.profiles.values().next().unwrap();
        if profile.properties["rust_hir_toolchain_status"] != "compatible" {
            // Hosts without the verified toolchain never reach the HIR backend.
            return;
        }
        let coverage = validated
            .events
            .iter()
            .find_map(|event| match event {
                ProtocolEvent::ProfileCompleted(completed) => Some(&completed.coverage),
                _ => None,
            })
            .unwrap();
        assert!(
            coverage
                .completeness
                .contains(&CompletenessLevel::SemanticComplete),
            "{site_kind}: {coverage:?}"
        );
        let spans_by_evidence = |kind: EvidenceKind| -> BTreeSet<_> {
            validated
                .sites
                .values()
                .filter(|site| site.kind == site_kind && site.evidence[0].kind == kind)
                .map(|site| (site.evidence[0].path.clone(), site.evidence[0].start_line))
                .collect()
        };
        let syntax = spans_by_evidence(EvidenceKind::Source);
        assert!(!syntax.is_empty(), "{site_kind}: syntax site is missing");
        assert_eq!(
            syntax,
            spans_by_evidence(EvidenceKind::Semantic),
            "{site_kind}"
        );
    }
}

/// Writes a minimal bundled sysroot that the worker accepts as attested when
/// it also receives the verified release gate.
fn write_attested_sysroot(sysroot: &Path, source: impl Fn(&str) -> String) {
    fs::create_dir(sysroot).unwrap();
    fs::write(
        sysroot.join("SOURCE.json"),
        serde_json::to_vec(&serde_json::json!({
            "contract_version": RUST_SYSROOT_CONTRACT_VERSION,
            "toolchain_version": RUST_TOOLCHAIN_BASELINE,
            "toolchain_commit": RUSTC_BASELINE_COMMIT,
            "component_version": RUST_SYSROOT_COMPONENT_VERSION,
            "source_layout": RUST_SYSROOT_SOURCE_LAYOUT,
            "acquisition": "rustup-component:rust-src",
            "normalized_root": "library",
            "license_expression": RUST_SYSROOT_LICENSE_EXPRESSION,
        }))
        .unwrap(),
    )
    .unwrap();
    for crate_name in ["core", "alloc", "std"] {
        let directory = sysroot.join("library").join(crate_name).join("src");
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("lib.rs"), source(crate_name)).unwrap();
    }
}

#[test]
fn sysroot_items_with_the_same_module_path_and_name_keep_distinct_identities() {
    // #564: `std::fs::read` and the `read` method of `impl Read for File` in
    // the same module used to share one sysroot identity, so the conflicting
    // node discarded the whole HIR graph of the scan.
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("sysroot-identity");
    write_minimal_crate(
        &root,
        "sysroot-identity",
        concat!(
            "use std::fs::{self, File, Read};\n",
            "pub fn run() -> u8 {\n",
            "    let mut file = File;\n",
            "    fs::read(\"input\") + file.read() + Read::read(&mut file)\n",
            "}\n",
        ),
    );
    let sysroot = temp.path().join("rust-sysroot");
    write_attested_sysroot(&sysroot, |crate_name| {
        if crate_name == "std" {
            concat!(
                "pub mod fs {\n",
                "    pub fn read(path: &str) -> u8 { 0 }\n",
                "    pub struct File;\n",
                "    pub trait Read {\n",
                "        fn read(&mut self) -> u8;\n",
                "    }\n",
                "    impl Read for File {\n",
                "        fn read(&mut self) -> u8 { 1 }\n",
                "    }\n",
                "}\n",
            )
            .to_owned()
        } else {
            format!("pub struct {crate_name};\n")
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("sysroot-identity")
        .env_remove("DEPGRAPH_PROFILE_CONFIG")
        .env("DEPGRAPH_RUST_RELEASE_GATE", "release-gate-verified")
        .env("DEPGRAPH_RUST_SYSROOT_ROOT", &sysroot)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout)).unwrap();
    let profile = validated.profiles.values().next().unwrap();
    if profile.properties["rust_hir_toolchain_status"] != "compatible" {
        // Hosts without the verified toolchain never reach the HIR backend.
        return;
    }
    assert_eq!(profile.properties["rust_hir_sysroot_status"], "attested");
    assert_ne!(
        profile.properties["rust_hir_status"],
        "failed",
        "HIR graph was discarded: {:?}",
        profile.properties.get("rust_hir_failure_stage")
    );
    let read_resolvers: BTreeSet<_> = validated
        .nodes
        .values()
        .filter(|node| {
            node.properties.get("bundled_sysroot") == Some(&serde_json::Value::Bool(true))
                && node.display_name.as_deref() == Some("read")
        })
        .map(|node| {
            node.properties["resolver_identity"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert!(
        read_resolvers.contains("rust-sysroot#std::crate::fs::read"),
        "{read_resolvers:?}"
    );
    assert!(
        read_resolvers.len() >= 2,
        "the free function and the method need distinct identities: {read_resolvers:?}"
    );
}

/// Resolver identities of the bundled sysroot `read` method of
/// `impl Read for File` after scanning a crate whose `lib.rs` is `source`.
/// `None` when the host has no verified toolchain for the HIR backend.
fn sysroot_impl_read_resolver(source: &str) -> Option<String> {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("sysroot-impl-owner");
    write_minimal_crate(&root, "sysroot-impl-owner", source);
    let sysroot = temp.path().join("rust-sysroot");
    write_attested_sysroot(&sysroot, |crate_name| {
        if crate_name == "std" {
            concat!(
                "pub mod fs {\n",
                "    pub struct File;\n",
                "    pub fn open() -> File { File }\n",
                "    pub trait Read {\n",
                "        fn read(&mut self) -> u8;\n",
                "    }\n",
                "    impl Read for File {\n",
                "        fn read(&mut self) -> u8 { 1 }\n",
                "    }\n",
                "}\n",
            )
            .to_owned()
        } else {
            format!("pub struct {crate_name};\n")
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("sysroot-impl-owner")
        .env_remove("DEPGRAPH_PROFILE_CONFIG")
        .env("DEPGRAPH_RUST_RELEASE_GATE", "release-gate-verified")
        .env("DEPGRAPH_RUST_SYSROOT_ROOT", &sysroot)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout)).unwrap();
    let profile = validated.profiles.values().next().unwrap();
    if profile.properties["rust_hir_toolchain_status"] != "compatible" {
        return None;
    }
    let resolvers: Vec<_> = validated
        .nodes
        .values()
        .filter(|node| {
            node.properties.get("bundled_sysroot") == Some(&serde_json::Value::Bool(true))
                && node.display_name.as_deref() == Some("read")
        })
        .map(|node| {
            node.properties["resolver_identity"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    assert_eq!(resolvers.len(), 1, "{resolvers:?}");
    resolvers.into_iter().next()
}

#[test]
fn sysroot_impl_item_identity_does_not_depend_on_earlier_type_references() {
    // The impl owner of a sysroot method must not change with whether the
    // scanned crate named the self type before calling the method.
    let named = sysroot_impl_read_resolver(concat!(
        "use std::fs::{File, Read};\n",
        "pub fn run() -> u8 {\n",
        "    let mut file: File = std::fs::open();\n",
        "    file.read()\n",
        "}\n",
    ));
    let unnamed = sysroot_impl_read_resolver(concat!(
        "use std::fs::Read;\n",
        "pub fn run() -> u8 {\n",
        "    let mut file = std::fs::open();\n",
        "    file.read()\n",
        "}\n",
    ));
    assert_eq!(named, unnamed);
}

fn worker_profile(profile_config: &str) -> depgraph_protocol::Profile {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(fixture())
        .arg("--scan-id")
        .arg("profile-fixture")
        .env("DEPGRAPH_PROFILE_CONFIG", profile_config)
        .output()
        .unwrap();
    assert!(output.status.success());
    validate_ndjson(Cursor::new(output.stdout))
        .unwrap()
        .profiles
        .into_values()
        .next()
        .unwrap()
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let destination_path = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &destination_path);
        } else {
            fs::copy(entry.path(), destination_path).unwrap();
        }
    }
}

fn write_minimal_crate(root: &Path, package_name: &str, source: &str) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!("[package]\nname='{package_name}'\nversion='0.1.0'\nedition='2024'\n"),
    )
    .unwrap();
    fs::write(
        root.join("Cargo.lock"),
        format!("version = 4\n\n[[package]]\nname = \"{package_name}\"\nversion = \"0.1.0\"\n"),
    )
    .unwrap();
    fs::write(root.join("src/lib.rs"), source).unwrap();
}

#[test]
fn worker_binary_accepts_syntax_only_hir_mode_and_marks_the_profile() {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(fixture())
        .arg("--scan-id")
        .arg("syntax-only-mode")
        .arg("--hir-mode")
        .arg("syntax-only")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "syntax-only worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let validated = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    assert!(
        validated
            .diagnostics
            .values()
            .any(|diagnostic| diagnostic.code == "RUST_HIR_MEMORY_BUDGET_SYNTAX_ONLY")
    );
    let profile = validated.profiles.values().next().unwrap();
    assert_eq!(profile.properties["rust_hir_mode"], "syntax-only");
    assert_eq!(profile.properties["rust_hir_status"], "not-invoked");
}

#[test]
fn worker_binary_rejects_an_unknown_hir_mode() {
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(fixture())
        .arg("--scan-id")
        .arg("unknown-mode")
        .arg("--hir-mode")
        .arg("partial")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn syntax_only_import_evidence_records_the_target_binding_and_alias() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("imports");
    write_minimal_crate(
        &root,
        "imports",
        "pub mod model;\npub use model::Thing;\nuse model::Other as Renamed;\nuse model::*;\nextern crate alloc as heap;\n",
    );
    fs::write(
        root.join("src/model.rs"),
        "pub struct Thing;\npub struct Other;\n",
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("syntax-only-imports")
        .arg("--hir-mode")
        .arg("syntax-only")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "syntax-only worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_ndjson(Cursor::new(output.stdout)).unwrap();
    let properties = |kind: &str, specifier: &str| {
        let site = validated
            .sites
            .values()
            .find(|site| site.kind == kind && site.specifier == specifier)
            .unwrap_or_else(|| panic!("missing {kind} site {specifier}"));
        let evidence = &site.evidence[0];
        assert_eq!(evidence.extractor, "rust-static");
        serde_json::to_value(&evidence.properties).unwrap()
    };
    // Issue #566: the syntax adapter records the same import facts as the HIR
    // adapter, so the agent tools can name the imported binding.
    assert_eq!(
        properties("rust_reexport", "model::Thing"),
        serde_json::json!({"target_specifier": "model::Thing", "glob": false, "reexport": true})
    );
    assert_eq!(
        properties("rust_use", "model::Other as Renamed"),
        serde_json::json!({"target_specifier": "model::Other", "glob": false, "reexport": false, "alias": "Renamed"})
    );
    // Like the HIR adapter, a glob keeps the written `*` in its target.
    assert_eq!(
        properties("rust_use", "model::*"),
        serde_json::json!({"target_specifier": "model::*", "glob": true, "reexport": false})
    );
    assert_eq!(
        properties("extern_crate", "alloc as heap"),
        serde_json::json!({"target_specifier": "alloc", "alias": "heap"})
    );
}

#[test]
fn issue_577_file_asset_and_crate_root_nodes_record_their_repository_path() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("paths");
    write_minimal_crate(
        &root,
        "paths",
        "pub mod model;\npub const DATA: &str = include_str!(\"data.txt\");\ninclude!(\"../generated/items.in\");\n",
    );
    fs::write(root.join("src/model.rs"), "pub struct Thing;\n").unwrap();
    fs::write(root.join("src/data.txt"), "payload").unwrap();
    // Not a `.rs` file, so the `include!` target is not an inventoried source
    // file and the include site creates its own file node.
    fs::create_dir_all(root.join("generated")).unwrap();
    fs::write(root.join("generated/items.in"), "pub struct Generated;\n").unwrap();

    let result = scan(&root).unwrap();

    let located: Vec<_> = result
        .nodes
        .iter()
        .filter(|node| node.locator.starts_with("file:"))
        .collect();
    for expected in [
        "src/lib.rs",
        "src/model.rs",
        "src/data.txt",
        "generated/items.in",
    ] {
        assert!(
            located
                .iter()
                .any(|node| node.locator == format!("file:{expected}")),
            "missing file node {expected}: {located:?}"
        );
    }
    // core health (hotspot location, churn, path prefixes, unused-file
    // locations) and the Agent DTO read the path from properties only.
    for node in &located {
        assert_eq!(
            node.properties.get("path").and_then(|path| path.as_str()),
            node.locator.strip_prefix("file:"),
            "{} {} must carry its repository-relative path",
            node.kind,
            node.locator
        );
    }
    let asset = located
        .iter()
        .find(|node| node.locator == "file:src/data.txt")
        .unwrap();
    assert_eq!(asset.kind, "asset");
    assert_eq!(asset.properties["included_by_macro"], "include_str");
    let included = located
        .iter()
        .find(|node| node.locator == "file:generated/items.in")
        .unwrap();
    assert_eq!(included.kind, "file");
    assert_eq!(included.properties["included_by_macro"], "include");

    let crate_root = result
        .nodes
        .iter()
        .find(|node| {
            node.kind == "module"
                && node.properties.get("crate_root") == Some(&serde_json::json!(true))
        })
        .unwrap();
    // A module's `source_path` is the file that declares it: the crate root
    // declares itself, and `mod model;` is declared in `src/lib.rs`.
    assert_eq!(crate_root.properties["source_path"], "src/lib.rs");
    let child = result
        .nodes
        .iter()
        .find(|node| {
            node.kind == "module"
                && node.properties.get("canonical_module_path") == Some(&serde_json::json!("model"))
        })
        .unwrap();
    assert_eq!(child.properties["source_path"], "src/lib.rs");
}

/// Serializes the stream the worker binary writes for a scan that shares
/// site evidence with its edges.
fn shared_evidence_stream(root: &Path, hir_mode: HirMode) -> Vec<String> {
    let shared = scan_with_options_for_emit(root, None, hir_mode).unwrap();
    let mut lines = Vec::new();
    write_events("shared-evidence", shared, |event| {
        lines.push(serde_json::to_string(event)?);
        Ok(())
    })
    .unwrap();
    lines
}

fn unshared_evidence_stream(root: &Path, hir_mode: HirMode) -> Vec<String> {
    let unshared = scan_with_options(root, None, hir_mode).unwrap();
    let mut lines = Vec::new();
    emit_events("shared-evidence", unshared, |event| {
        lines.push(serde_json::to_string(&event)?);
        Ok(())
    })
    .unwrap();
    lines
}

#[test]
fn issue_578_shared_site_evidence_keeps_the_event_stream_byte_identical() {
    for (root, hir_mode) in [
        (semantic_fixture(), HirMode::Full),
        (fixture(), HirMode::Full),
        (fixture(), HirMode::SyntaxOnly),
        (security_fixture(), HirMode::Full),
    ] {
        let shared = scan_with_options_for_emit(&root, None, hir_mode).unwrap();
        let shared_edges = shared
            .edges
            .iter()
            .filter(|edge| edge.site_id.is_some() && edge.evidence.is_empty())
            .count();
        let site_edges = shared
            .edges
            .iter()
            .filter(|edge| edge.site_id.is_some())
            .count();
        assert!(
            shared_edges > 0,
            "{} shares no site evidence",
            root.display()
        );
        assert_eq!(
            shared_edges,
            site_edges,
            "every site-linked edge of {} shares its site's evidence",
            root.display()
        );

        let expected = unshared_evidence_stream(&root, hir_mode);
        let actual = shared_evidence_stream(&root, hir_mode);
        assert_eq!(actual.len(), expected.len(), "{}", root.display());
        for (actual, expected) in actual.iter().zip(&expected) {
            assert_eq!(actual, expected, "{}", root.display());
        }
        validate_ndjson(Cursor::new(expected.join("\n") + "\n")).unwrap();

        // The owning `emit_events` sink produces the same stream from the
        // shared form as the borrowing writer.
        let mut owned = Vec::new();
        emit_events("shared-evidence", shared, |event| {
            owned.push(serde_json::to_string(&event)?);
            Ok(())
        })
        .unwrap();
        assert_eq!(owned, expected, "{}", root.display());
    }
}

#[test]
fn issue_578_only_in_memory_validation_accepts_edges_that_share_site_evidence() {
    let shared = scan_with_options_for_emit(&semantic_fixture(), None, HirMode::Full).unwrap();
    let nodes: BTreeMap<_, _> = shared
        .nodes
        .iter()
        .map(|node| (node.id.clone(), node.clone()))
        .collect();
    let edges: BTreeMap<_, _> = shared
        .edges
        .iter()
        .map(|edge| (edge.id.clone(), edge.clone()))
        .collect();
    let mut sites: BTreeMap<_, _> = shared
        .sites
        .iter()
        .map(|site| (site.id.clone(), site.clone()))
        .collect();
    validate_semantic_graph_maps_with_shared_site_evidence(&nodes, &edges, &sites).unwrap();
    // The wire contract still requires every edge to carry its own evidence.
    let strict = validate_semantic_graph_maps(&nodes, &edges, &sites).unwrap_err();
    assert!(
        strict
            .to_string()
            .contains("must include at least one evidence item"),
        "{strict}"
    );

    // A shared edge is checked against the evidence it would be emitted with:
    // dropping the span from a semantic site's primary evidence fails both
    // the site and its edges.
    let semantic_site = sites
        .values_mut()
        .find(|site| {
            site.evidence
                .first()
                .is_some_and(|evidence| evidence.kind == EvidenceKind::Semantic)
        })
        .unwrap();
    semantic_site.evidence[0].start_line = None;
    validate_semantic_graph_maps_with_shared_site_evidence(&nodes, &edges, &sites).unwrap_err();
}

fn compact_evidence_stream(root: &Path, hir_mode: HirMode) -> Vec<ProtocolEvent> {
    let compact = scan_with_options_for_emit(root, None, hir_mode).unwrap();
    let mut events = Vec::new();
    write_events_with_encoding(
        "shared-evidence",
        compact,
        EvidenceEncoding::Compact,
        |event| {
            events.push(event.clone());
            Ok(())
        },
    )
    .unwrap();
    events
}

const HIR_SHARED_EVIDENCE_PROPERTIES: [&str; 4] = [
    "active_cfg_source",
    "backend",
    "rust_analyzer_revision",
    "rust_analyzer_version",
];

fn canonical_lines(events: impl IntoIterator<Item = ProtocolEvent>, compact: bool) -> Vec<String> {
    let mut validator = ProtocolValidator::for_safe_scan();
    let mut decoder = CompactEvidenceDecoder::new();
    for event in events {
        if compact {
            validator.push_compact(&mut decoder, event).unwrap();
        } else {
            validator.push(event).unwrap();
        }
    }
    validator
        .finish()
        .unwrap()
        .events
        .iter()
        .map(|event| serde_json::to_string(event).unwrap())
        .collect()
}

#[test]
fn issue_578_compact_evidence_stream_decodes_to_the_full_stream() {
    for (root, hir_mode) in [
        (semantic_fixture(), HirMode::Full),
        (fixture(), HirMode::Full),
        (fixture(), HirMode::SyntaxOnly),
        (security_fixture(), HirMode::Full),
    ] {
        let full = unshared_evidence_stream(&root, hir_mode);
        let compact = compact_evidence_stream(&root, hir_mode);
        let compact_lines: Vec<String> = compact
            .iter()
            .map(|event| serde_json::to_string(event).unwrap())
            .collect();
        let full_bytes: usize = full.iter().map(String::len).sum();
        let compact_bytes: usize = compact_lines.iter().map(String::len).sum();
        assert!(
            compact_bytes < full_bytes,
            "{}: compact {compact_bytes} >= full {full_bytes}",
            root.display()
        );

        // On the wire, every site-linked edge leaves its evidence to its site,
        // and no evidence item repeats the properties the profile declares.
        let mut site_edges = 0;
        for event in &compact {
            match event {
                ProtocolEvent::ProfileDeclared(declared) => {
                    assert_eq!(
                        declared.profile.properties[EVIDENCE_ENCODING_PROPERTY],
                        COMPACT_EVIDENCE_ENCODING_V1
                    );
                    let defaults: Vec<EvidencePropertyDefaults> = serde_json::from_value(
                        declared.profile.properties[EVIDENCE_PROPERTY_DEFAULTS_PROPERTY].clone(),
                    )
                    .unwrap();
                    assert_eq!(defaults.len(), 1);
                    assert_eq!(defaults[0].extractor, "rust-analyzer-hir");
                    assert_eq!(
                        defaults[0].properties.keys().collect::<Vec<_>>(),
                        HIR_SHARED_EVIDENCE_PROPERTIES.iter().collect::<Vec<_>>()
                    );
                }
                ProtocolEvent::EdgeUpsert(upsert) => {
                    if upsert.edge.site_id.is_some() {
                        site_edges += 1;
                        assert!(upsert.edge.evidence.is_empty(), "{}", upsert.edge.id);
                    }
                    for item in &upsert.edge.evidence {
                        for key in HIR_SHARED_EVIDENCE_PROPERTIES {
                            assert!(!item.properties.contains_key(key), "{}", upsert.edge.id);
                        }
                    }
                }
                ProtocolEvent::DependencySite(site) => {
                    for item in &site.site.evidence {
                        for key in HIR_SHARED_EVIDENCE_PROPERTIES {
                            assert!(!item.properties.contains_key(key), "{}", site.site.id);
                        }
                    }
                }
                _ => {}
            }
        }
        assert!(site_edges > 0, "{}", root.display());

        // Decoding restores the full stream exactly, and a consumer that did
        // not ask for the encoding rejects it.
        let decoded = canonical_lines(compact, true);
        let expected = canonical_lines(
            full.iter().map(|line| serde_json::from_str(line).unwrap()),
            false,
        );
        assert_eq!(decoded.len(), expected.len(), "{}", root.display());
        for (decoded, expected) in decoded.iter().zip(&expected) {
            assert_eq!(decoded, expected, "{}", root.display());
        }
        validate_ndjson(Cursor::new(compact_lines.join("\n") + "\n")).unwrap_err();
    }
}

#[test]
fn issue_578_hir_evidence_holds_shared_properties_once_per_result() {
    let compact = scan_with_options_for_emit(&semantic_fixture(), None, HirMode::Full).unwrap();
    let hir_items = compact
        .sites
        .iter()
        .flat_map(|site| &site.evidence)
        .chain(compact.edges.iter().flat_map(|edge| &edge.evidence))
        .filter(|item| item.extractor == "rust-analyzer-hir")
        .collect::<Vec<_>>();
    assert!(!hir_items.is_empty());
    for item in hir_items {
        for key in HIR_SHARED_EVIDENCE_PROPERTIES {
            assert!(!item.properties.contains_key(key));
        }
    }
    // The public scan API still returns every property on every item.
    let full = scan(&semantic_fixture()).unwrap();
    assert!(full.evidence_property_defaults.is_empty());
    let mut checked = 0;
    for item in full
        .sites
        .iter()
        .flat_map(|site| &site.evidence)
        .chain(full.edges.iter().flat_map(|edge| &edge.evidence))
        .filter(|item| item.extractor == "rust-analyzer-hir")
    {
        assert_eq!(item.properties["backend"], "rust-analyzer-library");
        assert_eq!(
            item.properties["rust_analyzer_revision"],
            RUST_ANALYZER_REVISION
        );
        assert_eq!(
            item.properties["rust_analyzer_version"],
            RUST_ANALYZER_CRATE_VERSION
        );
        assert_eq!(
            item.properties["active_cfg_source"],
            "profile.rust_hir_active_cfg_by_crate"
        );
        checked += 1;
    }
    assert!(checked > 0);
}

#[test]
fn single_pass_hir_resolves_cross_file_generics_closures_and_module_scope_aliases() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("single-pass-cross-file");
    write_minimal_crate(
        &root,
        "single-pass-cross-file-fixture",
        "pub mod a_caller;\npub mod z_provider;\n",
    );
    fs::write(
        root.join("src/a_caller.rs"),
        r#"use std::mem::size_of as mod_size;

pub fn block_only() -> usize {
    use std::mem::align_of as block_align;
    let _ = block_align::<u32>();
    0
}

pub fn run(input: u32) -> usize {
    let boxed = crate::z_provider::Boxed(input);
    let _ = crate::z_provider::generic_id::<u32>(input);
    let _ = boxed.convert::<u64>();
    let fp: fn(u32) -> u32 = crate::z_provider::helper;
    let _ = fp(input);
    let local_closure = |x: u32| crate::z_provider::helper(x);
    let _ = local_closure(input);
    mod_size::<u32>()
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/z_provider.rs"),
        r#"pub struct Boxed<T>(pub T);

impl<T> Boxed<T> {
    pub fn convert<U>(&self) -> usize {
        0
    }
}

pub fn generic_id<T>(value: T) -> T {
    value
}

pub fn helper(x: u32) -> u32 {
    x + 1
}
"#,
    )
    .unwrap();

    let result = scan(&root).unwrap();
    assert_ne!(result.profile.properties["rust_hir_status"], "failed");

    let node = |id: &str| {
        result
            .nodes
            .iter()
            .find(|node| node.id == id)
            .unwrap_or_else(|| panic!("missing node {id}"))
    };
    let caller_site = |specifier: &str| {
        result
            .sites
            .iter()
            .find(|site| {
                site.kind == "call"
                    && site.specifier == specifier
                    && site
                        .evidence
                        .iter()
                        .any(|ev| ev.path.as_deref() == Some("src/a_caller.rs"))
            })
            .unwrap_or_else(|| panic!("missing call site `{specifier}` in src/a_caller.rs"))
    };

    let generic_fn_call = caller_site("crate::z_provider::generic_id");
    assert_eq!(
        generic_fn_call.resolution_status,
        ResolutionStatus::Resolved
    );
    assert_eq!(generic_fn_call.target_ids.len(), 1);
    assert_eq!(
        node(&generic_fn_call.target_ids[0]).properties["symbol_kind"],
        "function_instance"
    );

    let generic_method_call = caller_site("convert");
    assert_eq!(
        generic_method_call.resolution_status,
        ResolutionStatus::Resolved
    );
    assert_eq!(generic_method_call.target_ids.len(), 1);
    assert_eq!(
        node(&generic_method_call.target_ids[0]).properties["symbol_kind"],
        "function_instance"
    );

    let fp_call = caller_site("fp");
    assert_eq!(fp_call.resolution_status, ResolutionStatus::Candidates);
    assert_eq!(fp_call.target_ids.len(), 1);
    assert_eq!(
        node(&fp_call.target_ids[0]).display_name.as_deref(),
        Some("helper")
    );

    let closure_call = caller_site("local_closure");
    assert_eq!(closure_call.resolution_status, ResolutionStatus::Resolved);
    assert_eq!(closure_call.target_ids.len(), 1);
    assert_eq!(
        node(&closure_call.target_ids[0]).properties["symbol_kind"],
        "closure"
    );

    let mod_alias_call = caller_site("mod_size");
    assert_eq!(mod_alias_call.resolution_status, ResolutionStatus::External);
    assert_eq!(mod_alias_call.target_ids.len(), 1);
    assert_eq!(node(&mod_alias_call.target_ids[0]).kind, "external_system");

    let block_alias_call = caller_site("block_align");
    assert_eq!(
        block_alias_call.resolution_status,
        ResolutionStatus::Unresolved
    );
}

#[test]
fn circular_mod_declarations_terminate_cleanly() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("circular-mod");
    write_minimal_crate(
        &root,
        "circular-mod",
        concat!(
            "#[cfg(any())]\n",
            "mod lib;\n",
            "mod a;\n",
            "pub fn root() {}\n",
        ),
    );
    fs::write(
        root.join("src/a.rs"),
        "#[path = \"b.rs\"]\nmod b;\npub fn a() {}\n",
    )
    .unwrap();
    fs::write(
        root.join("src/b.rs"),
        "#[path = \"a.rs\"]\nmod a;\npub fn b() {}\n",
    )
    .unwrap();

    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("circular-mod")
        .env_remove("DEPGRAPH_PROFILE_CONFIG")
        .env("DEPGRAPH_RUST_SYNTAX_ONLY", "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "circular mod worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout)).unwrap();
    let file_paths: BTreeSet<&str> = validated
        .nodes
        .values()
        .filter(|node| node.kind == "file")
        .filter_map(|node| node.properties["path"].as_str())
        .collect();
    assert!(file_paths.contains("src/lib.rs"));
    assert!(file_paths.contains("src/a.rs"));
    assert!(file_paths.contains("src/b.rs"));
}

#[test]
fn repeated_sysroot_generic_function_calls_keep_identical_resolution() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("sysroot-generic-repeat");
    write_minimal_crate(
        &root,
        "sysroot-generic-repeat",
        concat!(
            "use std::mem::drop;\n",
            "pub fn first(x: u8) { drop(x); }\n",
            "pub fn second(y: u8) { drop(y); }\n",
        ),
    );
    let sysroot = temp.path().join("rust-sysroot");
    write_attested_sysroot(&sysroot, |crate_name| {
        if crate_name == "std" {
            "pub mod mem { pub fn drop<T>(_value: T) {} }\n".to_owned()
        } else {
            format!("pub struct {crate_name};\n")
        }
    });

    let output = Command::new(env!("CARGO_BIN_EXE_depgraph-rust-worker"))
        .arg("--root")
        .arg(&root)
        .arg("--scan-id")
        .arg("sysroot-generic-repeat")
        .env_remove("DEPGRAPH_PROFILE_CONFIG")
        .env("DEPGRAPH_RUST_RELEASE_GATE", "release-gate-verified")
        .env("DEPGRAPH_RUST_SYSROOT_ROOT", &sysroot)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "worker failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let validated = validate_safe_semantic_ndjson(Cursor::new(output.stdout)).unwrap();
    let profile = validated.profiles.values().next().unwrap();
    if profile.properties["rust_hir_toolchain_status"] != "compatible" {
        return;
    }
    assert_eq!(profile.properties["rust_hir_sysroot_status"], "attested");
    assert_eq!(
        profile.properties["rust_hir_status"],
        "import-type-call-graph-emitted"
    );

    let drop_calls: Vec<_> = validated
        .sites
        .values()
        .filter(|site| site.kind == "call" && site.specifier == "drop")
        .collect();
    assert_eq!(
        drop_calls.len(),
        2,
        "expected both calls to std::mem::drop to be recorded"
    );
    assert_eq!(drop_calls[0].resolution_status, ResolutionStatus::Resolved);
    assert_eq!(
        drop_calls[0].resolution_status,
        drop_calls[1].resolution_status
    );
    assert_eq!(drop_calls[0].target_ids.len(), 1);
    assert_eq!(drop_calls[0].target_ids, drop_calls[1].target_ids);
}

fn write_files(root: &Path, files: &[(&str, &str)]) {
    for (rel_path, text) in files {
        let path = root.join(rel_path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
}

fn node_locator<'a>(result: &'a depgraph_rust_worker::ScanResult, id: &str) -> &'a str {
    let node = result.nodes.iter().find(|node| node.id == id);
    node.expect("node").locator.as_str()
}

/// Every out-of-line `mod` declaration as `file: specifier -> targets`.
fn module_declarations(result: &depgraph_rust_worker::ScanResult) -> Vec<String> {
    let mut declarations: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.kind == "module_declaration")
        .map(|site| {
            let mut targets: Vec<_> = site
                .target_ids
                .iter()
                .map(|id| node_locator(result, id))
                .collect();
            targets.sort_unstable();
            format!(
                "{}: {} -> {}",
                site.evidence[0].path.as_deref().expect("evidence path"),
                site.specifier,
                targets.join(" | ")
            )
        })
        .collect();
    declarations.sort();
    declarations
}

#[test]
fn issue_794_module_files_follow_how_rustc_loaded_the_declaring_file() {
    let temp = tempfile::tempdir().unwrap();
    // `cargo check --all-targets` accepts these files.
    write_files(
        temp.path(),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[lib]\npath = \"src/app.rs\"\n",
            ),
            (
                "src/app.rs",
                r##"pub mod r#type;
pub mod a;
#[path = "plat/unix.rs"] pub mod plat;
pub mod inl { #[path = "p.rs"] pub mod p; pub mod r#plain; }
#[path = "moved"] pub mod inline_dir { pub mod m; }
pub mod deep;
pub fn calls() { r#type::t(); plat::inner::i(); inl::p::p(); inline_dir::m::m(); deep::lib::leaf::leaf(); }
"##,
            ),
            ("src/type.rs", "pub fn t() {}\n"),
            (
                "src/a.rs",
                r##"pub mod inl { #[path = "q.rs"] pub mod q; }
#[path = "beside_a.rs"] pub mod beside;
#[path = "a_moved"] pub mod inline_dir { pub mod n; }
"##,
            ),
            ("src/a/inl/q.rs", "pub fn q() {}\n"),
            ("src/beside_a.rs", "pub fn b() {}\n"),
            ("src/a_moved/n.rs", "pub fn n() {}\n"),
            ("src/inl/p.rs", "pub fn p() {}\n"),
            ("src/inl/plain.rs", "pub fn p() {}\n"),
            ("src/moved/m.rs", "pub fn m() {}\n"),
            ("src/plat/unix.rs", "pub mod inner;\n"),
            ("src/plat/inner.rs", "pub fn i() {}\n"),
            ("src/deep/mod.rs", "pub mod lib;\n"),
            ("src/deep/lib.rs", "pub mod leaf;\n"),
            ("src/deep/lib/leaf.rs", "pub fn leaf() {}\n"),
            // The file that a rule based on the file name would choose.
            ("src/deep/leaf.rs", "pub fn wrong() {}\n"),
            (
                "src/bin/tool.rs",
                "mod helper;\nfn main() { helper::h(); }\n",
            ),
            ("src/bin/helper/mod.rs", "pub fn h() {}\n"),
            (
                "tests/api.rs",
                "mod common;\n#[test] fn t() { common::setup(); }\n",
            ),
            (
                "tests/common/mod.rs",
                "pub fn setup() { app::r#type::t(); }\n",
            ),
        ],
    );
    let result = scan(temp.path()).unwrap();
    assert_eq!(
        module_declarations(&result),
        [
            "src/a.rs: beside_a.rs -> file:src/beside_a.rs",
            "src/a.rs: n -> file:src/a_moved/n.rs",
            "src/a.rs: q.rs -> file:src/a/inl/q.rs",
            "src/app.rs: a -> file:src/a.rs",
            "src/app.rs: deep -> file:src/deep/mod.rs",
            "src/app.rs: m -> file:src/moved/m.rs",
            "src/app.rs: p.rs -> file:src/inl/p.rs",
            "src/app.rs: plain -> file:src/inl/plain.rs",
            "src/app.rs: plat/unix.rs -> file:src/plat/unix.rs",
            "src/app.rs: type -> file:src/type.rs",
            "src/bin/tool.rs: helper -> file:src/bin/helper/mod.rs",
            "src/deep/lib.rs: leaf -> file:src/deep/lib/leaf.rs",
            "src/deep/mod.rs: lib -> file:src/deep/lib.rs",
            "src/plat/unix.rs: inner -> file:src/plat/inner.rs",
            "tests/api.rs: common -> file:tests/common/mod.rs",
        ]
    );
    let missing_owners: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "RUST_HIR_SEMANTIC_MODULE_OWNER_MISSING")
        .collect();
    assert!(missing_owners.is_empty(), "{missing_owners:?}");
    let resolved_calls = result
        .sites
        .iter()
        .filter(|site| site.kind == "call" && site.resolution_status == ResolutionStatus::Resolved)
        .fold(BTreeMap::new(), |mut counts, site| {
            let path = site.evidence[0].path.as_deref().expect("evidence path");
            *counts.entry(path).or_insert(0) += 1;
            counts
        });
    assert_eq!(
        resolved_calls,
        BTreeMap::from([("src/app.rs", 5), ("src/bin/tool.rs", 1)])
    );
}

#[test]
fn issue_794_a_file_used_as_root_and_module_keeps_both_candidates() {
    let temp = tempfile::tempdir().unwrap();
    write_files(
        temp.path(),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[[bin]]\nname = \"tool\"\npath = \"src/tool.rs\"\n",
            ),
            ("src/lib.rs", "pub mod tool;\n"),
            ("src/tool.rs", "mod part;\npub fn main() {}\n"),
            ("src/part.rs", "pub fn of_root() {}\n"),
            ("src/tool/part.rs", "pub fn of_module() {}\n"),
        ],
    );
    let result = scan(temp.path()).unwrap();
    assert_eq!(
        module_declarations(&result),
        [
            "src/lib.rs: tool -> file:src/tool.rs",
            "src/tool.rs: part -> file:src/part.rs | file:src/tool/part.rs",
        ]
    );
    let shared = result
        .sites
        .iter()
        .find(|site| site.kind == "module_declaration" && site.specifier == "part")
        .expect("shared declaration");
    assert_eq!(shared.resolution_status, ResolutionStatus::Candidates);
}

#[test]
fn issue_794_paths_through_a_raw_module_name_reach_its_file() {
    let temp = tempfile::tempdir().unwrap();
    write_files(
        temp.path(),
        &[
            (
                "Cargo.toml",
                "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
            ),
            (
                "src/lib.rs",
                "pub mod r#type;\npub mod r#match { pub mod arm; }\npub mod user;\n",
            ),
            ("src/type.rs", "pub struct Foo;\n"),
            ("src/match/arm.rs", "pub struct Arm;\n"),
            (
                "src/user.rs",
                "use crate::r#type::Foo;\nuse crate::r#match::arm::Arm;\npub fn f(_: Foo, _: Arm) {}\n",
            ),
        ],
    );
    let result = scan(temp.path()).unwrap();
    let imported_file = |specifier: &str| {
        let site = result
            .sites
            .iter()
            .find(|site| {
                site.specifier == specifier && site.evidence[0].kind == EvidenceKind::Source
            })
            .unwrap_or_else(|| panic!("missing source import {specifier}"));
        assert_eq!(site.resolution_status, ResolutionStatus::Resolved);
        node_locator(&result, &site.target_ids[0])
    };
    assert_eq!(imported_file("crate::r#type::Foo"), "file:src/type.rs");
    assert_eq!(
        imported_file("crate::r#match::arm::Arm"),
        "file:src/match/arm.rs"
    );
}

/// Workspace of `a`, whose `u` calls `dep::f`, and `b`, whose manifest and
/// root source the caller chooses.
fn write_workspace_with_sibling(root: &Path, sibling_manifest: &str, sibling_source: &str) {
    for directory in ["a/src", "b/src"] {
        fs::create_dir_all(root.join(directory)).unwrap();
    }
    for (path, text) in [
        (
            "Cargo.toml",
            "[workspace]\nresolver = \"3\"\nmembers = [\"a\", \"b\"]\n",
        ),
        (
            "a/Cargo.toml",
            "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        ),
        ("a/src/lib.rs", "mod dep;\npub fn u() { dep::f(); }\n"),
        ("a/src/dep.rs", "pub fn f() {}\n"),
        ("b/Cargo.toml", sibling_manifest),
        ("b/src/lib.rs", sibling_source),
    ] {
        fs::write(root.join(path), text).unwrap();
    }
}

/// Paths and specifiers of the calls that HIR resolved to one symbol.
fn resolved_calls(result: &depgraph_rust_worker::ScanResult) -> Vec<(&str, &str)> {
    let mut calls: Vec<_> = result
        .sites
        .iter()
        .filter(|site| site.kind == "call" && site.resolution_status == ResolutionStatus::Resolved)
        .map(|site| {
            (
                site.evidence[0].path.as_deref().unwrap(),
                site.specifier.as_str(),
            )
        })
        .collect();
    calls.sort_unstable();
    calls
}

const SIBLING_MANIFEST: &str = "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2024\"\n";

#[test]
fn issue_797_unset_cfg_names_do_not_stop_the_workspace_hir() {
    for source in [
        "#[cfg_attr(docsrs, doc(cfg(unix)))] pub fn g() {}\n",
        "#[cfg(not(clippy))] pub fn g() {}\n",
        "#[cfg_attr(rustfmt, rustfmt::skip)] pub fn g() {}\n",
        "#[cfg(not(rust_analyzer))] pub fn g() {}\n",
        "#[cfg(loom)] pub fn g() {}\n",
        "#[cfg(target_has_atomic_primitive_alignment = \"64\")] pub fn g() {}\n",
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(temp.path(), SIBLING_MANIFEST, source);
        let result = scan(temp.path()).unwrap();
        assert_eq!(
            resolved_calls(&result),
            [("a/src/lib.rs", "dep::f")],
            "{source}"
        );
        assert_eq!(result.profile.properties["rust_hir_project_model"], "ready");
        assert_eq!(
            result.profile.properties["rust_hir_project_crate_count"], 2,
            "{source}"
        );
        assert_eq!(
            result
                .diagnostics
                .iter()
                .filter(|diagnostic| diagnostic.code == "RUST_HIR_CUSTOM_CFG_UNSET")
                .count(),
            usize::from(source.contains("loom")),
            "{source}"
        );
    }
}

#[test]
fn issue_797_build_script_cfg_leaves_out_only_its_package() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "#[cfg(has_fast_path)] pub fn g() {}\npub fn h() { k(); }\nfn k() {}\n",
    );
    fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
    let result = scan(temp.path()).unwrap();
    assert_eq!(resolved_calls(&result), [("a/src/lib.rs", "dep::f")]);
    let left_out: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "RUST_HIR_PACKAGE_CFG_UNDETERMINED")
        .collect();
    assert_eq!(left_out.len(), 1);
    assert_eq!(left_out[0].path.as_deref(), Some("b/src/lib.rs"));
    assert!(left_out[0].message.contains("has_fast_path"));
    assert!(
        result
            .coverage
            .reasons
            .iter()
            .any(|reason| reason == "rust-hir-project-model-incomplete")
    );
    assert!(
        result
            .nodes
            .iter()
            .any(|node| { node.kind == "file" && node.locator == "file:b/src/lib.rs" })
    );
}

#[test]
fn issue_797_a_left_out_package_keeps_the_files_other_packages_compile() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "#[cfg(has_fast_path)] pub fn g() {}\n",
    );
    for (path, text) in [
        ("b/build.rs", "fn main() {}\n"),
        (
            "a/src/lib.rs",
            "#[path = \"../../b/src/shared/mod.rs\"] mod shared;\npub fn u() { shared::f(); }\n",
        ),
    ] {
        fs::write(temp.path().join(path), text).unwrap();
    }
    fs::create_dir(temp.path().join("b/src/shared")).unwrap();
    fs::write(
        temp.path().join("b/src/shared/mod.rs"),
        "mod nested;\npub fn f() { nested::n(); }\n",
    )
    .unwrap();
    fs::write(
        temp.path().join("b/src/shared/nested.rs"),
        "pub fn n() {}\n",
    )
    .unwrap();
    let result = scan(temp.path()).unwrap();
    assert_eq!(resolved_calls(&result), [("a/src/lib.rs", "shared::f")]);

    // The nested file belongs to `b`, but `a` compiles it with the cfg output
    // of its own build script.
    fs::rename(
        temp.path().join("b/build.rs"),
        temp.path().join("a/build.rs"),
    )
    .unwrap();
    fs::write(
        temp.path().join("b/src/shared/nested.rs"),
        "#[cfg(has_fast_path)] pub fn n() {}\n",
    )
    .unwrap();
    let result = scan(temp.path()).unwrap();
    let left_out: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|diagnostic| diagnostic.code == "RUST_HIR_PACKAGE_CFG_UNDETERMINED")
        .collect();
    assert_eq!(left_out.len(), 1);
    assert_eq!(left_out[0].path.as_deref(), Some("b/src/shared/nested.rs"));
    assert!(left_out[0].message.starts_with("package a "));
}

/// `RUST_HIR_*` diagnostics about cfg values, as `code path`.
fn cfg_diagnostics(result: &depgraph_rust_worker::ScanResult) -> Vec<String> {
    let mut found: Vec<_> = result
        .diagnostics
        .iter()
        .filter(|diagnostic| {
            matches!(
                diagnostic.code.as_str(),
                "RUST_HIR_CUSTOM_CFG_UNSET"
                    | "RUST_HIR_COMPILER_CFG_ASSUMED"
                    | "RUST_HIR_PACKAGE_CFG_UNDETERMINED"
                    | "RUST_HIR_INPUT_UNSUPPORTED"
                    | "RUST_HIR_CRATE_GRAPH_UNAVAILABLE"
            )
        })
        .map(|diagnostic| {
            format!(
                "{} {}",
                diagnostic.code,
                diagnostic.path.as_deref().unwrap_or_default()
            )
        })
        .collect();
    found.sort();
    found
}

#[test]
fn issue_797_dependency_conditions_report_the_cfg_names_they_assume() {
    for build_script in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(
            temp.path(),
            &format!(
                "{SIBLING_MANIFEST}[target.'cfg(loom)'.dependencies]\na = {{ path = \"../a\" }}\n"
            ),
            "pub fn g() {}\n",
        );
        if build_script {
            fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
        }
        let result = scan(temp.path()).unwrap();
        assert_eq!(
            cfg_diagnostics(&result),
            ["RUST_HIR_CUSTOM_CFG_UNSET b/Cargo.toml"],
            "build script: {build_script}"
        );
        assert!(
            result
                .coverage
                .reasons
                .iter()
                .any(|reason| reason == "rust-hir-cfg-assumed")
        );
    }
}

#[test]
fn issue_797_a_custom_cfg_that_cannot_change_the_model_is_not_reported() {
    let dependency = |section: &str, optional: &str| {
        format!(
            "{SIBLING_MANIFEST}[target.'cfg(loom)'.{section}]\na = {{ path = \"../a\"{optional} }}\n"
        )
    };
    let loom = ["RUST_HIR_CUSTOM_CFG_UNSET b/Cargo.toml"];
    for (manifest, source, expected) in [
        (
            SIBLING_MANIFEST.to_owned(),
            "#[cfg(all(test, loom))] pub fn g() {}\n",
            &[][..],
        ),
        (
            SIBLING_MANIFEST.to_owned(),
            "#[cfg(all(loom, test))] pub fn g() {}\n",
            &[],
        ),
        (
            SIBLING_MANIFEST.to_owned(),
            "#[cfg(any(not(test), loom))] pub fn g() {}\n",
            &[],
        ),
        (
            SIBLING_MANIFEST.to_owned(),
            "#[cfg_attr(test, cfg(loom))] pub fn g() {}\n",
            &[],
        ),
        (
            SIBLING_MANIFEST.to_owned(),
            "#[cfg(any(test, loom))] pub fn g() {}\n",
            &loom,
        ),
        (
            SIBLING_MANIFEST.to_owned(),
            "#[cfg(all(not(test), loom))] pub fn g() {}\n",
            &loom,
        ),
        (dependency("dev-dependencies", ""), "pub fn g() {}\n", &[]),
        (dependency("build-dependencies", ""), "pub fn g() {}\n", &[]),
        (
            dependency("dependencies", ", optional = true"),
            "pub fn g() {}\n",
            &[],
        ),
        (dependency("dependencies", ""), "pub fn g() {}\n", &loom),
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(temp.path(), &manifest, source);
        let result = scan(temp.path()).unwrap();
        assert_eq!(cfg_diagnostics(&result), expected, "{manifest}{source}");
    }
}

#[test]
fn issue_797_cfg_in_code_that_is_not_compiled_does_not_leave_out_its_package() {
    let unknown = "#[cfg(has_x)] pub fn x() {}\n";
    for (name, lib, file, left_out) in [
        (
            "inactive file",
            "#[cfg(windows)] mod win;\n",
            "win.rs",
            false,
        ),
        (
            "inactive inline module",
            "#[cfg(windows)] mod w { #[cfg(has_x)] fn x() {} }\n",
            "",
            false,
        ),
        (
            "inactive sibling",
            "#[cfg(windows)] #[cfg(has_x)] fn x() {}\n",
            "",
            false,
        ),
        (
            "inactive statement",
            "pub fn f() { #[cfg(windows)] { if cfg!(has_x) {} } }\n",
            "",
            false,
        ),
        ("undeclared file", "pub fn f() {}\n", "old.rs", false),
        ("active file", "#[cfg(unix)] mod nix;\n", "nix.rs", true),
        (
            "active sibling",
            "#[cfg(unix)] #[cfg(has_x)] fn x() {}\n",
            "",
            true,
        ),
        (
            "file that a macro declares",
            "macro_rules! m { ($($t:tt)*) => { $($t)* } }\nm! { mod hidden; }\n",
            "hidden.rs",
            true,
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(temp.path(), SIBLING_MANIFEST, lib);
        fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
        if !file.is_empty() {
            fs::write(temp.path().join("b/src").join(file), unknown).unwrap();
        }
        let result = scan(temp.path()).unwrap();
        let expected: Vec<_> = left_out
            .then(|| {
                let path = if file.is_empty() { "lib.rs" } else { file };
                format!("RUST_HIR_PACKAGE_CFG_UNDETERMINED b/src/{path}")
            })
            .into_iter()
            .collect();
        assert_eq!(cfg_diagnostics(&result), expected, "{name}");
    }
}

#[test]
fn issue_797_a_module_below_an_inactive_file_is_not_checked() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(temp.path(), SIBLING_MANIFEST, "mod win;\n");
    fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
    fs::create_dir(temp.path().join("b/src/win")).unwrap();
    fs::write(
        temp.path().join("b/src/win.rs"),
        "#![cfg(windows)]\nmod low;\n",
    )
    .unwrap();
    fs::write(
        temp.path().join("b/src/win/low.rs"),
        "#[cfg(has_x)] fn x() {}\n",
    )
    .unwrap();
    assert_eq!(
        cfg_diagnostics(&scan(temp.path()).unwrap()),
        Vec::<String>::new()
    );
}

#[test]
fn issue_797_included_files_and_modules_of_a_custom_lib_path_are_checked() {
    let library_path = format!("{SIBLING_MANIFEST}[lib]\npath = \"src/b.rs\"\n");
    let unknown = "#[cfg(has_x)] pub fn x() {}\n";
    for (manifest, root, root_text, file) in [
        (
            SIBLING_MANIFEST,
            "src/lib.rs",
            "include!(\"../shared/t.rs\");\n",
            "shared/t.rs",
        ),
        (
            SIBLING_MANIFEST,
            "src/lib.rs",
            "pub fn f() { let _ = include!(\"../shared/t.rs\"); }\n",
            "shared/t.rs",
        ),
        (&library_path, "src/b.rs", "mod ops;\n", "src/ops.rs"),
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(temp.path(), manifest, "");
        let sibling = temp.path().join("b");
        fs::remove_file(sibling.join("src/lib.rs")).unwrap();
        fs::create_dir(sibling.join("shared")).unwrap();
        fs::write(sibling.join("build.rs"), "fn main() {}\n").unwrap();
        fs::write(sibling.join(root), root_text).unwrap();
        fs::write(sibling.join(file), unknown).unwrap();
        assert_eq!(
            cfg_diagnostics(&scan(temp.path()).unwrap()),
            [format!("RUST_HIR_PACKAGE_CFG_UNDETERMINED b/{file}")],
            "{root_text}"
        );
    }
}

#[test]
fn issue_797_files_outside_the_module_tree_are_checked() {
    let expanded_include = concat!(
        "#[rustc_builtin_macro] macro_rules! include { () => {} }\n",
        "macro_rules! items { ($($t:tt)*) => { $($t)* } }\n",
        "items! { include!(\"imp.rs\"); }\n",
    );
    let unknown_item = "#[cfg(has_x)] pub fn x() {}\n";
    for (root, file) in [
        ("mod imp;\n", "#![cfg(has_x)]\npub fn x() {}\n"),
        (
            "pub fn f() { #[path = \"imp.rs\"] mod imp; }\n",
            unknown_item,
        ),
        (expanded_include, unknown_item),
    ] {
        for (build_script, code) in [
            (true, "RUST_HIR_PACKAGE_CFG_UNDETERMINED b/src/imp.rs"),
            (false, "RUST_HIR_CUSTOM_CFG_UNSET b/Cargo.toml"),
        ] {
            let temp = tempfile::tempdir().unwrap();
            write_workspace_with_sibling(temp.path(), SIBLING_MANIFEST, root);
            fs::write(temp.path().join("b/src/imp.rs"), file).unwrap();
            if build_script {
                fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
            }
            assert_eq!(
                cfg_diagnostics(&scan(temp.path()).unwrap()),
                [code],
                "{root}"
            );
        }
    }
}

#[test]
fn issue_797_a_module_file_with_its_own_cfg_is_checked_wherever_it_is() {
    let declared_by_macro = concat!(
        "macro_rules! items { ($($t:tt)*) => { $($t)* } }\n",
        "items! { mod imp; }\n",
    );
    for (root, root_text, file) in [
        ("src/lib.rs", declared_by_macro, "src/imp.rs"),
        (
            "src/lib.rs",
            "mod outer { #[path = \"os.rs\"] pub mod imp; }\n",
            "src/outer/os.rs",
        ),
        (
            "src/bin/tool.rs",
            "mod imp;\nfn main() {}\n",
            "src/bin/imp.rs",
        ),
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(temp.path(), SIBLING_MANIFEST, "");
        let sibling = temp.path().join("b");
        fs::write(sibling.join("build.rs"), "fn main() {}\n").unwrap();
        fs::create_dir(sibling.join("src/bin")).unwrap();
        fs::create_dir(sibling.join("src/outer")).unwrap();
        fs::write(sibling.join(root), root_text).unwrap();
        fs::write(sibling.join(file), "#![cfg(has_x)]\npub fn x() {}\n").unwrap();
        assert_eq!(
            cfg_diagnostics(&scan(temp.path()).unwrap()),
            [format!("RUST_HIR_PACKAGE_CFG_UNDETERMINED b/{file}")],
            "{root_text}"
        );
    }
}

#[test]
fn issue_797_an_inactive_file_beside_a_compiled_module_is_not_checked() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "#[cfg(windows)] mod imp;\nmod net;\n",
    );
    let sibling = temp.path().join("b");
    fs::write(sibling.join("build.rs"), "fn main() {}\n").unwrap();
    fs::create_dir(sibling.join("src/net")).unwrap();
    fs::write(sibling.join("src/net.rs"), "mod imp;\n").unwrap();
    fs::write(sibling.join("src/net/imp.rs"), "pub fn y() {}\n").unwrap();
    fs::write(sibling.join("src/imp.rs"), "#[cfg(has_x)] pub fn x() {}\n").unwrap();
    let result = scan(temp.path()).unwrap();
    assert_eq!(result.profile.properties["rust_hir_project_crate_count"], 2);
    assert_eq!(cfg_diagnostics(&result), Vec::<String>::new());
}

#[test]
fn issue_797_a_macro_call_does_not_make_inactive_modules_compiled() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "macro_rules! items { ($($t:tt)*) => { $($t)* } }\nitems! { pub fn f() {} }\n#[cfg(windows)] mod win;\n",
    );
    let sibling = temp.path().join("b");
    fs::write(sibling.join("build.rs"), "fn main() {}\n").unwrap();
    fs::create_dir(sibling.join("src/win")).unwrap();
    fs::write(sibling.join("src/win.rs"), "mod low;\n").unwrap();
    fs::write(
        sibling.join("src/win/low.rs"),
        "#[cfg(has_x)] pub fn x() {}\n",
    )
    .unwrap();
    let result = scan(temp.path()).unwrap();
    assert_eq!(result.profile.properties["rust_hir_project_crate_count"], 2);
    assert_eq!(cfg_diagnostics(&result), Vec::<String>::new());
}

#[test]
fn issue_797_a_module_that_only_a_macro_declares_actively_is_checked() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "macro_rules! items { ($($t:tt)*) => { $($t)* } }\n#[cfg(windows)] mod os;\nitems! { #[cfg(unix)] mod os; }\n",
    );
    let sibling = temp.path().join("b");
    fs::write(sibling.join("build.rs"), "fn main() {}\n").unwrap();
    fs::write(sibling.join("src/os.rs"), "#[cfg(has_x)] pub fn x() {}\n").unwrap();
    assert_eq!(
        cfg_diagnostics(&scan(temp.path()).unwrap()),
        ["RUST_HIR_PACKAGE_CFG_UNDETERMINED b/src/os.rs"]
    );
}

#[test]
fn issue_797_modules_below_a_file_of_another_package_are_checked() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "#[path = \"../../a/src/shared/api.rs\"] pub mod api;\n",
    );
    fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
    let shared = temp.path().join("a/src/shared");
    fs::create_dir(&shared).unwrap();
    fs::write(shared.join("api.rs"), "pub mod nested;\n").unwrap();
    fs::write(shared.join("nested.rs"), "#[cfg(has_x)] pub fn x() {}\n").unwrap();
    assert_eq!(
        cfg_diagnostics(&scan(temp.path()).unwrap()),
        ["RUST_HIR_PACKAGE_CFG_UNDETERMINED a/src/shared/nested.rs"]
    );
}

#[test]
fn issue_797_an_inactive_crate_root_cfg_does_not_stop_the_workspace_hir() {
    for source in [
        "#![cfg(windows)]\n#![cfg_attr(has_x, allow(dead_code))]\n",
        "#[cfg(has_x)] #[cfg(windows)] extern crate alloc;\n",
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(temp.path(), SIBLING_MANIFEST, source);
        fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
        let result = scan(temp.path()).unwrap();
        assert_eq!(
            result.profile.properties["rust_hir_project_crate_count"], 2,
            "{source}"
        );
        assert_eq!(cfg_diagnostics(&result), Vec::<String>::new(), "{source}");
    }
}

#[test]
fn issue_797_uses_of_a_left_out_package_are_unresolved() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "pub struct T;\npub fn q() {}\n#[cfg(has_x)] fn x() {}\n",
    );
    fs::write(temp.path().join("b/build.rs"), "fn main() {}\n").unwrap();
    fs::write(
        temp.path().join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nb = { path = \"../b\" }\n",
    )
    .unwrap();
    fs::write(
        temp.path().join("a/src/lib.rs"),
        "use b::q as imported;\npub fn u(_: b::T) { b::q(); imported(); }\n",
    )
    .unwrap();
    let result = scan(temp.path()).unwrap();
    assert_eq!(result.profile.properties["rust_hir_project_crate_count"], 1);
    let uses: Vec<_> = result
        .sites
        .iter()
        .filter(|site| matches!(site.kind.as_str(), "call" | "type_use"))
        .map(|site| {
            (
                site.kind.as_str(),
                site.specifier.as_str(),
                site.resolution_status,
            )
        })
        .collect();
    for (kind, specifier) in [("call", "b::q"), ("call", "imported"), ("type_use", "b::T")] {
        assert!(
            uses.contains(&(kind, specifier, ResolutionStatus::Unresolved)),
            "{kind} {specifier}: {uses:#?}"
        );
    }
}

#[test]
fn issue_797_a_cfg_newer_than_the_baseline_compiler_is_reported() {
    for (key, expected) in [
        (
            "target_has_atomic_primitive_alignment",
            vec!["RUST_HIR_COMPILER_CFG_ASSUMED b/Cargo.toml"],
        ),
        ("target_has_atomic_equal_alignment", Vec::new()),
    ] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(
            temp.path(),
            SIBLING_MANIFEST,
            &format!("#[cfg({key} = \"64\")] pub fn g() {{}}\n"),
        );
        let result = scan(temp.path()).unwrap();
        assert_eq!(cfg_diagnostics(&result), expected, "{key}");
        assert_eq!(
            result.profile.properties["rust_hir_project_crate_count"], 2,
            "{key}"
        );
    }
}

#[test]
fn issue_797_only_files_of_loaded_targets_decide_whether_a_package_is_loaded() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "pub fn h() { k(); }\nfn k() {}\n",
    );
    fs::create_dir(temp.path().join("b/benches")).unwrap();
    fs::create_dir(temp.path().join("common")).unwrap();
    for (path, text) in [
        // The default mode builds neither the build script nor the bench, and
        // the model does not load a file outside every package.
        (
            "b/build.rs",
            "#[path = \"src/for_build.rs\"] mod for_build;\nfn main() {}\n",
        ),
        (
            "b/src/for_build.rs",
            "#[cfg(has_fast_path)] pub fn g() {}\n",
        ),
        (
            "b/benches/speed.rs",
            "#[cfg(has_fast_path)] fn g() {}\nfn main() {}\n",
        ),
        (
            "a/src/lib.rs",
            "mod dep;\n#[path = \"../../common/s.rs\"] mod s;\npub fn u() { dep::f(); }\n",
        ),
        ("common/s.rs", "#[cfg(version(\"1.80\"))] pub fn f() {}\n"),
    ] {
        fs::write(temp.path().join(path), text).unwrap();
    }
    let result = scan(temp.path()).unwrap();
    assert_eq!(cfg_diagnostics(&result), Vec::<String>::new());
    assert_eq!(
        resolved_calls(&result),
        [("a/src/lib.rs", "dep::f"), ("b/src/lib.rs", "k")]
    );
}

#[test]
fn issue_797_a_shared_file_keeps_the_syntax_sites_of_its_left_out_package() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "#[cfg(has_fast_path)] pub fn g() {}\npub struct Config;\nmod shared;\n",
    );
    for (path, text) in [
        ("b/build.rs", "fn main() {}\n"),
        ("b/src/shared.rs", "pub fn f(_: crate::Config) {}\n"),
        (
            "a/src/lib.rs",
            "pub struct Config;\n#[path = \"../../b/src/shared.rs\"] mod shared;\npub fn u() { shared::f(Config); }\n",
        ),
    ] {
        fs::write(temp.path().join(path), text).unwrap();
    }
    let result = scan(temp.path()).unwrap();
    assert_eq!(resolved_calls(&result), [("a/src/lib.rs", "shared::f")]);
    let type_uses: Vec<_> = result
        .sites
        .iter()
        .filter(|site| {
            site.kind == "type_use" && site.evidence[0].path.as_deref() == Some("b/src/shared.rs")
        })
        .collect();
    assert_eq!(type_uses.len(), 1);
    assert_eq!(type_uses[0].evidence[0].kind, EvidenceKind::Source);
    let target = result
        .nodes
        .iter()
        .find(|node| node.id == type_uses[0].target_ids[0])
        .expect("target of the type use");
    assert_eq!(
        target.properties["source_path"], "b/src/lib.rs",
        "{target:?}"
    );
}

#[test]
fn issue_797_a_module_that_only_a_macro_and_an_unloaded_target_declare_is_checked() {
    let temp = tempfile::tempdir().unwrap();
    write_workspace_with_sibling(
        temp.path(),
        SIBLING_MANIFEST,
        "macro_rules! m { ($($t:tt)*) => { $($t)* } }\nm! { mod nix; }\n",
    );
    fs::create_dir(temp.path().join("b/benches")).unwrap();
    for (path, text) in [
        ("b/build.rs", "fn main() {}\n"),
        ("b/src/nix.rs", "#[cfg(has_x)] pub fn x() {}\n"),
        (
            "b/benches/speed.rs",
            "#[path = \"../src/nix.rs\"] mod nix;\nfn main() {}\n",
        ),
    ] {
        fs::write(temp.path().join(path), text).unwrap();
    }
    assert_eq!(
        cfg_diagnostics(&scan(temp.path()).unwrap()),
        ["RUST_HIR_PACKAGE_CFG_UNDETERMINED b/src/nix.rs"]
    );
}

#[test]
fn issue_798_unlinkable_libraries_emit_the_same_calls_as_a_library() {
    for crate_type in ["lib", "cdylib", "staticlib"] {
        let temp = tempfile::tempdir().unwrap();
        write_workspace_with_sibling(
            temp.path(),
            &format!(
                "{SIBLING_MANIFEST}[lib]\ncrate-type = [\"{crate_type}\"]\n[dependencies]\na = {{ path = \"../a\" }}\n"
            ),
            "#[unsafe(no_mangle)] pub extern \"C\" fn start() { a::u(); }\n",
        );
        let result = scan(temp.path()).unwrap();
        assert_eq!(
            resolved_calls(&result),
            [("a/src/lib.rs", "dep::f"), ("b/src/lib.rs", "a::u")],
            "{crate_type}"
        );
    }
}
