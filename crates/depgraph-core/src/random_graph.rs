//! Random graphs for properties of what reads a store.

use serde_json::{Value, json};

use crate::{property_testing::Choices, service_graph::MAX_UNRESOLVED_EVIDENCE_PER_SITE};

pub(crate) const PROFILES: [&str; 4] = ["web:base", "web:child", "rust:base", "rust:other"];

/// Events of a graph with every kind of record a query reads: sites of
/// each resolution status, repeated specifiers, several phases, profiles
/// that share one effective profile, and evidence of several kinds.
pub(crate) fn random_graph(random: &mut Choices) -> Vec<Value> {
    let mut events = PROFILES
        .iter()
        .map(|id| {
            json!({"event":"profile_declared","profile":{
                "id":id,"language":&id[..id.find(':').expect("prefix")],
                "target":if *id == "web:child" {"browser"} else {"node"},
                "features":[],"environment":{},
                "properties":if *id == "web:child" {
                    json!({"parent_profile_id":"web:base"})
                } else {
                    json!({})
                }
            }})
        })
        .collect::<Vec<_>>();
    let nodes = 24 + random.below(24);
    let kinds = [
        "file",
        "symbol",
        "type",
        "route",
        "external_system",
        "unknown_target",
        "package_instance",
    ];
    let node_kinds = (0..nodes)
        .map(|node| {
            if node < kinds.len() {
                kinds[node]
            } else {
                // A resolved site cannot target the other kinds.
                random.pick(&["file", "symbol", "type", "route", "package_instance"])
            }
        })
        .collect::<Vec<_>>();
    for (node, kind) in node_kinds.iter().enumerate() {
        // Display names repeat, which makes some selectors ambiguous.
        let name = format!("name{}", random.below(nodes));
        events.push(json!({"event":"node_upsert","node":{
        "id":format!("{kind}:{node}"),"kind":kind,
        "locator":format!("src/{node}.ts"),"display_name":name,
        "properties":{
            "path":format!("src/{node}.ts"),"name":name,"version":"1",
            "package_manager":random.pick(&["npm", ""]),
            "canonical_identity":{"resolver_identity":format!("resolver {name}")}
        }}}));
    }
    let id = |node: usize| format!("{}:{node}", node_kinds[node]);
    let evidence = |random: &mut Choices, kinds: &[&str]| {
        // More than an owner may have in `impact` is rare.
        let lines = if random.below(400) == 399 {
            MAX_UNRESOLVED_EVIDENCE_PER_SITE + 1
        } else {
            1 + random.below(2)
        };
        (0..lines)
            .map(|line| {
                json!({"kind":random.pick(kinds),"extractor":"test",
                    "extractor_version":"1","path":"src/a.ts","start_line":line + 1,
                    "start_column":1,"end_line":line + 1,"end_column":2,
                    "properties":{"build_run_id":"run"}})
            })
            .collect::<Vec<_>>()
    };
    let condition = |random: &mut Choices| match random.below(3) {
        0 => json!({"op":"all","conditions":[]}),
        1 => json!({"op":"eq","key":"os","value":"linux"}),
        _ => json!({"op":"eq","key":"os","value":"macos"}),
    };
    let mut edges = Vec::new();
    for site in 0..40 + random.below(60) {
        let source = id(random.below(nodes));
        let profile = random.pick(&PROFILES);
        let (status, targets) = match random.below(8) {
            0 => ("external", vec![id(4)]),
            1 | 2 => ("unresolved", vec![id(5)]),
            3 => {
                let first = random.below(nodes - 1);
                ("candidates", vec![id(first), id(first + 1)])
            }
            _ => {
                let target = 6 + random.below(nodes - 6);
                ("resolved", vec![id(target)])
            }
        };
        let condition = condition(random);
        let evidence = evidence(random, &["source", "semantic", "build"]);
        for (number, target) in targets.iter().enumerate() {
            edges.push(json!({"event":"edge_upsert","edge":{
                "id":format!("edge:{site}:{number}"),"site_id":format!("site:{site}"),
                "source":source,"target":target,
                "kind":random.pick(&["imports", "calls", "contains"]),
                "phase":random.pick(&["static", "semantic", "build"]),
                "environment":"node","profile_id":profile,"resolution_status":status,
                "precision":"exact","condition":condition,"generated":false,
                "evidence":evidence}}));
        }
        events.push(json!({"event":"dependency_site","site":{
            "id":format!("site:{site}"),"source":source,
            "kind":random.pick(&["import", "call"]),
            "specifier":format!("./{}", random.below(3)),"profile_id":profile,
            "resolution_status":status,"precision":"exact","condition":condition,
            "target_ids":targets,"reason":"reason","evidence":evidence}}));
    }
    for edge in 0..random.below(12) {
        edges.push(json!({"event":"edge_upsert","edge":{
            "id":format!("edge:plain:{edge}"),"site_id":null,
            "source":id(random.below(nodes)),"target":id(random.below(nodes)),
            "kind":random.pick(&["contains", "declares"]),"phase":"static",
            "environment":"node","profile_id":random.pick(&PROFILES),
            "resolution_status":"resolved","precision":"exact",
            "condition":condition(random),"generated":false,
            "evidence":evidence(random, &["source"])}}));
    }
    events.extend(edges);
    let coverage = |profile: Option<&str>| {
        let [resolved, candidates, external, unresolved] =
            ["resolved", "candidates", "external", "unresolved"].map(|status| {
                events
                    .iter()
                    .map(|event| &event["site"])
                    .filter(|site| site["resolution_status"] == status)
                    .filter(|site| profile.is_none_or(|id| site["profile_id"] == id))
                    .count()
            });
        json!({
            "profiles":if profile.is_some() { 1 } else { PROFILES.len() },
            "files_discovered":0,"files_analyzed":0,"files_skipped":0,
            "dependency_sites":resolved + candidates + external + unresolved,
            "resolved":resolved,"candidates":candidates,"external":external,
            "unresolved":unresolved,"unsupported_syntax":0,"project_code_executed":false,
            "completeness":["syntax-complete"],"reasons":[]
        })
    };
    let mut completions = PROFILES
        .iter()
        .map(
            |id| json!({"event":"profile_completed","profile_id":id,"coverage":coverage(Some(id))}),
        )
        .collect::<Vec<_>>();
    completions.push(json!({"event":"scan_completed","coverage":coverage(None)}));
    events.extend(completions);
    number_events(&mut events, "web");
    events
}

/// Makes `events` the scan of one adapter in this order.
pub(crate) fn number_events(events: &mut [Value], adapter: &str) {
    for (at, event) in events.iter_mut().enumerate() {
        event["scan_id"] = json!("scan");
        event["adapter"] = json!(adapter);
        event["seq"] = json!(at + 1);
    }
}
