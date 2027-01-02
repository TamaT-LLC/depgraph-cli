//! Lossless dependency projection: declaration usage and its structural owners.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use depgraph_store::{
    EdgeRecord, GraphSnapshot, HealthInputIdentity, HealthWorkBudget, MANIFEST_SITE_KINDS,
    NodeRecord, Store, is_declaration_site_kind, rust_crate_name,
};

use crate::analysis_plan::web_import_package_name;

use super::dependency::{
    aliased_targets, canonical_manifest_scope, is_cargo_node, is_go_module_path, is_npm_package,
    is_package_declaration, is_python_distribution, needs_declaration_evidence, package_directory,
    package_name, usage_key,
};

/// The names under which packages are requested.
#[derive(Default)]
struct RequestedPackages {
    exact: BTreeSet<String>,
    /// Go modules, which also request every package below them.
    modules: BTreeSet<String>,
}

impl RequestedPackages {
    fn contains(&self, package: &str) -> bool {
        self.exact.contains(package)
            || package
                .match_indices('/')
                .any(|(index, _)| self.modules.contains(&package[..index]))
    }
}

/// Keep the same usage keys as the full analyzer, including Go subpackages,
/// requested module paths from replacement targets, the crates that Rust code
/// names, and the workspace packages that Web imports name. Structural traversal
/// stops only at a valid direct manifest scope, exactly as the analyzer does.
pub(super) fn load(
    store: &Store,
    identity: &HealthInputIdentity,
    budget: &mut dyn HealthWorkBudget,
) -> Result<GraphSnapshot> {
    let (mut snapshot, usage) = store.load_health_dependency_metadata(identity, budget)?;
    let mut requested = RequestedPackages::default();
    let mut requested_targets = BTreeSet::new();
    let mut crate_names = BTreeSet::new();
    let mut retained = BTreeSet::new();
    let mut unlocated = Vec::new();
    let mut workspace_packages = BTreeSet::new();
    // Metadata arrives in node-ID order.
    let metadata_node = |id: &str| {
        let nodes = &snapshot.nodes;
        let index = nodes.binary_search_by(|node| node.id.as_str().cmp(id));
        index.ok().map(|index| &nodes[index])
    };
    for site in &snapshot.sites {
        budget.step()?;
        if !MANIFEST_SITE_KINDS.contains(&site.kind.as_str()) {
            continue;
        }
        retained.insert(site.source.clone());
        if metadata_node(&site.source)
            .is_some_and(|package| needs_declaration_evidence(site, package))
        {
            unlocated.push(site.id.clone());
        }
        for target in &site.target_ids {
            budget.step()?;
            retained.insert(target.clone());
            if site.kind == "module_requirement" {
                requested_targets.insert(target.clone());
            }
        }
        if let Some(specifier) = &site.specifier {
            requested.exact.insert(specifier.clone());
            if site.kind == "module_requirement" {
                requested.modules.insert(specifier.clone());
            }
            if site.kind == "cargo_dependency" {
                crate_names.insert(rust_crate_name(specifier));
            }
            if is_package_declaration(site)
                && site
                    .target_ids
                    .iter()
                    .filter_map(|id| metadata_node(id))
                    .any(|package| package_directory(package).is_some())
            {
                workspace_packages.insert(specifier.clone());
            }
        }
    }
    // Resolve the small set of requested replacement targets by binary search,
    // avoiding another whole-node pass.
    for target in requested_targets {
        budget.step()?;
        if let Some(path) = metadata_node(&target)
            .and_then(|node| node.properties.get("requested_module_path"))
            .and_then(|v| v.as_str())
            && is_go_module_path(path)
        {
            requested.exact.insert(path.to_owned());
            requested.modules.insert(path.to_owned());
        }
    }
    snapshot
        .sites
        .extend(store.load_health_dependency_import_sites(
            &usage,
            |name| requested.contains(name),
            budget,
        )?);
    let mut nodes = BTreeMap::new();
    let mut cargo_nodes = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for node in std::mem::take(&mut snapshot.nodes) {
        budget.step()?;
        let has_findings = !retained.insert(node.id.clone());
        if is_cargo_node(&node) {
            cargo_nodes.insert(node.id.clone());
        }
        // The usage of one that only extras and groups declare is not needed.
        if has_findings && is_python_distribution(&node) {
            targets.insert(node.id.clone());
        }
        nodes.insert(node.id.clone(), node);
    }
    let aliased: BTreeSet<_> = aliased_targets(
        &snapshot.sites,
        |target| nodes.get(target).and_then(package_name),
        || budget.step(),
    )?
    .into_keys()
    .map(str::to_owned)
    .collect();
    targets.extend(aliased.iter().cloned());
    snapshot.evidence = store.load_health_dependency_site_evidence(identity, &unlocated, budget)?;
    for node in store.load_health_dependency_target_nodes(
        &usage,
        |name| requested.contains(name),
        budget,
    )? {
        budget.step()?;
        targets.insert(node.id.clone());
        nodes.insert(node.id.clone(), node);
    }
    let targets: Vec<_> = targets.into_iter().collect();
    let web_imports =
        store.load_health_dependency_web_imports(&usage, &workspace_packages, budget)?;
    let mut imports: BTreeSet<_> = web_imports.iter().map(|site| site.id.clone()).collect();
    for site in &snapshot.sites {
        budget.step()?;
        if matches!(site.kind.as_str(), "import" | "side_effect_import")
            && site.specifier.as_deref().is_some_and(is_go_module_path)
        {
            imports.insert(site.id.clone());
        }
    }
    snapshot.sites.extend(web_imports);
    let imports: Vec<_> = imports.into_iter().collect();
    let mut edges = BTreeMap::new();
    let mut frontier = BTreeSet::new();
    let mut usage_sites = BTreeSet::new();
    // The npm packages of each import site, whose specifier can name an alias.
    let mut import_sites = BTreeMap::<String, BTreeSet<String>>::new();
    for (ids, by_site) in [(&targets, false), (&imports, true)] {
        let loaded_edges =
            store.load_health_dependency_edges(identity, ids, by_site, false, budget)?;
        load_edge_nodes(store, identity, &loaded_edges, &mut nodes, budget)?;
        for edge in loaded_edges {
            budget.step()?;
            let Some(target) = nodes.get(&edge.target) else {
                continue;
            };
            if !nodes.contains_key(&edge.source) || (!by_site && usage_key(target).is_none()) {
                continue;
            }
            retained.insert(edge.source.clone());
            retained.insert(edge.target.clone());
            frontier.insert(edge.source.clone());
            if let Some(site) = &edge.site_id {
                usage_sites.insert(site.clone());
                if is_npm_package(target) || aliased.contains(&edge.target) {
                    import_sites
                        .entry(site.clone())
                        .or_default()
                        .insert(edge.target.clone());
                }
            }
            edges.insert(edge.id.clone(), edge);
        }
    }
    for site in &snapshot.sites {
        budget.step()?;
        import_sites.remove(&site.id);
    }
    let site_ids: Vec<_> = import_sites.keys().cloned().collect();
    let loaded = store.load_health_dependency_sites(identity, &site_ids, budget)?;
    // An import under the name of the package itself says nothing more than its edge.
    snapshot.sites.extend(loaded.into_iter().filter(|site| {
        let name = site.specifier.as_deref().map(web_import_package_name);
        import_sites[&site.id].iter().any(|target| {
            aliased.contains(target) || name != nodes.get(target).and_then(package_name).as_deref()
        })
    }));
    // The analyzer ignores who uses an external crate, so the owners of these edges
    // are not loaded.
    let (cargo_edges, macro_sites) = store.load_health_dependency_cargo_usage(
        identity,
        &usage,
        &cargo_nodes,
        &crate_names,
        budget,
    )?;
    load_edge_nodes(store, identity, &cargo_edges, &mut nodes, budget)?;
    usage_sites.extend(macro_sites.iter().map(|site| site.id.clone()));
    snapshot.sites.extend(macro_sites);
    for edge in cargo_edges {
        budget.step()?;
        retained.insert(edge.source.clone());
        retained.insert(edge.target.clone());
        edges.insert(edge.id.clone(), edge);
    }
    let mut visited = BTreeSet::new();
    while !frontier.is_empty() {
        let mut children = Vec::new();
        for id in std::mem::take(&mut frontier) {
            budget.step()?;
            if !visited.insert(id.clone()) {
                continue;
            }
            let Some(node) = nodes.get(&id) else { continue };
            if node
                .properties
                .get("manifest_path")
                .and_then(|v| v.as_str())
                .and_then(canonical_manifest_scope)
                .is_none()
            {
                children.push(id);
            }
        }
        let loaded_edges =
            store.load_health_dependency_edges(identity, &children, false, true, budget)?;
        load_edge_nodes(store, identity, &loaded_edges, &mut nodes, budget)?;
        for edge in loaded_edges {
            budget.step()?;
            if !nodes.contains_key(&edge.source) {
                continue;
            }
            retained.insert(edge.source.clone());
            frontier.insert(edge.source.clone());
            edges.insert(edge.id.clone(), edge);
        }
    }
    for id in retained {
        budget.step()?;
        if let Some(node) = nodes.remove(&id) {
            snapshot.nodes.push(node);
        }
    }
    // Both import queries return an import whose specifier is a declared name.
    let mut sites = BTreeMap::new();
    for site in snapshot.sites {
        budget.step()?;
        if is_declaration_site_kind(&site.kind) || usage_sites.contains(&site.id) {
            sites.insert(site.id.clone(), site);
        }
    }
    snapshot.sites = sites.into_values().collect();
    snapshot.edges = edges.into_values().collect();
    Ok(snapshot)
}

fn load_edge_nodes(
    store: &Store,
    identity: &HealthInputIdentity,
    edges: &[EdgeRecord],
    nodes: &mut BTreeMap<String, NodeRecord>,
    budget: &mut dyn HealthWorkBudget,
) -> Result<()> {
    let mut missing = BTreeSet::new();
    for edge in edges {
        for id in [&edge.source, &edge.target] {
            budget.step()?;
            if !nodes.contains_key(id) {
                missing.insert(id.clone());
            }
        }
    }
    let ids: Vec<_> = missing.into_iter().collect();
    for node in store.load_health_dependency_nodes(identity, &ids, budget)? {
        budget.step()?;
        nodes.insert(node.id.clone(), node);
    }
    Ok(())
}
