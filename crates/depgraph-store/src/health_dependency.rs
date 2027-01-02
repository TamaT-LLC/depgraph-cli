//! Reading what the dependency findings of a plain scan need: the dependency
//! declarations, the nodes that observe manifests, and the usage of the
//! declared packages.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet, btree_map::Entry},
    sync::Arc,
};

use anyhow::{Result, bail};
use depgraph_protocol::JsonTape;
use rusqlite::Connection;
use serde_json::Value;

use crate::{
    EdgeRecord, EvidenceRecord, GraphSnapshot, HealthInputIdentity, HealthWorkBudget, NodeRecord,
    SiteRecord, Store,
    graph_rows::JsonView,
    health_range::{INBOUND_EDGES, SUBJECT_KINDS, WorkCounter, is_declaration_site_kind},
    query_graph::IdTable,
    read::{
        EDGES, EVIDENCE, NODES, SITES, edge_record, evidence_record, load_edges, load_nodes,
        load_sites, load_staging_coverage, node_record, site_record,
    },
    row_scan::{RecordTable, RowCells, map_rows, visit_rows},
    snapshot::load_empty_graph,
};

const IS_USAGE_SQL: &str = "kind NOT IN ('depends_on', 'build_depends_on', 'contains', 'declares')";
/// Sites of Rust macros and derives, which the worker does not expand.
pub const RUST_MACRO_SITE_KINDS: &[&str] = &["macro_expansion", "proc_macro_expansion"];

/// Import sites of the Web worker. The specifier is the module string, or the source
/// text of a computed one.
pub const WEB_IMPORT_SITE_KINDS: &[&str] = &[
    "import",
    "side_effect_import",
    "type_import",
    "type_import_equals",
    "dynamic_import",
    "require",
    "reexport",
    "type_reexport",
];

const IS_STRUCTURAL_SQL: &str = "kind IN ('contains', 'declares')";

/// Rows by the names they have, such as the package of a node.
#[derive(Default)]
pub(crate) struct NamedRows {
    names: IdTable,
    /// The rowid of a row and the number of a name of it.
    rows: Vec<(i64, usize)>,
}

impl NamedRows {
    pub(crate) fn add(&mut self, rowid: i64, name: &str) -> Result<()> {
        self.rows.push((rowid, self.names.insert(name)?));
        Ok(())
    }

    /// The rows with a name that `matches`, once for each such name.
    fn matching_names(&self, matches: impl Fn(&str) -> bool) -> impl Iterator<Item = (i64, &str)> {
        let matching = (0..self.names.len())
            .map(|name| matches(self.names.get(name)))
            .collect::<Vec<_>>();
        self.rows
            .iter()
            .filter(move |&&(_, name)| matching[name])
            .map(|&(rowid, name)| (rowid, self.names.get(name)))
    }

    /// The rowids of [`Self::matching_names`].
    pub(crate) fn matching(&self, matches: impl Fn(&str) -> bool) -> impl Iterator<Item = i64> {
        self.matching_names(matches).map(|(rowid, _)| rowid)
    }

    /// The rows with one of `names` as a JSON array of rowids with their name.
    fn named_json(&self, names: &BTreeSet<String>) -> Result<String> {
        let named = self
            .matching_names(|name| names.contains(name))
            .collect::<Vec<_>>();
        Ok(serde_json::to_string(&named)?)
    }
}

/// Where to find what uses the dependencies of a scan.
pub struct HealthDependencyUsage {
    nodes: Arc<HealthNodeFacts>,
    sites: SitesByName,
}

/// The sites that can use a dependency, by what their specifier names.
#[derive(Default)]
struct SitesByName {
    /// Imports by the whole specifier, which names a Go package.
    imports: NamedRows,
    /// Imports of the Web worker by npm package.
    web_imports: NamedRows,
    /// Rust macros by the crate that their path starts with.
    macros: NamedRows,
}

/// The npm package that a specifier names: `name` or `@scope/name` without a
/// subpath.
#[must_use]
pub fn web_import_package_name(specifier: &str) -> &str {
    let mut boundaries = specifier.match_indices('/');
    if specifier.starts_with('@') {
        boundaries.next();
    }
    boundaries
        .next()
        .map_or(specifier, |(end, _)| &specifier[..end])
}

/// The crate that a qualified macro path starts with, such as `log::info!` or a
/// derived `serde::Serialize`. The macro is not expanded, so its edge ends at an
/// unknown target. An unqualified name does not say where it comes from: when it
/// comes from a dependency, the `use` that brought it in is a usage of its own.
#[must_use]
pub fn macro_crate_name(path: &str) -> Option<&str> {
    let (crate_name, _) = path.trim_start_matches(':').split_once("::")?;
    Some(crate_name.strip_prefix("r#").unwrap_or(crate_name))
}

/// Cargo exposes a dependency to source code under its name with `-` as `_`.
#[must_use]
pub fn rust_crate_name(dependency: &str) -> String {
    dependency.replace('-', "_")
}

/// The [`rust_crate_name`] of the dependency that Rust HIR gives a path into an
/// external crate. For a call it cannot resolve, the worker compares the bare name
/// with the dependencies too, so `response.bytes()` gets the name of the `bytes`
/// crate. That is not a usage.
pub fn external_crate_name<'a>(property: impl Fn(&str) -> Option<Cow<'a, str>>) -> Option<String> {
    let is_method_name = property("target_kind").as_deref() == Some("call")
        && !property("specifier").is_some_and(|specifier| specifier.contains("::"));
    let name = property("external_name").filter(|_| !is_method_name)?;
    Some(rust_crate_name(&name))
}

/// Whether a node with these properties belongs to Go.
pub fn is_health_go_node<'a>(property: impl Fn(&str) -> Option<Cow<'a, str>>) -> bool {
    ["language", "ecosystem"]
        .iter()
        .any(|key| property(key).as_deref() == Some("go"))
}

/// The package that a node belongs to, by its properties.
pub fn health_package_name<'a>(
    property: impl Fn(&str) -> Option<Cow<'a, str>>,
) -> Option<Cow<'a, str>> {
    // Go package declarations use a short package_name (for example "http"),
    // while go.mod requirements and import usage are keyed by canonical
    // module/import paths. Prefer those canonical identities so importing a
    // package below a required module cannot be reported as an unused
    // dependency.
    let canonical: &[&str] = if is_health_go_node(&property) {
        &["import_path", "package_path", "module_path"]
    } else {
        &[]
    };
    let names = [
        "name",
        "package",
        "package_name",
        "module_path",
        "import_path",
    ];
    canonical.iter().chain(&names).find_map(|key| property(key))
}

/// What a node says about manifests and packages.
struct NodeObservation {
    rowid: i64,
    id: String,
    observed: Observed,
    package_name: Option<String>,
    crate_name: Option<String>,
}

impl NodeObservation {
    fn of(row: RowCells<'_>, properties: JsonView<'_, '_>) -> Result<Option<Self>> {
        let text = |key: &str| properties.get(key).and_then(JsonView::as_str);
        let package_name = health_package_name(text);
        let manifest_path = text("manifest_path");
        let content_hash = text("content_hash").or_else(|| text("content_digest"));
        let path = text("path").filter(|_| content_hash.is_some());
        let crate_name = external_crate_name(text);
        let is_python_manifest = path.is_some() && is_python_manifest_node(row.text(2)?, text);
        if package_name.is_none()
            && crate_name.is_none()
            && manifest_path.is_none()
            && path.is_none()
        {
            return Ok(None);
        }
        Ok(Some(Self {
            rowid: row.get(0)?,
            id: row.get(1)?,
            observed: Observed {
                manifest_path: manifest_path.map(Into::into),
                content_hash: content_hash.map(Into::into),
                path: path.map(Into::into),
                is_python_manifest,
            },
            package_name: package_name.map(Into::into),
            crate_name,
        }))
    }
}

/// Manifest paths whose content hash the drift check always looks for.
pub const DEFAULT_MANIFEST_PATHS: [&str; 3] = ["Cargo.toml", "go.mod", "package.json"];

/// What the nodes of a scan say as a whole.
#[derive(Default)]
pub(crate) struct HealthNodeFacts {
    /// The languages of the subjects; `None` for one without a language.
    pub(crate) subject_languages: Vec<Option<String>>,
    /// The nodes by the package they belong to.
    packages: NamedRows,
    /// The nodes by the external crate that they stand for.
    crates: NamedRows,
    observers: FirstObservers,
}

/// Whether the Python worker takes the file at this path for a list of requirements:
/// by its name, or by being directly in a directory `requirements`.
#[must_use]
pub fn is_requirements_file(path: &str) -> bool {
    let (directory, file_name) = path.rsplit_once('/').unwrap_or(("", path));
    let Some(stem) = [".txt", ".in"]
        .iter()
        .find_map(|extension| file_name.strip_suffix(extension))
        .filter(|stem| !stem.is_empty())
    else {
        return false;
    };
    stem.starts_with("requirements")
        || stem.ends_with("-requirements")
        || stem.ends_with("_requirements")
        || directory.rsplit('/').next() == Some("requirements") && !stem.starts_with("constraints")
}

/// Whether the Python worker takes the file at this path for a manifest.
#[must_use]
pub fn is_python_manifest(path: &str) -> bool {
    matches!(
        path.rsplit('/').next(),
        Some("pyproject.toml" | "setup.cfg")
    ) || is_requirements_file(path)
}

/// Whether a node is the file node of a manifest that the Python worker read.
pub fn is_python_manifest_node<'a>(
    kind: &str,
    property: impl Fn(&str) -> Option<Cow<'a, str>>,
) -> bool {
    kind == "file"
        && property("path").is_some_and(|path| is_python_manifest(&path))
        && property("language").as_deref() == Some("python")
}

/// What a node says about a manifest.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Observed {
    manifest_path: Option<String>,
    content_hash: Option<String>,
    path: Option<String>,
    /// Whether it is the file node of a Python manifest. One without a
    /// declaration can get its first one after the scan, and only this node
    /// tells that the worker of Python read the file.
    is_python_manifest: bool,
}

/// The first node by what it says about a manifest.
type FirstObservers = BTreeMap<Observed, String>;

fn add_observer(observers: &mut FirstObservers, observed: Observed, id: String) {
    match observers.entry(observed) {
        Entry::Vacant(entry) => {
            entry.insert(id);
        }
        Entry::Occupied(mut first) => {
            if id < *first.get() {
                first.insert(id);
            }
        }
    }
}

/// The first nodes with distinct facts about manifests, where a `path` counts
/// only if it is that of a manifest: one that a node names, one that made a
/// declaration, one of Python, or a default one.
fn manifest_observers(facts: &HealthNodeFacts, declared: Vec<String>) -> BTreeSet<String> {
    let observers = &facts.observers;
    let of_python = |observed: &&Observed| observed.is_python_manifest;
    let manifest_paths = observers
        .keys()
        .filter_map(|observed| observed.manifest_path.as_deref())
        .chain(DEFAULT_MANIFEST_PATHS)
        .chain(declared.iter().map(String::as_str))
        .chain(
            observers
                .keys()
                .filter(of_python)
                .filter_map(|observed| observed.path.as_deref()),
        )
        .collect::<HashSet<_>>();
    let mut of_manifests = FirstObservers::new();
    for (observed, id) in observers {
        let path = observed
            .path
            .as_ref()
            .filter(|path| manifest_paths.contains(path.as_str()));
        if observed.manifest_path.is_some() || path.is_some() {
            let observed = Observed {
                manifest_path: observed.manifest_path.clone(),
                content_hash: observed.content_hash.clone(),
                path: path.cloned(),
                is_python_manifest: observed.is_python_manifest,
            };
            add_observer(&mut of_manifests, observed, id.clone());
        }
    }
    of_manifests.into_values().collect()
}

fn load_node_facts(connection: &Connection, scan_id: &str) -> Result<HealthNodeFacts> {
    const NODE_PROPERTIES: RecordTable = RecordTable {
        name: "nodes",
        columns: &["rowid", "id", "kind", "properties_json"],
        key: "id",
    };
    let (subject_languages, facts) = map_rows(
        connection,
        &NODE_PROPERTIES,
        scan_id,
        |batch| {
            let mut tape = JsonTape::default();
            let mut subject_languages = BTreeSet::new();
            let mut observations = Vec::new();
            for row in batch.rows() {
                let mut parsed = Value::Null;
                let properties = JsonView::read(row.json_text(3)?, &mut tape, &mut parsed)?;
                if SUBJECT_KINDS.contains(&row.text(2)?) {
                    let language = properties.get("language").and_then(JsonView::as_str);
                    subject_languages.insert(language.map(Into::into));
                }
                observations.extend(NodeObservation::of(row, properties)?);
            }
            Ok((subject_languages, observations))
        },
        (BTreeSet::new(), HealthNodeFacts::default()),
        |(languages, facts), (mut found_languages, observations)| {
            languages.append(&mut found_languages);
            for node in observations {
                if let Some(name) = &node.package_name {
                    facts.packages.add(node.rowid, name)?;
                }
                if let Some(name) = &node.crate_name {
                    facts.crates.add(node.rowid, name)?;
                }
                if node.observed.manifest_path.is_some() || node.observed.path.is_some() {
                    add_observer(&mut facts.observers, node.observed, node.id);
                }
            }
            Ok(())
        },
    )?;
    Ok(HealthNodeFacts {
        subject_languages: subject_languages.into_iter().collect(),
        ..facts
    })
}

/// The facts read last, and the state of the store they were read from.
pub(crate) struct CachedHealthNodeFacts {
    scan_id: String,
    data_version: i64,
    total_changes: u64,
    facts: Arc<HealthNodeFacts>,
}

/// The rowids of the sites that declare a dependency, and the sites that can
/// use one.
fn load_dependency_sites(
    connection: &Connection,
    scan_id: &str,
) -> Result<(Vec<i64>, SitesByName)> {
    let mut declarations = Vec::new();
    let mut sites = SitesByName::default();
    visit_rows(
        connection,
        SITES.name,
        "rowid, kind, specifier",
        scan_id,
        &mut |row| {
            let kind = row.get_ref(1)?.as_str()?;
            let is_web_import = WEB_IMPORT_SITE_KINDS.contains(&kind);
            let is_macro = RUST_MACRO_SITE_KINDS.contains(&kind);
            if is_declaration_site_kind(kind) {
                declarations.push(row.get(0)?);
            } else if (is_web_import || is_macro)
                && let Some(specifier) = row.get_ref(2)?.as_str_or_null()?
            {
                let rowid = row.get(0)?;
                if matches!(kind, "import" | "side_effect_import") {
                    sites.imports.add(rowid, specifier)?;
                }
                if is_web_import {
                    sites
                        .web_imports
                        .add(rowid, web_import_package_name(specifier))?;
                }
                if is_macro && let Some(crate_name) = macro_crate_name(specifier) {
                    sites.macros.add(rowid, crate_name)?;
                }
            }
            Ok(())
        },
    )?;
    Ok((declarations, sites))
}

/// The scan of a graph that still has no records.
pub(crate) fn load_graph_without_records(
    connection: &Connection,
    scan_id: &str,
    work: &mut WorkCounter<'_>,
) -> Result<GraphSnapshot> {
    let mut graph = load_empty_graph(connection, scan_id)?;
    work.charge_all(graph.profiles.len())?;
    graph.coverage = load_staging_coverage(connection, scan_id)?;
    Ok(graph)
}

fn count_records(connection: &Connection, table: &RecordTable, scan_id: &str) -> Result<usize> {
    let count = format!("SELECT count(*) FROM {} WHERE scan_id=?1", table.name);
    Ok(connection.query_row(&count, [scan_id], |row| row.get(0))?)
}

fn nodes_by_id<'a>(
    connection: &Connection,
    scan_id: &str,
    ids: impl IntoIterator<Item = &'a String>,
    work: &mut WorkCounter<'_>,
) -> Result<Vec<NodeRecord>> {
    work.select(
        connection,
        &NODES,
        "scan_id=?1 AND id=?2",
        ids.into_iter().map(|id| [scan_id, id]),
        node_record,
    )
}

/// The manifests that made declarations, by the evidence of the declarations.
fn declaring_manifests(
    connection: &Connection,
    scan_id: &str,
    declarations: &[SiteRecord],
) -> Result<Vec<String>> {
    let mut statement = connection.prepare_cached(
        "SELECT path FROM evidence WHERE scan_id=?1 AND owner_type='site' AND owner_id=?2",
    )?;
    let mut paths = Vec::new();
    for site in declarations {
        let mut rows = statement.query([scan_id, &site.id])?;
        while let Some(row) = rows.next()? {
            paths.push(row.get(0)?);
        }
    }
    Ok(paths)
}

/// The sites with these rowids, in ID order.
pub(crate) fn sites_by_rowid(
    connection: &Connection,
    rowids: impl IntoIterator<Item = i64>,
    work: &mut WorkCounter<'_>,
) -> Result<Vec<SiteRecord>> {
    let mut sites = work.select(
        connection,
        &SITES,
        "rowid=?1",
        rowids.into_iter().map(|rowid| [rowid]),
        site_record,
    )?;
    sites.sort_unstable_by(|left, right| left.id.cmp(&right.id));
    Ok(sites)
}

fn plain_scan_id(identity: &HealthInputIdentity) -> Result<&str> {
    if !identity.is_plain() {
        bail!("health dependency records can only be loaded for a plain scan input");
    }
    Ok(&identity.base_scan_id)
}

impl Store {
    /// What the nodes of a scan say as a whole. It is kept until the store
    /// changes, because a health request needs it twice.
    pub(crate) fn health_node_facts(&self, scan_id: &str) -> Result<Arc<HealthNodeFacts>> {
        let data_version = self
            .connection
            .pragma_query_value(None, "data_version", |row| row.get(0))?;
        let total_changes = self.connection.total_changes();
        let mut cached = self.health_node_facts.borrow_mut();
        if let Some(cached) = cached.as_ref()
            && cached.scan_id == scan_id
            && cached.data_version == data_version
            && cached.total_changes == total_changes
        {
            return Ok(Arc::clone(&cached.facts));
        }
        let facts = Arc::new(load_node_facts(&self.connection, scan_id)?);
        *cached = Some(CachedHealthNodeFacts {
            scan_id: scan_id.to_owned(),
            data_version,
            total_changes,
            facts: Arc::clone(&facts),
        });
        Ok(facts)
    }

    /// Load every node, edge, and site for the dependency analyzer (manifest scopes
    /// are resolved over the structural forest), but no evidence, diagnostics, file
    /// coverage, or adapter logs. The evidence of a declaration that names its
    /// manifest is loaded by [`Self::load_health_dependency_site_evidence`].
    pub fn load_health_dependency_input(
        &self,
        identity: &HealthInputIdentity,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<(GraphSnapshot, u64)> {
        let scan_id = plain_scan_id(identity)?;
        let mut work = WorkCounter::new(budget);
        let mut graph = load_graph_without_records(&self.connection, scan_id, &mut work)?;
        for table in [NODES, SITES, EDGES] {
            work.charge_all(count_records(&self.connection, &table, scan_id)?)?;
        }
        graph.nodes = load_nodes(&self.connection, scan_id)?;
        graph.sites = load_sites(&self.connection, scan_id)?;
        graph.edges = load_edges(&self.connection, scan_id)?;
        Ok((graph, work.used()))
    }

    /// Load dependency declarations and relevant manifest observations before
    /// selecting usage. Unrelated node and edge records are not materialized.
    ///
    /// Manifest discovery observes every `manifest_path`; drift only consults
    /// hashes attached to those paths, the manifests that made a declaration, the
    /// Python manifests, or the three default manifest names. So the nodes are the first ones of
    /// distinct relevant observations, plus every declaration source and target.
    pub fn load_health_dependency_metadata(
        &self,
        identity: &HealthInputIdentity,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<(GraphSnapshot, HealthDependencyUsage)> {
        let scan_id = plain_scan_id(identity)?;
        let connection = &self.connection;
        let mut work = WorkCounter::new(budget);
        let mut snapshot = load_graph_without_records(connection, scan_id, &mut work)?;
        let (declarations, sites) = load_dependency_sites(connection, scan_id)?;
        snapshot.sites = sites_by_rowid(connection, declarations, &mut work)?;
        let nodes = self.health_node_facts(scan_id)?;
        let manifests = declaring_manifests(connection, scan_id, &snapshot.sites)?;
        let observers = manifest_observers(&nodes, manifests);
        let node_ids = observers
            .iter()
            .chain(
                snapshot
                    .sites
                    .iter()
                    .flat_map(|site| std::iter::once(&site.source).chain(&site.target_ids)),
            )
            .collect::<BTreeSet<_>>();
        snapshot.nodes = nodes_by_id(connection, scan_id, node_ids, &mut work)?;
        Ok((snapshot, HealthDependencyUsage { nodes, sites }))
    }

    /// Target nodes whose package identity can satisfy a declaration and
    /// which have a usage edge.
    pub fn load_health_dependency_target_nodes(
        &self,
        usage: &HealthDependencyUsage,
        is_requested: impl Fn(&str) -> bool,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<NodeRecord>> {
        let mut work = WorkCounter::new(budget);
        work.select(
            &self.connection,
            &NODES,
            &format!(
                "rowid=?1 AND EXISTS (
                     SELECT 1 FROM edges AS edge INDEXED BY edges_scan_target
                      WHERE edge.scan_id=nodes.scan_id AND edge.target=nodes.id
                        AND {IS_USAGE_SQL})"
            ),
            usage
                .nodes
                .packages
                .matching(is_requested)
                .map(|rowid| [rowid]),
            node_record,
        )
    }

    /// Load the nodes with these IDs.
    pub fn load_health_dependency_nodes(
        &self,
        identity: &HealthInputIdentity,
        ids: &[String],
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<NodeRecord>> {
        let scan_id = plain_scan_id(identity)?;
        nodes_by_id(
            &self.connection,
            scan_id,
            ids,
            &mut WorkCounter::new(budget),
        )
    }

    /// Load the sites with these IDs.
    pub fn load_health_dependency_sites(
        &self,
        identity: &HealthInputIdentity,
        ids: &[String],
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<SiteRecord>> {
        let scan_id = plain_scan_id(identity)?;
        WorkCounter::new(budget).select(
            &self.connection,
            &SITES,
            "scan_id=?1 AND id=?2",
            ids.iter().map(|id| [scan_id, id]),
            site_record,
        )
    }

    /// Sites of the kinds that Web imports have whose specifier names one of `packages`.
    pub fn load_health_dependency_web_imports(
        &self,
        usage: &HealthDependencyUsage,
        packages: &BTreeSet<String>,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<SiteRecord>> {
        let rowids = usage
            .sites
            .web_imports
            .matching(|name| packages.contains(name));
        sites_by_rowid(&self.connection, rowids, &mut WorkCounter::new(budget))
    }

    /// Evidence of these declarations, which names the manifest that made each
    /// one.
    pub fn load_health_dependency_site_evidence(
        &self,
        identity: &HealthInputIdentity,
        site_ids: &[String],
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<EvidenceRecord>> {
        let scan_id = plain_scan_id(identity)?;
        WorkCounter::new(budget).select(
            &self.connection,
            &EVIDENCE,
            "scan_id=?1 AND owner_type='site' AND owner_id=?2 ORDER BY ordinal",
            site_ids.iter().map(|id| [scan_id, id]),
            evidence_record,
        )
    }

    /// Import sites whose specifiers can contribute requested Go module usage.
    /// Exact names include non-Go declarations because a Go usage may still
    /// satisfy an unscoped dependency declaration in a mixed-language graph.
    pub fn load_health_dependency_import_sites(
        &self,
        usage: &HealthDependencyUsage,
        is_requested: impl Fn(&str) -> bool,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<SiteRecord>> {
        let rowids = usage.sites.imports.matching(is_requested);
        sites_by_rowid(&self.connection, rowids, &mut WorkCounter::new(budget))
    }

    /// Read, in no particular order, the usage edges by target (or by import site), or
    /// structural parents by child. Callers maintain the traversal frontier;
    /// the indexed queries never load unrelated edge records.
    pub fn load_health_dependency_edges(
        &self,
        identity: &HealthInputIdentity,
        ids: &[String],
        by_site: bool,
        structural: bool,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<EdgeRecord>> {
        let scan_id = plain_scan_id(identity)?;
        if by_site && structural {
            bail!("structural edges have no site");
        }
        const EDGES_BY_SITE: RecordTable = RecordTable {
            name: "edges INDEXED BY edges_scan_site",
            ..EDGES
        };
        let (table, column) = if by_site {
            (EDGES_BY_SITE, "site_id")
        } else {
            (INBOUND_EDGES, "target")
        };
        let kinds = if structural {
            IS_STRUCTURAL_SQL
        } else {
            IS_USAGE_SQL
        };
        let mut work = WorkCounter::new(budget);
        work.select(
            &self.connection,
            &table,
            &format!("scan_id=?1 AND {column} IN (SELECT value FROM json_each(?2)) AND {kinds}"),
            [[scan_id, &serde_json::to_string(ids)?]],
            edge_record,
        )
    }

    /// One usage edge for each external Cargo crate, because a crate can have very
    /// many and only their presence counts. `targets` holds the IDs of the nodes that
    /// declarations resolve to. `crate_names` holds the crates, with `_` for `-`,
    /// that a node can stand for and that the qualified path of an unexpanded
    /// macro can start with.
    pub fn load_health_dependency_cargo_usage(
        &self,
        identity: &HealthInputIdentity,
        usage: &HealthDependencyUsage,
        targets: &BTreeSet<String>,
        crate_names: &BTreeSet<String>,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<(Vec<EdgeRecord>, Vec<SiteRecord>)> {
        let scan_id = plain_scan_id(identity)?;
        if targets.is_empty() {
            return Ok((Vec::new(), Vec::new()));
        }
        // An unfinished scan can hold a site before its edge and an edge before its
        // nodes. The analyzer ignores both, so they must not stand for a crate.
        let has_node = |column: &str| {
            format!(
                "EXISTS (SELECT 1 FROM nodes WHERE nodes.scan_id=?1 AND nodes.id=edges.{column})"
            )
        };
        let has_source = has_node("source");
        let has_target = has_node("target");
        let usage_of = |node: &str, condition: &str| {
            format!(
                "SELECT id FROM edges INDEXED BY edges_scan_target
                  WHERE scan_id=?1 AND target={node} AND {IS_USAGE_SQL} AND {has_source}
                    AND {condition} LIMIT 1"
            )
        };
        // A macro with a qualified path uses the crate that the path names, not the
        // target of its edge.
        let names_no_crate = format!(
            "NOT EXISTS (SELECT 1 FROM sites
                          WHERE sites.scan_id=?1 AND sites.id=edges.site_id
                            AND sites.kind IN ('{}')
                            AND instr(ltrim(sites.specifier, ':'), '::') > 0)",
            RUST_MACRO_SITE_KINDS.join("', '")
        );
        let mut work = WorkCounter::new(budget);
        let mut edges = work.select(
            &self.connection,
            &EDGES,
            &format!(
                "scan_id=?1 AND id IN (
                     SELECT ({}) FROM json_each(?2) AS declared
                     UNION SELECT MIN(({}))
                       FROM json_each(?3) AS named
                       CROSS JOIN nodes AS node ON node.rowid=json_extract(named.value, '$[0]')
                      GROUP BY json_extract(named.value, '$[1]')
                 )",
                usage_of("declared.value", &names_no_crate),
                usage_of("node.id", "TRUE"),
            ),
            [[
                scan_id,
                &serde_json::to_string(targets)?,
                &usage.nodes.crates.named_json(crate_names)?,
            ]],
            edge_record,
        )?;
        let sites = work.select(
            &self.connection,
            &SITES,
            &format!(
                "scan_id=?1 AND id IN (
                     SELECT MIN(site.id)
                       FROM json_each(?2) AS named
                       CROSS JOIN sites AS site ON site.rowid=json_extract(named.value, '$[0]')
                      WHERE EXISTS (SELECT 1 FROM edges INDEXED BY edges_scan_site
                                     WHERE scan_id=?1 AND site_id=site.id AND {IS_USAGE_SQL}
                                       AND {has_source} AND {has_target})
                      GROUP BY json_extract(named.value, '$[1]')
                 )"
            ),
            [[scan_id, &usage.sites.macros.named_json(crate_names)?]],
            site_record,
        )?;
        let site_ids = sites.iter().map(|site| site.id.clone()).collect::<Vec<_>>();
        edges.extend(self.load_health_dependency_edges(identity, &site_ids, true, false, budget)?);
        Ok((edges, sites))
    }
}

#[cfg(test)]
mod tests {
    use super::is_python_manifest;

    #[test]
    fn issue_824_the_file_name_or_its_directory_tells_a_python_manifest() {
        for path in [
            "setup.cfg",
            "tools/pyproject.toml",
            "a/requirements-dev.txt",
            "requirements.in",
            "dev-requirements.txt",
            "a/test_requirements.in",
            "requirements/base.txt",
            "a/requirements/dev.in",
        ] {
            assert!(is_python_manifest(path), "{path}");
        }
        for path in [
            "",
            ".txt",
            "Pyproject.toml",
            "constraints.txt",
            "my-pyproject.toml",
            "myrequirements.txt",
            "requirements.txt/a",
            "requirements/.txt",
            "requirements/README.md",
            "requirements/constraints-dev.txt",
            "requirements/deep/notes.txt",
            "setup.cfg/a",
        ] {
            assert!(!is_python_manifest(path), "{path}");
        }
    }
}
