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
    EdgeRecord, GraphSnapshot, HealthInputIdentity, HealthWorkBudget, NodeRecord, SiteRecord,
    Store,
    graph_rows::JsonView,
    health_range::{INBOUND_EDGES, MANIFEST_SITE_KINDS, SUBJECT_KINDS, WorkCounter},
    query_graph::IdTable,
    read::{
        EDGES, NODES, SITES, edge_record, load_edges, load_nodes, load_sites,
        load_staging_coverage, node_record, site_record,
    },
    row_scan::{RecordTable, RowCells, map_rows, visit_rows},
    snapshot::load_empty_graph,
};

const IS_USAGE_SQL: &str = "kind NOT IN ('depends_on', 'build_depends_on', 'contains', 'declares')";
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

    /// The rowids of the rows with a name that `matches`, once for each such
    /// name.
    pub(crate) fn matching(&self, matches: impl Fn(&str) -> bool) -> impl Iterator<Item = i64> {
        let matching = (0..self.names.len())
            .map(|name| matches(self.names.get(name)))
            .collect::<Vec<_>>();
        self.rows
            .iter()
            .filter(move |&&(_, name)| matching[name])
            .map(|&(rowid, _)| rowid)
    }
}

/// Where to find what uses the dependencies of a scan.
pub struct HealthDependencyUsage {
    nodes: Arc<HealthNodeFacts>,
    imports: NamedRows,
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
    manifest_path: Option<String>,
    path: Option<String>,
    content_hash: Option<String>,
    package_name: Option<String>,
}

impl NodeObservation {
    fn of(row: RowCells<'_>, properties: JsonView<'_, '_>) -> Result<Option<Self>> {
        let text = |key: &str| properties.get(key).and_then(JsonView::as_str);
        let package_name = health_package_name(text);
        let manifest_path = text("manifest_path");
        let content_hash = text("content_hash").or_else(|| text("content_digest"));
        let path = text("path").filter(|_| content_hash.is_some());
        if package_name.is_none() && manifest_path.is_none() && path.is_none() {
            return Ok(None);
        }
        Ok(Some(Self {
            rowid: row.get(0)?,
            id: row.get(1)?,
            manifest_path: manifest_path.map(Into::into),
            path: path.map(Into::into),
            content_hash: content_hash.map(Into::into),
            package_name: package_name.map(Into::into),
        }))
    }
}

/// Manifest paths whose content hash the drift check always looks for.
pub const DEFAULT_MANIFEST_PATHS: [&str; 3] = ["Cargo.toml", "go.mod", "package.json"];

/// What the nodes of a scan say as a whole.
pub(crate) struct HealthNodeFacts {
    /// The languages of the subjects; `None` for one without a language.
    pub(crate) subject_languages: Vec<Option<String>>,
    /// The nodes by the package they belong to.
    packages: NamedRows,
    /// For everything that nodes say about manifests, the first node that says
    /// it.
    manifest_observers: BTreeSet<String>,
}

/// The first node by its `manifest_path`, content hash, and `path`.
type FirstObservers = BTreeMap<[Option<String>; 3], String>;

fn add_observer(observers: &mut FirstObservers, facts: [Option<String>; 3], id: String) {
    match observers.entry(facts) {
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

/// The first nodes with distinct facts, where a `path` counts only if it is
/// that of a manifest.
fn manifest_observers(observers: FirstObservers) -> BTreeSet<String> {
    let manifest_paths = observers
        .keys()
        .filter_map(|[manifest_path, ..]| manifest_path.clone())
        .chain(DEFAULT_MANIFEST_PATHS.map(str::to_owned))
        .collect::<HashSet<_>>();
    let mut of_manifests = FirstObservers::new();
    for ([manifest_path, content_hash, path], id) in observers {
        let path = path.filter(|path| manifest_paths.contains(path));
        if manifest_path.is_some() || path.is_some() {
            add_observer(&mut of_manifests, [manifest_path, content_hash, path], id);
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
    let (subject_languages, packages, observers) = map_rows(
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
        (BTreeSet::new(), NamedRows::default(), FirstObservers::new()),
        |(languages, packages, observers), (mut found_languages, observations)| {
            languages.append(&mut found_languages);
            for node in observations {
                if let Some(name) = &node.package_name {
                    packages.add(node.rowid, name)?;
                }
                if node.manifest_path.is_some() || node.path.is_some() {
                    let facts = [node.manifest_path, node.content_hash, node.path];
                    add_observer(observers, facts, node.id);
                }
            }
            Ok(())
        },
    )?;
    Ok(HealthNodeFacts {
        subject_languages: subject_languages.into_iter().collect(),
        packages,
        manifest_observers: manifest_observers(observers),
    })
}

/// The facts read last, and the state of the store they were read from.
pub(crate) struct CachedHealthNodeFacts {
    scan_id: String,
    data_version: i64,
    total_changes: u64,
    facts: Arc<HealthNodeFacts>,
}

/// The rowids of the sites that declare a dependency, and the import sites by
/// their specifier.
fn load_dependency_sites(connection: &Connection, scan_id: &str) -> Result<(Vec<i64>, NamedRows)> {
    let mut declarations = Vec::new();
    let mut imports = NamedRows::default();
    visit_rows(
        connection,
        SITES.name,
        "rowid, kind, specifier",
        scan_id,
        &mut |row| {
            let kind = row.get_ref(1)?.as_str()?;
            if MANIFEST_SITE_KINDS.contains(&kind) {
                declarations.push(row.get(0)?);
            } else if matches!(kind, "import" | "side_effect_import")
                && let Some(specifier) = row.get_ref(2)?.as_str_or_null()?
            {
                imports.add(row.get(0)?, specifier)?;
            }
            Ok(())
        },
    )?;
    Ok((declarations, imports))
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

    /// Load the projection the dependency analyzer needs: every node, edge,
    /// and site (manifest scopes are resolved over the structural forest), but
    /// no evidence, diagnostics, file coverage, or adapter logs.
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
    /// hashes attached to those paths or the three default manifest names. So
    /// the nodes are the first ones of distinct relevant observations, plus
    /// every declaration source and target.
    pub fn load_health_dependency_metadata(
        &self,
        identity: &HealthInputIdentity,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<(GraphSnapshot, HealthDependencyUsage)> {
        let scan_id = plain_scan_id(identity)?;
        let connection = &self.connection;
        let mut work = WorkCounter::new(budget);
        let mut snapshot = load_graph_without_records(connection, scan_id, &mut work)?;
        let (declarations, imports) = load_dependency_sites(connection, scan_id)?;
        snapshot.sites = sites_by_rowid(connection, declarations, &mut work)?;
        let nodes = self.health_node_facts(scan_id)?;
        let node_ids = nodes
            .manifest_observers
            .iter()
            .chain(
                snapshot
                    .sites
                    .iter()
                    .flat_map(|site| std::iter::once(&site.source).chain(&site.target_ids)),
            )
            .collect::<BTreeSet<_>>();
        snapshot.nodes = nodes_by_id(connection, scan_id, node_ids, &mut work)?;
        Ok((snapshot, HealthDependencyUsage { nodes, imports }))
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

    /// Import sites whose specifiers can contribute requested Go module usage.
    /// Exact names include non-Go declarations because a Go usage may still
    /// satisfy an unscoped dependency declaration in a mixed-language graph.
    pub fn load_health_dependency_import_sites(
        &self,
        usage: &HealthDependencyUsage,
        is_requested: impl Fn(&str) -> bool,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<Vec<SiteRecord>> {
        let rowids = usage.imports.matching(is_requested);
        sites_by_rowid(&self.connection, rowids, &mut WorkCounter::new(budget))
    }

    /// Read, in no particular order, the usage edges by target (or Go alias site), or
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
}
