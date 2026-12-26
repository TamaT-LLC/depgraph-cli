//! Loading the part of a completed snapshot that one query reads.
//!
//! A query about one node reads a small part of the graph, but building a
//! whole [`GraphSnapshot`] costs gigabytes and tens of seconds on a large
//! store. This module indexes only what decides which records a query reads
//! (edge endpoints, and the profile, phase and correlation of each site), and
//! then loads the complete records of that part.
//!
//! The parts it builds answer a query exactly as the whole snapshot does, as
//! long as no work limit applies to the whole snapshot. The caller checks that
//! with [`GraphSize`] and otherwise loads the whole snapshot.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt::Write as _,
    hash::{BuildHasher, RandomState},
    rc::Rc,
};

use anyhow::{Context, Result};
use rusqlite::{Connection, Row};
use serde_json::Value;

use crate::{
    EdgeRecord, EvidenceRecord, GraphSnapshot, NodeRecord, ProfileMatrixRecord, ScanRecord,
    SiteRecord, Store,
    diff::is_declaration,
    plain_scan_of_snapshot,
    profile_matrix::{
        EffectiveProfile, FirstEvidence, PhaseTally, ProfileTallies, correlate_sites,
        correlated_fields, effective_profiles, phase_index, profile_matrix_without_correlations,
    },
    read::{
        EDGES, EVIDENCE, NODES, SITES, edge_record, edge_record_with, evidence_record,
        load_file_coverage, load_nodes, node_record, site_record, sort_evidence,
    },
    read_cache,
    row_scan::{
        RecordTable, RowBatch, RowCells, load_records, load_some_records, select_many_records,
        visit_rows,
    },
    snapshot::{load_empty_graph, load_scan_record},
};

/// Numbers strings in the order they are first added, keeping them in one
/// allocation.
pub(crate) struct IdTable {
    hasher: RandomState,
    text: String,
    ends: Vec<usize>,
    /// Open-addressing slots holding the number plus one; zero is free.
    slots: Vec<u32>,
}

impl Default for IdTable {
    fn default() -> Self {
        Self {
            hasher: RandomState::new(),
            text: String::new(),
            ends: Vec::new(),
            slots: vec![0; 1_024],
        }
    }
}

impl IdTable {
    pub(crate) fn len(&self) -> usize {
        self.ends.len()
    }

    pub(crate) fn get(&self, number: usize) -> &str {
        let from = number.checked_sub(1).map_or(0, |before| self.ends[before]);
        &self.text[from..self.ends[number]]
    }

    /// The slot of `id`, or the free slot where it belongs.
    fn slot(&self, id: &str) -> usize {
        let mask = self.slots.len() - 1;
        let mut slot = self.hasher.hash_one(id) as usize & mask;
        while self.slots[slot] != 0 && self.get(self.slots[slot] as usize - 1) != id {
            slot = (slot + 1) & mask;
        }
        slot
    }

    /// The number of `id`. `last` is the number found last by the same reader:
    /// records mostly name IDs in the order they were added, so it saves most
    /// of the hashing.
    fn find(&self, id: &str, last: &mut usize) -> Option<usize> {
        if let Some(near) = (*last..self.len().min(*last + 2)).find(|&near| self.get(near) == id) {
            *last = near;
            return Some(near);
        }
        *last = self.lookup(id)?;
        Some(*last)
    }

    pub(crate) fn lookup(&self, id: &str) -> Option<usize> {
        (self.slots[self.slot(id)] as usize).checked_sub(1)
    }

    pub(crate) fn insert(&mut self, id: &str) -> Result<usize> {
        let slot = self.slot(id);
        if let Some(number) = (self.slots[slot] as usize).checked_sub(1) {
            return Ok(number);
        }
        let number = self.len();
        self.text.push_str(id);
        self.ends.push(self.text.len());
        self.slots[slot] = u32::try_from(number + 1).context("too many graph records")?;
        if self.len() * 2 > self.slots.len() {
            self.slots = vec![0; self.slots.len() * 2];
            for number in 0..self.len() {
                let slot = self.slot(self.get(number));
                self.slots[slot] = u32::try_from(number + 1).context("too many graph records")?;
            }
        }
        Ok(number)
    }
}

/// What an edge filter can decide without the complete edge.
#[derive(Clone, Debug)]
pub struct EdgeAxes {
    pub kind: String,
    pub phase: String,
    pub environment: String,
    pub profile_id: String,
}

struct IndexedEdge {
    rowid: i64,
    source: u32,
    target: u32,
    axes: u32,
    site_hash: Option<u64>,
}

/// The endpoints and axes of every edge of a scan.
pub struct EdgeIndex {
    node_ids: IdTable,
    edge_ids: IdTable,
    axes: Vec<EdgeAxes>,
    /// One entry per edge, numbered as in `edge_ids`.
    edges: Vec<IndexedEdge>,
    site_hasher: RandomState,
}

/// Which of the edges on the paths from its nodes a query visits.
#[derive(Clone, Copy, Debug, Default)]
pub struct EdgeReach<'a> {
    /// Follow edges from their target to their source.
    pub reverse: bool,
    /// Edges on a path; `None` for any number.
    pub depth: Option<usize>,
    /// Stop at the first edge to this node.
    pub until: Option<&'a str>,
    /// Stop after this many edges; `None` for any number.
    pub limit: Option<usize>,
    /// After stopping at `limit`, still visit the other edges of the nodes
    /// found so far.
    pub finish_nodes: bool,
}

impl EdgeIndex {
    /// The numbers of the edges that `reach` describes and `follows` accepts, on
    /// the paths from the nodes `from`, in ascending order.
    ///
    /// The search goes breadth first, and through the edges of a node by the ID
    /// of the other node and then of the edge, as the queries do. So a query
    /// that stops at `until` or `limit` visits none but these edges.
    pub fn reachable<'a>(
        &self,
        from: impl IntoIterator<Item = &'a str>,
        reach: EdgeReach<'_>,
        follows: impl Fn(&EdgeAxes) -> bool,
    ) -> Vec<usize> {
        let mut seen = vec![false; self.node_ids.len()];
        let mut level = Vec::new();
        for node in from.into_iter().filter_map(|id| self.node_ids.lookup(id)) {
            if !seen[node] {
                seen[node] = true;
                level.push(node);
            }
        }
        let until = reach.until.and_then(|id| self.node_ids.lookup(id));
        if level.is_empty() || until.is_some_and(|until| seen[until]) {
            return Vec::new();
        }
        let followed = self.axes.iter().map(follows).collect::<Vec<_>>();
        let start_of = |edge: &IndexedEdge| {
            if reach.reverse {
                edge.target
            } else {
                edge.source
            }
        };
        let end_of = |edge: &IndexedEdge| {
            if reach.reverse {
                edge.source
            } else {
                edge.target
            }
        };

        // The followed edges ordered by the node they start at.
        let mut offsets = vec![0_usize; self.node_ids.len() + 1];
        let followed_edges = || {
            self.edges
                .iter()
                .enumerate()
                .filter(|(_, edge)| followed[edge.axes as usize])
        };
        for (_, edge) in followed_edges() {
            offsets[start_of(edge) as usize + 1] += 1;
        }
        for node in 1..offsets.len() {
            offsets[node] += offsets[node - 1];
        }
        let mut next = offsets.clone();
        let mut outgoing = vec![0_usize; offsets[self.node_ids.len()]];
        for (number, edge) in followed_edges() {
            let slot = &mut next[start_of(edge) as usize];
            outgoing[*slot] = number;
            *slot += 1;
        }

        let mut reached = Vec::new();
        let mut depth = 0;
        'search: while !level.is_empty() && reach.depth.is_none_or(|maximum| depth < maximum) {
            let mut following = Vec::new();
            for node in level {
                let edges = &mut outgoing[offsets[node]..offsets[node + 1]];
                edges.sort_unstable_by_key(|&edge| {
                    let end = end_of(&self.edges[edge]) as usize;
                    (self.node_ids.get(end), self.edge_ids.get(edge))
                });
                for &mut edge in edges {
                    if reach.limit.is_some_and(|limit| reached.len() >= limit) {
                        if reach.finish_nodes {
                            reached = (0..seen.len())
                                .filter(|&node| seen[node])
                                .flat_map(|node| &outgoing[offsets[node]..offsets[node + 1]])
                                .copied()
                                .collect();
                        }
                        break 'search;
                    }
                    reached.push(edge);
                    let end = end_of(&self.edges[edge]) as usize;
                    if !seen[end] {
                        seen[end] = true;
                        if until == Some(end) {
                            break 'search;
                        }
                        following.push(end);
                    }
                }
            }
            level = following;
            depth += 1;
        }
        reached.sort_unstable();
        reached
    }

    #[must_use]
    pub fn edge_number(&self, id: &str) -> Option<usize> {
        self.edge_ids.lookup(id)
    }

    /// The ID of the source of the edge numbered `edge`.
    #[must_use]
    pub fn source(&self, edge: usize) -> &str {
        self.node_ids.get(self.edges[edge].source as usize)
    }

    /// The combinations of kind, phase, environment and profile that the edges
    /// have.
    #[must_use]
    pub fn axes(&self) -> &[EdgeAxes] {
        &self.axes
    }

    fn edges_per_axes(&self) -> impl Iterator<Item = (&EdgeAxes, u64)> {
        let mut counts = vec![0; self.axes.len()];
        for edge in &self.edges {
            counts[edge.axes as usize] += 1;
        }
        self.axes.iter().zip(counts)
    }
}

#[derive(Clone, Copy)]
struct EndpointsRow {
    source: u32,
    target: u32,
    is_runtime: bool,
}

/// The source and the target of every edge of a scan, and whether its phase is
/// `runtime`.
pub struct EdgeEndpoints {
    nodes: IdTable,
    edges: Vec<EndpointsRow>,
}

impl EdgeEndpoints {
    /// The source and the target of each edge, and whether its phase is
    /// `runtime`.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (&str, &str, bool)> {
        let id = |node: u32| self.nodes.get(node as usize);
        self.edges
            .iter()
            .map(move |edge| (id(edge.source), id(edge.target), edge.is_runtime))
    }
}

/// How many records the whole snapshot has.
#[derive(Clone, Copy, Debug, Default)]
pub struct GraphSize {
    pub nodes: usize,
    pub sites: usize,
    pub edges: usize,
    pub evidence: usize,
    /// The most evidence that one site or edge has.
    pub evidence_per_owner: usize,
}

/// Which nodes can be candidates for a selector.
#[derive(Clone, Copy, Debug)]
pub enum NodeCandidates<'a> {
    Any,
    /// Nodes of these kinds, and any node with exactly this locator.
    OfKinds {
        kinds: &'a [&'a str],
        locator: &'a str,
    },
}

/// The stored columns of a node, before its properties are parsed.
#[derive(Clone, Copy, Debug)]
pub struct NodeColumns<'a> {
    pub id: &'a str,
    pub locator: &'a str,
    pub display_name: &'a str,
    pub properties_json: &'a str,
}

/// A plain scan snapshot whose records can be read selectively.
pub struct QueryGraphSource<'a> {
    pub(crate) connection: &'a Connection,
    pub(crate) scan_id: String,
}

/// Whether one of the strings in the JSON text `properties` can be in `paths`.
fn may_name(properties: &str, paths: &BTreeSet<&str>) -> bool {
    // Without an escape, every string stands between two quotes.
    properties.contains('\\')
        || properties
            .split('"')
            .skip(1)
            .step_by(2)
            .any(|string| paths.contains(string))
}

/// Adds `added` to the nodes of `graph`, which are in the order of their IDs,
/// unless it has them.
pub fn merge_nodes(graph: &mut GraphSnapshot, mut added: Vec<NodeRecord>) {
    if added.is_empty() {
        return;
    }
    graph.nodes.append(&mut added);
    graph.nodes.sort_by(|left, right| left.id.cmp(&right.id));
    graph.nodes.dedup_by(|left, right| left.id == right.id);
}

/// Whose evidence and correlations a query reads.
#[derive(Clone, Copy, Debug)]
enum DetailOwners<'a> {
    /// These edges of the graph, by their numbers in the edge index.
    Edges(&'a [usize]),
    /// Every site of the graph.
    Sites,
}

fn text<'a>(row: &'a Row<'_>, column: usize) -> Result<&'a str> {
    Ok(row.get_ref(column)?.as_str()?)
}

fn optional_text<'a>(row: &'a Row<'_>, column: usize) -> Result<Option<&'a str>> {
    Ok(row.get_ref(column)?.as_str_or_null()?)
}

impl Store {
    /// The records of a completed snapshot for selective reading.
    ///
    /// Returns `None` when the snapshot has to be read as a whole: it layers
    /// build or runtime observations or inherits another snapshot, or this
    /// process keeps whole snapshots to reuse them (see
    /// [`crate::enable_read_cache`]).
    pub fn query_graph_source(&self, snapshot_id: &str) -> Result<Option<QueryGraphSource<'_>>> {
        self.require_snapshot_in_scope(snapshot_id)?;
        if read_cache::is_cacheable(&self.connection) {
            return Ok(None);
        }
        let scan_id = plain_scan_of_snapshot(&self.connection, snapshot_id)?;
        Ok(scan_id.map(|scan_id| QueryGraphSource {
            connection: &self.connection,
            scan_id,
        }))
    }
}

impl QueryGraphSource<'_> {
    /// The complete nodes among `candidates` that `keep` accepts, by ID.
    pub fn nodes(
        &self,
        candidates: NodeCandidates<'_>,
        keep: impl Fn(&NodeColumns<'_>) -> bool,
    ) -> Result<Vec<NodeRecord>> {
        let mut kept = RowBatch::new(&NODES);
        let mut visit = |row: &Row<'_>| -> Result<()> {
            let columns = NodeColumns {
                id: text(row, 0)?,
                locator: text(row, 2)?,
                display_name: text(row, 3)?,
                properties_json: text(row, 4)?,
            };
            if keep(&columns) {
                kept.push(row)?;
            }
            Ok(())
        };
        let mut visit_where = |filter: &str, value: &str| -> Result<()> {
            let mut statement = self.connection.prepare_cached(&format!(
                "SELECT {} FROM nodes WHERE scan_id=?1 AND {filter}=?2",
                NODES.column_list()
            ))?;
            let mut rows = statement.query([self.scan_id.as_str(), value])?;
            while let Some(row) = rows.next()? {
                visit(row)?;
            }
            Ok(())
        };
        match candidates {
            NodeCandidates::OfKinds { kinds, locator } => {
                for kind in kinds {
                    visit_where("kind", kind)?;
                }
                visit_where("locator", locator)?;
            }
            NodeCandidates::Any => {
                visit_rows(
                    self.connection,
                    NODES.name,
                    &NODES.column_list(),
                    &self.scan_id,
                    &mut visit,
                )?;
            }
        }
        let mut nodes = kept.decode(node_record)?;
        nodes.sort_by(|left, right| left.id.cmp(&right.id));
        nodes.dedup_by(|left, right| left.id == right.id);
        Ok(nodes)
    }

    /// Every node, by ID.
    pub fn all_nodes(&self) -> Result<Vec<NodeRecord>> {
        load_nodes(self.connection, &self.scan_id)
    }

    /// The nodes with these IDs, in the order of `ids`.
    pub fn nodes_by_id<'b>(
        &self,
        ids: impl IntoIterator<Item = &'b str>,
    ) -> Result<Vec<NodeRecord>> {
        self.records_by_id(&NODES, ids, node_record)
    }

    fn records_by_id<'b, T: Send>(
        &self,
        table: &RecordTable,
        ids: impl IntoIterator<Item = &'b str>,
        decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        self.records_with(table, "id", ids, decode)
    }

    /// The records for which the column named by `filter` has one of `values`.
    fn records_with<'b, T: Send>(
        &self,
        table: &RecordTable,
        filter: &str,
        values: impl IntoIterator<Item = &'b str>,
        decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        select_many_records(
            self.connection,
            table,
            &format!("scan_id=?1 AND {filter}=?2"),
            values
                .into_iter()
                .map(|value| [self.scan_id.as_str(), value]),
            decode,
        )
    }

    /// The nodes of these kinds, by ID.
    pub fn nodes_of_kinds(&self, kinds: &[&str]) -> Result<Vec<NodeRecord>> {
        let mut nodes = self.records_with(&NODES, "kind", kinds.iter().copied(), node_record)?;
        nodes.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        Ok(nodes)
    }

    /// The nodes that hold one of `paths` as a string in their properties and that
    /// `is_named` accepts.
    pub fn nodes_naming(
        &self,
        paths: &BTreeSet<&str>,
        is_named: impl Fn(&NodeRecord) -> bool + Sync,
    ) -> Result<Vec<NodeRecord>> {
        if paths.is_empty() {
            return Ok(Vec::new());
        }
        load_some_records(self.connection, &NODES, &self.scan_id, |row| {
            // Decoding every node takes far longer than searching its text.
            if !may_name(row.text(4)?, paths) {
                return Ok(None);
            }
            Ok(Some(node_record(row)?).filter(&is_named))
        })
    }

    /// The part of the graph that names `paths`: their [`Self::nodes_naming`] whose
    /// properties `is_named` accepts, and the evidence at these paths with the
    /// sites and edges that it belongs to.
    pub fn graph_of_paths(
        &self,
        paths: &BTreeSet<&str>,
        is_named: impl Fn(&Value) -> bool + Sync,
    ) -> Result<GraphSnapshot> {
        let nodes = self.nodes_naming(paths, |node| is_named(&node.properties))?;
        let mut graph = self.graph_of_nodes(nodes)?;
        graph.evidence =
            self.records_with(&EVIDENCE, "path", paths.iter().copied(), evidence_record)?;
        let owners = |owner_type: &str| {
            graph
                .evidence
                .iter()
                .filter(|evidence| evidence.owner_type == owner_type)
                .map(|evidence| evidence.owner_id.as_str())
                .collect::<BTreeSet<_>>()
        };
        graph.sites = self.records_by_id(&SITES, owners("site"), site_record)?;
        graph.edges = self.records_by_id(&EDGES, owners("edge"), edge_record)?;
        Ok(graph)
    }

    /// The scan that the snapshot is of.
    pub fn scan(&self) -> Result<ScanRecord> {
        load_scan_record(self.connection, &self.scan_id)
    }

    /// The part of the graph with only these nodes.
    pub fn graph_of_nodes(&self, nodes: Vec<NodeRecord>) -> Result<GraphSnapshot> {
        Ok(GraphSnapshot {
            nodes,
            ..load_empty_graph(self.connection, &self.scan_id)?
        })
    }

    /// Every node and every edge. The edges come without their conditions, and
    /// the graph without sites, evidence and profile matrix.
    pub fn nodes_and_edges(&self) -> Result<GraphSnapshot> {
        let mut edges = load_records(self.connection, &EDGES, &self.scan_id, |row| {
            edge_record_with(row, Value::Null)
        })?;
        edges.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        Ok(GraphSnapshot {
            edges,
            ..self.graph_of_nodes(self.all_nodes()?)?
        })
    }

    /// The IDs of the nodes of one kind.
    pub fn node_ids(&self, kind: &str) -> Result<Vec<String>> {
        let ids = self
            .connection
            .prepare_cached("SELECT id FROM nodes WHERE scan_id=?1 AND kind=?2")?
            .query_map([self.scan_id.as_str(), kind], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    /// The IDs of all nodes, sorted.
    pub fn all_node_ids(&self) -> Result<Vec<String>> {
        let ids = self
            .connection
            .prepare_cached("SELECT id FROM nodes WHERE scan_id=?1 ORDER BY id")?
            .query_map([self.scan_id.as_str()], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(ids)
    }

    #[must_use]
    pub fn scan_id(&self) -> &str {
        &self.scan_id
    }

    pub fn node_count(&self) -> Result<usize> {
        self.count("nodes")
    }

    pub(crate) fn site_count(&self) -> Result<usize> {
        self.count("sites")
    }

    pub fn edge_count(&self) -> Result<usize> {
        self.count("edges")
    }

    fn count(&self, table: &str) -> Result<usize> {
        let count = self
            .connection
            .prepare_cached(&format!("SELECT count(*) FROM {table} WHERE scan_id=?1"))?
            .query_row([self.scan_id.as_str()], |row| row.get::<_, i64>(0))?;
        Ok(usize::try_from(count)?)
    }

    /// How many records the whole snapshot has.
    pub fn size(&self) -> Result<GraphSize> {
        let (evidence, evidence_per_owner) = self
            .connection
            .prepare_cached(
                "SELECT ifnull(sum(items), 0),
                        ifnull(max(items) FILTER (WHERE owner_type IN ('edge', 'site')), 0)
                   FROM (SELECT owner_type, count(*) AS items FROM evidence
                          WHERE scan_id=?1 GROUP BY owner_type, owner_id)",
            )?
            .query_row([self.scan_id.as_str()], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })?;
        Ok(GraphSize {
            nodes: self.count("nodes")?,
            sites: self.site_count()?,
            edges: self.count("edges")?,
            evidence: usize::try_from(evidence)?,
            evidence_per_owner: usize::try_from(evidence_per_owner)?,
        })
    }

    pub fn edge_endpoints(&self) -> Result<EdgeEndpoints> {
        self.read_edge_endpoints(|_| ())
    }

    /// Passes the rowid of each edge to `visit`, in ascending order.
    fn read_edge_endpoints(&self, mut visit: impl FnMut(i64)) -> Result<EdgeEndpoints> {
        let mut nodes = IdTable::default();
        let mut edges = Vec::new();
        visit_rows(
            self.connection,
            "edges",
            "rowid, source, target, phase",
            &self.scan_id,
            &mut |row| {
                visit(row.get(0)?);
                edges.push(EndpointsRow {
                    source: u32::try_from(nodes.insert(text(row, 1)?)?)?,
                    target: u32::try_from(nodes.insert(text(row, 2)?)?)?,
                    is_runtime: text(row, 3)? == "runtime",
                });
                Ok(())
            },
        )?;
        Ok(EdgeEndpoints { nodes, edges })
    }

    /// [`Self::edge_endpoints`] in the order of the edge IDs.
    pub fn edge_endpoints_by_id(&self) -> Result<EdgeEndpoints> {
        let mut read = Vec::new();
        let mut endpoints = self.read_edge_endpoints(|rowid| read.push(rowid))?;
        // The index over the IDs holds the rowids too.
        let mut statement = self
            .connection
            .prepare_cached("SELECT rowid FROM edges WHERE scan_id=?1 ORDER BY id")?;
        let mut rowids = statement.query([self.scan_id.as_str()])?;
        let mut ordered = Vec::with_capacity(endpoints.edges.len());
        while let Some(row) = rowids.next()? {
            let place = read.binary_search(&row.get::<_, i64>(0)?);
            ordered.push(endpoints.edges[place.ok().context("a graph record disappeared")?]);
        }
        endpoints.edges = ordered;
        Ok(endpoints)
    }

    pub fn edge_index(&self) -> Result<EdgeIndex> {
        let mut index = EdgeIndex {
            node_ids: IdTable::default(),
            edge_ids: IdTable::default(),
            axes: Vec::new(),
            edges: Vec::new(),
            site_hasher: RandomState::new(),
        };
        // A large repository has thousands of profiles, and so of axes.
        let mut axes_keys = IdTable::default();
        let mut key = String::new();
        visit_rows(
            self.connection,
            "edges",
            "rowid, id, site_id, source, target, kind, phase, environment, profile_id",
            &self.scan_id,
            &mut |row| {
                let (kind, phase) = (text(row, 5)?, text(row, 6)?);
                let (environment, profile_id) = (text(row, 7)?, text(row, 8)?);
                let is_same = |axes: &EdgeAxes| {
                    axes.kind == kind
                        && axes.phase == phase
                        && axes.environment == environment
                        && axes.profile_id == profile_id
                };
                let axes = match index.edges.last().map(|edge| edge.axes as usize) {
                    Some(last) if is_same(&index.axes[last]) => last,
                    _ => {
                        key.clear();
                        // The lengths tell where the names end.
                        for name in [kind, phase, environment, profile_id] {
                            write!(key, "{} {name}", name.len())?;
                        }
                        let number = axes_keys.insert(&key)?;
                        if number == index.axes.len() {
                            index.axes.push(EdgeAxes {
                                kind: kind.to_owned(),
                                phase: phase.to_owned(),
                                environment: environment.to_owned(),
                                profile_id: profile_id.to_owned(),
                            });
                        }
                        number
                    }
                };
                index.edge_ids.insert(text(row, 1)?)?;
                let edge = IndexedEdge {
                    rowid: row.get(0)?,
                    source: u32::try_from(index.node_ids.insert(text(row, 3)?)?)?,
                    target: u32::try_from(index.node_ids.insert(text(row, 4)?)?)?,
                    axes: u32::try_from(axes)?,
                    site_hash: optional_text(row, 2)?
                        .map(|site_id| index.site_hasher.hash_one(site_id)),
                };
                index.edges.push(edge);
                Ok(())
            },
        )?;
        Ok(index)
    }

    /// The part of the graph with the edges numbered `edges` and their
    /// endpoints beside `nodes`, without sites, evidence and profile matrix.
    pub fn graph_of_edges(
        &self,
        nodes: Vec<NodeRecord>,
        index: &EdgeIndex,
        edges: &[usize],
    ) -> Result<GraphSnapshot> {
        let mut graph = self.graph_of_nodes(nodes)?;
        self.add_edges(&mut graph, index, edges)?;
        Ok(graph)
    }

    /// Adds to `graph` the edges numbered `edges` and their nodes, unless it has
    /// them.
    pub fn add_edges(
        &self,
        graph: &mut GraphSnapshot,
        index: &EdgeIndex,
        edges: &[usize],
    ) -> Result<()> {
        let known = graph.edges.iter().map(|edge| edge.id.as_str());
        let known = known.collect::<HashSet<_>>();
        let missing = edges
            .iter()
            .copied()
            .filter(|&edge| !known.contains(index.edge_ids.get(edge)))
            .collect::<Vec<_>>();
        if missing.is_empty() {
            return Ok(());
        }
        let rowids = missing.iter().map(|&edge| index.edges[edge].rowid);
        let mut added = self.records_by_rowid(&EDGES, rowids, edge_record)?;
        graph.edges.append(&mut added);
        graph.edges.sort_by(|left, right| left.id.cmp(&right.id));
        graph.edges.dedup_by(|left, right| left.id == right.id);
        let endpoints = missing
            .iter()
            .flat_map(|&edge| [index.edges[edge].source, index.edges[edge].target])
            .collect::<BTreeSet<_>>();
        self.add_nodes(
            graph,
            endpoints
                .into_iter()
                .map(|endpoint| index.node_ids.get(endpoint as usize)),
        )
    }

    /// Adds to `graph` the nodes with the different IDs `ids`, unless it has
    /// them.
    pub fn add_nodes<'b>(
        &self,
        graph: &mut GraphSnapshot,
        ids: impl IntoIterator<Item = &'b str>,
    ) -> Result<()> {
        let known = graph
            .nodes
            .iter()
            .map(|node| node.id.as_str())
            .collect::<HashSet<_>>();
        let missing = ids.into_iter().filter(|id| !known.contains(id));
        let added = self.nodes_by_id(missing)?;
        merge_nodes(graph, added);
        Ok(())
    }

    /// Adds to `graph` the coverage of every file, unless it has it.
    pub fn add_file_coverage(&self, graph: &mut GraphSnapshot) -> Result<()> {
        if !graph.file_coverage.is_empty() {
            return Ok(());
        }
        graph.file_coverage = load_file_coverage(self.connection, &self.scan_id)?;
        Ok(())
    }

    /// The graph of `nodes` with the edges that say where the nodes with the IDs
    /// `declared` are declared, and the evidence of these edges.
    pub fn graph_of_declarations(
        &self,
        nodes: Vec<NodeRecord>,
        declared: &[String],
    ) -> Result<GraphSnapshot> {
        let mut graph = self.graph_of_nodes(nodes)?;
        let targets = declared.iter().map(String::as_str);
        graph.edges = self.records_with(&EDGES, "target", targets, edge_record)?;
        graph.edges.retain(|edge| is_declaration(&edge.kind));
        graph.edges.sort_by(|left, right| left.id.cmp(&right.id));
        graph.evidence = self.evidence_of_edges(graph.edges.iter().map(|edge| &edge.id))?;
        sort_evidence(&mut graph.evidence);
        Ok(graph)
    }

    pub(crate) fn evidence_of_edges<'b>(
        &self,
        ids: impl IntoIterator<Item = &'b String>,
    ) -> Result<Vec<EvidenceRecord>> {
        self.records_with(
            &EVIDENCE,
            "owner_type='edge' AND owner_id",
            ids.into_iter().map(String::as_str),
            evidence_record,
        )
    }

    /// The part of the graph with the sites that have `resolution_status` and
    /// that `keep` accepts, their edges, their evidence, and the profile matrix
    /// as in [`Self::add_edge_details`]. Also returns the size of the whole
    /// snapshot.
    pub fn graph_of_sites(
        &self,
        index: &EdgeIndex,
        resolution_status: &str,
        keep: impl Fn(&SiteRecord) -> bool,
    ) -> Result<(GraphSnapshot, GraphSize)> {
        let mut graph = self.graph_of_nodes(Vec::new())?;
        graph.sites = self.records_with(
            &SITES,
            "resolution_status",
            [resolution_status],
            site_record,
        )?;
        graph.sites.retain(keep);
        graph.sites.sort_by(|left, right| left.id.cmp(&right.id));
        let (size, mut edges) = self.add_details(&mut graph, index, DetailOwners::Sites)?;
        // The correlated sites include those of the graph.
        edges.retain(|edge| {
            edge.site_id.as_deref().is_some_and(|id| {
                let sites = &graph.sites;
                sites
                    .binary_search_by(|site| site.id.as_str().cmp(id))
                    .is_ok()
            })
        });
        graph.edges = edges;
        Ok((graph, size))
    }

    /// Adds to `graph` the evidence of its edges numbered `edges`, and the
    /// profile matrix with their correlations. The other correlations and the
    /// condition unions of the matrix entries are left out. Without any edge,
    /// `graph` stays as it is.
    ///
    /// Returns the size of the whole snapshot.
    pub fn add_edge_details(
        &self,
        graph: &mut GraphSnapshot,
        index: &EdgeIndex,
        edges: &[usize],
    ) -> Result<GraphSize> {
        if edges.is_empty() {
            return self.size();
        }
        let (size, _) = self.add_details(graph, index, DetailOwners::Edges(edges))?;
        Ok(size)
    }

    /// Adds the evidence and the profile matrix. Returns the size of the whole
    /// snapshot and the edges of the correlated sites.
    fn add_details(
        &self,
        graph: &mut GraphSnapshot,
        index: &EdgeIndex,
        owners: DetailOwners<'_>,
    ) -> Result<(GraphSize, Vec<EdgeRecord>)> {
        let effective = effective_profiles(&graph.profiles);
        let mut sites = self.site_index(&effective)?;
        let mut wanted = WantedEvidence {
            edges: vec![false; index.edges.len()],
            sites: vec![false; sites.sites.len()],
        };
        let mut wanted_groups = HashSet::new();
        match owners {
            DetailOwners::Edges(numbers) => {
                for &number in numbers {
                    wanted.edges[number] = true;
                    let id = index.edge_ids.get(number);
                    let edge = graph
                        .edges
                        .binary_search_by(|edge| edge.id.as_str().cmp(id))
                        .map(|at| &graph.edges[at])
                        .ok()
                        .context("details were requested for an edge outside the graph")?;
                    let site = edge.site_id.as_deref().and_then(|id| sites.ids.lookup(id));
                    wanted_groups.extend(site.map(|site| sites.sites[site].group));
                }
            }
            DetailOwners::Sites => {
                for site in &graph.sites {
                    let number = sites
                        .ids
                        .lookup(&site.id)
                        .context("a graph record disappeared")?;
                    wanted.sites[number] = true;
                    wanted_groups.insert(sites.sites[number].group);
                }
            }
        }
        let evidence = self.evidence_index(index, &mut sites, &wanted)?;

        let mut tallies = evidence.tallies;
        for site in &sites.sites {
            tallies
                .phase_mut(&site.profile_id, site.first_evidence.phase)
                .count_site(site.resolution_status);
        }
        for (axes, count) in index.edges_per_axes() {
            tallies
                .phase_mut(&axes.profile_id, phase_index(&axes.phase))
                .edges += count;
        }

        // A correlation covers every site with the same profile, source, kind
        // and specifier, so it needs the other sites of the wanted groups too.
        let correlated = sites
            .sites
            .iter()
            .filter(|site| wanted_groups.contains(&site.group))
            .collect::<Vec<_>>();
        let correlated_sites = self.records_by_rowid(
            &SITES,
            correlated.iter().map(|site| site.rowid),
            site_record,
        )?;
        let correlated_phases = correlated
            .iter()
            .map(|site| site.first_evidence.phase)
            .collect::<Vec<_>>();
        let correlated_edges = self.edges_of_sites(index, &correlated_sites)?;
        graph.profile_matrix = ProfileMatrixRecord {
            correlations: correlate_sites(
                &effective,
                &correlated_sites,
                &correlated_phases,
                &correlated_edges,
            ),
            ..profile_matrix_without_correlations(&graph.profiles, &effective, &tallies, |_| {
                Value::Null
            })
        };
        graph.evidence = self.records_by_rowid(
            &EVIDENCE,
            evidence.wanted_rowids.into_iter(),
            evidence_record,
        )?;
        sort_evidence(&mut graph.evidence);
        let size = GraphSize {
            nodes: self.node_count()?,
            sites: sites.sites.len(),
            edges: index.edges.len(),
            evidence: evidence.records,
            evidence_per_owner: evidence.per_owner as usize,
        };
        Ok((size, correlated_edges))
    }

    fn site_index(&self, effective: &BTreeMap<&str, EffectiveProfile>) -> Result<SiteIndex> {
        let mut index = SiteIndex {
            ids: IdTable::default(),
            sites: Vec::new(),
        };
        let hasher = RandomState::new();
        visit_rows(
            self.connection,
            "sites",
            "rowid, id, source, kind, specifier, profile_id, resolution_status",
            &self.scan_id,
            &mut |row| {
                let (id, profile_id) = (text(row, 1)?, text(row, 5)?);
                let group = hasher.hash_one((
                    effective.get(profile_id).map(|profile| profile.id.as_str()),
                    correlated_fields(text(row, 2)?, text(row, 3)?, optional_text(row, 4)?),
                ));
                index.ids.insert(id)?;
                let profile_id = match index.sites.last() {
                    Some(previous) if *previous.profile_id == *profile_id => {
                        Rc::clone(&previous.profile_id)
                    }
                    _ => Rc::from(profile_id),
                };
                index.sites.push(IndexedSite {
                    rowid: row.get(0)?,
                    group,
                    profile_id,
                    resolution_status: PhaseTally::counted_status(text(row, 6)?),
                    evidence: 0,
                    first_evidence: FirstEvidence::NONE,
                });
                Ok(())
            },
        )?;
        Ok(index)
    }

    /// Reads who owns each evidence and of which kind it is, and sets the
    /// phase of each site to that of its first evidence.
    fn evidence_index(
        &self,
        edges: &EdgeIndex,
        sites: &mut SiteIndex,
        wanted: &WantedEvidence,
    ) -> Result<EvidenceIndex> {
        let mut index = EvidenceIndex {
            tallies: ProfileTallies::default(),
            wanted_rowids: Vec::new(),
            records: 0,
            per_owner: 0,
        };
        let mut per_edge = vec![0_u32; edges.edges.len()];
        let mut last_edge = 0;
        let mut last_site = 0;
        visit_rows(
            self.connection,
            "evidence",
            "rowid, owner_type, owner_id, ordinal, kind",
            &self.scan_id,
            &mut |row| {
                index.records += 1;
                let (owner_id, phase) = (text(row, 2)?, phase_index(text(row, 4)?));
                let (is_wanted, profile_id, count) = match text(row, 1)? {
                    "site" => {
                        let Some(number) = sites.ids.find(owner_id, &mut last_site) else {
                            return Ok(());
                        };
                        let site = &mut sites.sites[number];
                        site.first_evidence.observe(row.get(3)?, phase);
                        (wanted.sites[number], &*site.profile_id, &mut site.evidence)
                    }
                    "edge" => {
                        let Some(number) = edges.edge_ids.find(owner_id, &mut last_edge) else {
                            return Ok(());
                        };
                        let axes = &edges.axes[edges.edges[number].axes as usize];
                        (
                            wanted.edges[number],
                            axes.profile_id.as_str(),
                            &mut per_edge[number],
                        )
                    }
                    _ => return Ok(()),
                };
                *count += 1;
                index.per_owner = index.per_owner.max(*count);
                index.tallies.phase_mut(profile_id, phase).evidence += 1;
                if is_wanted {
                    index.wanted_rowids.push(row.get(0)?);
                }
                Ok(())
            },
        )?;
        Ok(index)
    }

    fn edges_of_sites(&self, index: &EdgeIndex, sites: &[SiteRecord]) -> Result<Vec<EdgeRecord>> {
        let hashes = sites
            .iter()
            .map(|site| index.site_hasher.hash_one(site.id.as_str()))
            .collect::<HashSet<_>>();
        let ids = sites
            .iter()
            .map(|site| site.id.as_str())
            .collect::<HashSet<_>>();
        let rowids = index
            .edges
            .iter()
            .filter(|edge| edge.site_hash.is_some_and(|hash| hashes.contains(&hash)))
            .map(|edge| edge.rowid);
        let mut edges = self.records_by_rowid(&EDGES, rowids, edge_record)?;
        edges.retain(|edge| edge.site_id.as_deref().is_some_and(|id| ids.contains(id)));
        edges.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(edges)
    }

    pub(crate) fn records_by_rowid<T: Send>(
        &self,
        table: &RecordTable,
        rowids: impl Iterator<Item = i64>,
        decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
    ) -> Result<Vec<T>> {
        let rowids = rowids.map(|rowid| [rowid]);
        select_many_records(self.connection, table, "rowid=?1", rowids, decode)
    }
}

struct IndexedSite {
    rowid: i64,
    /// Equal for the sites of one correlation.
    group: u64,
    profile_id: Rc<str>,
    resolution_status: &'static str,
    evidence: u32,
    first_evidence: FirstEvidence,
}

struct SiteIndex {
    ids: IdTable,
    /// One entry per site, numbered as in `ids`.
    sites: Vec<IndexedSite>,
}

/// Whether to load the evidence of each edge and site, by their numbers.
struct WantedEvidence {
    edges: Vec<bool>,
    sites: Vec<bool>,
}

struct EvidenceIndex {
    tallies: ProfileTallies,
    wanted_rowids: Vec<i64>,
    records: usize,
    /// The most evidence one site or edge has.
    per_owner: u32,
}
