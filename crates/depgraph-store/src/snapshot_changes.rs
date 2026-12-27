//! Reads the records in which two snapshots differ, instead of both snapshots.
//!
//! [`crate::diff_graphs`] reports no record that both sides hold with
//! the same content, so it finds the same difference between graphs without
//! such records.
use std::{
    cmp::Ordering,
    collections::{BTreeSet, HashSet},
    hash::{BuildHasher, RandomState},
};

use anyhow::Result;
use rusqlite::{Row, types::ValueRef};

use crate::{
    GraphSnapshot,
    diff::is_declaration,
    query_graph::QueryGraphSource,
    read::{
        EDGES, EVIDENCE, NODES, SITES, edge_record, evidence_order, evidence_record, node_record,
        site_record, sort_evidence,
    },
    row_scan::{RecordTable, RowCells, visit_rows},
    snapshot::{is_diagnostic_input, load_metadata_from_diagnostic_inputs},
};

/// Two snapshots before the records are read in which they differ.
pub struct SnapshotPair<'a> {
    from: Side<'a>,
    to: Side<'a>,
    hashers: RowHashers,
}

struct Side<'a> {
    source: &'a QueryGraphSource<'a>,
    /// The graph with its profiles and coverage, but of its records only the
    /// evidence of diagnostics, some of which are not stored but derived.
    outline: GraphSnapshot,
    /// The other evidence.
    evidence: Vec<HashedRow>,
}

/// The hash of the content of a row, and the row.
type HashedRow = ([u64; 2], i64);

/// Two, so that different contents practically never share a hash.
type RowHashers = [RandomState; 2];

impl<'a> SnapshotPair<'a> {
    pub fn new(from: &'a QueryGraphSource<'a>, to: &'a QueryGraphSource<'a>) -> Result<Self> {
        let hashers = [RandomState::new(), RandomState::new()];
        Ok(Self {
            from: read_side(from, &hashers)?,
            to: read_side(to, &hashers)?,
            hashers,
        })
    }

    /// How many records the whole snapshots have together, as
    /// [`graph_record_count`] counts them.
    pub fn record_count(&self) -> Result<usize> {
        Ok(side_record_count(&self.from)? + side_record_count(&self.to)?)
    }

    /// The graphs of the snapshots without most of the records that both hold
    /// with the same content. Their difference is that of the snapshots.
    pub fn differing_graphs(self) -> Result<(GraphSnapshot, GraphSnapshot)> {
        let sources = [self.from.source, self.to.source];
        let hashers = &self.hashers;
        let (mut from, mut to) = (self.from.outline, self.to.outline);
        (from.nodes, to.nodes) = differing_records(sources, &NODES, node_record, hashers)?;
        (from.sites, to.sites) = differing_records(sources, &SITES, site_record, hashers)?;
        (from.edges, to.edges) = differing_records(sources, &EDGES, edge_record, hashers)?;
        let evidence = [self.from.evidence, self.to.evidence];
        let (from_evidence, to_evidence) =
            records_of_one_side(sources, evidence, &EVIDENCE, evidence_record)?;
        from.evidence.extend(from_evidence);
        to.evidence.extend(to_evidence);
        add_rename_records(sources, [&mut from, &mut to])?;
        for graph in [&mut from, &mut to] {
            sort_evidence(&mut graph.evidence);
            graph
                .evidence
                .dedup_by(|left, right| evidence_order(left, right).is_eq());
        }
        Ok((from, to))
    }
}

/// How many nodes, sites, edges, pieces of evidence and profiles `graph` has.
#[must_use]
pub fn graph_record_count(graph: &GraphSnapshot) -> usize {
    graph.nodes.len()
        + graph.sites.len()
        + graph.edges.len()
        + graph.evidence.len()
        + graph.profiles.len()
}

/// [`graph_record_count`] of the whole snapshot.
fn side_record_count(side: &Side<'_>) -> Result<usize> {
    Ok(side.source.node_count()?
        + side.source.site_count()?
        + side.source.edge_count()?
        + side.evidence.len()
        + graph_record_count(&side.outline))
}

fn read_side<'a>(source: &'a QueryGraphSource<'a>, hashers: &RowHashers) -> Result<Side<'a>> {
    let mut evidence = Vec::new();
    let mut diagnostic_inputs = Vec::new();
    let (owner_type, kind) = (EVIDENCE.column("owner_type"), EVIDENCE.column("kind"));
    visit_hashed_rows(source, &EVIDENCE, hashers, |hashed, row| {
        // The first column is the rowid.
        let owner_type = row.get_ref(1 + owner_type)?.as_str()?;
        if is_diagnostic_input(owner_type, row.get_ref(1 + kind)?.as_str()?) {
            diagnostic_inputs.push(hashed.1);
        }
        if owner_type != "diagnostic" {
            evidence.push(hashed);
        }
        Ok(())
    })?;
    let diagnostic_inputs =
        source.records_by_rowid(&EVIDENCE, diagnostic_inputs.into_iter(), evidence_record)?;
    let mut outline = load_metadata_from_diagnostic_inputs(
        source.connection,
        &source.scan_id,
        diagnostic_inputs,
    )?;
    outline.sites.clear();
    outline
        .evidence
        .retain(|evidence| evidence.owner_type == "diagnostic");
    Ok(Side {
        source,
        outline,
        evidence,
    })
}

/// Adds what shows that a node was renamed: every file, and where the nodes
/// that only one side has are declared, which can be the same on both sides.
fn add_rename_records(
    sources: [&QueryGraphSource<'_>; 2],
    graphs: [&mut GraphSnapshot; 2],
) -> Result<()> {
    let ids = |graph: &GraphSnapshot| -> HashSet<String> {
        graph.nodes.iter().map(|node| node.id.clone()).collect()
    };
    let (from_ids, to_ids) = (ids(graphs[0]), ids(graphs[1]));
    if from_ids.is_subset(&to_ids) || to_ids.is_subset(&from_ids) {
        return Ok(());
    }
    let is_on_one_side = |id: &str| from_ids.contains(id) != to_ids.contains(id);
    let declarations = graphs
        .iter()
        .flat_map(|graph| &graph.edges)
        .filter(|edge| is_declaration(&edge.kind) && is_on_one_side(&edge.target))
        .map(|edge| edge.id.clone())
        .collect::<BTreeSet<_>>();
    for (source, graph) in sources.into_iter().zip(graphs) {
        graph.nodes.extend(source.nodes_of_kinds(&["file"])?);
        graph.nodes.sort_by(|left, right| left.id.cmp(&right.id));
        graph.nodes.dedup_by(|left, right| left.id == right.id);
        graph
            .evidence
            .extend(source.evidence_of_edges(&declarations)?);
    }
    Ok(())
}

/// The records of `table` whose content only the first or only the second scan
/// has.
fn differing_records<T: Send>(
    sources: [&QueryGraphSource<'_>; 2],
    table: &RecordTable,
    decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
    hashers: &RowHashers,
) -> Result<(Vec<T>, Vec<T>)> {
    let hashed_rows = |source| -> Result<_> {
        let mut rows = Vec::new();
        visit_hashed_rows(source, table, hashers, |hashed, _| {
            rows.push(hashed);
            Ok(())
        })?;
        Ok(rows)
    };
    let rows = [hashed_rows(sources[0])?, hashed_rows(sources[1])?];
    records_of_one_side(sources, rows, table, decode)
}

fn records_of_one_side<T: Send>(
    [from, to]: [&QueryGraphSource<'_>; 2],
    rows: [Vec<HashedRow>; 2],
    table: &RecordTable,
    decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
) -> Result<(Vec<T>, Vec<T>)> {
    let (from_rows, to_rows) = rows_of_one_side(rows);
    Ok((
        from.records_by_rowid(table, from_rows.into_iter(), &decode)?,
        to.records_by_rowid(table, to_rows.into_iter(), &decode)?,
    ))
}

/// Passes each row of `table` to `visit` with its hash. The first column is the
/// rowid.
fn visit_hashed_rows(
    source: &QueryGraphSource<'_>,
    table: &RecordTable,
    hashers: &RowHashers,
    mut visit: impl FnMut(HashedRow, &Row<'_>) -> Result<()>,
) -> Result<()> {
    let mut content = Vec::new();
    visit_rows(
        source.connection,
        table.name,
        &format!("rowid, {}", table.column_list()),
        &source.scan_id,
        &mut |row| {
            content.clear();
            for column in 1..=table.columns.len() {
                append_value(&mut content, row.get_ref(column)?);
            }
            let hash = hashers
                .each_ref()
                .map(|hasher| hasher.hash_one(content.as_slice()));
            visit((hash, row.get(0)?), row)
        },
    )
}

/// Appends `value` so that different rows never give the same bytes.
fn append_value(content: &mut Vec<u8>, value: ValueRef<'_>) {
    let mut append = |kind: u8, value: &[u8]| {
        content.push(kind);
        content.extend(value.len().to_le_bytes());
        content.extend(value);
    };
    match value {
        ValueRef::Null => append(0, &[]),
        ValueRef::Integer(value) => append(1, &value.to_le_bytes()),
        ValueRef::Real(value) => append(2, &value.to_le_bytes()),
        ValueRef::Text(value) => append(3, value),
        ValueRef::Blob(value) => append(4, value),
    }
}

/// The rows whose hash only one side has, in storage order.
fn rows_of_one_side([mut from, mut to]: [Vec<HashedRow>; 2]) -> (Vec<i64>, Vec<i64>) {
    from.sort_unstable();
    to.sort_unstable();
    let (mut from_only, mut to_only) = (Vec::new(), Vec::new());
    let (mut from, mut to) = (from.iter().peekable(), to.iter().peekable());
    loop {
        let order = match (from.peek(), to.peek()) {
            (Some((from_hash, _)), Some((to_hash, _))) => from_hash.cmp(to_hash),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => break,
        };
        let from_row = from.next_if(|_| order.is_le());
        let to_row = to.next_if(|_| order.is_ge());
        if order.is_ne() {
            from_only.extend(from_row.map(|(_, rowid)| *rowid));
            to_only.extend(to_row.map(|(_, rowid)| *rowid));
        }
    }
    from_only.sort_unstable();
    to_only.sort_unstable();
    (from_only, to_only)
}
