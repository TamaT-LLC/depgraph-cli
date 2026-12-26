//! Reading the subjects of a health range and the rows that reach them.
//!
//! The edges and sites that reach the subjects of one range lie anywhere in
//! their tables, so looking them up range by range visits most of the store
//! once per range. [`HealthRangeReader`] instead passes over each table once
//! for several ranges, and keeps what reaches a range as stored until that
//! range is analyzed. It looks the rows up only where a range needs few of
//! them.

use std::collections::{BTreeSet, HashMap, HashSet};

use anyhow::Result;
use rusqlite::{Connection, Row};

use crate::{
    EdgeRecord, HealthRange, HealthRangeInput, HealthRangePlan, HealthWorkBudget, NodeRecord,
    SiteRecord, Store,
    health_dependency::{NamedRows, sites_by_rowid},
    health_range::{
        INBOUND_EDGES, WorkCounter, inbound_edges_condition, resplit_health_range,
        subjects_condition, visit_site_facts, visit_site_targets, visit_subject_ids,
    },
    query_graph::IdTable,
    read::{EDGES, NODES, SITES, edge_record, node_record, site_record},
    row_scan::{RecordTable, RowBatch, RowCells, visit_rows},
};

/// The stored rows of the ranges that wait for their analysis take about this
/// many bytes at most, besides those of the next range.
const MAX_WAITING_BYTES: usize = 256 * 1024 * 1024;
/// Passing over this many rows of a table takes as long as looking one up.
const ROWS_PASSED_PER_LOOKUP: u64 = 8;

/// Rows of one table as stored, in batches that are freed one by one while the
/// rows are decoded.
struct StoredRows {
    table: &'static RecordTable,
    batches: Vec<RowBatch>,
}

impl StoredRows {
    const BATCH_BYTES: usize = 1024 * 1024;

    /// Returns by how much the rows grew.
    fn push(&mut self, row: &Row<'_>) -> Result<usize> {
        let is_full = |batch: &RowBatch| batch.stored_bytes() >= Self::BATCH_BYTES;
        if self.batches.last().is_none_or(is_full) {
            self.shrink();
            self.batches.push(RowBatch::new(self.table));
        }
        let batch = self.batches.last_mut().expect("a batch to fill");
        let before = batch.stored_bytes();
        batch.push(row)?;
        Ok(batch.stored_bytes() - before)
    }

    fn shrink(&mut self) {
        if let Some(batch) = self.batches.last_mut() {
            batch.shrink();
        }
    }

    /// Every row is charged before it is decoded.
    fn decode<T>(
        self,
        work: &mut WorkCounter<'_>,
        decode: fn(RowCells<'_>) -> Result<T>,
    ) -> Result<Vec<T>> {
        let mut records = Vec::with_capacity(self.batches.iter().map(RowBatch::len).sum());
        for batch in self.batches {
            for row in batch.rows() {
                work.charge()?;
                records.push(decode(row)?);
            }
        }
        Ok(records)
    }
}

/// The edges and sites that reach one range, as stored.
struct InboundRows {
    edges: StoredRows,
    sites: StoredRows,
    rows: usize,
    bytes: usize,
}

impl InboundRows {
    fn new() -> Self {
        let no_rows = |table| StoredRows {
            table,
            batches: Vec::new(),
        };
        Self {
            edges: no_rows(&EDGES),
            sites: no_rows(&SITES),
            rows: 0,
            bytes: 0,
        }
    }
}

/// The inbound rows of ranges that one pass over the tables reads.
struct InboundReading {
    /// By range, in the order in which they are needed; `None` for one that has
    /// more rows than its budget covers.
    ranges: Vec<Option<InboundRows>>,
    /// How many rows a range may have.
    most_rows: usize,
    /// Of all ranges, those that waited before included.
    bytes: usize,
    most_bytes: usize,
}

impl InboundReading {
    /// Keeps a row that reaches `range`. When the rows take too much memory,
    /// the ranges needed last are left for another pass.
    fn keep(
        &mut self,
        range: usize,
        rows_of: impl FnOnce(&mut InboundRows) -> &mut StoredRows,
        row: &Row<'_>,
    ) -> Result<()> {
        let Some(Some(inbound)) = self.ranges.get_mut(range) else {
            return Ok(());
        };
        let grown = rows_of(inbound).push(row)?;
        inbound.rows += 1;
        inbound.bytes += grown;
        self.bytes += grown;
        if inbound.rows > self.most_rows {
            self.bytes -= inbound.bytes;
            self.ranges[range] = None;
        }
        while self.bytes > self.most_bytes && self.ranges.len() > 1 {
            let dropped = self.ranges.pop().flatten();
            self.bytes -= dropped.map_or(0, |inbound| inbound.bytes);
        }
        Ok(())
    }
}

/// What is held of a range until it is loaded.
enum WaitingRange {
    Stored(InboundRows),
    /// Its rows are more than its budget covers.
    TooLarge,
    /// A half of a range that was loaded.
    Loaded(HealthRangeInput),
}

/// Reads the ranges of one plan.
pub struct HealthRangeReader<'a> {
    connection: &'a Connection,
    plan: &'a HealthRangePlan,
    /// By range index.
    waiting: HashMap<u32, WaitingRange>,
    most_waiting_bytes: usize,
    /// The sites by their targets, once a range is looked up.
    site_targets: Option<NamedRows>,
    /// The sites with evidence of a dynamic import, once stored rows are
    /// decoded.
    dynamic_sites: Option<HashSet<String>>,
}

impl<'a> HealthRangeReader<'a> {
    #[must_use]
    pub fn new(store: &'a Store, plan: &'a HealthRangePlan) -> Self {
        Self {
            connection: &store.connection,
            plan,
            waiting: HashMap::new(),
            site_targets: None,
            most_waiting_bytes: MAX_WAITING_BYTES,
            dynamic_sites: None,
        }
    }

    /// Bounds the stored rows that wait in memory, which tests need in order to
    /// have several passes on a small graph.
    #[must_use]
    pub fn with_most_waiting_bytes(self, most_waiting_bytes: usize) -> Self {
        Self {
            most_waiting_bytes,
            ..self
        }
    }

    fn scan_id(&self) -> &'a str {
        &self.plan.identity.base_scan_id
    }

    /// Loads the subjects of `range` and every edge and site that targets one
    /// of them, whichever range the sources belong to. `upcoming` are ranges
    /// that will probably be loaded next.
    ///
    /// Every loaded record costs one step of `budget`. Passing over the tables
    /// costs none and does not poll it, so a caller that wants to cancel in the
    /// meantime needs [`Store::interruptible_read`].
    pub fn load<'r>(
        &mut self,
        range: &'r HealthRange,
        upcoming: impl Iterator<Item = &'r HealthRange>,
        budget: &mut dyn HealthWorkBudget,
    ) -> Result<HealthRangeInput> {
        if !self.waiting.contains_key(&range.index) {
            let mut ranges = vec![range];
            ranges.extend(upcoming.filter(|range| !self.waiting.contains_key(&range.index)));
            let rows = ranges
                .iter()
                .map(|range| range.expected_inbound_rows())
                .sum::<u64>();
            let stats = &self.plan.stats;
            if rows.saturating_mul(ROWS_PASSED_PER_LOOKUP) >= stats.edges + stats.sites {
                self.read(&ranges)?;
            }
        }
        let mut work = WorkCounter::new(budget);
        let waiting = match self.waiting.remove(&range.index) {
            Some(WaitingRange::Loaded(input)) => {
                work.charge_all(input.rows())?;
                return Ok(input);
            }
            waiting => waiting,
        };
        let subjects = work.select(
            self.connection,
            &NODES,
            &format!("{} ORDER BY id", subjects_condition()),
            [[
                self.scan_id(),
                &range.first_subject_id,
                &range.last_subject_id,
            ]],
            node_record,
        )?;
        match waiting {
            Some(WaitingRange::Stored(rows)) => self.decode(range, subjects, rows, &mut work),
            // Looking up too many rows runs out of the budget one by one.
            _ => self.look_up(range, subjects, &mut work),
        }
    }

    /// Forgets what was read ahead for `range`, which needs no loading after all.
    pub fn skip(&mut self, range: &HealthRange) {
        self.waiting.remove(&range.index);
    }

    /// Splits `range` in half unless it has a single subject. `input` is the
    /// range if it was loaded; its halves then wait to be loaded in turn.
    pub fn split(
        &mut self,
        range: &HealthRange,
        input: Option<HealthRangeInput>,
        next_index: u32,
        depth: u8,
    ) -> Result<Option<(HealthRange, HealthRange)>> {
        let input = input.or(match self.waiting.remove(&range.index) {
            Some(WaitingRange::Loaded(input)) => Some(input),
            _ => None,
        });
        let Some(input) = input else {
            let ids = self.subject_ids(range)?;
            let ids = ids.iter().map(String::as_str).collect::<Vec<_>>();
            return Ok(resplit_health_range(range, &ids, next_index, depth));
        };
        let ids = input
            .subjects
            .iter()
            .map(|subject| subject.id.as_str())
            .collect::<Vec<_>>();
        let halves = resplit_health_range(range, &ids, next_index, depth);
        if let Some((left, right)) = &halves {
            let (left_input, right_input) = input.split(left, right);
            self.waiting.extend([
                (left.index, WaitingRange::Loaded(left_input)),
                (right.index, WaitingRange::Loaded(right_input)),
            ]);
        }
        Ok(halves)
    }

    fn subject_ids(&self, range: &HealthRange) -> Result<Vec<String>> {
        Ok(self
            .connection
            .prepare_cached(&format!(
                "SELECT id FROM nodes WHERE {} ORDER BY id",
                subjects_condition()
            ))?
            .query_map(
                [
                    self.scan_id(),
                    &range.first_subject_id,
                    &range.last_subject_id,
                ],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Passes over the edges and sites of the scan and keeps those that reach
    /// `ranges`, which are in the order in which they are needed.
    fn read(&mut self, ranges: &[&HealthRange]) -> Result<()> {
        let scan_id = self.scan_id();
        let mut by_subject = (0..ranges.len()).collect::<Vec<_>>();
        by_subject.sort_by_key(|&range| &ranges[range].first_subject_id);
        let mut subjects = IdTable::default();
        let mut range_of_subject = Vec::new();
        let mut place = 0;
        visit_subject_ids(
            self.connection,
            scan_id,
            &ranges[by_subject[0]].first_subject_id,
            &ranges[by_subject[ranges.len() - 1]].last_subject_id,
            &mut |id| {
                while ranges[by_subject[place]].last_subject_id.as_str() < id {
                    place += 1;
                }
                if ranges[by_subject[place]].first_subject_id.as_str() <= id {
                    subjects.insert(id)?;
                    range_of_subject.push(by_subject[place]);
                }
                Ok(())
            },
        )?;
        let range_of = |id: &str| subjects.lookup(id).map(|subject| range_of_subject[subject]);
        let mut reading = InboundReading {
            ranges: ranges.iter().map(|_| Some(InboundRows::new())).collect(),
            most_rows: usize::try_from(self.plan.limits.per_range_work).unwrap_or(usize::MAX),
            bytes: self
                .waiting
                .values()
                .map(|range| match range {
                    WaitingRange::Stored(rows) => rows.bytes,
                    WaitingRange::TooLarge | WaitingRange::Loaded(_) => 0,
                })
                .sum(),
            most_bytes: self.most_waiting_bytes,
        };
        let target = EDGES.column("target");
        visit_rows(
            self.connection,
            EDGES.name,
            &EDGES.column_list(),
            scan_id,
            &mut |row| match range_of(row.get_ref(target)?.as_str()?) {
                Some(range) => reading.keep(range, |inbound| &mut inbound.edges, row),
                None => Ok(()),
            },
        )?;
        let target_ids = SITES.column("target_ids_json");
        let mut reached = BTreeSet::new();
        visit_rows(
            self.connection,
            SITES.name,
            &SITES.column_list(),
            scan_id,
            &mut |row| {
                let target_ids = row.get_ref(target_ids)?.as_str()?;
                visit_site_targets(self.connection, target_ids, &mut |id| {
                    reached.extend(range_of(id));
                    Ok(())
                })?;
                while let Some(range) = reached.pop_first() {
                    reading.keep(range, |inbound| &mut inbound.sites, row)?;
                }
                Ok(())
            },
        )?;
        for inbound in reading.ranges.iter_mut().flatten() {
            inbound.edges.shrink();
            inbound.sites.shrink();
        }
        let waiting = reading
            .ranges
            .into_iter()
            .map(|rows| rows.map_or(WaitingRange::TooLarge, WaitingRange::Stored));
        self.waiting
            .extend(ranges.iter().map(|range| range.index).zip(waiting));
        Ok(())
    }

    fn decode(
        &mut self,
        range: &HealthRange,
        subjects: Vec<NodeRecord>,
        rows: InboundRows,
        work: &mut WorkCounter<'_>,
    ) -> Result<HealthRangeInput> {
        let mut inbound_edges = rows.edges.decode(work, edge_record)?;
        inbound_edges.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        let mut inbound_sites = rows.sites.decode(work, site_record)?;
        inbound_sites.sort_unstable_by(|left, right| left.id.cmp(&right.id));
        let dynamic_sites = match &mut self.dynamic_sites {
            Some(sites) => sites,
            sites => sites.insert(load_dynamic_sites(
                self.connection,
                &self.plan.identity.base_scan_id,
            )?),
        };
        let input =
            HealthRangeInput::new(range, subjects, inbound_edges, inbound_sites, dynamic_sites);
        work.charge_all(input.dynamic_site_ids.len())?;
        Ok(input)
    }

    /// Loads what reaches `subjects` through the indexes.
    fn look_up(
        &mut self,
        range: &HealthRange,
        subjects: Vec<NodeRecord>,
        work: &mut WorkCounter<'_>,
    ) -> Result<HealthRangeInput> {
        let (connection, scan_id) = (self.connection, self.scan_id());
        let inbound_edges = work.select(
            connection,
            &INBOUND_EDGES,
            &inbound_edges_condition(),
            [[scan_id, &range.first_subject_id, &range.last_subject_id]],
            edge_record,
        )?;
        let site_targets = match &mut self.site_targets {
            Some(targets) => targets,
            targets => targets.insert(load_site_targets(connection, scan_id)?),
        };
        let subject_ids = ids_of(&subjects);
        let inbound_sites = sites_by_rowid(
            connection,
            site_targets
                .matching(|target| subject_ids.contains(target))
                .collect::<BTreeSet<_>>(),
            work,
        )?;
        let mut dynamic = connection.prepare_cached(&format!(
            "SELECT 1 FROM evidence
              WHERE scan_id=?1 AND owner_type='site' AND owner_id=?2 AND {IS_DYNAMIC_IMPORT_SQL}"
        ))?;
        let mut dynamic_sites = HashSet::new();
        for site in &inbound_sites {
            if dynamic.exists([scan_id, &site.id])? {
                work.charge()?;
                dynamic_sites.insert(site.id.clone());
            }
        }
        Ok(HealthRangeInput::new(
            range,
            subjects,
            inbound_edges,
            inbound_sites,
            &dynamic_sites,
        ))
    }
}

fn ids_of(subjects: &[NodeRecord]) -> HashSet<&str> {
    subjects.iter().map(|subject| subject.id.as_str()).collect()
}

fn load_site_targets(connection: &Connection, scan_id: &str) -> Result<NamedRows> {
    let mut targets = NamedRows::default();
    visit_site_facts(connection, scan_id, &mut |target, rowid| {
        targets.add(rowid, target)
    })?;
    Ok(targets)
}

/// The search for the text alone spares most rows the JSON parser.
const IS_DYNAMIC_IMPORT_SQL: &str = "instr(raw_json, 'dynamic_import')
    AND json_extract(raw_json, '$.properties.occurrence_kind')='dynamic_import'";

fn load_dynamic_sites(connection: &Connection, scan_id: &str) -> Result<HashSet<String>> {
    Ok(connection
        .prepare_cached(&format!(
            "SELECT owner_id FROM evidence
              WHERE scan_id=?1 AND owner_type='site' AND {IS_DYNAMIC_IMPORT_SQL}"
        ))?
        .query_map([scan_id], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()?)
}

impl HealthRangeInput {
    /// `dynamic_sites` may hold further sites.
    fn new(
        range: &HealthRange,
        subjects: Vec<NodeRecord>,
        inbound_edges: Vec<EdgeRecord>,
        inbound_sites: Vec<SiteRecord>,
        dynamic_sites: &HashSet<String>,
    ) -> Self {
        let dynamic_site_ids = inbound_sites
            .iter()
            .filter(|site| dynamic_sites.contains(&site.id))
            .map(|site| site.id.clone())
            .collect::<BTreeSet<_>>();
        let mut input = Self {
            range: range.clone(),
            subjects,
            inbound_edges,
            inbound_sites,
            dynamic_site_ids,
            work_used: 0,
        };
        input.work_used = input.rows() as u64;
        input
    }

    fn rows(&self) -> usize {
        self.subjects.len()
            + self.inbound_edges.len()
            + self.inbound_sites.len()
            + self.dynamic_site_ids.len()
    }

    fn split(self, left: &HealthRange, right: &HealthRange) -> (Self, Self) {
        let is_left = |id: &str| id <= left.last_subject_id.as_str();
        let dynamic_sites = self.dynamic_site_ids.into_iter().collect();
        let (left_subjects, right_subjects) = self
            .subjects
            .into_iter()
            .partition::<Vec<_>, _>(|node| is_left(&node.id));
        let (left_edges, right_edges) = self
            .inbound_edges
            .into_iter()
            .partition(|edge| is_left(&edge.target));
        let (left_ids, right_ids) = (ids_of(&left_subjects), ids_of(&right_subjects));
        let (mut left_sites, mut right_sites) = (Vec::new(), Vec::new());
        for site in self.inbound_sites {
            let reaches =
                |ids: &HashSet<&str>| site.target_ids.iter().any(|id| ids.contains(id.as_str()));
            match (reaches(&left_ids), reaches(&right_ids)) {
                (true, true) => {
                    left_sites.push(site.clone());
                    right_sites.push(site);
                }
                (true, false) => left_sites.push(site),
                (false, _) => right_sites.push(site),
            }
        }
        (
            Self::new(left, left_subjects, left_edges, left_sites, &dynamic_sites),
            Self::new(
                right,
                right_subjects,
                right_edges,
                right_sites,
                &dynamic_sites,
            ),
        )
    }
}
