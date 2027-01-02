//! Checks the contract between the sites and the edges of a scan in memory.
//!
//! In the order of their sites, the edges are far apart in the store. Here every
//! table is read once in storage order instead. The IDs of nodes and sites
//! become numbers, so that little is kept of each site, and every edge is
//! compared with its site as it arrives.

use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicU32, Ordering},
};

use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, Row, types::ValueRef};

use crate::{
    parallel_scan::{CommitWatch, SharedRead, fold_and_merge, fold_rows},
    validation::ScanValidationCounts,
};

const STATUSES: [&str; 4] = ["resolved", "candidates", "external", "unresolved"];

/// The numbers of the nodes, by ID.
type NodeNumbers = HashMap<Box<[u8]>, u32>;

struct Nodes {
    numbers: NodeNumbers,
    /// The status that a site needs to have the node as its target. A site with
    /// candidates may have any.
    statuses: Vec<&'static str>,
}

/// What an edge has to repeat of its site.
struct Contract {
    profile_id: String,
    status: usize,
    precision: String,
}

struct Site {
    source: u32,
    contract: u32,
    /// Where its targets start. They end where those of the next site start.
    first_target: u32,
}

/// Sites that follow each other in the store.
#[derive(Default)]
struct Sites {
    numbers: HashMap<Box<[u8]>, u32>,
    sites: Vec<Site>,
    targets: Vec<Target>,
    contracts: Vec<Contract>,
}

struct Target {
    node: u32,
    edges: AtomicU32,
}

/// Counts the sites of a scan whose graph keeps the contract. `None` when
/// anything is wrong with it, or may be: this does not tell what.
pub(crate) fn count_valid_sites(
    connection: &Connection,
    scan_id: &str,
) -> Option<ScanValidationCounts> {
    let count = || count_or_fail(connection, scan_id).ok();
    if !connection.is_autocommit() {
        return count();
    }
    let watch = CommitWatch::start(connection);
    let _transaction = connection.unchecked_transaction().ok()?;
    let _shared = SharedRead::start(connection, watch);
    count()
}

fn count_or_fail(connection: &Connection, scan_id: &str) -> Result<ScanValidationCounts> {
    let nodes = read_nodes(connection, scan_id)?;
    let parts = fold_rows(
        connection,
        "sites",
        "id, source, profile_id, resolution_status, precision, target_ids_json",
        scan_id,
        Sites::default,
        |sites, row| sites.add(row, &nodes),
    )?;
    fold_rows(
        connection,
        "edges",
        "id, site_id, source, target, profile_id, resolution_status, precision",
        scan_id,
        || (),
        |(), row| check_edge(row, &nodes, &parts),
    )?;
    let mut counts = BTreeMap::<String, [u64; 5]>::new();
    for sites in parts {
        let has_one_edge = |target: &Target| target.edges.load(Ordering::Relaxed) == 1;
        ensure!(sites.targets.iter().all(has_one_edge));
        for site in &sites.sites {
            let Contract {
                profile_id, status, ..
            } = &sites.contracts[site.contract as usize];
            if !counts.contains_key(profile_id) {
                counts.insert(profile_id.clone(), [0; 5]);
            }
            let counts = counts.get_mut(profile_id).expect("it was just inserted");
            counts[0] += 1;
            counts[status + 1] += 1;
        }
    }
    Ok(ScanValidationCounts::of_profiles(counts))
}

fn read_nodes(connection: &Connection, scan_id: &str) -> Result<Nodes> {
    let rows = fold_and_merge(
        connection,
        "nodes",
        "id, kind",
        scan_id,
        Vec::new,
        |nodes: &mut Vec<(Box<[u8]>, &str)>, row| {
            let status = match row.get_ref(1)? {
                ValueRef::Text(b"external_system") => "external",
                ValueRef::Text(b"unknown_target") => "unresolved",
                _ => "resolved",
            };
            nodes.push((text(row, 0)?.as_bytes().into(), status));
            Ok(())
        },
        |nodes, mut next| {
            nodes.append(&mut next);
            Ok(())
        },
    )?;
    let statuses = rows.iter().map(|(_, status)| *status).collect();
    let numbered = (0..).zip(rows).map(|(number, (id, _))| (id, number));
    Ok(Nodes {
        numbers: numbered.collect(),
        statuses,
    })
}

impl Sites {
    fn add(&mut self, row: &Row<'_>, nodes: &Nodes) -> Result<()> {
        let contract = self.contract_number(row, 2)?;
        let status = self.contracts[contract as usize].status;
        let target_ids = serde_json::from_str::<Vec<String>>(text(row, 5)?)?;
        ensure!(target_ids.len() == 1 || STATUSES[status] == "candidates");
        ensure!(!target_ids.is_empty());
        let site = Site {
            source: number(&nodes.numbers, text(row, 1)?)?,
            contract,
            first_target: u32::try_from(self.targets.len())?,
        };
        for id in target_ids {
            self.targets.push(Target {
                node: number(&nodes.numbers, &id)?,
                edges: AtomicU32::new(0),
            });
        }
        let number = u32::try_from(self.sites.len())?;
        self.numbers.insert(text(row, 0)?.as_bytes().into(), number);
        self.sites.push(site);
        Ok(())
    }

    /// The number of the contract in the three columns from `first` on. There
    /// are only a few.
    fn contract_number(&mut self, row: &Row<'_>, first: usize) -> Result<u32> {
        for (number, known) in (0..).zip(&self.contracts) {
            if known.is_repeated_in(row, first)? {
                return Ok(number);
            }
        }
        self.contracts.push(Contract::of_row(row, first)?);
        Ok(u32::try_from(self.contracts.len() - 1)?)
    }

    fn targets_of(&self, site: usize) -> &[Target] {
        let end = (self.sites.get(site + 1)).map_or(self.targets.len(), Site::first_target);
        &self.targets[self.sites[site].first_target()..end]
    }
}

impl Site {
    fn first_target(&self) -> usize {
        self.first_target as usize
    }
}

impl Contract {
    /// Reads the three columns from `first` on.
    fn of_row(row: &Row<'_>, first: usize) -> Result<Self> {
        let status = text(row, first + 1)?;
        Ok(Self {
            profile_id: text(row, first)?.to_owned(),
            status: (STATUSES.iter())
                .position(|known| *known == status)
                .context("an unknown status")?,
            precision: text(row, first + 2)?.to_owned(),
        })
    }

    fn is_repeated_in(&self, row: &Row<'_>, first: usize) -> Result<bool> {
        Ok(text(row, first)? == self.profile_id
            && text(row, first + 1)? == STATUSES[self.status]
            && text(row, first + 2)? == self.precision)
    }
}

fn check_edge(row: &Row<'_>, nodes: &Nodes, parts: &[Sites]) -> Result<()> {
    text(row, 0)?;
    let source = number(&nodes.numbers, text(row, 2)?)?;
    let target = number(&nodes.numbers, text(row, 3)?)?;
    let found = match row.get_ref(1)?.as_str_or_null()? {
        Some(site_id) => parts.iter().find_map(|sites| {
            let number = sites.numbers.get(site_id.as_bytes())?;
            Some((sites, *number as usize))
        }),
        None => None,
    };
    let Some((sites, number)) = found else {
        // Nothing but its text is checked of an edge without a known site.
        for column in 4..7 {
            text(row, column)?;
        }
        return Ok(());
    };
    let site = &sites.sites[number];
    let contract = &sites.contracts[site.contract as usize];
    ensure!(site.source == source && contract.is_repeated_in(row, 4)?);
    let status = STATUSES[contract.status];
    ensure!(status == "candidates" || status == nodes.statuses[target as usize]);
    // A target that is listed twice has no edge for its second place.
    let listed = (sites.targets_of(number).iter())
        .find(|listed| listed.node == target)
        .context("the site has no such target")?;
    listed.edges.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn text<'a>(row: &'a Row<'_>, column: usize) -> Result<&'a str> {
    Ok(row.get_ref(column)?.as_str()?)
}

fn number(numbers: &NodeNumbers, id: &str) -> Result<u32> {
    (numbers.get(id.as_bytes()).copied()).context("no such node")
}
