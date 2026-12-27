//! A scan that finds everything as it was has the graph of the scan before.
//!
//! The Store takes several times longer to write and check a graph than the
//! units take to return it from their checkpoints. So a scan notes, beside the
//! checkpoints, what each unit returned and which snapshot came of it. When a
//! later scan has the same inputs, it holds the results of its units back while
//! they equal the noted ones. If all do, the attempt is completed with the
//! snapshot that the Store already has. If one does not, the Store takes the
//! results held back, and the rest as usual.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::Result;
use depgraph_protocol::{GraphEventKind, parallel::map_ahead};
use depgraph_store::SealCheck;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::{
    analysis_canonical::normalize_source_batch_profiles,
    analysis_checkpoint::UnitCheckpointStore,
    cache::ScanCachePlan,
    config::Config,
    known_checkpoint::{CheckpointNotes, UnitOutput, UnreadResult},
    worker::{EncodedEvent, WorkerEvents, WorkerOutput},
};

/// Stands for the format of the record, and for what is noted of a result.
const CONTRACT: &str = "depgraph-completed-scan-v1";
/// Results held back may take this much memory.
const MAX_HELD_BYTES: usize = 256 * 1024 * 1024;
/// The events of further ones go to files, so the rest is left for their logs.
const MAX_WHOLE_BYTES: usize = MAX_HELD_BYTES / 4 * 3;

/// What a completed snapshot was built from.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CompletedScanRecord {
    contract: String,
    inputs: String,
    pub(crate) snapshot_id: String,
    /// The digest of the result of each unit, by unit ID.
    results: BTreeMap<String, String>,
    /// What the checkpoints hold that gave these results, by unit ID.
    #[serde(default)]
    pub(crate) checkpoints: CheckpointNotes,
}

/// Everything that decides, besides the results of the units, which graph the
/// Store holds after a scan.
pub(crate) fn scan_inputs_digest(
    cache_plan: &ScanCachePlan,
    config: &Config,
    profile_plan_id: &str,
) -> Result<String> {
    let inputs = serde_json::to_vec(&(CONTRACT, &cache_plan.syntax.key, config, profile_plan_id))?;
    Ok(format!("{:x}", Sha256::digest(inputs)))
}

/// Digest of what the Store makes of the events of one unit. `None` when the
/// events cannot be read, which their ingestion reports.
///
/// Two runs that differ only in the ID of their scan, or in what the Store
/// leaves out of a profile, such as the time that a loader took, have the same
/// digest.
pub(crate) fn result_digest(events: &WorkerEvents, scan_id: &str) -> Option<String> {
    let graph_event = |event: &EncodedEvent| {
        event
            .name()
            .and_then(GraphEventKind::of_event_name)
            .is_some()
    };
    let mut control = events
        .as_encoded()
        .iter()
        .filter(|event| !graph_event(event))
        .map(|event| event.value().ok())
        .collect::<Option<Vec<Value>>>()?;
    normalize_source_batch_profiles(&mut control).ok()?;
    let mut hasher = Sha256::new();
    for event in &mut control {
        event.as_object_mut()?.remove("scan_id");
        hasher.update(event.to_string());
        hasher.update(b"\n");
    }
    map_ahead(
        events.as_encoded(),
        || (),
        |(), event| graph_event(event).then(|| digest_without_scan_id(event.as_json(), scan_id)),
        |digests| digests.flatten().for_each(|digest| hasher.update(digest)),
    );
    Some(format!("{:x}", hasher.finalize()))
}

fn digest_without_scan_id(event: &str, scan_id: &str) -> sha2::digest::Output<Sha256> {
    let mut hasher = Sha256::new();
    match event.split_once(scan_id) {
        Some((before, after)) => {
            hasher.update(before);
            hasher.update(b"\0");
            hasher.update(after);
        }
        None => hasher.update(event),
    }
    hasher.finalize()
}

/// A result that is held back.
enum HeldResult {
    Memory(WorkerOutput),
    /// The events are in the file, and not in the output.
    File(WorkerOutput, NamedTempFile),
    Checkpoint(Box<UnreadResult>),
}

impl HeldResult {
    /// Holds `output`, or returns it when there is no room for its events.
    fn of(
        unit_id: &str,
        mut output: WorkerOutput,
        fits_memory: bool,
    ) -> Result<Self, WorkerOutput> {
        if fits_memory {
            return Ok(Self::Memory(output));
        }
        match output.spill_events() {
            Ok(events) => Ok(Self::File(output, events)),
            Err(error) => {
                tracing::warn!(unit_id, %error, "a repeated result cannot be held back");
                Err(output)
            }
        }
    }

    fn restore(self) -> Result<UnitOutput> {
        Ok(match self {
            Self::Memory(output) => UnitOutput::Read(output),
            Self::File(mut output, events) => {
                output.restore_events(events)?;
                UnitOutput::Read(output)
            }
            Self::Checkpoint(unread) => UnitOutput::Unread(unread),
        })
    }

    /// The adapter with the log of its worker, and whether the log was cut.
    fn into_log(self) -> (&'static str, (String, bool)) {
        match self {
            Self::Memory(output) | Self::File(output, _) => {
                let log = (output.stderr, output.stderr_truncated);
                (output.adapter.name(), log)
            }
            // No worker ran.
            Self::Checkpoint(unread) => (unread.item.spec.adapter.name(), Default::default()),
        }
    }
}

/// A scan that so far gives the results of the scan before.
pub(crate) struct RepeatedScan {
    record: CompletedScanRecord,
    /// Runs while the scan does, and stops when the scan turns out to differ.
    seal_check: Option<SealCheck>,
    /// By unit ID, in the order in which they came.
    held: Vec<(String, HeldResult)>,
    held_bytes: usize,
}

impl RepeatedScan {
    pub(crate) fn new(record: CompletedScanRecord, seal_check: Option<SealCheck>) -> Self {
        Self {
            record,
            seal_check,
            held: Vec::new(),
            held_bytes: 0,
        }
    }

    pub(crate) fn snapshot_id(&self) -> &str {
        &self.record.snapshot_id
    }

    pub(crate) fn take_seal_check(&mut self) -> Option<SealCheck> {
        self.seal_check.take()
    }

    /// Whether the unit returned what it returned in the scan before.
    pub(crate) fn repeats(&self, unit_id: &str, digest: Option<&str>) -> bool {
        digest.is_some() && self.record.results.get(unit_id).map(String::as_str) == digest
    }

    /// The digest of what the unit returned in the scan before.
    pub(crate) fn digest_of(&self, unit_id: &str) -> Option<&String> {
        self.record.results.get(unit_id)
    }

    /// Whether these are the results of the scan before, all of them.
    pub(crate) fn repeats_all(&self, results: &BTreeMap<String, String>) -> bool {
        self.record.results == *results
    }

    /// Holds a result back, or returns it when there is no room for it.
    pub(crate) fn hold(&mut self, unit_id: &str, output: UnitOutput) -> Option<UnitOutput> {
        let held = match output {
            UnitOutput::Read(output) => {
                let whole_bytes = self.held_bytes.saturating_add(output.memory_bytes());
                let fits_memory = whole_bytes <= MAX_WHOLE_BYTES;
                let held_bytes = if fits_memory {
                    whole_bytes
                } else {
                    self.held_bytes.saturating_add(output.log_bytes())
                };
                if held_bytes > MAX_HELD_BYTES {
                    return Some(UnitOutput::Read(output));
                }
                match HeldResult::of(unit_id, output, fits_memory) {
                    Ok(held) => {
                        self.held_bytes = held_bytes;
                        held
                    }
                    Err(output) => return Some(UnitOutput::Read(output)),
                }
            }
            UnitOutput::Unread(unread) => HeldResult::Checkpoint(unread),
        };
        self.held.push((unit_id.to_owned(), held));
        None
    }

    /// The last log of each adapter, and whether it was cut.
    pub(crate) fn into_logs(self) -> BTreeMap<&'static str, (String, bool)> {
        self.held
            .into_iter()
            .map(|(_, held)| held.into_log())
            .collect()
    }

    pub(crate) fn into_unit_ids(self) -> BTreeSet<String> {
        self.held.into_iter().map(|(unit_id, _)| unit_id).collect()
    }

    /// The results held back, in the order in which they came. One at a time is
    /// read back from its file.
    pub(crate) fn into_held(self) -> impl Iterator<Item = Result<(String, UnitOutput)>> {
        self.held
            .into_iter()
            .map(|(unit_id, held)| Ok((unit_id, held.restore()?)))
    }
}

/// The record of the scan that `snapshot_id` came of, if it had these inputs.
pub(crate) fn read_record(
    store_path: &Path,
    config: &Config,
    inputs: &str,
    snapshot_id: &str,
) -> Option<CompletedScanRecord> {
    UnitCheckpointStore::open(store_path, config.scan.max_protocol_bytes)
        .ok()?
        .read_completed_scan()
        .filter(|record| {
            record.contract == CONTRACT
                && record.inputs == inputs
                && record.snapshot_id == snapshot_id
        })
}

pub(crate) fn write_record(
    store_path: &Path,
    config: &Config,
    inputs: String,
    snapshot_id: String,
    results: BTreeMap<String, String>,
    checkpoints: CheckpointNotes,
) -> Result<()> {
    UnitCheckpointStore::open(store_path, config.scan.max_protocol_bytes)?.write_completed_scan(
        &CompletedScanRecord {
            contract: CONTRACT.to_owned(),
            inputs,
            snapshot_id,
            results,
            checkpoints,
        },
    )
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::worker::AdapterKind;

    fn events(scan_id: &str, node_id: &str, type_check_ms: &str) -> WorkerEvents {
        let contract = "depgraph-analysis-unit-v2";
        let logical = depgraph_protocol::stable_id_from_value(
            "profile",
            &json!({
                "kind": "profile",
                "workspace": "go-analysis-unit-v2-logical",
                "parts": ["base", "unit", "typed"],
            }),
        );
        let common = |event: &str| {
            json!({
                "event": event, "protocol_version": "1.0", "scan_id": scan_id,
                "adapter": "go", "adapter_version": "0.1.0", "seq": 1,
            })
        };
        let mut profile = common("profile_declared");
        profile["profile"] = json!({
            "id": "wire", "language": "go",
            "properties": {
                "analysis_unit_contract": contract,
                "analysis_base_profile_id": "base",
                "analysis_unit_id": "unit",
                "analysis_stage": "typed",
                "analysis_logical_profile_id": logical,
                "go_loader_type_check_ms": type_check_ms,
            },
        });
        let mut node = common("node_upsert");
        node["node"] = json!({"id": node_id, "kind": "file"});
        vec![
            common("scan_started"),
            profile,
            node,
            common("scan_completed"),
        ]
        .into()
    }

    fn output(events: WorkerEvents) -> WorkerOutput {
        WorkerOutput {
            adapter: AdapterKind::Go,
            events,
            stderr: "log".into(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        }
    }

    #[test]
    fn a_digest_tells_apart_only_what_the_store_keeps() {
        let digest = |scan_id: &str, node_id: &str, type_check_ms: &str| {
            result_digest(&events(scan_id, node_id, type_check_ms), scan_id)
                .expect("the events are valid")
        };
        let first = digest("scan-1", "node", "3");
        assert_eq!(digest("scan-2", "node", "3"), first);
        assert_eq!(digest("scan-1", "node", "41"), first);
        assert_ne!(digest("scan-1", "other", "3"), first);
    }

    #[test]
    fn results_held_back_come_out_unchanged_and_in_order() -> Result<()> {
        let record = CompletedScanRecord {
            contract: CONTRACT.into(),
            inputs: "inputs".into(),
            snapshot_id: "snapshot".into(),
            results: BTreeMap::from([("b".into(), "digest".into())]),
            checkpoints: CheckpointNotes::new(),
        };
        let mut scan = RepeatedScan::new(record, None);
        assert!(scan.repeats("b", Some("digest")));
        assert!(!scan.repeats("b", Some("other")));
        assert!(!scan.repeats("a", None));

        let small = events("scan", "node", "3");
        assert!(
            scan.hold("b", UnitOutput::Read(output(small.clone())))
                .is_none()
        );
        // The rest goes through a file.
        scan.held_bytes = MAX_WHOLE_BYTES;
        assert!(
            scan.hold("a", UnitOutput::Read(output(small.clone())))
                .is_none()
        );
        let is_spilled = |(_, held): &(String, HeldResult)| matches!(held, HeldResult::File(..));
        assert_eq!(
            scan.held.iter().map(is_spilled).collect::<Vec<_>>(),
            [false, true]
        );
        let held = scan
            .into_held()
            .map(|held| match held? {
                (unit_id, UnitOutput::Read(output)) => Ok((unit_id, output.events, output.stderr)),
                (unit_id, UnitOutput::Unread(_)) => anyhow::bail!("{unit_id} is not read"),
            })
            .collect::<Result<Vec<_>>>()?;
        assert_eq!(
            held,
            [
                ("b".to_owned(), small.clone(), "log".to_owned()),
                ("a".to_owned(), small, "log".to_owned()),
            ]
        );
        Ok(())
    }

    #[test]
    fn the_logs_of_results_in_files_are_held_in_memory_too() {
        let record = CompletedScanRecord {
            contract: CONTRACT.into(),
            inputs: "inputs".into(),
            snapshot_id: "snapshot".into(),
            results: BTreeMap::new(),
            checkpoints: CheckpointNotes::new(),
        };
        let mut scan = RepeatedScan::new(record, None);
        // Two more logs fit, whatever the events take.
        scan.held_bytes = MAX_HELD_BYTES - 2 * "log".len();
        let held = ["a", "b", "c"].map(|unit| {
            scan.hold(unit, UnitOutput::Read(output(events("scan", "node", "3"))))
                .is_none()
        });
        assert_eq!(held, [true, true, false]);
        assert_eq!(scan.held_bytes, MAX_HELD_BYTES);
        let is_spilled = |(_, held): &(String, HeldResult)| matches!(held, HeldResult::File(..));
        assert!(scan.held.iter().all(is_spilled));
    }
}
