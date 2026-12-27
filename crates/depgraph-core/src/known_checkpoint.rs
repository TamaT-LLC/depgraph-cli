//! Checkpoints that the scan before has read already.
//!
//! Reading a checkpoint back takes most of the time and memory of a scan that
//! finds most of it as it was. When a unit has the same key as in the scan of the
//! current snapshot and the file still holds the same bytes, its events are the
//! ones that that scan checked, so what the executor needs of them can be noted
//! once. The events are read only if the Store needs them after all.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::{Deserialize, Serialize};

use crate::{
    analysis_checkpoint::{StagedEvents, StoredEvents, UnitCheckpointStore},
    analysis_execution::{AnalysisExecutionContext, AnalysisWorkItem, read_checkpoint},
    analysis_unit_diagnosis::{AnalysisUnitDiagnosisExample, AnalysisUnitWorkerFacts},
    rust_unit_inputs::{IncludeTarget, includes_are_unchanged},
    worker::{WorkerFailureKind, WorkerOutput},
};

/// What a scan needs of the events of a checkpoint without storing them.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KnownCheckpoint {
    pub events: StoredEvents,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub loader: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_facts: Option<AnalysisUnitWorkerFacts>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<AnalysisUnitDiagnosisExample>,
    /// Whether the stage stopped short of its completeness claim.
    #[serde(default)]
    pub is_partial: bool,
    /// The inputs of a Rust unit that its key does not cover.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include_targets: Vec<IncludeTarget>,
}

impl KnownCheckpoint {
    /// Whether the checkpoint of `item` still gives what was noted.
    pub(crate) fn is_unchanged(
        &self,
        item: &AnalysisWorkItem,
        checkpoints: &UnitCheckpointStore,
        root: &Path,
    ) -> bool {
        item.checkpoint_key.as_ref() == Some(&self.events.key)
            && self.events.are_unchanged(checkpoints)
            && includes_are_unchanged(root, &self.include_targets)
    }
}

/// Known checkpoints by unit ID.
pub(crate) type CheckpointNotes = BTreeMap<String, Arc<KnownCheckpoint>>;

/// The checkpoints that a scan knows from the one before.
pub(crate) struct KnownCheckpoints {
    pub(crate) notes: CheckpointNotes,
    is_forgotten: AtomicBool,
}

impl KnownCheckpoints {
    pub(crate) fn new(notes: CheckpointNotes) -> Self {
        Self {
            notes,
            is_forgotten: AtomicBool::new(false),
        }
    }

    pub(crate) fn of(&self, unit_id: &str) -> Option<Arc<KnownCheckpoint>> {
        let is_forgotten = self.is_forgotten.load(Ordering::Relaxed);
        self.notes.get(unit_id).filter(|_| !is_forgotten).cloned()
    }

    /// Has the checkpoints that follow read, because the Store takes them.
    pub(crate) fn forget(&self) {
        self.is_forgotten.store(true, Ordering::Relaxed);
    }
}

/// What the Store takes of a unit.
pub(crate) enum UnitOutput {
    /// With its events in the checkpoint that is being stored, if there is one.
    Read(WorkerOutput, Option<Box<StagedEvents>>),
    /// The events are still in the checkpoint.
    Unread(Box<UnreadResult>),
}

impl UnitOutput {
    /// The output with its events.
    pub(crate) fn read(self, context: &AnalysisExecutionContext<'_>) -> WorkerOutput {
        match self {
            Self::Read(output, _) => output,
            Self::Unread(unread) => unread.read(context),
        }
    }
}

/// A result that was not read, because the checkpoint of `item` is `known`. The
/// writer lock of the Store keeps other scans from changing the checkpoint, and
/// the scan prunes it only after the last result was read.
pub(crate) struct UnreadResult {
    pub item: AnalysisWorkItem,
    pub known: Arc<KnownCheckpoint>,
    pub checkpoints: Arc<UnitCheckpointStore>,
}

impl UnreadResult {
    /// Reads the events and checks them like the output of a worker.
    pub(crate) fn read(self, context: &AnalysisExecutionContext<'_>) -> WorkerOutput {
        let config = &context.config.scan;
        read_checkpoint(
            &self.item,
            &self.checkpoints,
            context.root,
            context.scan_id,
            config,
        )
        .filter(|(_, read)| read.events == self.known.events)
        .map_or_else(
            || WorkerOutput {
                error: Some("the unit's checkpoint changed while the scan was running".into()),
                failure_kind: Some(WorkerFailureKind::Other),
                ..WorkerOutput::empty(self.item.spec.adapter)
            },
            |(output, _)| output,
        )
    }
}
