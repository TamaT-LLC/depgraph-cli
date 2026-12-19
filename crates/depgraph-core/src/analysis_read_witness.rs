//! Read witnesses of Web checkpoints: the installed declarations and the
//! lockfile facts a run actually read, bound as checkpoint key fields.
//!
//! Every Web key holds the witness-neutral context digest, which leaves out
//! the installed declarations and the lockfile bytes.
//!
//! `lockfile_digest` normally holds the bytes of every `pnpm-lock.yaml`, so
//! any update of one re-runs every Web unit.  For a semantic unit, a
//! worker with the `analysis-lockfile-witness-v1` capability instead reports
//! the lockfile-derived facts its semantic run looked up (`web_lockfile_reads`)
//! and their projection (`web_lockfile_projection`): a digest of the lockfile
//! selection, scopes and validity issues plus the value of every fact read.
//! The key then holds that projection instead of the bytes.
//!
//! A later scan finds the checkpoint only when it can recompute the same
//! projection for the current lockfiles:
//!
//! - when a stored run saw the current lockfile bytes (an index is also kept
//!   per bytes digest), its projection is the current one;
//! - otherwise the unit's syntax run of this scan is asked for the projection
//!   over the stored read set (`lockfile_projection_queries`), and its syntax
//!   checkpoint is not reused so that the answer comes from this lockfile;
//! - in every other case (no stored read set, no answer, an invalid answer)
//!   the semantic unit runs again.
//!
//! The worker is the only lockfile parser: core never interprets lockfile
//! text.  The canonical stream drops the witness properties, so the Store
//! receives the same stream with or without the cache.

use std::collections::{BTreeMap, VecDeque};

use serde_json::Value;

use crate::{
    analysis_checkpoint::{
        LOCKFILE_READ_INDEX_CONTRACT, LockfileReadIndex, UnitCheckpointKey, UnitCheckpointStore,
        valid_lockfile_reads,
    },
    analysis_execution::AnalysisWorkItem,
    worker::{AdapterKind, WorkerEvents, WorkerOutput},
};

pub(crate) const READS_PROPERTY: &str = "web_lockfile_reads";
pub(crate) const PROJECTION_PROPERTY: &str = "web_lockfile_projection";
pub(crate) const PROJECTIONS_PROPERTY: &str = "web_lockfile_projections";
/// What a Web run read: checkpoint key bindings, not graph facts.
pub(crate) const WITNESS_PROPERTIES: [&str; 3] =
    [READS_PROPERTY, PROJECTION_PROPERTY, PROJECTIONS_PROPERTY];
const QUERIES_FIELD: &str = "lockfile_projection_queries";
const MAX_QUERIES: usize = 64;
/// The Web worker's request file limit (`MAX_REQUEST_BYTES` in
/// `workers/web/src/analysis-unit.ts`), and room for the field name.
const MAX_REQUEST_BYTES: usize = 4 * 1024 * 1024;
const REQUEST_MARGIN_BYTES: usize = 64 * 1024;

/// Per-scan state shared by the executor's dispatch and ingestion steps.
#[derive(Default)]
pub(crate) struct ReadWitnessState {
    /// Read sets sent to a syntax unit, by its work index.
    queries: BTreeMap<usize, Vec<Value>>,
    /// Projections a fresh syntax run answered, by its work index and read set.
    answers: BTreeMap<usize, BTreeMap<String, String>>,
    /// Read indexes loaded while preparing a syntax query, by semantic index.
    indexes: BTreeMap<usize, LockfileReadIndex>,
    /// Read indexes to publish once their checkpoint is committed.
    pending_writes: BTreeMap<usize, LockfileReadIndex>,
}

/// The key both indexes are filed under: neither binding is part of it.
fn neutral_key(key: &UnitCheckpointKey) -> UnitCheckpointKey {
    UnitCheckpointKey {
        lockfile_digest: None,
        declaration_digest: None,
        ..key.clone()
    }
}

/// The index of the last run that saw these exact lockfile bytes, else the
/// index of the last run: a lockfile seen before binds its projection
/// without a syntax query (A, B, then A again).
fn read_index(
    checkpoints: &UnitCheckpointStore,
    neutral: &UnitCheckpointKey,
    lockfile_bytes_digest: &str,
) -> Option<LockfileReadIndex> {
    let by_bytes = |key: &UnitCheckpointKey| checkpoints.read_lockfile_index(key).ok().flatten();
    by_bytes(&bytes_key(neutral, lockfile_bytes_digest)).or_else(|| by_bytes(neutral))
}

fn bytes_key(neutral: &UnitCheckpointKey, lockfile_bytes_digest: &str) -> UnitCheckpointKey {
    UnitCheckpointKey {
        lockfile_digest: Some(format!("bytes:{lockfile_bytes_digest}")),
        ..neutral.clone()
    }
}

/// Write the index as the unit's latest and under its lockfile bytes.
fn write_index(checkpoints: &UnitCheckpointStore, index: &LockfileReadIndex) -> anyhow::Result<()> {
    checkpoints.write_lockfile_index(&LockfileReadIndex {
        key: bytes_key(&index.key, &index.lockfile_bytes_digest),
        ..index.clone()
    })?;
    checkpoints.write_lockfile_index(index)
}

fn all_declarations(digest: &str) -> String {
    format!("all:{digest}")
}

fn stage(item: &AnalysisWorkItem) -> Option<&str> {
    item.request.as_ref()?["stage"].as_str()
}

fn is_projection(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn profile_property(output: &WorkerOutput, name: &str) -> Option<String> {
    let mut values = output
        .events
        .named("profile_declared")
        .filter_map(|event| {
            event["profile"]["properties"][name]
                .as_str()
                .map(str::to_owned)
        })
        .collect::<Vec<_>>();
    // One profile per unit stream; anything else is not a usable witness.
    (values.len() == 1).then(|| values.remove(0))
}

/// Remove the read witness from a unit's profile once it has been bound.
pub(crate) fn strip_witness(events: &mut WorkerEvents) -> anyhow::Result<()> {
    events.update_named("profile_declared", |event| {
        if let Some(properties) = event["profile"]["properties"].as_object_mut() {
            for key in WITNESS_PROPERTIES {
                properties.remove(key);
            }
        }
        Ok(())
    })
}

/// Before a Web unit looks up its checkpoint: bind every installed
/// declaration.
pub(crate) fn bind_declarations(item: &mut AnalysisWorkItem) {
    if let (Some(witness), Some(key)) = (&item.read_witness, item.checkpoint_key.as_mut()) {
        key.declaration_digest = Some(all_declarations(&witness.declarations_digest));
    }
}

/// The lockfile projection a fresh witnessed semantic output is stored
/// under, with the read index that files it.  `Err` names why it cannot be
/// stored.
fn lockfile_binding(
    item: &AnalysisWorkItem,
    output: &WorkerOutput,
) -> Result<Option<LockfileReadIndex>, &'static str> {
    let (Some(witness), Some(key)) = (
        item.read_witness
            .as_ref()
            .filter(|witness| witness.lockfile_reads),
        &item.checkpoint_key,
    ) else {
        return Ok(None);
    };
    let reads = profile_property(output, READS_PROPERTY)
        .and_then(|value| serde_json::from_str::<Value>(&value).ok())
        .filter(valid_lockfile_reads)
        .ok_or("lockfile-witness-missing")?;
    let projection = profile_property(output, PROJECTION_PROPERTY)
        .filter(|value| is_projection(value))
        .ok_or("lockfile-witness-missing")?;
    Ok(Some(LockfileReadIndex {
        contract: LOCKFILE_READ_INDEX_CONTRACT.to_owned(),
        key: neutral_key(key),
        reads,
        lockfile_bytes_digest: witness.lockfile_bytes_digest.clone(),
        projection,
    }))
}

/// After a reused witnessed checkpoint: make the index that found it
/// the latest, valid for the current lockfile bytes. The next scan needs
/// no syntax query, and a later lockfile change queries this
/// checkpoint's read set rather than an older run's.
pub(crate) fn refresh_index(item: &AnalysisWorkItem, checkpoints: Option<&UnitCheckpointStore>) {
    let (Some(witness), Some(key), Some(checkpoints)) = (
        item.read_witness
            .as_ref()
            .filter(|witness| witness.lockfile_reads),
        &item.checkpoint_key,
        checkpoints,
    ) else {
        return;
    };
    let neutral = neutral_key(key);
    let Some(projection) = key.lockfile_digest.clone() else {
        return;
    };
    // The index that found the checkpoint, as `bind_semantic` chose it.
    let Some(stored) = read_index(checkpoints, &neutral, &witness.lockfile_bytes_digest) else {
        return;
    };
    if stored.projection != projection {
        return;
    }
    let refreshed = LockfileReadIndex {
        key: neutral.clone(),
        lockfile_bytes_digest: witness.lockfile_bytes_digest.clone(),
        ..stored
    };
    if checkpoints.read_lockfile_index(&neutral).ok().flatten() == Some(refreshed.clone()) {
        return;
    }
    if let Err(error) = write_index(checkpoints, &refreshed) {
        tracing::warn!(unit_id = item.unit_id, %error, "lockfile read index could not be refreshed");
    }
}

impl ReadWitnessState {
    /// Before a fresh output of a witnessed semantic unit is staged: bind
    /// its lockfile projection.  The binding is computed from the unchanged
    /// item; the key and the index to publish change only when it holds, so
    /// a refused output keeps the key it was looked up with.  A refusal
    /// after this call (`witness-unreadable`, or one from staging) does not
    /// have this guarantee.
    pub(crate) fn finalize(
        &mut self,
        index: usize,
        item: &mut AnalysisWorkItem,
        output: &WorkerOutput,
    ) -> Result<(), &'static str> {
        let lockfile = lockfile_binding(item, output)?;
        let Some(key) = item.checkpoint_key.as_mut() else {
            return Ok(());
        };
        if let Some(read_index) = lockfile {
            key.lockfile_digest = Some(read_index.projection.clone());
            self.pending_writes.insert(index, read_index);
        }
        Ok(())
    }

    /// Before a Web syntax unit dispatches: ask it for the projections the
    /// semantic units depending on it need.  Returns `true` when the syntax
    /// unit must run rather than replay, so that it answers.
    pub(crate) fn prepare_syntax(
        &mut self,
        index: usize,
        item: &mut AnalysisWorkItem,
        pending: &VecDeque<(usize, AnalysisWorkItem)>,
        prerequisites: &[Option<usize>],
        checkpoints: Option<&UnitCheckpointStore>,
    ) -> bool {
        let Some(checkpoints) = checkpoints else {
            return false;
        };
        if item.spec.adapter != AdapterKind::Web || stage(item) != Some("syntax") {
            return false;
        }
        // The worker reads at most 4 MiB of request; a read set that does not
        // fit is not asked, and its semantic unit runs again.
        let Ok(request_bytes) = serde_json::to_vec(&item.request).map(|bytes| bytes.len()) else {
            return false;
        };
        let mut budget = MAX_REQUEST_BYTES.saturating_sub(request_bytes + REQUEST_MARGIN_BYTES);
        let mut queries = Vec::<Value>::new();
        for (dependent, other) in pending {
            if prerequisites[*dependent] != Some(index) {
                continue;
            }
            let (Some(witness), Some(key)) = (
                other
                    .read_witness
                    .as_ref()
                    .filter(|witness| witness.lockfile_reads),
                &other.checkpoint_key,
            ) else {
                continue;
            };
            let Some(stored) = read_index(
                checkpoints,
                &neutral_key(key),
                &witness.lockfile_bytes_digest,
            ) else {
                continue;
            };
            if stored.lockfile_bytes_digest != witness.lockfile_bytes_digest
                && queries.len() < MAX_QUERIES
                && !queries.contains(&stored.reads)
                && let Ok(bytes) = serde_json::to_vec(&stored.reads)
                && bytes.len() < budget
            {
                budget -= bytes.len() + 1;
                queries.push(stored.reads.clone());
            }
            self.indexes.insert(*dependent, stored);
        }
        if queries.is_empty() {
            return false;
        }
        let Some(request) = item.request.as_mut().and_then(Value::as_object_mut) else {
            return false;
        };
        request.insert(QUERIES_FIELD.to_owned(), Value::Array(queries.clone()));
        self.queries.insert(index, queries);
        true
    }

    /// Before a lockfile-witnessed semantic unit looks up its checkpoint:
    /// bind the projection of the current lockfiles, when it is known.
    pub(crate) fn bind_semantic(
        &mut self,
        index: usize,
        item: &mut AnalysisWorkItem,
        prerequisite: Option<usize>,
        checkpoints: Option<&UnitCheckpointStore>,
    ) {
        if let Some(projection) = self.semantic_projection(index, item, prerequisite, checkpoints)
            && let Some(key) = item.checkpoint_key.as_mut()
        {
            key.lockfile_digest = projection;
        }
    }

    /// `None` when the item is not lockfile-witnessed; else the projection
    /// to bind, `Some(None)` when it is unknown.  Takes the read index
    /// `prepare_syntax` loaded for `index`.
    fn semantic_projection(
        &mut self,
        index: usize,
        item: &AnalysisWorkItem,
        prerequisite: Option<usize>,
        checkpoints: Option<&UnitCheckpointStore>,
    ) -> Option<Option<String>> {
        let (Some(witness), Some(key), Some(checkpoints)) = (
            item.read_witness
                .as_ref()
                .filter(|witness| witness.lockfile_reads),
            &item.checkpoint_key,
            checkpoints,
        ) else {
            return None;
        };
        let Some(stored) = self.indexes.remove(&index).or_else(|| {
            read_index(
                checkpoints,
                &neutral_key(key),
                &witness.lockfile_bytes_digest,
            )
        }) else {
            return Some(None);
        };
        if stored.lockfile_bytes_digest == witness.lockfile_bytes_digest {
            return Some(Some(stored.projection));
        }
        let Ok(reads) = serde_json::to_string(&stored.reads) else {
            return Some(None);
        };
        Some(
            prerequisite
                .and_then(|syntax| self.answers.get(&syntax))
                .and_then(|answers| answers.get(&reads))
                .cloned(),
        )
    }

    /// Whether the unit at `index` was sent read sets to answer.
    pub(crate) fn asked(&self, index: usize) -> bool {
        self.queries.contains_key(&index)
    }

    /// When a syntax unit completes, or its replay is ingested: keep the
    /// projections a fresh run answered for its queries. `reused` also
    /// covers a run whose inputs changed under it.
    pub(crate) fn record_answers(&mut self, index: usize, reused: bool, output: &WorkerOutput) {
        let Some(queries) = self.queries.remove(&index) else {
            return;
        };
        if reused || output.error.is_some() {
            return;
        }
        let Some(answers) = profile_property(output, PROJECTIONS_PROPERTY)
            .and_then(|value| serde_json::from_str::<Vec<String>>(&value).ok())
        else {
            return;
        };
        if answers.len() != queries.len() || !answers.iter().all(|value| is_projection(value)) {
            return;
        }
        let mut by_reads = BTreeMap::new();
        for (query, answer) in queries.iter().zip(answers) {
            if let Ok(reads) = serde_json::to_string(query) {
                by_reads.insert(reads, answer);
            }
        }
        self.answers.insert(index, by_reads);
    }

    /// After the checkpoint of `index` is committed: publish its indexes.
    pub(crate) fn publish_index(&mut self, index: usize, checkpoints: &UnitCheckpointStore) {
        if let Some(stored) = self.pending_writes.remove(&index)
            && let Err(error) = write_index(checkpoints, &stored)
        {
            tracing::warn!(%error, "lockfile read index could not be written");
        }
    }
}

/// A witnessed semantic unit reads its checkpoint only with a bound projection.
pub(crate) fn lockfile_bound(item: &AnalysisWorkItem) -> bool {
    !item
        .read_witness
        .as_ref()
        .is_some_and(|witness| witness.lockfile_reads)
        || item
            .checkpoint_key
            .as_ref()
            .is_some_and(|key| key.lockfile_digest.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis_execution::ReadWitness,
        worker::{WorkerEvents, WorkerSpec},
    };
    use serde_json::json;

    const PROJECTION_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const PROJECTION_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn spec() -> WorkerSpec {
        WorkerSpec {
            adapter: AdapterKind::Web,
            program: "web-worker".into(),
            leading_args: vec![],
            display: "fixture".into(),
            artifact_path: "web-worker".into(),
            runtime_requirement: None,
            expected_version: None,
            release_attested: false,
            attested_rust_sysroot: None,
        }
    }

    fn key(unit: &str) -> UnitCheckpointKey {
        UnitCheckpointKey {
            unit_id: unit.into(),
            input_digest: "neutral".into(),
            execution_digest: "worker".into(),
            root_digest: "root".into(),
            reference_digest: None,
            lockfile_digest: None,
            declaration_digest: None,
        }
    }

    fn item(stage: &str, bytes: &str) -> AnalysisWorkItem {
        AnalysisWorkItem {
            unit_id: format!("unit:{stage}"),
            request: Some(json!({"unit_id":"unit","stage":stage,"context_fingerprint":"full-now"})),
            checkpoint_key: Some(key(&format!("unit:{stage}"))),
            spec: spec(),
            key_parts: BTreeMap::new(),
            read_witness: Some(ReadWitness {
                lockfile_bytes_digest: bytes.into(),
                declarations_digest: "every-declaration".into(),
                lockfile_reads: stage == "semantic",
            }),
        }
    }

    fn output(properties: Value) -> WorkerOutput {
        let mut events = WorkerEvents::default();
        events.push_value(&json!({"event":"profile_declared","profile":{"properties":properties}}));
        WorkerOutput {
            adapter: AdapterKind::Web,
            events,
            stderr: String::new(),
            stderr_truncated: false,
            error: None,
            failure_kind: None,
            security_violation: false,
            peak_memory_bytes: None,
        }
    }

    fn reads() -> Value {
        json!(["instances:.\u{0}hono"])
    }

    #[test]
    fn a_semantic_key_binds_the_reported_projection_and_publishes_its_reads() -> anyhow::Result<()>
    {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("graph.db"), 1 << 20)?;
        let mut state = ReadWitnessState::default();
        let mut semantic = item("semantic", "bytes-1");
        let reported = output(json!({
            READS_PROPERTY: serde_json::to_string(&reads())?,
            PROJECTION_PROPERTY: PROJECTION_A,
        }));
        assert_eq!(state.finalize(1, &mut semantic, &reported), Ok(()));
        let Some(bound) = semantic.checkpoint_key.clone() else {
            panic!("the semantic item keeps its key");
        };
        assert_eq!(bound.lockfile_digest.as_deref(), Some(PROJECTION_A));
        // Nothing is published before the checkpoint commits.
        assert_eq!(store.read_lockfile_index(&key("unit:semantic"))?, None);
        state.publish_index(1, &store);
        let Some(index) = store.read_lockfile_index(&key("unit:semantic"))? else {
            panic!("a committed checkpoint publishes its read index");
        };
        assert_eq!(index.reads, reads());
        assert_eq!(index.projection, PROJECTION_A);
        assert_eq!(index.lockfile_bytes_digest, "bytes-1");

        // Same lockfile bytes: the stored projection is bound without a query.
        let mut same = item("semantic", "bytes-1");
        state.bind_semantic(1, &mut same, Some(0), Some(&store));
        assert_eq!(
            same.checkpoint_key
                .and_then(|key| key.lockfile_digest)
                .as_deref(),
            Some(PROJECTION_A)
        );
        Ok(())
    }

    #[test]
    fn changed_lockfile_bytes_need_a_fresh_syntax_answer() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("graph.db"), 1 << 20)?;
        store.write_lockfile_index(&LockfileReadIndex {
            contract: LOCKFILE_READ_INDEX_CONTRACT.into(),
            key: key("unit:semantic"),
            reads: reads(),
            lockfile_bytes_digest: "bytes-1".into(),
            projection: PROJECTION_A.into(),
        })?;
        let prerequisites = [None, Some(0)];
        let pending = VecDeque::from([(1, item("semantic", "bytes-2"))]);

        // The syntax unit is asked for the stored read set and must run.
        let mut state = ReadWitnessState::default();
        let mut syntax = item("syntax", "");
        assert!(state.prepare_syntax(0, &mut syntax, &pending, &prerequisites, Some(&store)));
        assert_eq!(
            syntax
                .request
                .as_ref()
                .map(|request| request[QUERIES_FIELD].clone()),
            Some(json!([reads()]))
        );
        // A replayed syntax stream answers nothing.
        state.record_answers(
            0,
            true,
            &output(json!({PROJECTIONS_PROPERTY: format!("[\"{PROJECTION_A}\"]")})),
        );
        let mut unbound = item("semantic", "bytes-2");
        state.bind_semantic(1, &mut unbound, Some(0), Some(&store));
        assert!(!lockfile_bound(&unbound));

        // A fresh answer binds whatever projection the current lockfile has.
        for (answer, expected) in [(PROJECTION_A, PROJECTION_A), (PROJECTION_B, PROJECTION_B)] {
            let mut state = ReadWitnessState::default();
            let mut syntax = item("syntax", "");
            assert!(state.prepare_syntax(0, &mut syntax, &pending, &prerequisites, Some(&store)));
            state.record_answers(
                0,
                false,
                &output(json!({PROJECTIONS_PROPERTY: format!("[\"{answer}\"]")})),
            );
            let mut bound = item("semantic", "bytes-2");
            state.bind_semantic(1, &mut bound, Some(0), Some(&store));
            assert_eq!(
                bound
                    .checkpoint_key
                    .and_then(|key| key.lockfile_digest)
                    .as_deref(),
                Some(expected)
            );
        }

        // Malformed or misaligned answers are not used.
        for bad in [
            json!({PROJECTIONS_PROPERTY: "[\"not-a-digest\"]"}),
            json!({PROJECTIONS_PROPERTY: format!("[\"{PROJECTION_A}\",\"{PROJECTION_B}\"]")}),
            json!({}),
        ] {
            let mut state = ReadWitnessState::default();
            let mut syntax = item("syntax", "");
            assert!(state.prepare_syntax(0, &mut syntax, &pending, &prerequisites, Some(&store)));
            state.record_answers(0, false, &output(bad));
            let mut unbound = item("semantic", "bytes-2");
            state.bind_semantic(1, &mut unbound, Some(0), Some(&store));
            assert!(!lockfile_bound(&unbound));
        }
        Ok(())
    }

    #[test]
    fn a_reused_checkpoint_refreshes_only_the_index_that_found_it() -> anyhow::Result<()> {
        // The latest index is from lockfile Y (projection B). Lockfile Z has
        // the read facts of an older lockfile X, so a syntax answer bound
        // projection A and reused X's checkpoint.
        let bound_to = |projection: &str| AnalysisWorkItem {
            checkpoint_key: Some(UnitCheckpointKey {
                lockfile_digest: Some(projection.into()),
                ..key("unit:semantic")
            }),
            ..item("semantic", "bytes-z")
        };
        let next_binding = |store: &UnitCheckpointStore| {
            let mut next = item("semantic", "bytes-z");
            ReadWitnessState::default().bind_semantic(1, &mut next, None, Some(store));
            next.checkpoint_key.and_then(|key| key.lockfile_digest)
        };
        for (reused, expected) in [(PROJECTION_A, None), (PROJECTION_B, Some(PROJECTION_B))] {
            let temp = tempfile::tempdir()?;
            let store = UnitCheckpointStore::open(&temp.path().join("graph.db"), 1 << 20)?;
            store.write_lockfile_index(&LockfileReadIndex {
                contract: LOCKFILE_READ_INDEX_CONTRACT.into(),
                key: key("unit:semantic"),
                reads: reads(),
                lockfile_bytes_digest: "bytes-y".into(),
                projection: PROJECTION_B.into(),
            })?;
            refresh_index(&bound_to(reused), Some(&store));
            // Y's projection must not be filed under Z's bytes: the next scan
            // of Z would bind it and reuse Y's checkpoint. Only the index
            // that found the reused checkpoint is refreshed.
            assert_eq!(next_binding(&store).as_deref(), expected, "reused {reused}");
        }
        Ok(())
    }

    #[test]
    fn read_sets_that_do_not_fit_the_worker_request_are_not_asked() -> anyhow::Result<()> {
        let temp = tempfile::tempdir()?;
        let store = UnitCheckpointStore::open(&temp.path().join("graph.db"), 8 << 20)?;
        // Two semantic chunks whose read sets each take most of the request.
        let large = |prefix: &str| {
            Value::Array(
                (0..1_400)
                    .map(|index| {
                        json!(format!(
                            "instances:.\u{0}{prefix}{index:04}{}",
                            "x".repeat(2_000)
                        ))
                    })
                    .collect(),
            )
        };
        let mut pending = VecDeque::new();
        for (index, prefix) in [(1, "a"), (2, "b")] {
            let semantic = AnalysisWorkItem {
                checkpoint_key: Some(key(&format!("unit:semantic:{index}"))),
                ..item("semantic", "bytes-2")
            };
            store.write_lockfile_index(&LockfileReadIndex {
                contract: LOCKFILE_READ_INDEX_CONTRACT.into(),
                key: key(&format!("unit:semantic:{index}")),
                reads: large(prefix),
                lockfile_bytes_digest: "bytes-1".into(),
                projection: PROJECTION_A.into(),
            })?;
            pending.push_back((index, semantic));
        }
        let mut state = ReadWitnessState::default();
        let mut syntax = item("syntax", "");
        assert!(state.prepare_syntax(
            0,
            &mut syntax,
            &pending,
            &[None, Some(0), Some(0)],
            Some(&store)
        ));
        let Some(request) = syntax.request.as_ref() else {
            panic!("the syntax item keeps its request");
        };
        assert_eq!(request[QUERIES_FIELD].as_array().map(Vec::len), Some(1));
        assert!(serde_json::to_vec(request)?.len() <= MAX_REQUEST_BYTES);
        Ok(())
    }

    #[test]
    fn a_semantic_run_without_a_valid_witness_is_not_stored() {
        let mut state = ReadWitnessState::default();
        for properties in [
            json!({}),
            json!({READS_PROPERTY: "[\"no-separator\"]", PROJECTION_PROPERTY: PROJECTION_A}),
            json!({READS_PROPERTY: "[\"b\\u0000x\",\"a\\u0000x\"]", PROJECTION_PROPERTY: PROJECTION_A}),
            json!({READS_PROPERTY: "\"*\"", PROJECTION_PROPERTY: "short"}),
        ] {
            let mut semantic = item("semantic", "bytes");
            assert_eq!(
                state.finalize(1, &mut semantic, &output(properties)),
                Err("lockfile-witness-missing")
            );
            assert!(!lockfile_bound(&semantic));
        }
        let mut all = item("semantic", "bytes");
        assert_eq!(
            state.finalize(
                2,
                &mut all,
                &output(json!({READS_PROPERTY: "\"*\"", PROJECTION_PROPERTY: PROJECTION_A}))
            ),
            Ok(())
        );
        // Items without a witness are untouched.
        let mut syntax = item("syntax", "");
        assert_eq!(state.finalize(3, &mut syntax, &output(json!({}))), Ok(()));
        assert!(lockfile_bound(&syntax));
    }
}
