//! Lockfile read witnesses of Web semantic checkpoints.
//!
//! A Web semantic checkpoint key normally holds the bytes of every lockfile in
//! the unit's context, so any lockfile update re-runs every semantic unit.  A
//! worker with the `analysis-lockfile-witness-v1` capability instead reports
//! the lockfile-derived facts its semantic run looked up (`web_lockfile_reads`)
//! and their projection (`web_lockfile_projection`): a digest of the lockfile
//! selection, scopes and validity issues plus the value of every fact read.
//! The key then holds the lock-neutral context digest and that projection.
//!
//! A later scan finds the checkpoint only when it can recompute the same
//! projection for the current lockfiles:
//!
//! - when the witnessed lockfile bytes are unchanged since the stored run,
//!   the stored projection is the current one;
//! - otherwise the unit's syntax run of this scan is asked for the projection
//!   over the stored read set (`lockfile_projection_queries`), and its syntax
//!   checkpoint is not reused so that the answer comes from this lockfile;
//! - in every other case (no stored read set, no answer, an invalid answer)
//!   the semantic unit runs again.
//!
//! The worker is the only lockfile parser: core never interprets lockfile
//! text.  The witness properties are stripped before ingestion, so the Store
//! receives the same stream with or without the cache.

use std::collections::{BTreeMap, VecDeque};

use serde_json::Value;

use crate::{
    analysis_checkpoint::{
        LOCKFILE_READ_INDEX_CONTRACT, LockfileReadIndex, UnitCheckpointKey, UnitCheckpointStore,
        valid_lockfile_reads,
    },
    analysis_execution::AnalysisWorkItem,
    worker::{AdapterKind, WorkerOutput},
};

const READS_PROPERTY: &str = "web_lockfile_reads";
const PROJECTION_PROPERTY: &str = "web_lockfile_projection";
const PROJECTIONS_PROPERTY: &str = "web_lockfile_projections";
const QUERIES_FIELD: &str = "lockfile_projection_queries";
const MAX_QUERIES: usize = 64;

/// Per-scan state shared by the executor's dispatch and ingestion steps.
#[derive(Default)]
pub(crate) struct LockfileWitnessState {
    /// Read sets sent to a syntax unit, by its work index.
    queries: BTreeMap<usize, Vec<Value>>,
    /// Projections a fresh syntax run answered, by its work index and read set.
    answers: BTreeMap<usize, BTreeMap<String, String>>,
    /// Read indexes loaded while preparing a syntax query, by semantic index.
    indexes: BTreeMap<usize, LockfileReadIndex>,
    /// Read indexes to publish once their checkpoint is committed.
    pending_writes: BTreeMap<usize, LockfileReadIndex>,
}

fn neutral_key(key: &UnitCheckpointKey) -> UnitCheckpointKey {
    UnitCheckpointKey {
        lockfile_digest: None,
        ..key.clone()
    }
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

impl LockfileWitnessState {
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
        let mut queries = Vec::<Value>::new();
        for (dependent, other) in pending {
            if prerequisites[*dependent] != Some(index) {
                continue;
            }
            let (Some(witness), Some(key)) = (&other.lockfile_witness, &other.checkpoint_key)
            else {
                continue;
            };
            let Some(stored) = checkpoints
                .read_lockfile_index(&neutral_key(key))
                .ok()
                .flatten()
            else {
                continue;
            };
            if stored.lockfile_bytes_digest != witness.lockfile_bytes_digest
                && !queries.contains(&stored.reads)
            {
                queries.push(stored.reads.clone());
            }
            self.indexes.insert(*dependent, stored);
        }
        if queries.is_empty() || queries.len() > MAX_QUERIES {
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
        let (Some(witness), Some(key), Some(checkpoints)) = (
            &item.lockfile_witness,
            item.checkpoint_key.as_mut(),
            checkpoints,
        ) else {
            return;
        };
        key.lockfile_digest = None;
        let stored = match self.indexes.remove(&index) {
            Some(stored) => stored,
            None => match checkpoints.read_lockfile_index(&neutral_key(key)) {
                Ok(Some(stored)) => stored,
                _ => return,
            },
        };
        if stored.lockfile_bytes_digest == witness.lockfile_bytes_digest {
            key.lockfile_digest = Some(stored.projection);
            return;
        }
        let Ok(reads) = serde_json::to_string(&stored.reads) else {
            return;
        };
        if let Some(projection) = prerequisite
            .and_then(|syntax| self.answers.get(&syntax))
            .and_then(|answers| answers.get(&reads))
        {
            key.lockfile_digest = Some(projection.clone());
        }
    }

    /// After a reused witnessed checkpoint: record that it is valid for the
    /// current lockfile bytes, so the next scan needs no syntax query.
    pub(crate) fn refresh_index(
        &self,
        item: &AnalysisWorkItem,
        checkpoints: Option<&UnitCheckpointStore>,
    ) {
        let (Some(witness), Some(key), Some(checkpoints)) =
            (&item.lockfile_witness, &item.checkpoint_key, checkpoints)
        else {
            return;
        };
        let neutral = neutral_key(key);
        let Some(projection) = key.lockfile_digest.clone() else {
            return;
        };
        let Ok(Some(stored)) = checkpoints.read_lockfile_index(&neutral) else {
            return;
        };
        if stored.lockfile_bytes_digest == witness.lockfile_bytes_digest
            || stored.projection != projection
        {
            return;
        }
        let refreshed = LockfileReadIndex {
            lockfile_bytes_digest: witness.lockfile_bytes_digest.clone(),
            ..stored
        };
        if let Err(error) = checkpoints.write_lockfile_index(&refreshed) {
            tracing::warn!(unit_id = item.unit_id, %error, "lockfile read index could not be refreshed");
        }
    }

    /// When a syntax unit's output is ingested: keep the projections a fresh
    /// run answered for its queries.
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

    /// Before a witnessed semantic output is staged: bind the projection the
    /// run reported into its key.  `Err` names why it cannot be stored.
    pub(crate) fn finalize_semantic(
        &mut self,
        index: usize,
        item: &mut AnalysisWorkItem,
        output: &WorkerOutput,
    ) -> Result<(), &'static str> {
        let (Some(witness), Some(key)) = (&item.lockfile_witness, item.checkpoint_key.as_mut())
        else {
            return Ok(());
        };
        key.lockfile_digest = None;
        let reads = profile_property(output, READS_PROPERTY)
            .and_then(|value| serde_json::from_str::<Value>(&value).ok())
            .filter(valid_lockfile_reads)
            .ok_or("lockfile-witness-missing")?;
        let projection = profile_property(output, PROJECTION_PROPERTY)
            .filter(|value| is_projection(value))
            .ok_or("lockfile-witness-missing")?;
        self.pending_writes.insert(
            index,
            LockfileReadIndex {
                contract: LOCKFILE_READ_INDEX_CONTRACT.to_owned(),
                key: neutral_key(key),
                reads,
                lockfile_bytes_digest: witness.lockfile_bytes_digest.clone(),
                projection: projection.clone(),
            },
        );
        key.lockfile_digest = Some(projection);
        Ok(())
    }

    /// After the checkpoint of `index` is committed: publish its read index.
    pub(crate) fn publish_index(
        &mut self,
        index: usize,
        committed: bool,
        checkpoints: Option<&UnitCheckpointStore>,
    ) {
        let Some(stored) = self.pending_writes.remove(&index) else {
            return;
        };
        if !committed {
            return;
        }
        if let Some(checkpoints) = checkpoints
            && let Err(error) = checkpoints.write_lockfile_index(&stored)
        {
            tracing::warn!(%error, "lockfile read index could not be written");
        }
    }
}

/// A witnessed semantic unit reads its checkpoint only with a bound projection.
pub(crate) fn lockfile_bound(item: &AnalysisWorkItem) -> bool {
    item.lockfile_witness.is_none()
        || item
            .checkpoint_key
            .as_ref()
            .is_some_and(|key| key.lockfile_digest.is_some())
}

/// A checkpoint of a witnessed key may come from a run under other lockfile
/// bytes; the worker echoed that run's full context fingerprint.  The key
/// proves the output is the current one, so the echo is the current request's.
pub(crate) fn restore_context_echo(item: &AnalysisWorkItem, output: &mut WorkerOutput) {
    if item.lockfile_witness.is_none() {
        return;
    }
    let Some(context) = item
        .request
        .as_ref()
        .and_then(|request| request["context_fingerprint"].as_str())
        .map(str::to_owned)
    else {
        return;
    };
    let _ = output.events.update_named("profile_declared", |event| {
        if let Some(properties) = event["profile"]["properties"].as_object_mut()
            && properties.contains_key("analysis_context_fingerprint")
        {
            properties.insert(
                "analysis_context_fingerprint".to_owned(),
                Value::String(context.clone()),
            );
        }
        Ok(())
    });
}

/// Witness properties are cache metadata, not graph facts: remove them before
/// a Web stream is diagnosed, reported or ingested.
pub(crate) fn strip_witness_properties(output: &mut WorkerOutput) {
    if output.adapter != AdapterKind::Web {
        return;
    }
    let present = output.events.named("profile_declared").any(|event| {
        event["profile"]["properties"]
            .as_object()
            .is_some_and(|properties| {
                [READS_PROPERTY, PROJECTION_PROPERTY, PROJECTIONS_PROPERTY]
                    .iter()
                    .any(|name| properties.contains_key(*name))
            })
    });
    if !present {
        return;
    }
    let _ = output.events.update_named("profile_declared", |event| {
        if let Some(properties) = event["profile"]["properties"].as_object_mut() {
            for name in [READS_PROPERTY, PROJECTION_PROPERTY, PROJECTIONS_PROPERTY] {
                properties.remove(name);
            }
        }
        Ok(())
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis_execution::LockfileWitness,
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
        }
    }

    fn item(stage: &str, bytes: &str) -> AnalysisWorkItem {
        AnalysisWorkItem {
            unit_id: format!("unit:{stage}"),
            request: Some(json!({"unit_id":"unit","stage":stage,"context_fingerprint":"full-now"})),
            checkpoint_key: Some(key(&format!("unit:{stage}"))),
            spec: spec(),
            lockfile_witness: (stage == "semantic").then(|| LockfileWitness {
                neutral_input_digest: "neutral".into(),
                lockfile_bytes_digest: bytes.into(),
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
        let mut state = LockfileWitnessState::default();
        let mut semantic = item("semantic", "bytes-1");
        let reported = output(json!({
            READS_PROPERTY: serde_json::to_string(&reads())?,
            PROJECTION_PROPERTY: PROJECTION_A,
        }));
        assert_eq!(state.finalize_semantic(1, &mut semantic, &reported), Ok(()));
        let Some(bound) = semantic.checkpoint_key.clone() else {
            panic!("the semantic item keeps its key");
        };
        assert_eq!(bound.lockfile_digest.as_deref(), Some(PROJECTION_A));
        // Nothing is published before the checkpoint commits.
        assert_eq!(store.read_lockfile_index(&key("unit:semantic"))?, None);
        state.publish_index(1, true, Some(&store));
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
        let mut state = LockfileWitnessState::default();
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
            let mut state = LockfileWitnessState::default();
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
            let mut state = LockfileWitnessState::default();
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
    fn a_semantic_run_without_a_valid_witness_is_not_stored() {
        let mut state = LockfileWitnessState::default();
        for properties in [
            json!({}),
            json!({READS_PROPERTY: "[\"no-separator\"]", PROJECTION_PROPERTY: PROJECTION_A}),
            json!({READS_PROPERTY: "[\"b\\u0000x\",\"a\\u0000x\"]", PROJECTION_PROPERTY: PROJECTION_A}),
            json!({READS_PROPERTY: "\"*\"", PROJECTION_PROPERTY: "short"}),
        ] {
            let mut semantic = item("semantic", "bytes");
            assert_eq!(
                state.finalize_semantic(1, &mut semantic, &output(properties)),
                Err("lockfile-witness-missing")
            );
            assert!(!lockfile_bound(&semantic));
        }
        let mut all = item("semantic", "bytes");
        assert_eq!(
            state.finalize_semantic(
                2,
                &mut all,
                &output(json!({READS_PROPERTY: "\"*\"", PROJECTION_PROPERTY: PROJECTION_A})),
            ),
            Ok(())
        );
        // Items without a witness are untouched.
        let mut syntax = item("syntax", "");
        assert_eq!(
            state.finalize_semantic(3, &mut syntax, &output(json!({}))),
            Ok(())
        );
        assert!(lockfile_bound(&syntax));
    }

    #[test]
    fn witness_properties_never_reach_ingestion_and_the_echo_is_current() -> anyhow::Result<()> {
        let mut replayed = output(json!({
            READS_PROPERTY: "[]",
            PROJECTION_PROPERTY: PROJECTION_A,
            PROJECTIONS_PROPERTY: "[]",
            "analysis_context_fingerprint": "full-then",
            "lockfile": "pnpm-lock.yaml",
        }));
        restore_context_echo(&item("semantic", "bytes"), &mut replayed);
        strip_witness_properties(&mut replayed);
        let profiles = replayed
            .events
            .named("profile_declared")
            .collect::<Vec<_>>();
        assert_eq!(profiles.len(), 1);
        assert_eq!(
            profiles[0]["profile"]["properties"],
            json!({"analysis_context_fingerprint":"full-now","lockfile":"pnpm-lock.yaml"})
        );
        // Without a witness the echo is the worker's own and is kept.
        let mut plain = output(json!({"analysis_context_fingerprint": "full-then"}));
        restore_context_echo(&item("syntax", ""), &mut plain);
        let profiles = plain.events.named("profile_declared").collect::<Vec<_>>();
        assert_eq!(
            profiles[0]["profile"]["properties"]["analysis_context_fingerprint"],
            "full-then"
        );
        Ok(())
    }
}
