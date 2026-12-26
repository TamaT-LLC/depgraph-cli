//! Completed-snapshot storage seals and completed-snapshot creation,
//! loading, and promotion for the SQLite store.
//!
//! `SealWriter` and the free functions built on it hash every row a
//! completed snapshot's closure can reach, so `create_completed_snapshot`,
//! `promote_completed_snapshot`, and friends can detect silent corruption of
//! immutable history. The remaining free functions load, reconstruct, and
//! promote `completed_snapshots` rows. Extracted from `lib.rs`
//! (REFACTOR-001-TASK-006) as a pure move -- no logic changes; the seal hash
//! computation is byte-for-byte unchanged. Functions and the CTE/hasher
//! helpers used only within this module stay private; the ones lib.rs and
//! sibling modules (`runtime`, `cache`, `incremental`, `schema`) call across
//! the module boundary are `pub(crate)`.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet},
    path::Path,
    sync::mpsc::{SyncSender, sync_channel},
};

use anyhow::{Context, Result, bail, ensure};
use depgraph_protocol::{JsonTape, parallel::joined, stable_id_from_value};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, de::IgnoredAny};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    BuildGraphDelta, COMPLETED_SNAPSHOT_SEAL_VERSION, CompletedSnapshotRecord, CoverageRecord,
    DiagnosticRecord, EdgeRecord, EvidenceRecord, FileCoverageRecord, GraphSnapshot,
    LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION, LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION_V2, NodeRecord,
    ProfileMatrixRecord, ProfileRecord, ScanRecord, SiteRecord,
    build::union_coverage,
    graph_rows::JsonView,
    incremental, load_adapter_logs, load_diagnostics, load_edges, load_evidence,
    load_file_coverage, load_nodes, load_profiles, load_sites, merge_build_delta,
    observed_coverage,
    profile_matrix::{
        correlated_fields, is_observation, refresh_profile_matrix,
        refresh_profile_matrix_for_identity,
    },
    read::{
        EDGES, EVIDENCE, EvidenceExtraFields, NODES, SITES, evidence_record, load_staging_coverage,
        site_record, sort_evidence, visit_adapter_logs,
    },
    root_notation::RootNotations,
    row_scan::{
        RecordTable, RowBatch, RowCells, load_some_records, map_ordered_rows, select_records,
    },
    runtime, table_exists, table_has_column,
};

/// Stack-buffered `std::io::Write` adapter that feeds a [`Sha256`] hasher in
/// 4 KiB chunks without heap allocation.
pub(crate) struct Sha256BufferedWriter<'a> {
    hasher: &'a mut Sha256,
    buf: [u8; 4096],
    len: usize,
}

impl<'a> Sha256BufferedWriter<'a> {
    pub(crate) fn new(hasher: &'a mut Sha256) -> Self {
        Self {
            hasher,
            buf: [0; 4096],
            len: 0,
        }
    }

    pub(crate) fn finish(mut self) {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

/// Where canonical JSON is written: compact, with the keys of every object in
/// order.
pub(crate) trait CanonicalJsonSink: std::io::Write + Sized {
    fn write_bytes(&mut self, bytes: &[u8]);

    fn write_json_str(&mut self, value: &str) {
        serde_json::to_writer(&mut *self, value).expect("JSON string serialization cannot fail");
    }

    fn write_canonical_json_value(&mut self, value: &Value) {
        depgraph_protocol::write_canonical_json(value, self)
            .expect("writing canonical JSON cannot fail");
    }
}

impl CanonicalJsonSink for Sha256BufferedWriter<'_> {
    fn write_bytes(&mut self, bytes: &[u8]) {
        if self.len + bytes.len() <= self.buf.len() {
            self.buf[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
            return;
        }
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
        if bytes.len() >= self.buf.len() {
            self.hasher.update(bytes);
        } else {
            self.buf[..bytes.len()].copy_from_slice(bytes);
            self.len = bytes.len();
        }
    }
}

impl CanonicalJsonSink for Vec<u8> {
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

impl std::io::Write for Sha256BufferedWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_bytes(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
        Ok(())
    }
}

impl Drop for Sha256BufferedWriter<'_> {
    fn drop(&mut self) {
        if self.len > 0 {
            self.hasher.update(&self.buf[..self.len]);
            self.len = 0;
        }
    }
}

struct AnalysisLedgerIdentityRow {
    contract_version: String,
    unit_id: String,
    adapter: String,
    unit_root: String,
    stage: String,
    chunk_id: String,
    chunk_index: Option<i64>,
    chunk_count: Option<i64>,
    status: String,
    source_paths_json: String,
    context_paths_json: String,
    auxiliary_paths_json: String,
    context_fingerprint: Option<String>,
    input_fingerprint: Option<String>,
    dependency_ids_json: String,
    unknown_dependencies: bool,
    error: Option<String>,
}

impl AnalysisLedgerIdentityRow {
    fn into_value(self) -> Result<serde_json::Value> {
        Ok(json!({
            "contract_version": self.contract_version,
            "unit_id": self.unit_id,
            "adapter": self.adapter,
            "unit_root": self.unit_root,
            "stage": self.stage,
            "chunk_id": self.chunk_id,
            "chunk_index": self.chunk_index,
            "chunk_count": self.chunk_count,
            // `reused` is intentionally excluded: it records how a valid
            // proof was obtained, rather than changing the proof itself.
            "status": self.status,
            "source_paths": serde_json::from_str::<serde_json::Value>(&self.source_paths_json)
                .with_context(|| "analysis unit source paths are not valid JSON")?,
            "context_paths": serde_json::from_str::<serde_json::Value>(&self.context_paths_json)
                .with_context(|| "analysis unit context paths are not valid JSON")?,
            "auxiliary_paths": serde_json::from_str::<serde_json::Value>(&self.auxiliary_paths_json)
                .with_context(|| "analysis unit auxiliary paths are not valid JSON")?,
            "context_fingerprint": self.context_fingerprint,
            "input_fingerprint": self.input_fingerprint,
            "dependency_ids": serde_json::from_str::<serde_json::Value>(&self.dependency_ids_json)
                .with_context(|| "analysis unit dependency IDs are not valid JSON")?,
            "unknown_dependencies": self.unknown_dependencies,
            "error": self.error,
        }))
    }
}

/// Return the stable identity of the analysis proof attached to a scan.
///
/// The scan ID and creation time are run-local metadata, and `reused` is an
/// execution observation.  They are deliberately omitted so a warm scan with
/// the same plan and effective ledger proof retains the graph snapshot ID.
/// Plan/input identities and all ledger fields that affect scope or
/// completeness remain part of the digest, so equal graph payloads cannot
/// alias when their analysis proof differs.
fn analysis_proof_digest(connection: &Connection, scan_id: &str) -> Result<Option<String>> {
    if !table_exists(connection, "analysis_scan_metadata")? {
        return Ok(None);
    }
    if !table_exists(connection, "analysis_unit_ledger")? {
        bail!("analysis unit metadata exists without its ledger table");
    }
    let metadata = connection
        .query_row(
            "SELECT contract_version, plan_id, input_digest
               FROM analysis_scan_metadata WHERE scan_id=?1",
            [scan_id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((contract_version, plan_id, input_digest)) = metadata else {
        return Ok(None);
    };
    let mut statement = connection.prepare(
        "SELECT contract_version, unit_id, adapter, unit_root, stage, chunk_id,
                chunk_index, chunk_count, status,
                source_paths_json, context_paths_json, auxiliary_paths_json,
                context_fingerprint, input_fingerprint, dependency_ids_json,
                unknown_dependencies, error
           FROM analysis_unit_ledger
          WHERE scan_id=?1
          ORDER BY unit_id COLLATE BINARY, unit_root COLLATE BINARY,
                   stage COLLATE BINARY, chunk_index, chunk_id COLLATE BINARY",
    )?;
    let rows = statement
        .query_map([scan_id], |row| {
            Ok(AnalysisLedgerIdentityRow {
                contract_version: row.get(0)?,
                unit_id: row.get(1)?,
                adapter: row.get(2)?,
                unit_root: row.get(3)?,
                stage: row.get(4)?,
                chunk_id: row.get(5)?,
                chunk_index: row.get(6)?,
                chunk_count: row.get(7)?,
                status: row.get(8)?,
                source_paths_json: row.get(9)?,
                context_paths_json: row.get(10)?,
                auxiliary_paths_json: row.get(11)?,
                context_fingerprint: row.get(12)?,
                input_fingerprint: row.get(13)?,
                dependency_ids_json: row.get(14)?,
                unknown_dependencies: row.get(15)?,
                error: row.get(16)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let ledger = rows
        .into_iter()
        .map(AnalysisLedgerIdentityRow::into_value)
        .collect::<Result<Vec<_>>>()?;
    let proof = json!({
        "schema": "analysis-proof-v1",
        "contract_version": contract_version,
        "plan_id": plan_id,
        "input_digest": input_digest,
        "ledger": ledger,
    });
    Ok(Some(stable_id_from_value("analysis-proof", &proof)))
}

#[derive(Clone, Copy)]
pub(crate) struct SnapshotSource<'a> {
    pub(crate) source_kind: &'a str,
    pub(crate) source_attempt_id: &'a str,
    pub(crate) scan_id: &'a str,
    pub(crate) build_attempt_id: Option<&'a str>,
    pub(crate) runtime_import_id: Option<&'a str>,
    pub(crate) runtime_session_ids: &'a [String],
    pub(crate) parent_snapshot_id: Option<&'a str>,
    pub(crate) source_revision: Option<&'a str>,
    pub(crate) created_at: &'a str,
}

const SNAPSHOT_SEAL_CLOSURE_CTE_LEGACY: &str = "
WITH RECURSIVE snapshot_closure(id) AS (
    SELECT ?1
    UNION
    SELECT snapshot.parent_snapshot_id
      FROM completed_snapshots AS snapshot
      JOIN snapshot_closure AS child ON child.id=snapshot.id
     WHERE snapshot.parent_snapshot_id IS NOT NULL
)";

const SNAPSHOT_SEAL_CLOSURE_CTE: &str = "
WITH RECURSIVE
snapshot_seal_records(id, parent_snapshot_id, follow_parent) AS (
    SELECT snapshot.id, snapshot.parent_snapshot_id,
           CASE
               WHEN snapshot.source_kind IN ('build', 'runtime') THEN 1
               WHEN snapshot.build_attempt_id IS NULL
                AND snapshot.runtime_session_set_json='[]'
                AND scan.parent_snapshot_id IS NOT NULL
                AND (SELECT COUNT(*) FROM profiles WHERE scan_id=snapshot.scan_id)=0
                AND (SELECT COUNT(*) FROM incremental_deltas
                      WHERE scan_id=snapshot.scan_id AND status='applied')=1
               THEN 1
               ELSE 0
           END
      FROM completed_snapshots AS snapshot
      LEFT JOIN scans AS scan ON scan.id=snapshot.scan_id
),
snapshot_closure(id) AS (
    SELECT ?1
    UNION
    SELECT parent.id
      FROM snapshot_closure AS child
      JOIN snapshot_seal_records AS child_rec ON child_rec.id=child.id
      JOIN snapshot_seal_records AS parent ON parent.id=child_rec.parent_snapshot_id
     WHERE child_rec.follow_parent=1
)";

const SNAPSHOT_SEAL_RUNTIME_CTES: &str = ",
referenced_runtime_sessions(id) AS (
    SELECT DISTINCT CAST(session.value AS TEXT)
      FROM snapshot_closure AS closure
      JOIN completed_snapshots AS snapshot ON snapshot.id=closure.id
      JOIN json_each(
          CASE
              WHEN json_valid(snapshot.runtime_session_set_json)
               AND json_type(snapshot.runtime_session_set_json)='array'
              THEN snapshot.runtime_session_set_json
              ELSE '[]'
          END
      ) AS session
     WHERE session.type='text'
)";

const SEAL_BUFFER_CAPACITY: usize = 64 * 1024;
/// Bounds the memory in flight.
const SEAL_WAITING_CHUNKS: usize = 4;
const SEAL_TAG_ROW: &[u8] = b"\0\0\0\0\0\0\0\x03row";
const SEAL_TAG_NULL: &[u8] = b"\0\0\0\0\0\0\0\x04null";
const SEAL_TAG_INTEGER: &[u8] = b"\0\0\0\0\0\0\0\x07integer";
const SEAL_TAG_REAL: &[u8] = b"\0\0\0\0\0\0\0\x04real";
const SEAL_TAG_TEXT: &[u8] = b"\0\0\0\0\0\0\0\x04text";
const SEAL_TAG_BLOB: &[u8] = b"\0\0\0\0\0\0\0\x04blob";

/// Collects the sealed bytes and hands them to the hashing thread in chunks.
struct SealWriter {
    chunks: SyncSender<Vec<u8>>,
    buf: Vec<u8>,
}

/// Hashes on another thread what `write` adds to the seal while this one
/// reads the next rows.
fn hash_snapshot_seal(
    snapshot_id: &str,
    version: i64,
    write: impl FnOnce(&mut SealWriter) -> Result<()>,
) -> Result<String> {
    let (chunks, waiting_chunks) = sync_channel::<Vec<u8>>(SEAL_WAITING_CHUNKS);
    std::thread::scope(|scope| {
        let digest = scope.spawn(move || {
            let mut hasher = Sha256::new();
            for chunk in waiting_chunks {
                hasher.update(&chunk);
            }
            hasher.finalize()
        });
        let mut seal = SealWriter::new(snapshot_id, version, chunks);
        let written = write(&mut seal);
        seal.finish();
        let digest = joined(digest);
        written.map(|()| format!("{digest:x}"))
    })
}

impl SealWriter {
    fn new(snapshot_id: &str, version: i64, chunks: SyncSender<Vec<u8>>) -> Self {
        let mut seal = Self {
            chunks,
            buf: Vec::with_capacity(SEAL_BUFFER_CAPACITY),
        };
        seal.write_bytes(format!("depgraph-completed-snapshot-storage-seal-v{version}").as_bytes());
        seal.write_bytes(snapshot_id.as_bytes());
        seal
    }

    #[inline]
    fn push_raw(&mut self, bytes: &[u8]) {
        if self.buf.len() + bytes.len() <= self.buf.capacity() {
            self.buf.extend_from_slice(bytes);
            return;
        }
        let full = std::mem::replace(
            &mut self.buf,
            Vec::with_capacity(SEAL_BUFFER_CAPACITY.max(bytes.len())),
        );
        self.hand_over(full);
        self.buf.extend_from_slice(bytes);
    }

    fn hand_over(&self, chunk: Vec<u8>) {
        self.chunks
            .send(chunk)
            .expect("the hashing thread takes every chunk");
    }

    #[inline]
    fn write_bytes(&mut self, bytes: &[u8]) {
        self.push_raw(&(bytes.len() as u64).to_be_bytes());
        self.push_raw(bytes);
    }

    fn write_empty_domain(&mut self, domain: &str) -> Result<()> {
        crate::profiling::run(&format!("store-snapshot-seal-{domain}"), || {
            self.write_bytes(domain.as_bytes());
            self.push_raw(&0_u64.to_be_bytes());
            Ok(())
        })
    }

    fn write_domain_for_keys(
        &mut self,
        connection: &Connection,
        domain: &str,
        sql: &str,
        keys: &[String],
    ) -> Result<()> {
        crate::profiling::run(&format!("store-snapshot-seal-{domain}"), || {
            self.write_bytes(domain.as_bytes());
            if keys.is_empty() {
                self.push_raw(&0_u64.to_be_bytes());
                return Ok(());
            }
            let mut statement = connection.prepare_cached(sql)?;
            let column_count = statement.column_count();
            let column_count_be = (column_count as u64).to_be_bytes();
            let mut row_count = 0_u64;
            for key in keys {
                let mut rows = statement.query([key.as_str()])?;
                while let Some(row) = rows.next()? {
                    row_count += 1;
                    self.push_raw(SEAL_TAG_ROW);
                    self.push_raw(&column_count_be);
                    for index in 0..column_count {
                        match row.get_ref(index)? {
                            rusqlite::types::ValueRef::Null => self.push_raw(SEAL_TAG_NULL),
                            rusqlite::types::ValueRef::Integer(value) => {
                                self.push_raw(SEAL_TAG_INTEGER);
                                self.push_raw(&value.to_be_bytes());
                            }
                            rusqlite::types::ValueRef::Real(value) => {
                                self.push_raw(SEAL_TAG_REAL);
                                self.push_raw(&value.to_bits().to_be_bytes());
                            }
                            rusqlite::types::ValueRef::Text(value) => {
                                self.push_raw(SEAL_TAG_TEXT);
                                self.write_bytes(value);
                            }
                            rusqlite::types::ValueRef::Blob(value) => {
                                self.push_raw(SEAL_TAG_BLOB);
                                self.write_bytes(value);
                            }
                        }
                    }
                }
            }
            self.push_raw(&row_count.to_be_bytes());
            Ok(())
        })
    }

    fn finish(mut self) {
        let rest = std::mem::take(&mut self.buf);
        self.hand_over(rest);
    }
}

struct ResolvedSealClosure {
    snapshot_ids: Vec<String>,
    scan_ids: Vec<String>,
    build_attempt_ids: Vec<String>,
    runtime_session_ids: Vec<String>,
}

fn resolve_seal_closure(
    connection: &Connection,
    snapshot_id: &str,
    closure_cte: &str,
) -> Result<ResolvedSealClosure> {
    let closure_sql = format!(
        "{closure_cte}
         SELECT snapshot.id, snapshot.scan_id, snapshot.build_attempt_id,
                snapshot.runtime_session_set_json
           FROM completed_snapshots AS snapshot
           JOIN snapshot_closure AS closure ON closure.id=snapshot.id
          ORDER BY snapshot.id COLLATE BINARY"
    );
    let mut statement = connection.prepare_cached(&closure_sql)?;
    let mut snapshot_ids = Vec::new();
    let mut scan_ids = BTreeSet::new();
    let mut build_attempt_ids = BTreeSet::new();
    let mut has_nonempty_runtime_json = false;
    let mut rows = statement.query([snapshot_id])?;
    while let Some(row) = rows.next()? {
        snapshot_ids.push(row.get::<_, String>(0)?);
        scan_ids.insert(row.get::<_, String>(1)?);
        if let Some(attempt_id) = row.get::<_, Option<String>>(2)? {
            build_attempt_ids.insert(attempt_id);
        }
        if !has_nonempty_runtime_json
            && !matches!(row.get_ref(3)?, rusqlite::types::ValueRef::Text(b"[]"))
        {
            has_nonempty_runtime_json = true;
        }
    }
    drop(rows);
    drop(statement);

    let runtime_session_ids = if has_nonempty_runtime_json {
        let runtime_sql = format!(
            "{closure_cte}{SNAPSHOT_SEAL_RUNTIME_CTES}
             SELECT id FROM referenced_runtime_sessions ORDER BY id COLLATE BINARY"
        );
        let mut runtime_stmt = connection.prepare_cached(&runtime_sql)?;
        runtime_stmt
            .query_map([snapshot_id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    } else {
        Vec::new()
    };

    Ok(ResolvedSealClosure {
        snapshot_ids,
        scan_ids: scan_ids.into_iter().collect(),
        build_attempt_ids: build_attempt_ids.into_iter().collect(),
        runtime_session_ids,
    })
}

fn closure_has_analysis_metadata(connection: &Connection, scan_ids: &[String]) -> Result<bool> {
    if scan_ids.is_empty() {
        return Ok(false);
    }
    let mut statement = connection
        .prepare_cached("SELECT EXISTS(SELECT 1 FROM analysis_scan_metadata WHERE scan_id=?1)")?;
    for scan_id in scan_ids {
        if statement.query_row([scan_id.as_str()], |row| row.get::<_, bool>(0))? {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn completed_snapshot_storage_seal_with_version(
    connection: &Connection,
    snapshot_id: &str,
    version: i64,
    include_health_provenance: bool,
) -> Result<String> {
    let closure_cte = if version >= COMPLETED_SNAPSHOT_SEAL_VERSION {
        SNAPSHOT_SEAL_CLOSURE_CTE
    } else {
        SNAPSHOT_SEAL_CLOSURE_CTE_LEGACY
    };
    let closure = resolve_seal_closure(connection, snapshot_id, closure_cte)?;
    hash_snapshot_seal(snapshot_id, version, |seal| {
        write_snapshot_seal(seal, connection, &closure, include_health_provenance)
    })
}

fn write_snapshot_seal(
    seal: &mut SealWriter,
    connection: &Connection,
    closure: &ResolvedSealClosure,
    include_health_provenance: bool,
) -> Result<()> {
    seal.write_domain_for_keys(
        connection,
        "completed_snapshots",
        "SELECT snapshot.id, snapshot.source_kind, snapshot.source_attempt_id,
                snapshot.scan_id, snapshot.build_attempt_id, snapshot.runtime_import_id,
                snapshot.runtime_session_set_json, snapshot.parent_snapshot_id,
                snapshot.source_revision, snapshot.profile_set_json, snapshot.status,
                snapshot.created_at
           FROM completed_snapshots AS snapshot
          WHERE snapshot.id=?1",
        &closure.snapshot_ids,
    )?;

    let scan_sql = if include_health_provenance {
        "SELECT scan.id, scan.root, scan.status, scan.strict, scan.started_at,
                scan.completed_at, scan.project_code_executed, scan.protocol_version,
                scan.error, scan.parent_snapshot_id, scan.source_revision,
                scan.mutation_count, scan.health_policy_config_digest,
                scan.health_analyzer_version, scan.health_finding_contract_version
           FROM scans AS scan
          WHERE scan.id=?1"
    } else {
        "SELECT scan.id, scan.root, scan.status, scan.strict, scan.started_at,
                scan.completed_at, scan.project_code_executed, scan.protocol_version,
                scan.error, scan.parent_snapshot_id, scan.source_revision,
                scan.mutation_count
           FROM scans AS scan
          WHERE scan.id=?1"
    };

    for (domain, sql) in [
        ("scans", scan_sql),
        (
            "profiles",
            "SELECT profile.scan_id, profile.id, profile.json
               FROM profiles AS profile
              WHERE profile.scan_id=?1
              ORDER BY profile.id COLLATE BINARY",
        ),
        (
            "profile_coverage",
            "SELECT coverage.scan_id, coverage.profile_id, coverage.json
               FROM profile_coverage AS coverage
              WHERE coverage.scan_id=?1
              ORDER BY coverage.profile_id COLLATE BINARY",
        ),
        (
            "nodes",
            "SELECT node.scan_id, node.id, node.kind, node.locator, node.display_name,
                    node.properties_json, node.raw_json
               FROM nodes AS node
              WHERE node.scan_id=?1
              ORDER BY node.id COLLATE BINARY",
        ),
        (
            "sites",
            "SELECT site.scan_id, site.id, site.source, site.kind, site.specifier,
                    site.profile_id, site.resolution_status, site.precision,
                    site.condition_json, site.target_ids_json, site.reason, site.raw_json
               FROM sites AS site
              WHERE site.scan_id=?1
              ORDER BY site.id COLLATE BINARY",
        ),
        (
            "edges",
            "SELECT edge.scan_id, edge.id, edge.site_id, edge.source, edge.target,
                    edge.kind, edge.phase, edge.environment, edge.profile_id,
                    edge.resolution_status, edge.precision, edge.condition_json,
                    edge.generated, edge.raw_json
               FROM edges AS edge
              WHERE edge.scan_id=?1
              ORDER BY edge.id COLLATE BINARY",
        ),
        (
            "evidence",
            "SELECT evidence.scan_id, evidence.owner_type, evidence.owner_id,
                    evidence.ordinal, evidence.kind, evidence.extractor,
                    evidence.extractor_version, evidence.path, evidence.start_line,
                    evidence.start_column, evidence.end_line, evidence.end_column,
                    evidence.raw_json
               FROM evidence
              WHERE evidence.scan_id=?1
              ORDER BY evidence.owner_type COLLATE BINARY,
                       evidence.owner_id COLLATE BINARY, evidence.ordinal",
        ),
        (
            "diagnostics",
            "SELECT diagnostic.scan_id, diagnostic.ordinal, diagnostic.id,
                    diagnostic.severity, diagnostic.code, diagnostic.message,
                    diagnostic.path, diagnostic.adapter, diagnostic.raw_json
               FROM diagnostics AS diagnostic
              WHERE diagnostic.scan_id=?1
              ORDER BY diagnostic.ordinal, diagnostic.id COLLATE BINARY",
        ),
        (
            "file_coverage",
            "SELECT coverage.scan_id, coverage.adapter, coverage.path,
                    coverage.discovered_sites, coverage.emitted_sites,
                    coverage.skipped_sites, coverage.skipped, coverage.reason
               FROM file_coverage AS coverage
              WHERE coverage.scan_id=?1
              ORDER BY coverage.adapter COLLATE BINARY, coverage.path COLLATE BINARY",
        ),
        (
            "coverage",
            "SELECT coverage.scan_id, coverage.json
               FROM coverage
              WHERE coverage.scan_id=?1",
        ),
        (
            "adapter_logs",
            "SELECT log.scan_id, log.adapter, log.stderr, log.truncated
               FROM adapter_logs AS log
              WHERE log.scan_id=?1
              ORDER BY log.adapter COLLATE BINARY",
        ),
        (
            "incremental_deltas",
            "SELECT delta.scan_id, delta.delta_id, delta.adapter,
                    delta.base_snapshot_id, delta.base_graph_digest,
                    delta.result_graph_digest, delta.scope_json, delta.events_json,
                    delta.mutation_count, delta.status, delta.prospective_snapshot_id,
                    delta.staged_at, delta.completed_at, delta.error
               FROM incremental_deltas AS delta
              WHERE delta.scan_id=?1
              ORDER BY delta.delta_id COLLATE BINARY",
        ),
    ] {
        seal.write_domain_for_keys(connection, domain, sql, &closure.scan_ids)?;
    }

    if closure.build_attempt_ids.is_empty() {
        seal.write_empty_domain("build_attempts")?;
    } else {
        seal.write_domain_for_keys(
            connection,
            "build_attempts",
            "SELECT attempt.id, attempt.base_scan_id, attempt.base_snapshot_id,
                    attempt.audit_run_id, attempt.status, attempt.observer,
                    attempt.observer_version, attempt.profile_id,
                    attempt.command_plan_digest, attempt.toolchain_executable_digest,
                    attempt.environment_key_set_digest, attempt.validated_output_digest,
                    attempt.started_at, attempt.completed_at, attempt.error,
                    attempt.delta_json
               FROM build_attempts AS attempt
              WHERE attempt.id=?1",
            &closure.build_attempt_ids,
        )?;
    }

    // Analysis-unit evidence was added after the original v2 seal.  Include
    // the domains only when a snapshot closure actually has ledger rows so
    // legacy seals remain byte-for-byte verifiable after migration.  A new
    // completed scan records its unit status before promotion, making the
    // partial/completeness proof part of the immutable snapshot seal.
    if table_exists(connection, "analysis_scan_metadata")?
        && closure_has_analysis_metadata(connection, &closure.scan_ids)?
    {
        seal.write_domain_for_keys(
            connection,
            "analysis_scan_metadata",
            "SELECT metadata.scan_id, metadata.contract_version, metadata.plan_id,
                    metadata.input_digest, metadata.created_at
               FROM analysis_scan_metadata AS metadata
              WHERE metadata.scan_id=?1",
            &closure.scan_ids,
        )?;
        seal.write_domain_for_keys(
            connection,
            "analysis_unit_ledger",
            "SELECT ledger.scan_id, ledger.contract_version, ledger.unit_id,
                    ledger.adapter, ledger.unit_root, ledger.stage, ledger.chunk_id,
                    ledger.chunk_index, ledger.chunk_count, ledger.status, ledger.reused,
                    ledger.source_paths_json, ledger.context_paths_json,
                    ledger.auxiliary_paths_json, ledger.context_fingerprint,
                    ledger.input_fingerprint, ledger.dependency_ids_json,
                    ledger.unknown_dependencies, ledger.error
               FROM analysis_unit_ledger AS ledger
              WHERE ledger.scan_id=?1
              ORDER BY ledger.unit_id COLLATE BINARY, ledger.unit_root COLLATE BINARY,
                       ledger.stage COLLATE BINARY, ledger.chunk_index,
                       ledger.chunk_id COLLATE BINARY",
            &closure.scan_ids,
        )?;
    }

    if closure.runtime_session_ids.is_empty() {
        for domain in [
            "runtime_sessions",
            "runtime_nodes",
            "runtime_sites",
            "runtime_edges",
            "runtime_evidence",
            "runtime_diagnostics",
        ] {
            seal.write_empty_domain(domain)?;
        }
    } else {
        for (domain, sql) in [
            (
                "runtime_sessions",
                "SELECT session.id, session.base_snapshot_id, session.source_session_id,
                        session.schema_version, session.status, session.trace_digest,
                        session.profile_id, session.parent_profile_id, session.profile_status,
                        session.profile_reason, session.profile_json, session.environment_json,
                        session.redaction_json, session.started_at, session.ended_at,
                        session.first_observed_at, session.last_observed_at,
                        session.event_count, session.observation_count,
                        session.resolved_targets, session.external_targets,
                        session.unresolved_targets, session.redacted_values,
                        session.coverage_json, session.created_at
                   FROM runtime_sessions AS session
                  WHERE session.id=?1",
            ),
            (
                "runtime_nodes",
                "SELECT node.session_id, node.id, node.raw_json
                   FROM runtime_nodes AS node
                  WHERE node.session_id=?1
                  ORDER BY node.id COLLATE BINARY",
            ),
            (
                "runtime_sites",
                "SELECT site.session_id, site.id, site.raw_json
                   FROM runtime_sites AS site
                  WHERE site.session_id=?1
                  ORDER BY site.id COLLATE BINARY",
            ),
            (
                "runtime_edges",
                "SELECT edge.session_id, edge.id, edge.raw_json
                   FROM runtime_edges AS edge
                  WHERE edge.session_id=?1
                  ORDER BY edge.id COLLATE BINARY",
            ),
            (
                "runtime_evidence",
                "SELECT evidence.session_id, evidence.owner_type, evidence.owner_id,
                        evidence.ordinal, evidence.raw_json
                   FROM runtime_evidence AS evidence
                  WHERE evidence.session_id=?1
                  ORDER BY evidence.owner_type COLLATE BINARY,
                           evidence.owner_id COLLATE BINARY, evidence.ordinal",
            ),
            (
                "runtime_diagnostics",
                "SELECT diagnostic.session_id, diagnostic.ordinal, diagnostic.id,
                        diagnostic.raw_json
                   FROM runtime_diagnostics AS diagnostic
                  WHERE diagnostic.session_id=?1
                  ORDER BY diagnostic.ordinal, diagnostic.id COLLATE BINARY",
            ),
        ] {
            seal.write_domain_for_keys(connection, domain, sql, &closure.runtime_session_ids)?;
        }
    }
    Ok(())
}

fn completed_snapshot_storage_seal(connection: &Connection, snapshot_id: &str) -> Result<String> {
    #[cfg(test)]
    identity_tests::observe_work(2);
    completed_snapshot_storage_seal_with_version(
        connection,
        snapshot_id,
        COMPLETED_SNAPSHOT_SEAL_VERSION,
        true,
    )
}

pub(crate) fn verify_completed_snapshot_seal_v2(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<()> {
    let expected = connection
        .query_row(
            "SELECT seal_sha256 FROM completed_snapshot_seals
              WHERE snapshot_id=?1 AND seal_version=?2",
            params![snapshot_id, LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION_V2],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .with_context(|| format!("completed snapshot {snapshot_id} has no v2 storage seal"))?;
    let Some(expected) = expected else {
        bail!("completed snapshot {snapshot_id} has no v2 storage seal");
    };
    let observed = completed_snapshot_storage_seal_with_version(
        connection,
        snapshot_id,
        LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION_V2,
        true,
    )?;
    if observed != expected {
        bail!("completed snapshot {snapshot_id} v2 storage seal mismatch");
    }
    Ok(())
}

pub(crate) fn verify_completed_snapshot_seal_v1(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<()> {
    let expected = connection
        .query_row(
            "SELECT seal_sha256 FROM completed_snapshot_seals
              WHERE snapshot_id=?1 AND seal_version=?2",
            params![snapshot_id, LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .with_context(|| format!("completed snapshot {snapshot_id} has no v1 storage seal"))?;
    let Some(expected) = expected else {
        bail!("completed snapshot {snapshot_id} has no v1 storage seal");
    };
    let observed = completed_snapshot_storage_seal_with_version(
        connection,
        snapshot_id,
        LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION,
        false,
    )?;
    if observed != expected {
        bail!("completed snapshot {snapshot_id} legacy storage seal mismatch");
    }
    Ok(())
}

fn validate_completed_snapshot_for_seal(connection: &Connection, snapshot_id: &str) -> Result<()> {
    let record = load_completed_snapshot_record(connection, snapshot_id)?
        .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
    load_completed_snapshot_from_connection(connection, snapshot_id)
        .with_context(|| format!("completed snapshot {snapshot_id} failed canonical validation"))?;
    let (observed_id, observed_profiles) = completed_snapshot_identity_allowing_pruned_parent(
        connection,
        &record.scan_id,
        record.build_attempt_id.as_deref(),
        &record.runtime_session_ids,
        record.parent_snapshot_id.as_deref(),
        record.source_revision.as_deref(),
    )?;
    if observed_id != record.id
        || observed_profiles != record.profile_ids
        || record.status != "completed"
    {
        bail!("completed snapshot {snapshot_id} failed canonical identity validation");
    }
    Ok(())
}

pub(crate) fn persist_completed_snapshot_seal(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<()> {
    if !completed_snapshot_seal_table_exists(connection)? {
        return Ok(());
    }
    validate_completed_snapshot_for_seal(connection, snapshot_id)?;
    persist_validated_snapshot_seal(connection, snapshot_id).map(|_| ())
}

// The returned change count is usable only by the uninterrupted creation path
// below, in the same transaction. Seal rows and source mappings are outside the
// hashed closure; triggers that mutate anything else invalidate this proof.
fn persist_validated_snapshot_seal(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<Option<u64>> {
    let observed = completed_snapshot_storage_seal(connection, snapshot_id)?;
    let changes_before = connection.total_changes();
    let inserted = connection.execute(
        "INSERT INTO completed_snapshot_seals(snapshot_id, seal_version, seal_sha256)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(snapshot_id) DO NOTHING",
        params![snapshot_id, COMPLETED_SNAPSHOT_SEAL_VERSION, observed],
    )?;
    let stored = connection.query_row(
        "SELECT seal_sha256 FROM completed_snapshot_seals
          WHERE snapshot_id=?1 AND seal_version=?2",
        params![snapshot_id, COMPLETED_SNAPSHOT_SEAL_VERSION],
        |row| row.get::<_, String>(0),
    )?;
    if stored != observed {
        bail!("completed snapshot {snapshot_id} storage seal does not match immutable rows");
    }
    Ok((!connection.is_autocommit()
        && changes_before.checked_add(inserted as u64) == Some(connection.total_changes()))
    .then(|| connection.total_changes()))
}

pub(crate) fn verify_completed_snapshot_seal(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<()> {
    let expected = connection
        .query_row(
            "SELECT seal_sha256 FROM completed_snapshot_seals
              WHERE snapshot_id=?1 AND seal_version=?2",
            params![snapshot_id, COMPLETED_SNAPSHOT_SEAL_VERSION],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .with_context(|| format!("completed snapshot {snapshot_id} has no storage seal"))?;
    crate::read_cache::verify_seal_with(connection, snapshot_id, &expected, || {
        let observed = completed_snapshot_storage_seal(connection, snapshot_id)?;
        if observed != expected {
            bail!("completed snapshot {snapshot_id} storage seal mismatch");
        }
        Ok(())
    })
}

pub(crate) fn completed_snapshot_seal_table_exists(connection: &Connection) -> Result<bool> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM sqlite_master
              WHERE type='table' AND name='completed_snapshot_seals'",
            [],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn backfill_completed_snapshot_seals_with_version(
    connection: &Connection,
    version: i64,
    include_health_provenance: bool,
) -> Result<()> {
    // A few early development migration fixtures contain only the key column
    // needed by the cache migration under test. They are not readable graph
    // stores, so there is no canonical snapshot payload to validate or seal.
    if !table_has_column(connection, "completed_snapshots", "created_at")? {
        return Ok(());
    }
    let snapshot_ids = {
        let mut statement = connection
            .prepare("SELECT id FROM completed_snapshots ORDER BY created_at, id COLLATE BINARY")?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    for snapshot_id in snapshot_ids {
        validate_completed_snapshot_for_seal(connection, &snapshot_id)
            .with_context(|| format!("failed to backfill storage seal for {snapshot_id}"))?;
        let observed = completed_snapshot_storage_seal_with_version(
            connection,
            &snapshot_id,
            version,
            include_health_provenance,
        )?;
        connection.execute(
            "INSERT INTO completed_snapshot_seals(snapshot_id, seal_version, seal_sha256)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(snapshot_id) DO NOTHING",
            params![snapshot_id, version, observed],
        )?;
    }
    Ok(())
}

pub(crate) fn backfill_completed_snapshot_seals(connection: &Connection) -> Result<()> {
    backfill_completed_snapshot_seals_with_version(
        connection,
        COMPLETED_SNAPSHOT_SEAL_VERSION,
        true,
    )
}

pub(crate) fn backfill_completed_snapshot_seals_v2(connection: &Connection) -> Result<()> {
    backfill_completed_snapshot_seals_with_version(
        connection,
        LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION_V2,
        true,
    )
}

pub(crate) fn backfill_completed_snapshot_seals_v1(connection: &Connection) -> Result<()> {
    let existing_version = connection
        .query_row(
            "SELECT MIN(seal_version) FROM completed_snapshot_seals",
            [],
            |row| row.get::<_, Option<i64>>(0),
        )
        .optional()?
        .flatten();
    if matches!(
        existing_version,
        Some(LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION_V2) | Some(COMPLETED_SNAPSHOT_SEAL_VERSION)
    ) {
        // A test or an interrupted upgrade can reopen a database whose rows
        // already use a newer seal while its user_version still advertises an
        // older schema.  Do not attempt to insert v1 rows into the newer CHECK
        // constraint; the later step will authenticate them in place.
        return Ok(());
    }
    if existing_version.is_some_and(|version| version != LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION) {
        bail!("completed snapshot seals contain an unsupported version");
    }
    backfill_completed_snapshot_seals_with_version(
        connection,
        LEGACY_COMPLETED_SNAPSHOT_SEAL_VERSION,
        false,
    )
}

pub(crate) fn load_completed_snapshot_record(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<Option<CompletedSnapshotRecord>> {
    connection
        .query_row(
            "SELECT id, source_kind, source_attempt_id, scan_id, build_attempt_id,
                    runtime_import_id, runtime_session_set_json, parent_snapshot_id,
                    source_revision, profile_set_json, status, created_at
               FROM completed_snapshots WHERE id=?1",
            [snapshot_id],
            |row| {
                let raw_runtime_sessions = row.get::<_, String>(6)?;
                let runtime_session_ids =
                    serde_json::from_str(&raw_runtime_sessions).map_err(|error| {
                        rusqlite::Error::FromSqlConversionFailure(
                            raw_runtime_sessions.len(),
                            rusqlite::types::Type::Text,
                            Box::new(error),
                        )
                    })?;
                let raw_profiles = row.get::<_, String>(9)?;
                let profile_ids = serde_json::from_str(&raw_profiles).map_err(|error| {
                    rusqlite::Error::FromSqlConversionFailure(
                        raw_profiles.len(),
                        rusqlite::types::Type::Text,
                        Box::new(error),
                    )
                })?;
                Ok(CompletedSnapshotRecord {
                    id: row.get(0)?,
                    source_kind: row.get(1)?,
                    source_attempt_id: row.get(2)?,
                    scan_id: row.get(3)?,
                    build_attempt_id: row.get(4)?,
                    runtime_import_id: row.get(5)?,
                    runtime_session_ids,
                    parent_snapshot_id: row.get(7)?,
                    source_revision: row.get(8)?,
                    profile_ids,
                    status: row.get(10)?,
                    created_at: row.get(11)?,
                })
            },
        )
        .optional()
        .context("failed to load completed snapshot metadata")
}

pub(crate) fn load_base_snapshot_from_connection(
    connection: &Connection,
    scan_id: &str,
) -> Result<GraphSnapshot> {
    load_base_snapshot(connection, scan_id, SnapshotPurpose::View)
}

pub(crate) fn load_scan_record(connection: &Connection, scan_id: &str) -> Result<ScanRecord> {
    let health_columns_available =
        table_has_column(connection, "scans", "health_policy_config_digest")?;
    let health_projection = if health_columns_available {
        "health_policy_config_digest, health_analyzer_version,
                    health_finding_contract_version"
    } else {
        "NULL AS health_policy_config_digest, NULL AS health_analyzer_version,
                    NULL AS health_finding_contract_version"
    };
    let scan_query = format!(
        "SELECT id, root, status, strict, started_at, completed_at,
                    project_code_executed, error, parent_snapshot_id, source_revision,
                    {health_projection}
               FROM scans WHERE id=?1"
    );
    connection
        .query_row(&scan_query, [scan_id], |row| {
            Ok(ScanRecord {
                id: row.get(0)?,
                root: row.get(1)?,
                status: row.get(2)?,
                strict: row.get(3)?,
                started_at: row.get(4)?,
                completed_at: row.get(5)?,
                project_code_executed: row.get(6)?,
                error: row.get(7)?,
                parent_snapshot_id: row.get(8)?,
                source_revision: row.get(9)?,
                health_policy_config_digest: row.get(10)?,
                health_analyzer_version: row.get(11)?,
                health_finding_contract_version: row.get(12)?,
            })
        })
        .optional()?
        .with_context(|| format!("scan {scan_id} was not found"))
}

enum SnapshotPurpose {
    /// The whole graph and its profile matrix.
    View,
    /// [`load_identity_metadata`] of a scan with build or runtime evidence.
    Identity,
}

fn load_base_snapshot(
    connection: &Connection,
    scan_id: &str,
    purpose: SnapshotPurpose,
) -> Result<GraphSnapshot> {
    #[cfg(test)]
    identity_tests::observe_work(0);
    match purpose {
        SnapshotPurpose::View => load_whole_scan(connection, scan_id),
        SnapshotPurpose::Identity => {
            let inputs = load_diagnostic_inputs(connection, scan_id)?;
            load_metadata_from_diagnostic_inputs(connection, scan_id, inputs)
        }
    }
}

/// [`load_identity_metadata`] of a scan whose evidence that [`is_diagnostic_input`]
/// accepts is `inputs`.
pub(crate) fn load_metadata_from_diagnostic_inputs(
    connection: &Connection,
    scan_id: &str,
    inputs: Vec<EvidenceRecord>,
) -> Result<GraphSnapshot> {
    let (sites, evidence) = add_correlated_sites(connection, scan_id, inputs)?;
    load_identity_metadata(connection, scan_id, sites, evidence)
}

fn load_whole_scan(connection: &Connection, scan_id: &str) -> Result<GraphSnapshot> {
    let scan = load_scan_record(connection, scan_id)?;
    let profiles = load_profiles(connection, scan_id)?;
    let nodes = load_nodes(connection, scan_id)?;
    let sites = load_sites(connection, scan_id)?;
    let edges = load_edges(connection, scan_id)?;
    let evidence = load_evidence(connection, scan_id)?;
    let diagnostics = load_diagnostics(connection, scan_id)?;
    let file_coverage = load_file_coverage(connection, scan_id)?;
    let adapter_logs = load_adapter_logs(connection, scan_id)?;
    let stored_coverage = connection
        .query_row(
            "SELECT json FROM coverage WHERE scan_id=?1",
            [scan_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .map(|raw| serde_json::from_str(&raw))
        .transpose()?;
    let coverage = observed_coverage(
        connection,
        scan_id,
        &sites,
        scan.project_code_executed,
        stored_coverage,
    )?;
    let mut snapshot = GraphSnapshot {
        scan,
        profiles,
        nodes,
        sites,
        edges,
        evidence,
        diagnostics,
        file_coverage,
        adapter_logs,
        coverage,
        profile_matrix: ProfileMatrixRecord::default(),
        analysis_dependency_coverage:
            super::analysis_dependency_coverage::load_analysis_dependency_coverage(
                connection,
                scan_id,
                || Ok(()),
            )?,
    };
    refresh_profile_matrix(&mut snapshot, false);
    Ok(snapshot)
}

/// The snapshot of a scan with its profiles, but without the other records.
pub(crate) fn load_empty_graph(connection: &Connection, scan_id: &str) -> Result<GraphSnapshot> {
    Ok(GraphSnapshot {
        scan: load_scan_record(connection, scan_id)?,
        profiles: load_profiles(connection, scan_id)?,
        nodes: Vec::new(),
        sites: Vec::new(),
        edges: Vec::new(),
        evidence: Vec::new(),
        diagnostics: Vec::new(),
        file_coverage: Vec::new(),
        adapter_logs: Vec::new(),
        coverage: CoverageRecord::default(),
        profile_matrix: ProfileMatrixRecord::default(),
        analysis_dependency_coverage: None,
    })
}

/// What the identity of a scan does not take row by row from the store: its
/// profiles, its coverage, and its diagnostics with their evidence.
///
/// `sites` and `evidence` have to hold the evidence of the diagnostics and
/// everything that the derived diagnostics are about.
fn load_identity_metadata(
    connection: &Connection,
    scan_id: &str,
    sites: Vec<SiteRecord>,
    evidence: Vec<EvidenceRecord>,
) -> Result<GraphSnapshot> {
    let mut metadata = GraphSnapshot {
        sites,
        evidence,
        diagnostics: load_diagnostics(connection, scan_id)?,
        file_coverage: load_file_coverage(connection, scan_id)?,
        coverage: load_staging_coverage(connection, scan_id)?,
        ..load_empty_graph(connection, scan_id)?
    };
    refresh_profile_matrix_for_identity(&mut metadata);
    Ok(metadata)
}

/// Whether the diagnostics of a scan can cite the evidence: it is about one, or it
/// shows what a build or a run did.
pub(crate) fn is_diagnostic_input(owner_type: &str, evidence_kind: &str) -> bool {
    owner_type == "diagnostic" || is_observation(evidence_kind)
}

fn load_diagnostic_inputs(connection: &Connection, scan_id: &str) -> Result<Vec<EvidenceRecord>> {
    // The key of a row and what tells whether it is one, each in the place that
    // it has in the whole row, which errors name.
    const EVIDENCE_KINDS: RecordTable = RecordTable {
        columns: &["owner_type", "owner_id", "ordinal", "kind", "raw_json"],
        ..EVIDENCE
    };
    let keys = load_some_records(connection, &EVIDENCE_KINDS, scan_id, |row| {
        // Every record is decoded, as corrupt JSON must not go unnoticed.
        row.json::<IgnoredAny>(4)?;
        let owner_type = row.text(0)?;
        is_diagnostic_input(owner_type, row.text(3)?)
            .then(|| Ok((owner_type.to_owned(), row.get(1)?, row.get(2)?)))
            .transpose()
    })?;
    select_records(
        connection,
        &EVIDENCE,
        "scan_id=?1 AND owner_type=?2 AND owner_id=?3 AND ordinal=?4",
        keys.iter()
            .map(|(owner_type, owner_id, ordinal): &(String, String, i64)| {
                (scan_id, owner_type, owner_id, ordinal)
            }),
        evidence_record,
    )
}

/// The sites that a build or runtime observation in `evidence` may conflict
/// with, and the evidence that derived diagnostics can cite: `evidence` and that
/// of those sites.
fn add_correlated_sites(
    connection: &Connection,
    scan_id: &str,
    mut evidence: Vec<EvidenceRecord>,
) -> Result<(Vec<SiteRecord>, Vec<EvidenceRecord>)> {
    let observed = evidence
        .iter()
        .filter(|evidence| evidence.owner_type == "site" && is_observation(&evidence.kind))
        .map(|evidence| evidence.owner_id.as_str())
        .collect::<BTreeSet<_>>();
    if observed.is_empty() {
        sort_evidence(&mut evidence);
        return Ok((Vec::new(), evidence));
    }
    let observed_sites = select_records(
        connection,
        &SITES,
        "scan_id=?1 AND id=?2",
        observed.into_iter().map(|site_id| [scan_id, site_id]),
        site_record,
    )?;
    let observed_fields = observed_sites
        .iter()
        .map(|site| correlated_fields(&site.source, &site.kind, site.specifier.as_deref()))
        .collect::<HashSet<_>>();
    let mut sites = load_some_records(connection, &SITES, scan_id, |row| {
        let fields = correlated_fields(row.text(1)?, row.text(2)?, row.optional_text(3)?);
        observed_fields
            .contains(&fields)
            .then(|| site_record(row))
            .transpose()
    })?;
    sites.sort_unstable_by(|left, right| left.id.cmp(&right.id));

    // The other evidence of the correlated sites is still missing.
    evidence.retain(|evidence| {
        evidence.owner_type != "site"
            || sites
                .binary_search_by(|site| site.id.cmp(&evidence.owner_id))
                .is_err()
    });
    evidence.append(&mut select_records(
        connection,
        &EVIDENCE,
        "scan_id=?1 AND owner_type='site' AND owner_id=?2",
        sites.iter().map(|site| [scan_id, site.id.as_str()]),
        evidence_record,
    )?);
    sort_evidence(&mut evidence);
    Ok((sites, evidence))
}

pub(crate) fn load_completed_snapshot_from_connection(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<GraphSnapshot> {
    fn load_inner(
        connection: &Connection,
        snapshot_id: &str,
        visited: &mut BTreeSet<String>,
    ) -> Result<GraphSnapshot> {
        if !visited.insert(snapshot_id.to_owned()) {
            bail!("completed snapshot parent cycle detected while loading snapshot");
        }
        let record = load_completed_snapshot_record(connection, snapshot_id)?
            .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
        let semantic_noop = record.build_attempt_id.is_none()
            && record.runtime_session_ids.is_empty()
            && incremental::scan_is_semantic_noop_overlay(connection, &record.scan_id)?;
        if semantic_noop {
            let overlay = load_base_snapshot_from_connection(connection, &record.scan_id)?;
            if record.parent_snapshot_id != overlay.scan.parent_snapshot_id {
                bail!("completed snapshot parent differs from its semantic overlay scan parent");
            }
            let parent_id = record
                .parent_snapshot_id
                .as_deref()
                .context("semantic no-op overlay has no parent completed snapshot")?;
            let mut snapshot = load_inner(connection, parent_id, visited)?;
            apply_semantic_noop_overlay(&mut snapshot, overlay)?;
            return Ok(snapshot);
        }

        let layered = matches!(record.source_kind.as_str(), "build" | "runtime");
        let parent_record = if layered {
            record
                .parent_snapshot_id
                .as_deref()
                .map(|parent_id| {
                    load_completed_snapshot_record(connection, parent_id)?.with_context(|| {
                        format!("parent completed snapshot {parent_id} was not found")
                    })
                })
                .transpose()?
        } else {
            None
        };
        let mut snapshot = if layered {
            if let Some(parent_id) = record.parent_snapshot_id.as_deref() {
                load_inner(connection, parent_id, visited)?
            } else {
                load_effective_scan_snapshot(connection, &record.scan_id)?
            }
        } else {
            load_effective_scan_snapshot(connection, &record.scan_id)?
        };

        if let Some(attempt_id) = &record.build_attempt_id
            && parent_record
                .as_ref()
                .and_then(|parent| parent.build_attempt_id.as_deref())
                != Some(attempt_id.as_str())
        {
            let raw = connection
                .query_row(
                    "SELECT delta_json FROM build_attempts
                      WHERE id=?1 AND base_scan_id=?2 AND status='completed'",
                    params![attempt_id, record.scan_id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten()
                .with_context(|| {
                    format!("snapshot {snapshot_id} build attempt {attempt_id} has no delta")
                })?;
            let delta: BuildGraphDelta = serde_json::from_str(&raw)?;
            merge_build_delta(&mut snapshot, delta, attempt_id)?;
        }
        let parent_runtime_ids = parent_record
            .as_ref()
            .map(|parent| parent.runtime_session_ids.as_slice())
            .unwrap_or(&[]);
        let new_runtime_ids = record
            .runtime_session_ids
            .iter()
            .filter(|id| !parent_runtime_ids.contains(id))
            .cloned()
            .collect::<Vec<_>>();
        if !new_runtime_ids.is_empty() {
            runtime::merge_runtime_sessions(connection, &mut snapshot, &new_runtime_ids)?;
        }
        Ok(snapshot)
    }

    load_inner(connection, snapshot_id, &mut BTreeSet::new())
}

#[derive(Deserialize)]
struct CoverageIdOnly {
    id: String,
}

#[derive(Deserialize)]
struct CoverageSiteStatusOnly {
    id: String,
    resolution_status: String,
}

#[derive(Deserialize)]
struct BuildDeltaCoverageOnly {
    profiles: Vec<CoverageIdOnly>,
    #[serde(default)]
    sites: Vec<CoverageSiteStatusOnly>,
    coverage: CoverageRecord,
}

struct SnapshotCoverageState {
    base_scan_id: String,
    base_site_counts: (u64, u64, u64, u64, u64),
    coverage: CoverageRecord,
    profile_ids: BTreeSet<String>,
    overlay_sites: BTreeMap<String, String>,
}

/// Compute a completed snapshot's [`CoverageRecord`] from metadata and SQL
/// aggregates without materializing nodes, sites, edges, evidence, or the
/// profile matrix. Matches `load_completed_snapshot_from_connection().coverage`
/// across plain scans, semantic no-op overlays, build overlays, and runtime
/// overlays.
pub(crate) fn load_completed_snapshot_coverage(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<CoverageRecord> {
    fn load_base_scan_coverage_state(
        connection: &Connection,
        scan_id: &str,
    ) -> Result<SnapshotCoverageState> {
        let coverage = load_staging_coverage(connection, scan_id)?;
        let base_site_counts = (
            coverage.dependency_sites,
            coverage.resolved,
            coverage.candidates,
            coverage.external,
            coverage.unresolved,
        );
        let mut statement =
            connection.prepare_cached("SELECT id FROM profiles WHERE scan_id=?1 ORDER BY id")?;
        let profile_ids = statement
            .query_map([scan_id], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        Ok(SnapshotCoverageState {
            base_scan_id: scan_id.to_owned(),
            base_site_counts,
            coverage,
            profile_ids,
            overlay_sites: BTreeMap::new(),
        })
    }

    fn load_effective_scan_coverage_state(
        connection: &Connection,
        scan_id: &str,
        visited: &mut BTreeSet<String>,
    ) -> Result<SnapshotCoverageState> {
        if !incremental::scan_is_semantic_noop_overlay(connection, scan_id)? {
            return load_base_scan_coverage_state(connection, scan_id);
        }
        let parent_snapshot_id = connection
            .query_row(
                "SELECT parent_snapshot_id FROM scans WHERE id=?1",
                [scan_id],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .with_context(|| format!("scan {scan_id} was not found"))?
            .context("semantic no-op overlay has no parent completed snapshot")?;
        load_inner(connection, &parent_snapshot_id, visited)
    }

    fn load_inner(
        connection: &Connection,
        snapshot_id: &str,
        visited: &mut BTreeSet<String>,
    ) -> Result<SnapshotCoverageState> {
        if !visited.insert(snapshot_id.to_owned()) {
            bail!("completed snapshot parent cycle detected while loading snapshot");
        }
        let record = load_completed_snapshot_record(connection, snapshot_id)?
            .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
        let semantic_noop = record.build_attempt_id.is_none()
            && record.runtime_session_ids.is_empty()
            && incremental::scan_is_semantic_noop_overlay(connection, &record.scan_id)?;
        if semantic_noop {
            let scan_parent_snapshot_id = connection
                .query_row(
                    "SELECT parent_snapshot_id FROM scans WHERE id=?1",
                    [&record.scan_id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()?
                .with_context(|| format!("scan {} was not found", record.scan_id))?;
            if record.parent_snapshot_id != scan_parent_snapshot_id {
                bail!("completed snapshot parent differs from its semantic overlay scan parent");
            }
            let parent_id = record
                .parent_snapshot_id
                .as_deref()
                .context("semantic no-op overlay has no parent completed snapshot")?;
            return load_inner(connection, parent_id, visited);
        }

        let layered = matches!(record.source_kind.as_str(), "build" | "runtime");
        let parent_record = if layered {
            record
                .parent_snapshot_id
                .as_deref()
                .map(|parent_id| {
                    load_completed_snapshot_record(connection, parent_id)?.with_context(|| {
                        format!("parent completed snapshot {parent_id} was not found")
                    })
                })
                .transpose()?
        } else {
            None
        };
        let mut state = if layered {
            if let Some(parent_id) = record.parent_snapshot_id.as_deref() {
                load_inner(connection, parent_id, visited)?
            } else {
                load_effective_scan_coverage_state(connection, &record.scan_id, visited)?
            }
        } else {
            load_effective_scan_coverage_state(connection, &record.scan_id, visited)?
        };

        if let Some(attempt_id) = &record.build_attempt_id
            && parent_record
                .as_ref()
                .and_then(|parent| parent.build_attempt_id.as_deref())
                != Some(attempt_id.as_str())
        {
            let raw = connection
                .query_row(
                    "SELECT delta_json FROM build_attempts
                      WHERE id=?1 AND base_scan_id=?2 AND status='completed'",
                    params![attempt_id, record.scan_id],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()?
                .flatten()
                .with_context(|| {
                    format!("snapshot {snapshot_id} build attempt {attempt_id} has no delta")
                })?;
            let delta: BuildDeltaCoverageOnly = serde_json::from_str(&raw)?;
            for profile in delta.profiles {
                state.profile_ids.insert(profile.id);
            }
            for site in delta.sites {
                state.overlay_sites.insert(site.id, site.resolution_status);
            }
            union_coverage(&mut state.coverage, &delta.coverage);
            state.coverage.profiles = state.profile_ids.len() as u64;
        }

        let parent_runtime_ids = parent_record
            .as_ref()
            .map(|parent| parent.runtime_session_ids.as_slice())
            .unwrap_or(&[]);
        let new_runtime_ids = record
            .runtime_session_ids
            .iter()
            .filter(|id| !parent_runtime_ids.contains(id))
            .cloned()
            .collect::<Vec<_>>();
        if !new_runtime_ids.is_empty() {
            let canonical = new_runtime_ids
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect::<Vec<_>>();
            if canonical != new_runtime_ids {
                bail!("completed snapshot runtime session set is not canonical");
            }
            let mut session_stmt = connection.prepare_cached(
                "SELECT profile_json, coverage_json FROM runtime_sessions WHERE id=?1",
            )?;
            let mut site_stmt = connection.prepare_cached(
                "SELECT raw_json FROM runtime_sites WHERE session_id=?1 ORDER BY id",
            )?;
            for session_id in &new_runtime_ids {
                let (profile_json, coverage_json): (String, String) = session_stmt
                    .query_row([session_id], |row| Ok((row.get(0)?, row.get(1)?)))
                    .optional()?
                    .with_context(|| format!("runtime session {session_id} was not found"))?;
                let profile: CoverageIdOnly = serde_json::from_str(&profile_json)?;
                let session_coverage: CoverageRecord = serde_json::from_str(&coverage_json)?;
                state.profile_ids.insert(profile.id);
                runtime::union_runtime_coverage_metadata(&mut state.coverage, &session_coverage);
                let mut rows = site_stmt.query([session_id])?;
                while let Some(row) = rows.next()? {
                    let raw = row.get_ref(0)?.as_str()?;
                    let site: CoverageSiteStatusOnly = serde_json::from_str(raw)?;
                    state
                        .overlay_sites
                        .entry(site.id)
                        .or_insert(site.resolution_status);
                }
            }
            // Recompute deduplicated site counts matching merge_runtime_sessions:
            // base scan sites + any distinct overlay site not already present in base.
            let (mut total, mut resolved, mut candidates, mut external, mut unresolved) =
                state.base_site_counts;
            let mut base_exists_stmt = connection
                .prepare_cached("SELECT EXISTS(SELECT 1 FROM sites WHERE scan_id=?1 AND id=?2)")?;
            for (site_id, status) in &state.overlay_sites {
                let in_base: bool = base_exists_stmt
                    .query_row(params![state.base_scan_id, site_id], |row| row.get(0))?;
                if !in_base {
                    total += 1;
                    match status.as_str() {
                        "resolved" => resolved += 1,
                        "candidates" => candidates += 1,
                        "external" => external += 1,
                        "unresolved" => unresolved += 1,
                        _ => {}
                    }
                }
            }
            state.coverage.profiles = state.profile_ids.len() as u64;
            state.coverage.dependency_sites = total;
            state.coverage.resolved = resolved;
            state.coverage.candidates = candidates;
            state.coverage.external = external;
            state.coverage.unresolved = unresolved;
        }
        Ok(state)
    }

    Ok(load_inner(connection, snapshot_id, &mut BTreeSet::new())?.coverage)
}

pub(crate) fn load_completed_snapshot_profiles_from_connection(
    connection: &Connection,
    snapshot_id: &str,
) -> Result<Vec<ProfileRecord>> {
    let mut current = snapshot_id.to_owned();
    let mut visited = BTreeSet::new();
    loop {
        if !visited.insert(current.clone()) {
            bail!("completed snapshot parent cycle detected while loading profiles");
        }
        let record = load_completed_snapshot_record(connection, &current)?
            .with_context(|| format!("completed snapshot {current} was not found"))?;
        if record.build_attempt_id.is_none()
            && record.runtime_session_ids.is_empty()
            && incremental::scan_is_semantic_noop_overlay(connection, &record.scan_id)?
        {
            let scan_parent_snapshot_id = connection.query_row(
                "SELECT parent_snapshot_id FROM scans WHERE id=?1",
                [&record.scan_id],
                |row| row.get::<_, Option<String>>(0),
            )?;
            if record.parent_snapshot_id != scan_parent_snapshot_id {
                bail!("completed snapshot parent differs from its semantic overlay scan parent");
            }
            current = record
                .parent_snapshot_id
                .context("semantic no-op snapshot has no parent completed snapshot")?;
            continue;
        }
        let profiles =
            if record.build_attempt_id.is_some() || !record.runtime_session_ids.is_empty() {
                load_completed_snapshot_from_connection(connection, &current)?.profiles
            } else {
                load_profiles(connection, &record.scan_id)?
            };
        let observed_ids = profiles
            .iter()
            .map(|profile| profile.id.as_str())
            .collect::<Vec<_>>();
        if observed_ids
            != record
                .profile_ids
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
        {
            bail!("completed snapshot profile metadata differs from its stored profile set");
        }
        return Ok(profiles);
    }
}

/*
 * Kept near the completed-snapshot loader because both reconstruction and
 * content identity must apply precisely the same immutable overlay order.
 */
fn merge_completed_build_delta(
    connection: &Connection,
    snapshot: &mut GraphSnapshot,
    scan_id: &str,
    attempt_id: &str,
) -> Result<()> {
    let raw = connection
        .query_row(
            "SELECT delta_json FROM build_attempts
                  WHERE id=?1 AND base_scan_id=?2 AND status='completed'",
            params![attempt_id, scan_id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .with_context(|| format!("completed build attempt {attempt_id} has no graph delta"))?;
    let delta: BuildGraphDelta = serde_json::from_str(&raw)?;
    merge_build_delta(snapshot, delta, attempt_id)?;
    Ok(())
}

fn load_effective_scan_snapshot(connection: &Connection, scan_id: &str) -> Result<GraphSnapshot> {
    let overlay = load_base_snapshot_from_connection(connection, scan_id)?;
    if !incremental::scan_is_semantic_noop_overlay(connection, scan_id)? {
        return Ok(overlay);
    }
    let parent_snapshot_id = overlay
        .scan
        .parent_snapshot_id
        .as_deref()
        .context("semantic no-op overlay has no parent completed snapshot")?;
    let mut snapshot = load_completed_snapshot_from_connection(connection, parent_snapshot_id)?;
    apply_semantic_noop_overlay(&mut snapshot, overlay)?;
    Ok(snapshot)
}

fn apply_semantic_noop_overlay(snapshot: &mut GraphSnapshot, overlay: GraphSnapshot) -> Result<()> {
    if overlay.nodes.len() != 1 {
        bail!("semantic no-op overlay must persist exactly one node");
    }
    for node in overlay.nodes {
        if let Some(existing) = snapshot.nodes.iter_mut().find(|item| item.id == node.id) {
            if existing.kind != node.kind
                || existing.locator != node.locator
                || existing.display_name != node.display_name
            {
                bail!("semantic no-op overlay changed node public identity fields");
            }
            *existing = node;
        } else {
            bail!(
                "semantic no-op overlay introduced an unknown node {}",
                node.id
            );
        }
    }
    for log in overlay.adapter_logs {
        if let Some(existing) = snapshot
            .adapter_logs
            .iter_mut()
            .find(|item| item.adapter == log.adapter)
        {
            *existing = log;
        } else {
            snapshot.adapter_logs.push(log);
        }
    }
    snapshot.analysis_dependency_coverage = None;
    snapshot.scan = overlay.scan;
    snapshot.nodes.sort_by(|left, right| left.id.cmp(&right.id));
    snapshot
        .adapter_logs
        .sort_by(|left, right| left.adapter.cmp(&right.adapter));
    refresh_profile_matrix(snapshot, false);
    Ok(())
}

pub(crate) fn completed_snapshot_identity(
    connection: &Connection,
    scan_id: &str,
    build_attempt_id: Option<&str>,
    runtime_session_ids: &[String],
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
) -> Result<(String, Vec<String>)> {
    completed_snapshot_identity_with_parent_policy(
        connection,
        scan_id,
        build_attempt_id,
        runtime_session_ids,
        parent_snapshot_id,
        source_revision,
        false,
    )
}

pub(crate) fn completed_snapshot_identity_allowing_pruned_parent(
    connection: &Connection,
    scan_id: &str,
    build_attempt_id: Option<&str>,
    runtime_session_ids: &[String],
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
) -> Result<(String, Vec<String>)> {
    completed_snapshot_identity_with_parent_policy(
        connection,
        scan_id,
        build_attempt_id,
        runtime_session_ids,
        parent_snapshot_id,
        source_revision,
        true,
    )
}

fn completed_snapshot_identity_with_parent_policy(
    connection: &Connection,
    scan_id: &str,
    build_attempt_id: Option<&str>,
    runtime_session_ids: &[String],
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
    allow_pruned_unlayered_parent: bool,
) -> Result<(String, Vec<String>)> {
    let (id, profiles) = graph_snapshot_identity(
        connection,
        scan_id,
        build_attempt_id,
        runtime_session_ids,
        parent_snapshot_id,
        source_revision,
        allow_pruned_unlayered_parent,
    )?;
    // 通常の ID はチェックアウト先に依存しない。親・revision・グラフが
    // すべて同じでも、他の root の名前や作成試行を共有してはならない。
    let root: String =
        connection.query_row("SELECT root FROM scans WHERE id=?1", [scan_id], |row| {
            row.get(0)
        })?;
    let mut digest = Sha256::new();
    digest.update(b"depgraph-shared-snapshot-v1\0");
    digest.update(id.as_bytes());
    digest.update(root.as_bytes());
    let scoped_id = format!("snapshot:sha256:{:x}", digest.finalize());
    // 元の ID が GC された後も、保存済みの派生 ID は同じ方法で検証する。
    let scoped: bool = connection.query_row(
        "SELECT EXISTS(SELECT 1 FROM completed_snapshots c JOIN scans s ON s.id=c.scan_id
                        WHERE c.id=?1 AND s.root<>?2)
             OR EXISTS(SELECT 1 FROM completed_snapshots c JOIN scans s ON s.id=c.scan_id
                        WHERE c.id=?3 AND s.root=?2)",
        params![id, root, scoped_id],
        |row| row.get(0),
    )?;
    Ok((if scoped { scoped_id } else { id }, profiles))
}

fn graph_snapshot_identity(
    connection: &Connection,
    scan_id: &str,
    build_attempt_id: Option<&str>,
    runtime_session_ids: &[String],
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
    allow_pruned_unlayered_parent: bool,
) -> Result<(String, Vec<String>)> {
    if build_attempt_id.is_none()
        && runtime_session_ids.is_empty()
        && incremental::scan_is_semantic_noop_overlay(connection, scan_id)?
    {
        return incremental::semantic_noop_snapshot_identity(
            connection,
            scan_id,
            parent_snapshot_id.context("semantic no-op overlay identity has no parent")?,
            source_revision,
        );
    }
    let layered = build_attempt_id.is_some() || !runtime_session_ids.is_empty();
    let parent_record = if layered || !allow_pruned_unlayered_parent {
        parent_snapshot_id
            .map(|parent_id| {
                load_completed_snapshot_record(connection, parent_id)?
                    .with_context(|| format!("parent completed snapshot {parent_id} was not found"))
            })
            .transpose()?
    } else {
        None
    };
    if !layered {
        return scan_identity(connection, scan_id, parent_snapshot_id, source_revision);
    }
    let mut snapshot = if let Some(parent_id) = parent_snapshot_id {
        load_completed_snapshot_from_connection(connection, parent_id)?
    } else {
        load_effective_scan_snapshot(connection, scan_id)?
    };
    if let Some(attempt_id) = build_attempt_id
        && parent_record
            .as_ref()
            .and_then(|parent| parent.build_attempt_id.as_deref())
            != Some(attempt_id)
    {
        merge_completed_build_delta(connection, &mut snapshot, scan_id, attempt_id)?;
    }
    let parent_runtime_ids = parent_record
        .as_ref()
        .map(|parent| parent.runtime_session_ids.as_slice())
        .unwrap_or(&[]);
    let new_runtime_ids = runtime_session_ids
        .iter()
        .filter(|id| !parent_runtime_ids.contains(id))
        .cloned()
        .collect::<Vec<_>>();
    if !new_runtime_ids.is_empty() {
        runtime::merge_runtime_sessions(connection, &mut snapshot, &new_runtime_ids)?;
    }
    let mut profile_ids = snapshot
        .profiles
        .iter()
        .map(|profile| profile.id.clone())
        .collect::<Vec<_>>();
    profile_ids.sort();
    profile_ids.dedup();
    let analysis_digest = analysis_proof_digest(connection, scan_id)?;
    let snapshot_id = hash_snapshot_identity(
        &snapshot,
        &profile_ids,
        analysis_digest.as_deref(),
        runtime_session_ids,
        parent_snapshot_id,
        source_revision,
    )?;
    Ok((snapshot_id, profile_ids))
}

/// The identity of a scan without layers, taking nodes, edges, sites and most
/// evidence row by row from the store.
///
/// Only build and runtime evidence can add derived diagnostics about more than
/// the profiles, and it can be found on any owner. It is noticed while the
/// evidence is hashed, which saves other scans a separate full evidence read.
fn scan_identity(
    connection: &Connection,
    scan_id: &str,
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
) -> Result<(String, Vec<String>)> {
    let mut diagnostic_evidence = select_records(
        connection,
        &EVIDENCE,
        "scan_id=?1 AND owner_type='diagnostic'",
        [[scan_id]],
        evidence_record,
    )?;
    sort_evidence(&mut diagnostic_evidence);
    let is_observed = diagnostic_evidence
        .iter()
        .any(|evidence| is_observation(&evidence.kind));
    let observations = if is_observed {
        Observations::Found
    } else {
        Observations::Unknown
    };
    let metadata = load_identity_metadata(connection, scan_id, Vec::new(), diagnostic_evidence)?;
    // Logs are absent from the identity contract, but a full graph load also
    // decodes them. Keep those validation errors without retaining all logs.
    visit_adapter_logs(connection, scan_id, |_| Ok(()))?;
    let hash = |metadata: &GraphSnapshot, observations| {
        hash_scan_identity(
            connection,
            metadata,
            observations,
            parent_snapshot_id,
            source_revision,
        )
    };
    match hash(&metadata, observations) {
        Err(error) if error.is::<ObservedScanIdentity>() => {
            let metadata = load_base_snapshot(connection, scan_id, SnapshotPurpose::Identity)?;
            hash(&metadata, Observations::Loaded)
        }
        identity => identity,
    }
}

/// What is known about the build and runtime evidence of a scan.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Observations {
    /// None was seen, but not all evidence was read.
    Unknown,
    /// A diagnostic has some, and the derived diagnostics lack it.
    Found,
    /// The derived diagnostics take all of it into account.
    Loaded,
}

/// Hashes the identity of the scan of `metadata`, which comes from
/// [`load_identity_metadata`]. Fails with [`ObservedScanIdentity`] when there
/// is build or runtime evidence that is not [`Observations::Loaded`]: before any
/// row when it was found, else after the errors of the rows before it.
fn hash_scan_identity(
    connection: &Connection,
    metadata: &GraphSnapshot,
    observations: Observations,
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
) -> Result<(String, Vec<String>)> {
    let scan_id = metadata.scan.id.as_str();
    let mut profile_ids = metadata
        .profiles
        .iter()
        .map(|profile| profile.id.clone())
        .collect::<Vec<_>>();
    profile_ids.sort();
    profile_ids.dedup();
    let analysis_digest = analysis_proof_digest(connection, scan_id)?;
    let write_evidence = |row: RowCells<'_>, tape: &mut JsonTape, json: &mut Vec<u8>| {
        // A row that cannot be decoded fails as such.
        write_evidence_identity(row, tape, json)?;
        ensure!(
            observations == Observations::Loaded || !is_observation(row.text(3)?),
            ObservedScanIdentity
        );
        Ok(())
    };
    let snapshot_id = hash_snapshot_identity_with(
        metadata,
        &profile_ids,
        analysis_digest.as_deref(),
        &[],
        parent_snapshot_id,
        source_revision,
        |hash, array| {
            ensure!(observations != Observations::Found, ObservedScanIdentity);
            let mut array_hash = IdentityArrayHash::start(hash);
            let mut rows = |table, filter, write: WriteRowIdentity<'_>| {
                array_hash.rows(connection, table, scan_id, filter, write)
            };
            match array {
                IdentityArray::Edges => rows(&EDGES, "", &write_edge_identity)?,
                IdentityArray::Evidence => {
                    rows(&EVIDENCE, "AND owner_type<'diagnostic'", &write_evidence)?;
                    metadata
                        .evidence
                        .iter()
                        .filter(|evidence| evidence.owner_type == "diagnostic")
                        .for_each(|evidence| array_hash.record(evidence));
                    array_hash.rows(
                        connection,
                        &EVIDENCE,
                        scan_id,
                        "AND owner_type>'diagnostic'",
                        &write_evidence,
                    )?;
                }
                IdentityArray::FileCoverage => metadata
                    .file_coverage
                    .iter()
                    .for_each(|record| array_hash.record(record)),
                IdentityArray::Nodes => rows(&NODES, "", &write_node_identity)?,
                IdentityArray::Sites => rows(&SITES, "", &write_site_identity)?,
            }
            array_hash.finish();
            Ok(())
        },
    )?;
    Ok((snapshot_id, profile_ids))
}

/// Appends the canonical JSON that the identity has for a row.
type WriteRowIdentity<'a> =
    &'a (dyn Fn(RowCells<'_>, &mut JsonTape, &mut Vec<u8>) -> Result<()> + Sync);

fn write_node_identity(row: RowCells<'_>, tape: &mut JsonTape, json: &mut Vec<u8>) -> Result<()> {
    let mut parsed = Value::Null;
    NodeIdentity {
        properties: JsonView::read(row.json_text(4)?, tape, &mut parsed)?,
        id: row.text(0)?,
        kind: row.text(1)?,
        locator: row.text(2)?,
        display_name: row.text(3)?,
    }
    .write_canonical(json);
    Ok(())
}

fn write_site_identity(row: RowCells<'_>, tape: &mut JsonTape, json: &mut Vec<u8>) -> Result<()> {
    let mut parsed = Value::Null;
    SiteIdentity {
        condition: JsonView::read(row.json_text(7)?, tape, &mut parsed)?,
        target_ids: &row.json::<Vec<String>>(8)?,
        id: row.text(0)?,
        source: row.text(1)?,
        kind: row.text(2)?,
        specifier: row.optional_text(3)?,
        profile_id: row.text(4)?,
        resolution_status: row.text(5)?,
        precision: row.text(6)?,
        reason: row.optional_text(9)?,
    }
    .write_canonical(json);
    Ok(())
}

fn write_edge_identity(row: RowCells<'_>, tape: &mut JsonTape, json: &mut Vec<u8>) -> Result<()> {
    let mut parsed = Value::Null;
    EdgeIdentity {
        condition: JsonView::read(row.json_text(10)?, tape, &mut parsed)?,
        id: row.text(0)?,
        site_id: row.optional_text(1)?,
        source: row.text(2)?,
        target: row.text(3)?,
        kind: row.text(4)?,
        phase: row.text(5)?,
        environment: row.text(6)?,
        profile_id: row.text(7)?,
        resolution_status: row.text(8)?,
        precision: row.text(9)?,
        generated: row.get(11)?,
    }
    .write_canonical(json);
    Ok(())
}

fn write_evidence_identity(
    row: RowCells<'_>,
    tape: &mut JsonTape,
    json: &mut Vec<u8>,
) -> Result<()> {
    let extra = row.json_text(11)?;
    let parsed;
    let empty = json!({});
    let (detail, properties) = match tape.parse(extra).map(JsonView::Written) {
        Some(extra) => (
            extra.get("detail").and_then(JsonView::as_str),
            extra.get("properties"),
        ),
        None => {
            parsed = serde_json::from_str::<EvidenceExtraFields>(extra)?;
            (
                parsed.detail.as_deref().map(Cow::Borrowed),
                parsed.properties.as_ref().map(JsonView::Parsed),
            )
        }
    };
    EvidenceIdentity {
        owner_type: row.text(0)?,
        owner_id: row.text(1)?,
        ordinal: row.get(2)?,
        kind: row.text(3)?,
        extractor: row.text(4)?,
        extractor_version: row.text(5)?,
        path: row.text(6)?,
        start_line: row.get(7)?,
        start_column: row.get(8)?,
        end_line: row.get(9)?,
        end_column: row.get(10)?,
        detail: detail.as_deref(),
        properties: properties.unwrap_or(JsonView::Parsed(&empty)),
    }
    .write_canonical(json);
    Ok(())
}

/// A JSON array of the identity whose records are hashed one after another.
struct IdentityArrayHash<'hash, 'hasher> {
    hash: &'hash mut Sha256BufferedWriter<'hasher>,
    is_empty: bool,
}

impl<'hash, 'hasher> IdentityArrayHash<'hash, 'hasher> {
    fn start(hash: &'hash mut Sha256BufferedWriter<'hasher>) -> Self {
        hash.write_bytes(b"[");
        Self {
            hash,
            is_empty: true,
        }
    }

    fn separate(&mut self) {
        if !self.is_empty {
            self.hash.write_bytes(b",");
        }
        self.is_empty = false;
    }

    /// Adds records that are already joined with commas.
    fn add(&mut self, records: &[u8]) {
        if !records.is_empty() {
            self.separate();
            self.hash.write_bytes(records);
        }
    }

    fn record(&mut self, record: &impl CanonicalJsonWrite) {
        self.separate();
        record.write_canonical(self.hash);
    }

    /// Adds the rows of `table` in key order as `write` writes them. `filter`
    /// is a further SQL condition on them.
    fn rows(
        &mut self,
        connection: &Connection,
        table: &RecordTable,
        scan_id: &str,
        filter: &str,
        write: WriteRowIdentity<'_>,
    ) -> Result<()> {
        let records = |batch: &RowBatch| {
            let mut json = Vec::with_capacity(batch.value_bytes() + batch.value_bytes() / 2);
            let mut tape = JsonTape::default();
            for row in batch.rows() {
                if !json.is_empty() {
                    json.push(b',');
                }
                write(row, &mut tape, &mut json)?;
            }
            Ok(json)
        };
        map_ordered_rows(
            connection,
            table,
            scan_id,
            filter,
            records,
            self,
            |array, json| {
                array.add(&json);
                Ok(())
            },
        )?;
        Ok(())
    }

    fn finish(self) {
        self.hash.write_bytes(b"]");
    }
}

/// Internal control flow, caught only by [`scan_identity`].
/// Storage and decoding failures must propagate rather than trigger a retry.
#[derive(Debug, thiserror::Error)]
#[error("observed evidence can change the derived diagnostics")]
struct ObservedScanIdentity;

enum IdentityArray {
    Edges,
    Evidence,
    FileCoverage,
    Nodes,
    Sites,
}

/// Hash the existing canonical JSON contract one record at a time. Constructing
/// a Value for the whole graph, sorting its copy, and then serializing it keeps
/// several full graph representations alive during completion.
fn hash_snapshot_identity(
    snapshot: &GraphSnapshot,
    profile_ids: &[String],
    analysis_digest: Option<&str>,
    runtime_session_ids: &[String],
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
) -> Result<String> {
    hash_snapshot_identity_with(
        snapshot,
        profile_ids,
        analysis_digest,
        runtime_session_ids,
        parent_snapshot_id,
        source_revision,
        |hash, array| match array {
            IdentityArray::Edges => hash_identity_array(hash, &snapshot.edges),
            IdentityArray::Evidence => hash_identity_array(hash, &snapshot.evidence),
            IdentityArray::FileCoverage => hash_identity_array(hash, &snapshot.file_coverage),
            IdentityArray::Nodes => hash_identity_array(hash, &snapshot.nodes),
            IdentityArray::Sites => hash_identity_array(hash, &snapshot.sites),
        },
    )
}

fn hash_snapshot_identity_with(
    snapshot: &GraphSnapshot,
    profile_ids: &[String],
    analysis_digest: Option<&str>,
    runtime_session_ids: &[String],
    parent_snapshot_id: Option<&str>,
    source_revision: Option<&str>,
    mut write_array: impl FnMut(&mut Sha256BufferedWriter<'_>, IdentityArray) -> Result<()>,
) -> Result<String> {
    #[cfg(test)]
    identity_tests::observe_work(1);
    let mut hash = Sha256::new();
    {
        let mut writer = Sha256BufferedWriter::new(&mut hash);
        writer.write_bytes(b"{");
        if let Some(digest) = analysis_digest {
            writer.write_bytes(b"\"analysis_proof_digest\":");
            writer.write_json_str(digest);
            writer.write_bytes(b",");
        }
        // Both object levels use the lexicographic field order of canonical_json.
        writer.write_bytes(b"\"graph\":{\"coverage\":");
        snapshot.coverage.write_canonical(&mut writer);
        writer.write_bytes(b",\"diagnostics\":");
        write_canonical_slice(&mut writer, &snapshot.diagnostics);
        writer.write_bytes(b",\"edges\":");
        write_array(&mut writer, IdentityArray::Edges)?;
        writer.write_bytes(b",\"evidence\":");
        write_array(&mut writer, IdentityArray::Evidence)?;
        writer.write_bytes(b",\"file_coverage\":");
        write_array(&mut writer, IdentityArray::FileCoverage)?;
        writer.write_bytes(b",\"nodes\":");
        write_array(&mut writer, IdentityArray::Nodes)?;
        writer.write_bytes(b",\"profiles\":");
        write_canonical_slice(&mut writer, &snapshot.profiles);
        writer.write_bytes(b",\"sites\":");
        write_array(&mut writer, IdentityArray::Sites)?;
        writer.write_bytes(b"},\"parent_snapshot_id\":");
        parent_snapshot_id.write_canonical(&mut writer);
        writer.write_bytes(b",\"profile_ids\":");
        write_canonical_slice(&mut writer, profile_ids);
        if !runtime_session_ids.is_empty() {
            writer.write_bytes(b",\"runtime_session_ids\":");
            write_canonical_slice(&mut writer, runtime_session_ids);
        }
        writer.write_bytes(b",\"schema\":");
        let schema = match (runtime_session_ids.is_empty(), analysis_digest.is_some()) {
            (true, false) => "completed-snapshot-v1",
            (true, true) => "completed-snapshot-v3-analysis",
            (false, false) => "completed-snapshot-v2",
            (false, true) => "completed-snapshot-v4-analysis-runtime",
        };
        writer.write_json_str(schema);
        writer.write_bytes(b",\"source_revision\":");
        source_revision.write_canonical(&mut writer);
        writer.write_bytes(b"}");
        writer.finish();
    }
    Ok(format!("snapshot:sha256:{:x}", hash.finalize()))
}

trait CanonicalJsonWrite {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink);
}

impl CanonicalJsonWrite for str {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_json_str(self);
    }
}

impl CanonicalJsonWrite for &str {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_json_str(self);
    }
}

impl CanonicalJsonWrite for String {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_json_str(self);
    }
}

impl CanonicalJsonWrite for bool {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(if *self { b"true" } else { b"false" });
    }
}

impl CanonicalJsonWrite for u64 {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        serde_json::to_writer(&mut *writer, self).expect("u64 serialization cannot fail");
    }
}

impl CanonicalJsonWrite for i64 {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        serde_json::to_writer(&mut *writer, self).expect("i64 serialization cannot fail");
    }
}

impl CanonicalJsonWrite for Value {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_canonical_json_value(self);
    }
}

impl<T: CanonicalJsonWrite> CanonicalJsonWrite for Option<T> {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        match self {
            Some(value) => value.write_canonical(writer),
            None => writer.write_bytes(b"null"),
        }
    }
}

impl<T: CanonicalJsonWrite> CanonicalJsonWrite for Vec<T> {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        write_canonical_slice(writer, self);
    }
}

/// The identity fields of a node, whose JSON may still be text.
struct NodeIdentity<'a, 'tape> {
    display_name: &'a str,
    id: &'a str,
    kind: &'a str,
    locator: &'a str,
    properties: JsonView<'a, 'tape>,
}

impl CanonicalJsonWrite for NodeRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        NodeIdentity {
            display_name: &self.display_name,
            id: &self.id,
            kind: &self.kind,
            locator: &self.locator,
            properties: JsonView::Parsed(&self.properties),
        }
        .write_canonical(writer);
    }
}

impl CanonicalJsonWrite for NodeIdentity<'_, '_> {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"display_name\":");
        writer.write_json_str(self.display_name);
        writer.write_bytes(b",\"id\":");
        writer.write_json_str(self.id);
        writer.write_bytes(b",\"kind\":");
        writer.write_json_str(self.kind);
        writer.write_bytes(b",\"locator\":");
        writer.write_json_str(self.locator);
        writer.write_bytes(b",\"properties\":");
        self.properties.write_canonical(writer);
        writer.write_bytes(b"}");
    }
}

/// The identity fields of a site, whose JSON may still be text.
struct SiteIdentity<'a, 'tape> {
    condition: JsonView<'a, 'tape>,
    id: &'a str,
    kind: &'a str,
    precision: &'a str,
    profile_id: &'a str,
    reason: Option<&'a str>,
    resolution_status: &'a str,
    source: &'a str,
    specifier: Option<&'a str>,
    target_ids: &'a [String],
}

impl CanonicalJsonWrite for SiteRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        SiteIdentity {
            condition: JsonView::Parsed(&self.condition),
            id: &self.id,
            kind: &self.kind,
            precision: &self.precision,
            profile_id: &self.profile_id,
            reason: self.reason.as_deref(),
            resolution_status: &self.resolution_status,
            source: &self.source,
            specifier: self.specifier.as_deref(),
            target_ids: &self.target_ids,
        }
        .write_canonical(writer);
    }
}

impl CanonicalJsonWrite for SiteIdentity<'_, '_> {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"condition\":");
        self.condition.write_canonical(writer);
        writer.write_bytes(b",\"id\":");
        writer.write_json_str(self.id);
        writer.write_bytes(b",\"kind\":");
        writer.write_json_str(self.kind);
        writer.write_bytes(b",\"precision\":");
        writer.write_json_str(self.precision);
        writer.write_bytes(b",\"profile_id\":");
        writer.write_json_str(self.profile_id);
        writer.write_bytes(b",\"reason\":");
        self.reason.write_canonical(writer);
        writer.write_bytes(b",\"resolution_status\":");
        writer.write_json_str(self.resolution_status);
        writer.write_bytes(b",\"source\":");
        writer.write_json_str(self.source);
        writer.write_bytes(b",\"specifier\":");
        self.specifier.write_canonical(writer);
        writer.write_bytes(b",\"target_ids\":");
        write_canonical_slice(writer, self.target_ids);
        writer.write_bytes(b"}");
    }
}

/// The identity fields of an edge, whose JSON may still be text.
struct EdgeIdentity<'a, 'tape> {
    condition: JsonView<'a, 'tape>,
    environment: &'a str,
    generated: bool,
    id: &'a str,
    kind: &'a str,
    phase: &'a str,
    precision: &'a str,
    profile_id: &'a str,
    resolution_status: &'a str,
    site_id: Option<&'a str>,
    source: &'a str,
    target: &'a str,
}

impl CanonicalJsonWrite for EdgeRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        EdgeIdentity {
            condition: JsonView::Parsed(&self.condition),
            environment: &self.environment,
            generated: self.generated,
            id: &self.id,
            kind: &self.kind,
            phase: &self.phase,
            precision: &self.precision,
            profile_id: &self.profile_id,
            resolution_status: &self.resolution_status,
            site_id: self.site_id.as_deref(),
            source: &self.source,
            target: &self.target,
        }
        .write_canonical(writer);
    }
}

impl CanonicalJsonWrite for EdgeIdentity<'_, '_> {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"condition\":");
        self.condition.write_canonical(writer);
        writer.write_bytes(b",\"environment\":");
        writer.write_json_str(self.environment);
        writer.write_bytes(b",\"generated\":");
        self.generated.write_canonical(writer);
        writer.write_bytes(b",\"id\":");
        writer.write_json_str(self.id);
        writer.write_bytes(b",\"kind\":");
        writer.write_json_str(self.kind);
        writer.write_bytes(b",\"phase\":");
        writer.write_json_str(self.phase);
        writer.write_bytes(b",\"precision\":");
        writer.write_json_str(self.precision);
        writer.write_bytes(b",\"profile_id\":");
        writer.write_json_str(self.profile_id);
        writer.write_bytes(b",\"resolution_status\":");
        writer.write_json_str(self.resolution_status);
        writer.write_bytes(b",\"site_id\":");
        self.site_id.write_canonical(writer);
        writer.write_bytes(b",\"source\":");
        writer.write_json_str(self.source);
        writer.write_bytes(b",\"target\":");
        writer.write_json_str(self.target);
        writer.write_bytes(b"}");
    }
}

/// The identity fields of an evidence record, whose JSON may still be text.
struct EvidenceIdentity<'a, 'tape> {
    detail: Option<&'a str>,
    end_column: u64,
    end_line: u64,
    extractor: &'a str,
    extractor_version: &'a str,
    kind: &'a str,
    ordinal: i64,
    owner_id: &'a str,
    owner_type: &'a str,
    path: &'a str,
    properties: JsonView<'a, 'tape>,
    start_column: u64,
    start_line: u64,
}

impl CanonicalJsonWrite for EvidenceRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        EvidenceIdentity {
            detail: self.detail.as_deref(),
            end_column: self.end_column,
            end_line: self.end_line,
            extractor: &self.extractor,
            extractor_version: &self.extractor_version,
            kind: &self.kind,
            ordinal: self.ordinal,
            owner_id: &self.owner_id,
            owner_type: &self.owner_type,
            path: &self.path,
            properties: JsonView::Parsed(&self.properties),
            start_column: self.start_column,
            start_line: self.start_line,
        }
        .write_canonical(writer);
    }
}

impl CanonicalJsonWrite for EvidenceIdentity<'_, '_> {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"detail\":");
        self.detail.write_canonical(writer);
        writer.write_bytes(b",\"end_column\":");
        self.end_column.write_canonical(writer);
        writer.write_bytes(b",\"end_line\":");
        self.end_line.write_canonical(writer);
        writer.write_bytes(b",\"extractor\":");
        writer.write_json_str(self.extractor);
        writer.write_bytes(b",\"extractor_version\":");
        writer.write_json_str(self.extractor_version);
        writer.write_bytes(b",\"kind\":");
        writer.write_json_str(self.kind);
        writer.write_bytes(b",\"ordinal\":");
        self.ordinal.write_canonical(writer);
        writer.write_bytes(b",\"owner_id\":");
        writer.write_json_str(self.owner_id);
        writer.write_bytes(b",\"owner_type\":");
        writer.write_json_str(self.owner_type);
        writer.write_bytes(b",\"path\":");
        writer.write_json_str(self.path);
        writer.write_bytes(b",\"properties\":");
        self.properties.write_canonical(writer);
        writer.write_bytes(b",\"start_column\":");
        self.start_column.write_canonical(writer);
        writer.write_bytes(b",\"start_line\":");
        self.start_line.write_canonical(writer);
        writer.write_bytes(b"}");
    }
}

impl CanonicalJsonWrite for FileCoverageRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"adapter\":");
        writer.write_json_str(&self.adapter);
        writer.write_bytes(b",\"discovered_sites\":");
        self.discovered_sites.write_canonical(writer);
        writer.write_bytes(b",\"emitted_sites\":");
        self.emitted_sites.write_canonical(writer);
        writer.write_bytes(b",\"path\":");
        writer.write_json_str(&self.path);
        writer.write_bytes(b",\"reason\":");
        self.reason.write_canonical(writer);
        writer.write_bytes(b",\"skipped\":");
        self.skipped.write_canonical(writer);
        writer.write_bytes(b",\"skipped_sites\":");
        self.skipped_sites.write_canonical(writer);
        writer.write_bytes(b"}");
    }
}

impl CanonicalJsonWrite for DiagnosticRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"adapter\":");
        self.adapter.write_canonical(writer);
        writer.write_bytes(b",\"code\":");
        writer.write_json_str(&self.code);
        writer.write_bytes(b",\"end_column\":");
        self.end_column.write_canonical(writer);
        writer.write_bytes(b",\"end_line\":");
        self.end_line.write_canonical(writer);
        writer.write_bytes(b",\"id\":");
        writer.write_json_str(&self.id);
        writer.write_bytes(b",\"message\":");
        writer.write_json_str(&self.message);
        writer.write_bytes(b",\"ordinal\":");
        self.ordinal.write_canonical(writer);
        writer.write_bytes(b",\"path\":");
        self.path.write_canonical(writer);
        writer.write_bytes(b",\"properties\":");
        writer.write_canonical_json_value(&self.properties);
        writer.write_bytes(b",\"severity\":");
        writer.write_json_str(&self.severity);
        writer.write_bytes(b",\"start_column\":");
        self.start_column.write_canonical(writer);
        writer.write_bytes(b",\"start_line\":");
        self.start_line.write_canonical(writer);
        writer.write_bytes(b"}");
    }
}

impl CanonicalJsonWrite for CoverageRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"candidates\":");
        self.candidates.write_canonical(writer);
        writer.write_bytes(b",\"completeness\":");
        write_canonical_slice(writer, &self.completeness);
        writer.write_bytes(b",\"dependency_sites\":");
        self.dependency_sites.write_canonical(writer);
        writer.write_bytes(b",\"external\":");
        self.external.write_canonical(writer);
        writer.write_bytes(b",\"files_analyzed\":");
        self.files_analyzed.write_canonical(writer);
        writer.write_bytes(b",\"files_discovered\":");
        self.files_discovered.write_canonical(writer);
        writer.write_bytes(b",\"files_skipped\":");
        self.files_skipped.write_canonical(writer);
        writer.write_bytes(b",\"profiles\":");
        self.profiles.write_canonical(writer);
        writer.write_bytes(b",\"project_code_executed\":");
        self.project_code_executed.write_canonical(writer);
        writer.write_bytes(b",\"reasons\":");
        write_canonical_slice(writer, &self.reasons);
        writer.write_bytes(b",\"resolved\":");
        self.resolved.write_canonical(writer);
        writer.write_bytes(b",\"unresolved\":");
        self.unresolved.write_canonical(writer);
        writer.write_bytes(b",\"unsupported_syntax\":");
        self.unsupported_syntax.write_canonical(writer);
        writer.write_bytes(b"}");
    }
}

impl CanonicalJsonWrite for ProfileRecord {
    fn write_canonical(&self, writer: &mut impl CanonicalJsonSink) {
        writer.write_bytes(b"{\"command\":");
        self.command.write_canonical(writer);
        writer.write_bytes(b",\"coverage\":");
        self.coverage.write_canonical(writer);
        writer.write_bytes(b",\"environment\":");
        writer.write_canonical_json_value(&self.environment);
        writer.write_bytes(b",\"features\":");
        write_canonical_slice(writer, &self.features);
        writer.write_bytes(b",\"id\":");
        writer.write_json_str(&self.id);
        writer.write_bytes(b",\"language\":");
        writer.write_json_str(&self.language);
        writer.write_bytes(b",\"properties\":");
        writer.write_canonical_json_value(&self.properties);
        if let Some(source_revision) = &self.source_revision {
            writer.write_bytes(b",\"source_revision\":");
            writer.write_json_str(source_revision);
        }
        writer.write_bytes(b",\"target\":");
        self.target.write_canonical(writer);
        writer.write_bytes(b",\"toolchain\":");
        self.toolchain.write_canonical(writer);
        writer.write_bytes(b"}");
    }
}

fn write_canonical_slice<T: CanonicalJsonWrite>(writer: &mut impl CanonicalJsonSink, values: &[T]) {
    writer.write_bytes(b"[");
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            writer.write_bytes(b",");
        }
        value.write_canonical(writer);
    }
    writer.write_bytes(b"]");
}

fn hash_identity_array<T: CanonicalJsonWrite>(
    writer: &mut Sha256BufferedWriter<'_>,
    values: &[T],
) -> Result<()> {
    write_canonical_slice(writer, values);
    Ok(())
}

pub(crate) fn create_completed_snapshot(
    connection: &Connection,
    source: SnapshotSource<'_>,
) -> Result<String> {
    create_completed_snapshot_inner(connection, source, false, None).map(|(id, _)| id)
}

pub(crate) fn create_and_maybe_promote_scan_snapshot(
    transaction: &Transaction<'_>,
    source: SnapshotSource<'_>,
    promote: bool,
    cached_identity: Option<(String, Vec<String>)>,
) -> Result<(String, bool)> {
    if source.source_kind != "scan"
        || source.build_attempt_id.is_some()
        || source.runtime_import_id.is_some()
        || !source.runtime_session_ids.is_empty()
    {
        bail!("scan completion requires an unlayered scan snapshot");
    }
    create_completed_snapshot_inner(transaction, source, promote, cached_identity)
}

fn create_completed_snapshot_inner(
    connection: &Connection,
    source: SnapshotSource<'_>,
    promote_scan: bool,
    cached_identity: Option<(String, Vec<String>)>,
) -> Result<(String, bool)> {
    let (snapshot_id, profile_ids) = if let Some(cached) = cached_identity {
        cached
    } else {
        crate::profiling::run("store-snapshot-identity", || {
            completed_snapshot_identity(
                connection,
                source.scan_id,
                source.build_attempt_id,
                source.runtime_session_ids,
                source.parent_snapshot_id,
                source.source_revision,
            )
        })?
    };
    let profile_set_json = serde_json::to_string(&profile_ids)?;
    let runtime_session_set_json = serde_json::to_string(source.runtime_session_ids)?;
    // A fresh full-scan identity has already loaded and canonically validated
    // exactly the graph that its newly inserted metadata will reconstruct.
    // Existing identities and layered/overlay snapshots still take the full
    // validation path; a shared ID may refer to a different historical scan.
    let can_reuse_identity = !connection.is_autocommit()
        && source.source_kind == "scan"
        && source.build_attempt_id.is_none()
        && source.runtime_import_id.is_none()
        && source.runtime_session_ids.is_empty()
        && !incremental::scan_is_semantic_noop_overlay(connection, source.scan_id)?;
    let changes_before_insert = connection.total_changes();
    let inserted = connection.execute(
        "INSERT INTO completed_snapshots(
            id, source_kind, source_attempt_id, scan_id, build_attempt_id,
            runtime_import_id, runtime_session_set_json, parent_snapshot_id,
            source_revision, profile_set_json, status, created_at
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'completed', ?11)
         ON CONFLICT(id) DO NOTHING",
        params![
            snapshot_id,
            source.source_kind,
            source.source_attempt_id,
            source.scan_id,
            source.build_attempt_id,
            source.runtime_import_id,
            runtime_session_set_json,
            source.parent_snapshot_id,
            source.source_revision,
            profile_set_json,
            source.created_at,
        ],
    )?;
    let stored = load_completed_snapshot_record(connection, &snapshot_id)?
        .context("completed snapshot insert was not visible")?;
    if stored.scan_id != source.scan_id
        && !connection.query_row(
            "SELECT a.root=b.root FROM scans a JOIN scans b ON b.id=?2 WHERE a.id=?1",
            params![stored.scan_id, source.scan_id],
            |row| row.get::<_, bool>(0),
        )?
    {
        bail!("completed snapshot belongs to another repository");
    }
    if stored.parent_snapshot_id.as_deref() != source.parent_snapshot_id
        || stored.source_revision.as_deref() != source.source_revision
        || stored.profile_ids != profile_ids
        || stored.runtime_import_id.as_deref() != source.runtime_import_id
        || stored.runtime_session_ids != source.runtime_session_ids
        || stored.status != "completed"
    {
        bail!("completed snapshot identity collision for {snapshot_id}");
    }
    let reuse_identity = can_reuse_identity
        && inserted == 1
        && changes_before_insert.checked_add(1) == Some(connection.total_changes())
        && stored.source_kind == source.source_kind
        && stored.scan_id == source.scan_id
        && stored.build_attempt_id.as_deref() == source.build_attempt_id;
    let seal_verified_at = if completed_snapshot_seal_table_exists(connection)? {
        crate::profiling::run("store-snapshot-seal", || {
            if !reuse_identity {
                validate_completed_snapshot_for_seal(connection, &snapshot_id)?;
            }
            persist_validated_snapshot_seal(connection, &snapshot_id)
        })?
    } else {
        None
    };
    let changes_before_source = connection.total_changes();
    let source_inserted = connection.execute(
        "INSERT INTO snapshot_sources(source_kind, source_attempt_id, snapshot_id, promoted_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            source.source_kind,
            source.source_attempt_id,
            snapshot_id,
            source.created_at
        ],
    )?;
    let seal_still_verified = seal_verified_at == Some(changes_before_source)
        && source_inserted == 1
        && changes_before_source.checked_add(1) == Some(connection.total_changes());
    let promoted = promote_scan
        && promote_completed_snapshot_if_current_parent(
            connection,
            &snapshot_id,
            source.parent_snapshot_id,
            seal_still_verified,
        )?;
    Ok((snapshot_id, promoted))
}

pub(crate) fn promote_completed_snapshot(connection: &Connection, snapshot_id: &str) -> Result<()> {
    promote_completed_snapshot_with_seal_state(connection, snapshot_id, false)
}

// 親はグラフの作成元であり、昇格履歴ではない。別の root に切り替わる
// ときだけ、それまでの current と成功した試行を同じトランザクションで退避する。
// 昇格した root の退避行は、root が変わらない昇格でも別表記も含めて消し、
// 古い current を GC の保護対象に残さない。
fn preserve_displaced_current(connection: &Connection, previous: &str, next: &str) -> Result<()> {
    let promotion = connection
        .query_row(
            "SELECT old.root, new.root, COALESCE(success.id, old.id)
           FROM completed_snapshots a JOIN scans old ON old.id=a.scan_id
           JOIN completed_snapshots b ON b.id=?2 JOIN scans new ON new.id=b.scan_id
           LEFT JOIN current_successful p ON p.singleton=1
           LEFT JOIN scans success ON success.id=p.scan_id AND success.root=old.root
          WHERE a.id=?1",
            params![previous, next],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((old_root, new_root, scan_id)) = promotion else {
        return Ok(());
    };
    let has_displaced = table_exists(connection, "displaced_repository_currents")?;
    if old_root == new_root && !has_displaced {
        return Ok(());
    }
    // 旧 Store の別表記から正規の表記に変わっただけなら、退避する相手はいない。
    let new_notations = RootNotations::of(Path::new(&new_root))?;
    let same_repository = new_notations.matches(&old_root);
    if has_displaced {
        let mut retired = connection
            .prepare("SELECT root FROM displaced_repository_currents")?
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        retired.retain(|root| *root == old_root || new_notations.matches(root));
        connection.execute(
            "DELETE FROM displaced_repository_currents
              WHERE root IN (SELECT value FROM json_each(?1))",
            [serde_json::to_string(&retired)?],
        )?;
    }
    if same_repository {
        return Ok(());
    }
    // 専用 Store と既存の読み取り専用 Store にはこの補助表を要求しない。
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS displaced_repository_currents (
            root TEXT PRIMARY KEY NOT NULL,
            snapshot_id TEXT NOT NULL REFERENCES completed_snapshots(id) ON DELETE CASCADE,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE
         );",
    )?;
    // 更新ではなく挿入し直し、rowid を退避した順に保つ。
    connection.execute(
        "INSERT INTO displaced_repository_currents(root, snapshot_id, scan_id)
         VALUES (?1, ?2, ?3)",
        params![old_root, previous, scan_id],
    )?;
    Ok(())
}

pub(crate) fn promote_completed_snapshot_with_seal_state(
    connection: &Connection,
    snapshot_id: &str,
    seal_already_verified: bool,
) -> Result<()> {
    let status = connection
        .query_row(
            "SELECT status FROM completed_snapshots WHERE id=?1",
            [snapshot_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
    if status != "completed" {
        bail!("snapshot {snapshot_id} cannot be promoted from status {status}");
    }
    if !seal_already_verified && completed_snapshot_seal_table_exists(connection)? {
        verify_completed_snapshot_seal(connection, snapshot_id)?;
    }
    let previous: Option<String> = connection
        .query_row(
            "SELECT snapshot_id FROM current_completed_snapshot WHERE singleton=1",
            [],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(previous) = previous {
        preserve_displaced_current(connection, &previous, snapshot_id)?;
    }
    connection.execute(
        "INSERT INTO current_completed_snapshot(singleton, snapshot_id) VALUES (1, ?1)
         ON CONFLICT(singleton) DO UPDATE SET snapshot_id=excluded.snapshot_id",
        [snapshot_id],
    )?;
    Ok(())
}

pub(super) fn promote_completed_snapshot_if_current_parent(
    connection: &Connection,
    snapshot_id: &str,
    expected_parent_snapshot_id: Option<&str>,
    seal_already_verified: bool,
) -> Result<bool> {
    let status = connection
        .query_row(
            "SELECT status FROM completed_snapshots WHERE id=?1",
            [snapshot_id],
            |row| row.get::<_, String>(0),
        )
        .optional()?
        .with_context(|| format!("completed snapshot {snapshot_id} was not found"))?;
    if status != "completed" {
        bail!("snapshot {snapshot_id} cannot be promoted from status {status}");
    }
    if !seal_already_verified && completed_snapshot_seal_table_exists(connection)? {
        verify_completed_snapshot_seal(connection, snapshot_id)?;
    }
    let updated = if let Some(expected_parent_snapshot_id) = expected_parent_snapshot_id {
        connection.execute(
            "UPDATE current_completed_snapshot SET snapshot_id=?1
              WHERE singleton=1 AND snapshot_id=?2",
            params![snapshot_id, expected_parent_snapshot_id],
        )?
    } else {
        connection.execute(
            "INSERT OR IGNORE INTO current_completed_snapshot(singleton, snapshot_id)
             VALUES (1, ?1)",
            [snapshot_id],
        )?
    };
    if updated == 1
        && let Some(previous) = expected_parent_snapshot_id
    {
        preserve_displaced_current(connection, previous, snapshot_id)?;
    }
    Ok(updated == 1)
}

pub(crate) fn backfill_completed_snapshots(connection: &Connection) -> Result<()> {
    // Early development fixtures used a deliberately reduced v1 `scans`
    // table. Real v1 stores have these columns, but an empty reduced store can
    // still be upgraded safely because it has no graph attempts to backfill.
    if !table_has_column(connection, "scans", "status")?
        || !table_has_column(connection, "scans", "started_at")?
        || !table_has_column(connection, "scans", "completed_at")?
    {
        return Ok(());
    }
    let scans = {
        let mut statement = connection.prepare(
            "SELECT id, COALESCE(completed_at, started_at), parent_snapshot_id, source_revision
               FROM scans WHERE status='completed' ORDER BY started_at, rowid",
        )?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    for (scan_id, created_at, parent_snapshot_id, source_revision) in scans {
        create_completed_snapshot(
            connection,
            SnapshotSource {
                source_kind: "scan",
                source_attempt_id: &scan_id,
                scan_id: &scan_id,
                build_attempt_id: None,
                runtime_import_id: None,
                runtime_session_ids: &[],
                parent_snapshot_id: parent_snapshot_id.as_deref(),
                source_revision: source_revision.as_deref(),
                created_at: &created_at,
            },
        )?;
    }

    let build_attempts = {
        let mut statement = connection.prepare(
            "SELECT id, base_scan_id, COALESCE(completed_at, started_at)
               FROM build_attempts
              WHERE status='completed' AND delta_json IS NOT NULL
              ORDER BY started_at, rowid",
        )?;
        statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
    };
    for (attempt_id, scan_id, created_at) in build_attempts {
        let base_snapshot_id = connection
            .query_row(
                "SELECT snapshot_id FROM snapshot_sources
                  WHERE source_kind='scan' AND source_attempt_id=?1",
                [&scan_id],
                |row| row.get::<_, String>(0),
            )
            .with_context(|| format!("completed base scan {scan_id} has no migrated snapshot"))?;
        connection.execute(
            "UPDATE build_attempts SET base_snapshot_id=?2 WHERE id=?1",
            params![attempt_id, base_snapshot_id],
        )?;
        let source_revision = connection.query_row(
            "SELECT source_revision FROM completed_snapshots WHERE id=?1",
            [&base_snapshot_id],
            |row| row.get::<_, Option<String>>(0),
        )?;
        create_completed_snapshot(
            connection,
            SnapshotSource {
                source_kind: "build",
                source_attempt_id: &attempt_id,
                scan_id: &scan_id,
                build_attempt_id: Some(&attempt_id),
                runtime_import_id: None,
                runtime_session_ids: &[],
                parent_snapshot_id: Some(&base_snapshot_id),
                source_revision: source_revision.as_deref(),
                created_at: &created_at,
            },
        )?;
    }

    let current_scan_id = connection
        .query_row(
            "SELECT scan_id FROM current_successful WHERE singleton=1",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()?;
    if let Some(scan_id) = current_scan_id {
        let current_build_id = connection
            .query_row(
                "SELECT attempt_id FROM current_build_successful WHERE base_scan_id=?1",
                [&scan_id],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        let (source_kind, source_attempt_id) = current_build_id
            .as_deref()
            .map_or(("scan", scan_id.as_str()), |attempt_id| {
                ("build", attempt_id)
            });
        let snapshot_id = connection.query_row(
            "SELECT snapshot_id FROM snapshot_sources
              WHERE source_kind=?1 AND source_attempt_id=?2",
            params![source_kind, source_attempt_id],
            |row| row.get::<_, String>(0),
        )?;
        promote_completed_snapshot(connection, &snapshot_id)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod identity_tests {
    use super::*;
    use crate::Store;
    use serde_json::Value;
    use std::path::Path;

    thread_local! {
        static WORK: std::cell::Cell<[usize; 3]> = const { std::cell::Cell::new([0; 3]) };
    }

    pub(super) fn observe_work(index: usize) {
        WORK.with(|counts| {
            let mut value = counts.get();
            value[index] += 1;
            counts.set(value);
        });
    }

    pub(crate) fn stage_fixture(store: &mut Store, scan_id: &str) -> Result<()> {
        store.start_scan(scan_id, Path::new("/fixture"), false)?;
        let mut events =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson")
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<serde_json::Result<Vec<_>>>()?;
        events.sort_by_key(|event| (event["event"] == "edge_upsert") as u8);
        for mut event in events {
            event["scan_id"] = json!(scan_id);
            store.ingest_event(&event)?;
        }
        Ok(())
    }

    #[test]
    fn derived_dependency_scope_preserves_identity_and_is_cleared_by_overlays() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage_fixture(&mut store, "scope")?;
        let mut view = load_base_snapshot_from_connection(&store.connection, "scope")?;
        let profile_ids = view
            .profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect::<Vec<_>>();
        let expected = hash_snapshot_identity(&view, &profile_ids, None, &[], None, None)?;
        let scope = Some(crate::AnalysisDependencyCoverage {
            unknown_dependencies: std::collections::BTreeMap::from([
                ("go".into(), false),
                ("web".into(), true),
            ]),
        });
        view.analysis_dependency_coverage = scope.clone();
        assert_eq!(
            hash_snapshot_identity(&view, &profile_ids, None, &[], None, None)?,
            expected
        );
        // Deserialization of older snapshots must preserve the fallback.
        let mut legacy = serde_json::to_value(&view)?;
        legacy
            .as_object_mut()
            .unwrap()
            .remove("analysis_dependency_coverage");
        assert!(
            serde_json::from_value::<GraphSnapshot>(legacy)?
                .analysis_dependency_coverage
                .is_none()
        );

        let mut overlay = view.clone();
        overlay.nodes.truncate(1);
        apply_semantic_noop_overlay(&mut view, overlay)?;
        assert!(view.analysis_dependency_coverage.is_none());
        view.analysis_dependency_coverage = scope.clone();
        merge_build_delta(&mut view, BuildGraphDelta::default(), "build")?;
        assert!(view.analysis_dependency_coverage.is_none());
        view.analysis_dependency_coverage = scope;
        runtime::merge_runtime_sessions(&store.connection, &mut view, &[])?;
        assert!(view.analysis_dependency_coverage.is_none());
        Ok(())
    }

    #[test]
    fn fresh_scan_completion_streams_without_loading_the_whole_graph() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage_fixture(&mut store, "single-pass")?;
        let expected = store.prospective_scan_snapshot_id("single-pass")?;
        let view = load_base_snapshot_from_connection(&store.connection, "single-pass")?;
        let identity =
            load_base_snapshot(&store.connection, "single-pass", SnapshotPurpose::Identity)?;
        assert!(!view.profile_matrix.correlations.is_empty());
        assert!(identity.profile_matrix.correlations.is_empty());
        let mut profile_ids = view
            .profiles
            .iter()
            .map(|profile| profile.id.clone())
            .collect::<Vec<_>>();
        profile_ids.sort();
        profile_ids.dedup();
        assert_eq!(
            hash_snapshot_identity(&view, &profile_ids, None, &[], None, None)?,
            expected
        );
        WORK.set([0; 3]);
        store.finish_scan("single-pass", "completed", None, true)?;
        assert_eq!(
            WORK.get(),
            [0, 1, 1],
            "whole graph loads, identity hashes, storage hashes"
        );
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(expected.as_str())
        );
        assert!(store.verify_snapshot_integrity(&expected)?.valid);
        verify_completed_snapshot_seal(&store.connection, &expected)?;
        Ok(())
    }

    #[test]
    fn identity_only_matrix_preserves_axis_and_observed_conflict_diagnostics() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage_fixture(&mut store, "diagnostics")?;
        let base = load_base_snapshot_from_connection(&store.connection, "diagnostics")?;
        for observed in [false, true] {
            let mut view = base.clone();
            let mut child = view.profiles[0].clone();
            child.id = "child-profile".into();
            child.target = Some("different-target".into());
            child.properties["parent_profile_id"] = json!(view.profiles[0].id);
            let mut axis_evidence = view.evidence[0].clone();
            axis_evidence.owner_type = "profile".into();
            axis_evidence.owner_id = child.id.clone();
            axis_evidence.kind = "build".into();
            axis_evidence.properties = json!({"profile_id":child.id});
            view.evidence.push(axis_evidence);
            view.profiles.push(child);
            if observed {
                let mut site = view.sites[0].clone();
                site.id = "observed-site".into();
                site.target_ids = vec!["different-target".into()];
                let mut evidence = view.evidence[0].clone();
                evidence.owner_type = "site".into();
                evidence.owner_id = site.id.clone();
                evidence.ordinal = 0;
                evidence.kind = "build".into();
                view.sites.push(site);
                view.evidence.push(evidence);
            }
            let mut identity = view.clone();
            refresh_profile_matrix(&mut view, false);
            refresh_profile_matrix_for_identity(&mut identity);
            assert!(
                view.diagnostics
                    .iter()
                    .any(|item| item.code == "PROFILE_MATRIX_PROFILE_CONFLICT")
            );
            assert_eq!(identity.diagnostics, view.diagnostics);
            assert_eq!(identity.evidence, view.evidence);
            let profiles = view
                .profiles
                .iter()
                .map(|profile| profile.id.clone())
                .collect::<Vec<_>>();
            assert_eq!(
                hash_snapshot_identity(&identity, &profiles, None, &[], None, None)?,
                hash_snapshot_identity(&view, &profiles, None, &[], None, None)?,
            );
            if observed {
                assert!(view.profile_matrix.difference_counts["conflict"] > 0);
                assert_eq!(identity.profile_matrix, view.profile_matrix);
            } else {
                assert!(!view.profile_matrix.correlations.is_empty());
                assert!(identity.profile_matrix.correlations.is_empty());
            }
        }
        Ok(())
    }

    fn assert_scan_identity_matches_view(
        store: &Store,
        scan_id: &str,
        parent: Option<&str>,
        revision: Option<&str>,
        graph_loads: usize,
    ) -> Result<GraphSnapshot> {
        let view = load_base_snapshot_from_connection(&store.connection, scan_id)?;
        let mut profiles = view
            .profiles
            .iter()
            .map(|p| p.id.clone())
            .collect::<Vec<_>>();
        profiles.sort();
        profiles.dedup();
        let analysis = analysis_proof_digest(&store.connection, scan_id)?;
        let expected =
            hash_snapshot_identity(&view, &profiles, analysis.as_deref(), &[], parent, revision)?;
        WORK.set([0; 3]);
        let actual =
            completed_snapshot_identity(&store.connection, scan_id, None, &[], parent, revision)?;
        assert_eq!(actual, (expected, profiles));
        assert_eq!(WORK.get(), [graph_loads, graph_loads + 1, 0]);
        Ok(view)
    }

    #[test]
    fn observed_scans_have_the_identity_of_their_view() -> Result<()> {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut below = |end: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % end as u64) as usize
        };
        let mut conflicts = 0;
        for case in 0..40 {
            let mut store = Store::open_in_memory()?;
            store.start_scan("scan", Path::new("/fixture"), false)?;
            let mut events = vec![
                json!({"event":"profile_declared","profile":{"id":"p","language":"go"}}),
                json!({"event":"profile_declared","profile":{"id":"q","language":"go",
                    "properties":{"parent_profile_id":"p"}}}),
            ];
            let mut is_observed = false;
            for site in 0..8 + below(8) {
                let mut evidence = Vec::new();
                for _ in 0..below(3) {
                    let kind = ["source", "semantic", "build", "runtime"][below(4)];
                    is_observed |= is_observation(kind);
                    evidence.push(json!({"kind":kind,"path":"a.go","start_line":below(9)}));
                }
                // Sites with an empty and with a missing specifier correlate.
                let specifier = [json!("x"), json!(""), json!(null)][below(3)].clone();
                events.push(json!({"event":"dependency_site","site":{
                    "id":format!("site:{site}"),"source":(["a", "b"][below(2)]),
                    "kind":(["import", "call"][below(2)]),"specifier":specifier,
                    "profile_id":(["p", "q"][below(2)]),"resolution_status":"resolved",
                    "precision":"exact","target_ids":[(["c", "d"][below(2)])],
                    "evidence":evidence}}));
            }
            for event in &mut events {
                event["scan_id"] = json!("scan");
                store.ingest_event(event)?;
            }
            let loads = usize::from(is_observed);
            let view = assert_scan_identity_matches_view(&store, "scan", None, None, loads)
                .with_context(|| format!("case {case}"))?;
            conflicts += view.profile_matrix.difference_counts["conflict"];
        }
        assert!(conflicts > 20, "{conflicts}");
        Ok(())
    }

    #[test]
    fn streamed_scan_preserves_coverage_ordering_and_identity_metadata() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("empty", Path::new("/fixture"), false)?;
        assert_scan_identity_matches_view(&store, "empty", None, None, 0)?;
        stage_fixture(&mut store, "parent")?;
        store.finish_scan("parent", "completed", None, true)?;
        let parent = store.current_snapshot_id()?.unwrap();
        stage_fixture(&mut store, "streamed")?;
        store.initialize_analysis_unit_ledger(
            "streamed",
            "depgraph-analysis-unit-v1",
            Some("plan"),
            Some("input"),
            &[],
        )?;
        for id in ["雪", "z", "a"] {
            store.connection.execute(
                "INSERT INTO nodes(scan_id,id,kind,locator,display_name,properties_json,raw_json)
                 VALUES('streamed',?1,'file',?1,?1,?2,'{}')",
                params![
                    id,
                    json!({"z":[null,{"雪":"\n\"\\","a":-3.25},true],"a":false}).to_string()
                ],
            )?;
        }
        // Stored worker counters may be stale; both paths must use observed
        // counters while preserving completeness, reasons, and execution state.
        store.connection.execute(
            "UPDATE scans SET project_code_executed=1 WHERE id='streamed'",
            [],
        )?;
        for coverage in [
            Some(json!({
                "profiles":99,"dependency_sites":999,"resolved":999,
                "files_discovered":99,"files_analyzed":99,"files_skipped":0,
                "candidates":0,"external":0,"unresolved":0,"unsupported_syntax":0,
                "project_code_executed":false,
                "completeness":["syntax-complete"],"reasons":["partial worker result"]
            })),
            None,
        ] {
            store
                .connection
                .execute("DELETE FROM coverage WHERE scan_id='streamed'", [])?;
            if let Some(value) = coverage {
                store.connection.execute(
                    "INSERT INTO coverage(scan_id,json) VALUES('streamed',?1)",
                    [value.to_string()],
                )?;
            }
            let view = assert_scan_identity_matches_view(
                &store,
                "streamed",
                Some(&parent),
                Some("revision\n雪"),
                0,
            )?;
            assert_eq!(view.coverage.dependency_sites, 1);
            assert!(view.coverage.project_code_executed);
        }
        assert!(
            completed_snapshot_identity(
                &store.connection,
                "streamed",
                None,
                &[],
                Some("missing-parent"),
                None,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn streamed_scan_prunes_stale_diagnostic_evidence_and_preserves_observed_fallback() -> Result<()>
    {
        for (owner, kind) in [
            ("profile", "source"),
            ("profile", "semantic"),
            ("profile", "BUILD"),
            ("profile", "build"),
            ("profile", "runtime"),
            ("site", "build"),
            ("site", "runtime"),
            ("edge", "build"),
            ("edge", "runtime"),
            ("node", "build"),
            ("node", "runtime"),
            ("diagnostic", "build"),
            ("diagnostic", "runtime"),
            ("unknown-owner", "build"),
            ("unknown-owner", "runtime"),
        ] {
            let mut store = Store::open_in_memory()?;
            stage_fixture(&mut store, "diagnostics")?;
            let mut profile: Value = serde_json::from_str(&store.connection.query_row(
                "SELECT json FROM profiles WHERE scan_id='diagnostics'",
                [],
                |row| row.get::<_, String>(0),
            )?)?;
            profile["id"] = json!("child");
            profile["target"] = json!("different-target");
            profile["properties"]["parent_profile_id"] = json!("web:production:server");
            store.connection.execute(
                "INSERT INTO profiles(scan_id,id,json) VALUES('diagnostics','child',?1)",
                [profile.to_string()],
            )?;
            let view = load_base_snapshot_from_connection(&store.connection, "diagnostics")?;
            let derived = view
                .diagnostics
                .iter()
                .find(|d| d.code == "PROFILE_MATRIX_PROFILE_CONFLICT")
                .unwrap();
            store.connection.execute(
                "INSERT INTO diagnostics(scan_id,ordinal,id,severity,code,message,raw_json)
                 VALUES('diagnostics',42,?1,'warning','STALE','stale diagnostic',?2)",
                params![
                    derived.id,
                    json!({"properties":{
                        "profile_matrix_schema":"profile-matrix-v1"
                    }})
                    .to_string()
                ],
            )?;
            for id in [derived.id.as_str(), "orphan", "diagnostic:golden"] {
                store.connection.execute(
                    "INSERT INTO evidence
                     SELECT scan_id,'diagnostic',?1,7,kind,extractor,extractor_version,path,
                            start_line,start_column,end_line,end_column,raw_json
                       FROM evidence WHERE scan_id='diagnostics' AND owner_type='edge' LIMIT 1",
                    [id],
                )?;
            }
            store.connection.execute(
                "INSERT INTO evidence
                 SELECT scan_id,?1,?2,9,?3,extractor,extractor_version,path,
                        start_line,start_column,end_line,end_column,?4
                   FROM evidence WHERE scan_id='diagnostics' AND owner_type='edge' LIMIT 1",
                params![
                    owner,
                    if owner == "site" {
                        "site:sha256:import"
                    } else {
                        "child"
                    },
                    kind,
                    json!({"properties":{"profile_id":"child"}}).to_string()
                ],
            )?;
            let view = assert_scan_identity_matches_view(
                &store,
                "diagnostics",
                None,
                None,
                usize::from(matches!(kind, "build" | "runtime")),
            )?;
            assert!(!view.evidence.iter().any(|e| e.owner_id == "orphan"));
            assert!(
                !view
                    .evidence
                    .iter()
                    .any(|e| e.owner_id == derived.id && e.ordinal == 7)
            );
            assert!(
                view.evidence
                    .iter()
                    .any(|e| e.owner_id == "diagnostic:golden" && e.ordinal == 7)
            );
            assert_eq!(view.diagnostics.last().unwrap().ordinal, 1);
        }
        Ok(())
    }

    #[test]
    fn streamed_scan_ignores_observations_in_other_scans() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage_fixture(&mut store, "static")?;
        stage_fixture(&mut store, "observed")?;
        store.connection.execute(
            "UPDATE evidence SET kind='build' WHERE scan_id='observed'",
            [],
        )?;
        assert_scan_identity_matches_view(&store, "static", None, None, 0)?;
        assert_scan_identity_matches_view(&store, "observed", None, None, 1)?;
        Ok(())
    }

    #[test]
    fn observed_identity_fallback_preserves_errors_before_and_after_detection() -> Result<()> {
        for corrupt_owner in ["a-corrupt", "z-corrupt"] {
            let mut store = Store::open_in_memory()?;
            stage_fixture(&mut store, "corrupt")?;
            for (owner, kind, raw) in [
                ("m-observed", "build", "{}"),
                (corrupt_owner, "source", "{"),
            ] {
                store.connection.execute(
                    "INSERT INTO evidence
                     SELECT scan_id,?1,owner_id,ordinal,?2,extractor,extractor_version,path,
                            start_line,start_column,end_line,end_column,?3
                       FROM evidence WHERE scan_id='corrupt' AND owner_type='edge' LIMIT 1",
                    params![owner, kind, raw],
                )?;
            }
            WORK.set([0; 3]);
            let error = store.prospective_scan_snapshot_id("corrupt").unwrap_err();
            assert!(error.is::<serde_json::Error>(), "{error:#}");
            assert_eq!(
                WORK.get(),
                [usize::from(corrupt_owner == "z-corrupt"), 1, 0],
                "decoding errors must propagate; only observed evidence triggers a retry"
            );
        }
        Ok(())
    }

    #[test]
    fn streamed_scan_rejects_corrupt_rows_even_when_absent_from_identity() -> Result<()> {
        for sql in [
            "UPDATE nodes SET properties_json='{'",
            "UPDATE sites SET condition_json='{'",
            "UPDATE sites SET target_ids_json='{}'",
            "UPDATE edges SET condition_json='{'",
            "UPDATE evidence SET raw_json='{'",
            "UPDATE evidence SET owner_type='diagnostic',owner_id='orphan-'||owner_id,raw_json='{'",
            "UPDATE diagnostics SET raw_json='{'",
            "UPDATE profiles SET json='{'",
            "UPDATE coverage SET json='{'",
            "UPDATE file_coverage SET discovered_sites=-1",
            "INSERT INTO adapter_logs(scan_id,adapter,stderr,truncated) VALUES('corrupt','web',x'ff',0)",
        ] {
            let mut store = Store::open_in_memory()?;
            stage_fixture(&mut store, "corrupt")?;
            store.connection.execute(sql, [])?;
            assert!(
                load_base_snapshot_from_connection(&store.connection, "corrupt").is_err(),
                "{sql}"
            );
            assert!(
                store.prospective_scan_snapshot_id("corrupt").is_err(),
                "{sql}"
            );
        }
        Ok(())
    }

    #[test]
    fn scan_completion_revalidates_existing_identity_before_reusing_it() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        stage_fixture(&mut store, "first")?;
        let expected = store.prospective_scan_snapshot_id("first")?;
        store.finish_scan("first", "completed", None, false)?;
        stage_fixture(&mut store, "second")?;
        assert_eq!(store.prospective_scan_snapshot_id("second")?, expected);
        store.connection.execute(
            r#"UPDATE nodes SET properties_json='{"changed":true}' WHERE scan_id='first'"#,
            [],
        )?;
        let error = store
            .finish_scan("second", "completed", None, true)
            .unwrap_err();
        assert!(format!("{error:#}").contains("canonical identity validation"));
        assert_eq!(store.scan("second")?.unwrap().status, "staging");
        assert_eq!(store.current_snapshot_id()?, None);
        Ok(())
    }

    #[test]
    fn completion_proofs_are_invalidated_by_trigger_writes() -> Result<()> {
        for table in [
            "completed_snapshots",
            "completed_snapshot_seals",
            "snapshot_sources",
        ] {
            let mut store = Store::open_in_memory()?;
            stage_fixture(&mut store, "triggered")?;
            store.connection.execute_batch(&format!(
                r#"CREATE TRIGGER change_graph AFTER INSERT ON {table}
                   BEGIN
                     UPDATE nodes SET properties_json='{{"changed":true}}'
                       WHERE scan_id='triggered';
                   END;"#,
            ))?;
            let error = store
                .finish_scan("triggered", "completed", None, true)
                .expect_err("a write after validation must not publish a stale proof");
            let message = format!("{error:#}");
            assert!(
                message.contains("canonical identity validation")
                    || message.contains("storage seal mismatch"),
                "{table}: {message}"
            );
            assert_eq!(store.scan("triggered")?.unwrap().status, "staging");
            assert_eq!(store.current_snapshot_id()?, None);
            let snapshots: i64 = store.connection.query_row(
                "SELECT COUNT(*) FROM completed_snapshots",
                [],
                |row| row.get(0),
            )?;
            assert_eq!(
                snapshots, 0,
                "failed completion must roll back its snapshot"
            );
        }
        Ok(())
    }

    #[test]
    fn streamed_snapshot_identity_preserves_every_legacy_schema() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        store.start_scan("scan-golden", Path::new("/fixture"), false)?;
        let mut events =
            include_str!("../../depgraph-protocol/tests/fixtures/protocol-v1.golden.ndjson")
                .lines()
                .map(serde_json::from_str::<Value>)
                .collect::<serde_json::Result<Vec<_>>>()?;
        events.sort_by_key(|event| (event["event"] == "edge_upsert") as u8);
        for event in events {
            store.ingest_event(&event)?;
        }
        let mut snapshot = store.load_snapshot("scan-golden")?;
        snapshot.nodes[0].properties = json!({
            "z": [null, {"雪": "\n\"\\", "a": -3.25}, true], "a": false
        });
        let profiles = snapshot
            .profiles
            .iter()
            .map(|p| p.id.clone())
            .collect::<Vec<_>>();
        for analysis in [None, Some("analysis:proof")] {
            for runtime in [vec![], vec!["runtime:z".into(), "runtime:a".into()]] {
                for parent in [None, Some("snapshot:parent")] {
                    for revision in [None, Some("revision\n雪")] {
                        let schema = match (runtime.is_empty(), analysis.is_some()) {
                            (true, false) => "completed-snapshot-v1",
                            (true, true) => "completed-snapshot-v3-analysis",
                            (false, false) => "completed-snapshot-v2",
                            (false, true) => "completed-snapshot-v4-analysis-runtime",
                        };
                        let mut legacy = json!({
                            "schema": schema,
                            "parent_snapshot_id": parent,
                            "source_revision": revision,
                            "profile_ids": profiles,
                            "graph": {
                                "profiles": snapshot.profiles,
                                "nodes": snapshot.nodes,
                                "sites": snapshot.sites,
                                "edges": snapshot.edges,
                                "evidence": snapshot.evidence,
                                "diagnostics": snapshot.diagnostics,
                                "file_coverage": snapshot.file_coverage,
                                "coverage": snapshot.coverage,
                            },
                        });
                        if let Some(analysis) = analysis {
                            legacy["analysis_proof_digest"] = json!(analysis);
                        }
                        if !runtime.is_empty() {
                            legacy["runtime_session_ids"] = json!(runtime);
                        }
                        assert_eq!(
                            hash_snapshot_identity(
                                &snapshot, &profiles, analysis, &runtime, parent, revision
                            )?,
                            stable_id_from_value("snapshot", &legacy)
                        );
                    }
                }
            }
        }
        Ok(())
    }
}
