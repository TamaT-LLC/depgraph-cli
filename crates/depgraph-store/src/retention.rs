use std::path::Path;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags};

use crate::{
    STORE_SCHEMA_VERSION, SnapshotRetentionOptions, SnapshotRetentionReport, Store,
    StoreMetadataInspection, configure_read_only_connection, table_exists,
};

const TEMP_TABLES: [&str; 6] = [
    "_gc_protected_snapshots",
    "_gc_protected_runtime_sessions",
    "_gc_protected_runtime_imports",
    "_gc_protected_build_attempts",
    "_gc_protected_scans",
    "_gc_deleted_scans",
];

/// The error of a scan that a retention is about to delete, and whose snapshot
/// is gone if it had one. Nobody finds such a scan any more. If the process ends
/// before all of its rows are deleted, the next retention deletes the rest.
pub(crate) const REMOVED_SCAN_ERROR: &str = "this scan is being removed by the retention";

const REQUIRED_RETENTION_TABLES: [&str; 17] = [
    "completed_snapshots",
    "snapshot_names",
    "snapshot_sources",
    "current_completed_snapshot",
    "current_successful",
    "current_build_successful",
    "scan_operation_staging",
    "incremental_deltas",
    "build_attempts",
    "build_audits",
    "runtime_imports",
    "runtime_sessions",
    "syntax_cache",
    "semantic_cache",
    "build_cache",
    "impact_query_cache",
    "compiler_precise_cache",
];

impl Store {
    /// Preview snapshot retention counts strictly read-only without running
    /// schema migrations or acquiring write locks.
    pub fn preview_anonymous_snapshots_read_only(
        path: &Path,
        options: SnapshotRetentionOptions,
    ) -> Result<SnapshotRetentionReport> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .with_context(|| format!("failed to open SQLite store read-only {}", path.display()))?;
        configure_read_only_connection(&connection)?;

        let schema_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .context("failed to read schema version")?;
        if schema_version > STORE_SCHEMA_VERSION {
            bail!(
                "store schema {schema_version} is newer than supported schema {STORE_SCHEMA_VERSION}"
            );
        }
        if schema_version == 0 {
            return Ok(SnapshotRetentionReport {
                dry_run: true,
                vacuum_executed: "none".to_owned(),
                ..Default::default()
            });
        }
        for table in REQUIRED_RETENTION_TABLES {
            if !table_exists(&connection, table)? {
                bail!(
                    "store schema {schema_version} must be migrated before pruning (run without --dry-run to migrate)"
                );
            }
        }

        let (page_count_before, freelist_pages_before, _) = read_sqlite_space_stats(&connection)?;
        let db_bytes_before = (!path.as_os_str().is_empty())
            .then_some(path)
            .and_then(store_files_total_bytes);

        let preview_options = SnapshotRetentionOptions {
            dry_run: true,
            ..options
        };
        let result = compute_retention_report(
            &connection,
            preview_options,
            page_count_before,
            freelist_pages_before,
            db_bytes_before,
        );
        let _ = drop_temp_gc_tables(&connection);
        result
    }

    /// Retain protected snapshots (`current`, named, active staging/parent
    /// closures, and the most recent `keep_recent_anonymous` unnamed snapshots)
    /// while removing older unnamed snapshots, unreferenced graph/runtime rows,
    /// and optionally reclaiming physical SQLite space.
    pub fn prune_anonymous_snapshots(
        &mut self,
        options: SnapshotRetentionOptions,
    ) -> Result<SnapshotRetentionReport> {
        if !table_exists(&self.connection, "completed_snapshots")? {
            return Ok(SnapshotRetentionReport {
                dry_run: options.dry_run,
                vacuum_executed: "none".to_owned(),
                ..Default::default()
            });
        }

        let (page_count_before, freelist_pages_before, auto_vacuum_mode) =
            read_sqlite_space_stats(&self.connection)?;
        let db_bytes_before = self
            .database_path()
            .filter(|path| !path.as_os_str().is_empty())
            .as_deref()
            .and_then(store_files_total_bytes);

        let (mut report, removed_scans) = {
            let tx = self.connection.transaction()?;
            let report = compute_retention_report(
                &tx,
                options,
                page_count_before,
                freelist_pages_before,
                db_bytes_before,
            )?;

            let removed_scans = if options.dry_run {
                Vec::new()
            } else {
                remove_unprotected_snapshots(&tx)?
            };

            drop_temp_gc_tables(&tx)?;
            if options.dry_run {
                tx.rollback()?;
            } else {
                tx.commit()?;
            }
            (report, removed_scans)
        };
        self.delete_removed_scans(&removed_scans).context(
            "the old scans and snapshots are removed, but not all of their rows are deleted; the next retention deletes the rest",
        )?;

        if !options.dry_run {
            match reclaim_sqlite_space(self, options.vacuum, auto_vacuum_mode) {
                Ok(vacuum_executed) => {
                    report.vacuum_executed = vacuum_executed.to_owned();
                }
                Err(error) => {
                    report.vacuum_executed = "failed".to_owned();
                    report.vacuum_error = Some(format!("{error:#}"));
                }
            }
            if let Ok((page_count_after, freelist_pages_after, _)) =
                read_sqlite_space_stats(&self.connection)
            {
                report.page_count_after = page_count_after;
                report.freelist_pages_after = freelist_pages_after;
            }
            let db_bytes_after = self
                .database_path()
                .filter(|path| !path.as_os_str().is_empty())
                .as_deref()
                .and_then(store_files_total_bytes);
            report.db_bytes_after = db_bytes_after;
        }

        Ok(report)
    }

    fn delete_removed_scans(&mut self, scan_ids: &[String]) -> Result<()> {
        if scan_ids.is_empty() {
            return Ok(());
        }
        self.delete_graphs_in_steps(scan_ids)?;
        let tx = self.connection.transaction()?;
        for scan_id in scan_ids {
            tx.prepare_cached("DELETE FROM scans WHERE id=?1")?
                .execute([scan_id])?;
        }
        Ok(tx.commit()?)
    }
}

fn compute_retention_report(
    connection: &Connection,
    options: SnapshotRetentionOptions,
    page_count_before: u64,
    freelist_pages_before: u64,
    db_bytes_before: Option<u64>,
) -> Result<SnapshotRetentionReport> {
    drop_temp_gc_tables(connection)?;
    connection.execute_batch(
        "CREATE TEMP TABLE temp._gc_protected_snapshots (id TEXT PRIMARY KEY);
         CREATE TEMP TABLE temp._gc_protected_runtime_sessions (id TEXT PRIMARY KEY);
         CREATE TEMP TABLE temp._gc_protected_runtime_imports (id TEXT PRIMARY KEY);
         CREATE TEMP TABLE temp._gc_protected_build_attempts (id TEXT PRIMARY KEY);
         CREATE TEMP TABLE temp._gc_protected_scans (id TEXT PRIMARY KEY);",
    )?;

    seed_protected_snapshots(
        connection,
        options.keep_recent_anonymous,
        options.include_runtime_sessions,
    )?;
    expand_protected_snapshot_closure(connection)?;
    populate_protected_dependents(
        connection,
        options.keep_recent_anonymous,
        options.prune_unreferenced_attempts,
        options.include_runtime_sessions,
    )?;

    let protected_snapshots: u64 = connection.query_row(
        "SELECT COUNT(*) FROM temp._gc_protected_snapshots",
        [],
        |row| row.get(0),
    )?;
    let deleted_snapshot_ids = {
        let mut statement = connection.prepare(
            "SELECT id
               FROM completed_snapshots
              WHERE id NOT IN (SELECT id FROM temp._gc_protected_snapshots)
              ORDER BY julianday(created_at) ASC, rowid ASC",
        )?;
        statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?
    };
    let snapshots_deleted = deleted_snapshot_ids.len() as u64;
    let cache_entries_deleted = count_unprotected_cache_entries(connection)?;
    let runtime_imports_deleted: u64 = connection.query_row(
        "SELECT COUNT(*)
           FROM runtime_imports
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_runtime_imports)",
        [],
        |row| row.get(0),
    )?;
    let runtime_sessions_deleted: u64 = connection.query_row(
        "SELECT COUNT(*)
           FROM runtime_sessions
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_runtime_sessions)",
        [],
        |row| row.get(0),
    )?;
    let build_attempts_deleted: u64 = connection.query_row(
        "SELECT COUNT(*)
           FROM build_attempts
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_build_attempts)",
        [],
        |row| row.get(0),
    )?;
    let build_audits_deleted: u64 = connection.query_row(
        "SELECT COUNT(*)
           FROM build_audits
          WHERE NOT EXISTS (
                SELECT 1 FROM build_attempts AS ba
                 WHERE ba.audit_run_id=build_audits.run_id
                   AND ba.id IN (SELECT id FROM temp._gc_protected_build_attempts)
          )",
        [],
        |row| row.get(0),
    )?;
    let scans_deleted: u64 = connection.query_row(
        "SELECT COUNT(*)
           FROM scans
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_scans)",
        [],
        |row| row.get(0),
    )?;

    Ok(SnapshotRetentionReport {
        dry_run: options.dry_run,
        protected_snapshots,
        snapshots_deleted,
        deleted_snapshot_ids,
        scans_deleted,
        build_attempts_deleted,
        build_audits_deleted,
        runtime_sessions_deleted,
        runtime_imports_deleted,
        cache_entries_deleted,
        freelist_pages_before,
        freelist_pages_after: freelist_pages_before,
        page_count_before,
        page_count_after: page_count_before,
        db_bytes_before,
        db_bytes_after: db_bytes_before,
        vacuum_executed: "none".to_owned(),
        vacuum_error: None,
    })
}

fn drop_temp_gc_tables(connection: &Connection) -> Result<()> {
    for table in TEMP_TABLES {
        connection.execute_batch(&format!("DROP TABLE IF EXISTS temp.{table};"))?;
    }
    Ok(())
}

fn seed_protected_snapshots(
    connection: &Connection,
    keep_recent_anonymous: usize,
    include_runtime_sessions: bool,
) -> Result<()> {
    if table_exists(connection, "displaced_repository_currents")? {
        connection.execute_batch(
            "INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
             SELECT snapshot_id FROM displaced_repository_currents;
             INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
             SELECT ss.snapshot_id FROM displaced_repository_currents d
             JOIN snapshot_sources ss ON ss.source_kind='scan' AND ss.source_attempt_id=d.scan_id;",
        )?;
    }
    connection.execute_batch(
        "INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT snapshot_id FROM current_completed_snapshot WHERE singleton=1;

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT snapshot_id FROM snapshot_names;

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT ss.snapshot_id
           FROM current_successful AS cur
           JOIN snapshot_sources AS ss
             ON ss.source_kind='scan' AND ss.source_attempt_id=cur.scan_id;

         -- The latest scan may have the snapshot of the scan under the build.
         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT built.snapshot_id
           FROM current_successful AS cur
           LEFT JOIN snapshot_sources AS own
             ON own.source_kind='scan' AND own.source_attempt_id=cur.scan_id
           LEFT JOIN completed_snapshots AS graph ON graph.id=own.snapshot_id
           JOIN current_build_successful AS cb
             ON cb.base_scan_id IN (cur.scan_id, graph.scan_id)
           JOIN snapshot_sources AS built
             ON built.source_kind='build' AND built.source_attempt_id=cb.attempt_id
          WHERE cur.singleton=1;

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT s.parent_snapshot_id
           FROM scans AS s
          WHERE s.status='staging'
            AND s.parent_snapshot_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=s.parent_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT owner.base_snapshot_id
           FROM scan_operation_staging AS owner
           JOIN scans AS s ON s.id=owner.scan_id
          WHERE s.status IN ('staging', 'cancelled')
            AND owner.base_snapshot_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=owner.base_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT owner.prospective_snapshot_id
           FROM scan_operation_staging AS owner
           JOIN scans AS s ON s.id=owner.scan_id
          WHERE s.status IN ('staging', 'cancelled')
            AND owner.prospective_snapshot_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=owner.prospective_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT delta.base_snapshot_id
           FROM incremental_deltas AS delta
          WHERE delta.status='staging'
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=delta.base_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT delta.prospective_snapshot_id
           FROM incremental_deltas AS delta
          WHERE delta.status='staging'
            AND delta.prospective_snapshot_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs
                 WHERE cs.id=delta.prospective_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT ba.base_snapshot_id
           FROM build_attempts AS ba
          WHERE ba.status='staging'
            AND ba.base_snapshot_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=ba.base_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT ss.snapshot_id
           FROM build_attempts AS ba
           JOIN snapshot_sources AS ss
             ON ss.source_kind='scan' AND ss.source_attempt_id=ba.base_scan_id
          WHERE ba.status='staging';

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT ri.parent_snapshot_id
           FROM runtime_imports AS ri
          WHERE ri.status='staging'
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=ri.parent_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT ri.result_snapshot_id
           FROM runtime_imports AS ri
          WHERE ri.status='staging'
            AND ri.result_snapshot_id IS NOT NULL
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=ri.result_snapshot_id
            );

         INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
         SELECT rs.base_snapshot_id
           FROM runtime_imports AS ri
           JOIN runtime_sessions AS rs ON rs.id=ri.session_id
          WHERE ri.status='staging'
            AND EXISTS (
                SELECT 1 FROM completed_snapshots AS cs WHERE cs.id=rs.base_snapshot_id
            );",
    )?;

    if !include_runtime_sessions {
        connection.execute_batch(
            "INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
             SELECT id
               FROM completed_snapshots
              WHERE status='completed'
                AND (
                    source_kind='runtime'
                    OR runtime_import_id IS NOT NULL
                    OR runtime_session_set_json != '[]'
                );",
        )?;
    }

    if keep_recent_anonymous > 0 {
        let limit = i64::try_from(keep_recent_anonymous)
            .context("keep_recent_anonymous limit overflows SQLite INTEGER")?;
        connection.execute(
            "INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
             SELECT id
               FROM completed_snapshots
              WHERE status='completed'
                AND NOT EXISTS (
                    SELECT 1 FROM snapshot_names AS sn
                     WHERE sn.snapshot_id=completed_snapshots.id
                )
              ORDER BY julianday(created_at) DESC, rowid DESC
              LIMIT ?1",
            [limit],
        )?;
    }

    Ok(())
}

fn expand_protected_snapshot_closure(connection: &Connection) -> Result<()> {
    loop {
        let mut added = 0_usize;
        added += connection.execute(
            "INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
             SELECT cs.parent_snapshot_id
               FROM temp._gc_protected_snapshots AS p
               JOIN completed_snapshots AS cs ON cs.id=p.id
               LEFT JOIN scans AS scan ON scan.id=cs.scan_id
              WHERE cs.parent_snapshot_id IS NOT NULL
                AND EXISTS (
                    SELECT 1 FROM completed_snapshots AS parent
                     WHERE parent.id=cs.parent_snapshot_id
                )
                AND (
                    cs.source_kind IN ('build', 'runtime')
                    OR (
                        cs.build_attempt_id IS NULL
                        AND cs.runtime_session_set_json='[]'
                        AND scan.parent_snapshot_id IS NOT NULL
                        AND (SELECT COUNT(*) FROM profiles WHERE scan_id=cs.scan_id)=0
                        AND (SELECT COUNT(*) FROM incremental_deltas
                              WHERE scan_id=cs.scan_id AND status='applied')=1
                    )
                )",
            [],
        )?;
        added += connection.execute(
            "INSERT OR IGNORE INTO temp._gc_protected_snapshots(id)
             SELECT rs.base_snapshot_id
               FROM temp._gc_protected_snapshots AS p
               JOIN completed_snapshots AS cs ON cs.id=p.id
               JOIN json_each(
                   CASE
                       WHEN json_valid(cs.runtime_session_set_json)
                        AND json_type(cs.runtime_session_set_json)='array'
                       THEN cs.runtime_session_set_json
                       ELSE '[]'
                   END
               ) AS sess
               JOIN runtime_sessions AS rs ON rs.id=CAST(sess.value AS TEXT)
              WHERE sess.type='text'
                AND EXISTS (
                    SELECT 1 FROM completed_snapshots AS parent
                     WHERE parent.id=rs.base_snapshot_id
                )",
            [],
        )?;
        if added == 0 {
            break;
        }
    }
    Ok(())
}

fn populate_protected_dependents(
    connection: &Connection,
    keep_recent_anonymous: usize,
    prune_unreferenced_attempts: bool,
    include_runtime_sessions: bool,
) -> Result<()> {
    connection.execute_batch(
        "INSERT OR IGNORE INTO temp._gc_protected_runtime_sessions(id)
         SELECT DISTINCT CAST(sess.value AS TEXT)
           FROM temp._gc_protected_snapshots AS p
           JOIN completed_snapshots AS cs ON cs.id=p.id
           JOIN json_each(
               CASE
                   WHEN json_valid(cs.runtime_session_set_json)
                    AND json_type(cs.runtime_session_set_json)='array'
                   THEN cs.runtime_session_set_json
                   ELSE '[]'
               END
           ) AS sess
          WHERE sess.type='text';

         INSERT OR IGNORE INTO temp._gc_protected_runtime_sessions(id)
         SELECT session_id FROM runtime_imports WHERE status='staging';

         INSERT OR IGNORE INTO temp._gc_protected_runtime_imports(id)
         SELECT id FROM runtime_imports WHERE status='staging';

         INSERT OR IGNORE INTO temp._gc_protected_runtime_imports(id)
         SELECT cs.runtime_import_id
           FROM temp._gc_protected_snapshots AS p
           JOIN completed_snapshots AS cs ON cs.id=p.id
          WHERE cs.runtime_import_id IS NOT NULL;

         INSERT OR IGNORE INTO temp._gc_protected_runtime_imports(id)
         SELECT ri.id
           FROM runtime_imports AS ri
          WHERE ri.parent_snapshot_id IN (SELECT id FROM temp._gc_protected_snapshots)
            AND ri.session_id IN (SELECT id FROM temp._gc_protected_runtime_sessions)
            AND (
                ri.result_snapshot_id IS NULL
                OR ri.result_snapshot_id IN (SELECT id FROM temp._gc_protected_snapshots)
            );

         INSERT OR IGNORE INTO temp._gc_protected_build_attempts(id)
         SELECT id FROM build_attempts WHERE status='staging';

         INSERT OR IGNORE INTO temp._gc_protected_build_attempts(id)
         SELECT cs.build_attempt_id
           FROM temp._gc_protected_snapshots AS p
           JOIN completed_snapshots AS cs ON cs.id=p.id
          WHERE cs.build_attempt_id IS NOT NULL;

         INSERT OR IGNORE INTO temp._gc_protected_build_attempts(id)
         SELECT ss.source_attempt_id
           FROM temp._gc_protected_snapshots AS p
           JOIN snapshot_sources AS ss
             ON ss.snapshot_id=p.id AND ss.source_kind='build';",
    )?;

    if !include_runtime_sessions {
        connection.execute_batch(
            "INSERT OR IGNORE INTO temp._gc_protected_runtime_sessions(id)
             SELECT id FROM runtime_sessions;

             INSERT OR IGNORE INTO temp._gc_protected_runtime_imports(id)
             SELECT id FROM runtime_imports;",
        )?;
    }

    if !prune_unreferenced_attempts {
        connection.execute_batch(
            "INSERT OR IGNORE INTO temp._gc_protected_build_attempts(id)
             SELECT ba.id
               FROM build_attempts AS ba
              WHERE ba.status!='staging'
                AND NOT EXISTS (
                    SELECT 1 FROM snapshot_sources AS ss
                     WHERE ss.source_kind='build' AND ss.source_attempt_id=ba.id
                );",
        )?;
    }

    connection.execute_batch(
        "INSERT OR IGNORE INTO temp._gc_protected_scans(id)
         SELECT id FROM scans WHERE status='staging';

         INSERT OR IGNORE INTO temp._gc_protected_scans(id)
         SELECT owner.scan_id
           FROM scan_operation_staging AS owner
           JOIN scans AS s ON s.id=owner.scan_id
          WHERE s.status IN ('staging', 'cancelled');

         INSERT OR IGNORE INTO temp._gc_protected_scans(id)
         SELECT scan_id FROM current_successful;

         INSERT OR IGNORE INTO temp._gc_protected_scans(id)
         SELECT cs.scan_id
           FROM temp._gc_protected_snapshots AS p
           JOIN completed_snapshots AS cs ON cs.id=p.id;

         INSERT OR IGNORE INTO temp._gc_protected_scans(id)
         SELECT ba.base_scan_id
           FROM temp._gc_protected_build_attempts AS pba
           JOIN build_attempts AS ba ON ba.id=pba.id;",
    )?;
    if table_exists(connection, "displaced_repository_currents")? {
        connection.execute_batch(
            "INSERT OR IGNORE INTO temp._gc_protected_scans(id)
             SELECT scan_id FROM displaced_repository_currents;",
        )?;
    }
    // A scan that repeats a snapshot adds a unit ledger, not a snapshot. Without
    // a limit of their own, such scans pile up while the snapshot is kept.
    let has_ledger = if table_exists(connection, "analysis_scan_metadata")? {
        "EXISTS (SELECT 1 FROM analysis_scan_metadata AS plan
                  WHERE plan.scan_id=ss.source_attempt_id)"
    } else {
        "0"
    };
    connection.execute(
        &format!(
            "INSERT OR IGNORE INTO temp._gc_protected_scans(id)
         SELECT attempt FROM (
             SELECT ss.source_attempt_id AS attempt,
                    ss.source_attempt_id<>cs.scan_id AND {has_ledger} AS repeats,
                    row_number() OVER (
                        PARTITION BY ss.snapshot_id
                        ORDER BY julianday(ss.promoted_at) DESC, ss.rowid DESC
                    ) AS age
               FROM temp._gc_protected_snapshots AS p
               JOIN completed_snapshots AS cs ON cs.id=p.id
               JOIN snapshot_sources AS ss ON ss.snapshot_id=p.id AND ss.source_kind='scan'
         ) WHERE NOT repeats OR age<=?1"
        ),
        [i64::try_from(keep_recent_anonymous)
            .context("keep_recent_anonymous limit overflows SQLite INTEGER")?],
    )?;

    if !prune_unreferenced_attempts {
        connection.execute(
            "INSERT OR IGNORE INTO temp._gc_protected_scans(id)
             SELECT s.id
               FROM scans AS s
              WHERE s.status!='staging'
                AND (s.status!='cancelled' OR s.error IS NOT ?1)
                AND NOT EXISTS (
                    SELECT 1 FROM snapshot_sources AS ss
                     WHERE ss.source_kind='scan' AND ss.source_attempt_id=s.id
                )",
            [REMOVED_SCAN_ERROR],
        )?;
    }

    Ok(())
}

fn count_unprotected_cache_entries(connection: &Connection) -> Result<u64> {
    let mut total = 0_u64;
    for table in [
        "syntax_cache",
        "semantic_cache",
        "build_cache",
        "impact_query_cache",
    ] {
        let count: u64 = connection.query_row(
            &format!(
                "SELECT COUNT(*) FROM {table}
                  WHERE snapshot_id NOT IN (SELECT id FROM temp._gc_protected_snapshots)"
            ),
            [],
            |row| row.get(0),
        )?;
        total = total.saturating_add(count);
    }
    let compiler_precise: u64 = connection.query_row(
        "SELECT COUNT(*) FROM compiler_precise_cache
          WHERE source_snapshot_id NOT IN (SELECT id FROM temp._gc_protected_snapshots)
             OR base_snapshot_id NOT IN (SELECT id FROM temp._gc_protected_snapshots)
             OR source_attempt_id NOT IN (SELECT id FROM temp._gc_protected_build_attempts)",
        [],
        |row| row.get(0),
    )?;
    Ok(total.saturating_add(compiler_precise))
}

/// Deletes what is not protected, except for the scans. Marks these and answers
/// with their identifiers. They still have to be deleted.
fn remove_unprotected_snapshots(connection: &Connection) -> Result<Vec<String>> {
    connection.execute_batch(
        "DELETE FROM compiler_precise_cache
          WHERE source_snapshot_id NOT IN (SELECT id FROM temp._gc_protected_snapshots)
             OR base_snapshot_id NOT IN (SELECT id FROM temp._gc_protected_snapshots)
             OR source_attempt_id NOT IN (SELECT id FROM temp._gc_protected_build_attempts);

         DELETE FROM runtime_imports
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_runtime_imports);

         DELETE FROM runtime_sessions
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_runtime_sessions);

         DELETE FROM completed_snapshots
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_snapshots);

         DELETE FROM current_build_successful
          WHERE base_scan_id NOT IN (SELECT id FROM temp._gc_protected_scans)
             OR attempt_id NOT IN (SELECT id FROM temp._gc_protected_build_attempts);

         DELETE FROM build_attempts
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_build_attempts);

         DELETE FROM build_audits
          WHERE NOT EXISTS (
                SELECT 1 FROM build_attempts AS ba
                 WHERE ba.audit_run_id=build_audits.run_id
          );

         DROP TABLE IF EXISTS temp._gc_deleted_scans;
         CREATE TEMP TABLE _gc_deleted_scans (
             id TEXT PRIMARY KEY
         );
         INSERT INTO temp._gc_deleted_scans(id)
         SELECT id FROM scans
          WHERE id NOT IN (SELECT id FROM temp._gc_protected_scans);

         DELETE FROM snapshot_sources
          WHERE source_kind='scan'
            AND source_attempt_id IN (SELECT id FROM temp._gc_deleted_scans);

         -- Its operation must not find a cancelled attempt to clean up.
         DELETE FROM scan_operation_staging
          WHERE scan_id IN (SELECT id FROM temp._gc_deleted_scans);",
    )?;
    connection
        .prepare(
            "UPDATE scans SET status='cancelled', error=?1
              WHERE id IN (SELECT id FROM temp._gc_deleted_scans)
             RETURNING id",
        )?
        .query_map([REMOVED_SCAN_ERROR], |row| row.get(0))?
        .collect::<rusqlite::Result<_>>()
        .context("failed to mark the scans of removed snapshots")
}

fn read_sqlite_space_stats(connection: &Connection) -> Result<(u64, u64, i64)> {
    let page_count: u64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .context("failed to read SQLite page_count")?;
    let freelist_count: u64 = connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .context("failed to read SQLite freelist_count")?;
    let auto_vacuum: i64 = connection
        .query_row("PRAGMA auto_vacuum", [], |row| row.get(0))
        .context("failed to read SQLite auto_vacuum")?;
    Ok((page_count, freelist_count, auto_vacuum))
}

fn reclaim_sqlite_space(
    store: &mut Store,
    mode: crate::RetentionVacuumMode,
    auto_vacuum_mode: i64,
) -> Result<&'static str> {
    let (page_count, freelist_count, _) = read_sqlite_space_stats(&store.connection)?;
    let should_reclaim = match mode {
        crate::RetentionVacuumMode::None => false,
        crate::RetentionVacuumMode::ForceFull => true,
        crate::RetentionVacuumMode::Auto {
            min_freelist_percent,
        } => {
            freelist_count > 0
                && page_count > 0
                && freelist_count.saturating_mul(100)
                    >= page_count.saturating_mul(u64::from(min_freelist_percent))
        }
    };
    if !should_reclaim {
        return Ok("none");
    }
    // The log cannot be truncated during a copy.
    store.stop_background_checkpoints()?;
    let connection = &store.connection;

    let executed = match mode {
        crate::RetentionVacuumMode::ForceFull => {
            if auto_vacuum_mode != 2 {
                let _ = connection.pragma_update(None, "auto_vacuum", "INCREMENTAL");
            }
            run_full_vacuum_with_file_temp_store(connection)?;
            "full"
        }
        crate::RetentionVacuumMode::Auto { .. } if auto_vacuum_mode == 2 => {
            connection.pragma_query(None, "incremental_vacuum", |_| Ok(()))?;
            "incremental"
        }
        crate::RetentionVacuumMode::Auto { .. } => {
            let _ = connection.pragma_update(None, "auto_vacuum", "INCREMENTAL");
            run_full_vacuum_with_file_temp_store(connection)?;
            "full"
        }
        crate::RetentionVacuumMode::None => "none",
    };
    let _ = connection.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    Ok(executed)
}

fn run_full_vacuum_with_file_temp_store(connection: &Connection) -> Result<()> {
    let previous_temp_store: i64 = connection
        .query_row("PRAGMA temp_store", [], |row| row.get(0))
        .unwrap_or(2);
    // Avoid keeping a full copy of a multi-GB Store in RAM during VACUUM when
    // Store::migrate() configured `PRAGMA temp_store = MEMORY`.
    let switched =
        previous_temp_store != 1 && connection.pragma_update(None, "temp_store", "FILE").is_ok();
    let result = connection.execute_batch("VACUUM;");
    if switched {
        let _ = connection.pragma_update(None, "temp_store", previous_temp_store);
    }
    result?;
    Ok(())
}

fn store_files_total_bytes(db_path: &Path) -> Option<u64> {
    let main_bytes = std::fs::metadata(db_path).ok()?.len();
    let mut total = main_bytes;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        if let Ok(meta) = std::fs::metadata(Path::new(&sidecar)) {
            total = total.saturating_add(meta.len());
        }
    }
    Some(total)
}

/// Inspect a SQLite store read-only without running schema migrations or
/// modifying database contents. Used by orphan store inspection (`store gc`).
pub fn inspect_store_metadata_read_only(path: &Path) -> Result<StoreMetadataInspection> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .with_context(|| format!("failed to open SQLite store read-only {}", path.display()))?;
    configure_read_only_connection(&connection)?;

    let schema_version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .context("failed to read schema version")?;
    let page_count: u64 = connection
        .query_row("PRAGMA page_count", [], |row| row.get(0))
        .context("failed to read SQLite page_count")?;
    let freelist_pages: u64 = connection
        .query_row("PRAGMA freelist_count", [], |row| row.get(0))
        .context("failed to read SQLite freelist_count")?;
    let page_size: u64 = connection
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .context("failed to read SQLite page_size")?;

    let (scan_roots, scan_count) = if table_exists(&connection, "scans")? {
        let mut statement =
            connection.prepare("SELECT DISTINCT root FROM scans ORDER BY root COLLATE BINARY")?;
        let roots = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let count: u64 =
            connection.query_row("SELECT COUNT(*) FROM scans", [], |row| row.get(0))?;
        (roots, count)
    } else {
        (Vec::new(), 0)
    };

    let completed_snapshot_count = if table_exists(&connection, "completed_snapshots")? {
        connection.query_row("SELECT COUNT(*) FROM completed_snapshots", [], |row| {
            row.get(0)
        })?
    } else {
        0
    };
    let named_snapshot_count = if table_exists(&connection, "snapshot_names")? {
        connection.query_row("SELECT COUNT(*) FROM snapshot_names", [], |row| row.get(0))?
    } else {
        0
    };
    let runtime_session_count = if table_exists(&connection, "runtime_sessions")? {
        connection.query_row("SELECT COUNT(*) FROM runtime_sessions", [], |row| {
            row.get(0)
        })?
    } else {
        0
    };

    Ok(StoreMetadataInspection {
        schema_version,
        scan_roots,
        scan_count,
        completed_snapshot_count,
        named_snapshot_count,
        runtime_session_count,
        freelist_pages,
        page_count,
        page_size,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use serde_json::json;

    use super::*;
    use crate::graph_copy::{GRAPH_TABLES, delete_rows_of_scan};
    use crate::snapshot::identity_tests::stage_fixture;
    use crate::{
        CoverageRecord, ProfileRecord, RetentionVacuumMode, RuntimeSessionDelta,
        RuntimeSessionRecord, STORE_SCHEMA_VERSION, SnapshotRetentionOptions, Store,
        canonical_effective_input_id,
    };

    fn stage_and_finish_scan(
        store: &mut Store,
        scan_id: &str,
        root: &Path,
        node_count: usize,
        payload_padding: &str,
        promote: bool,
    ) -> Result<String> {
        store.start_scan(scan_id, root, false)?;
        let mut events = Vec::new();
        events.push(json!({
            "event": "scan_started",
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "web",
            "adapter_version": "0.1.0",
            "seq": 1,
            "root": root.to_string_lossy(),
            "safe_mode": true,
            "project_code_executed": false
        }));
        events.push(json!({
            "event": "profile_declared",
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "web",
            "adapter_version": "0.1.0",
            "seq": 2,
            "profile": {
                "id": "web:production:server",
                "language": "typescript",
                "toolchain": "typescript 5.8",
                "command": "scan",
                "target": "server",
                "features": [],
                "environment": {"mode": "production"},
                "source_revision": scan_id,
                "properties": {}
            }
        }));
        let mut seq = 3_u64;
        for idx in 0..node_count {
            let path = format!("src/file_{idx}.ts");
            events.push(json!({
                "event": "node_upsert",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": seq,
                "node": {
                    "id": depgraph_protocol::stable_id_from_value(
                        "file",
                        &json!({"scan_id": scan_id, "path": path, "idx": idx})
                    ),
                    "kind": "file",
                    "locator": format!("file://{path}"),
                    "display_name": path,
                    "properties": {
                        "path": path,
                        "padding": payload_padding,
                        "analysis_hash": format!("sha256:{}", "1".repeat(64)),
                        "content_hash": format!("sha256:{}", "2".repeat(64)),
                    }
                }
            }));
            seq += 1;
            events.push(json!({
                "event": "file_completed",
                "protocol_version": "1.0",
                "scan_id": scan_id,
                "adapter": "web",
                "adapter_version": "0.1.0",
                "seq": seq,
                "path": path,
                "discovered_sites": 0,
                "emitted_sites": 0,
                "skipped_sites": 0,
                "skipped": false
            }));
            seq += 1;
        }
        let coverage = json!({
            "profiles": 1,
            "files_discovered": node_count,
            "files_analyzed": node_count,
            "files_skipped": 0,
            "dependency_sites": 0,
            "resolved": 0,
            "candidates": 0,
            "external": 0,
            "unresolved": 0,
            "unsupported_syntax": 0,
            "project_code_executed": false,
            "completeness": ["syntax-complete"],
            "reasons": []
        });
        events.push(json!({
            "event": "profile_completed",
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "web",
            "adapter_version": "0.1.0",
            "seq": seq,
            "profile_id": "web:production:server",
            "coverage": coverage.clone(),
        }));
        seq += 1;
        events.push(json!({
            "event": "scan_completed",
            "protocol_version": "1.0",
            "scan_id": scan_id,
            "adapter": "web",
            "adapter_version": "0.1.0",
            "seq": seq,
            "coverage": coverage
        }));
        let refs = events.iter().collect::<Vec<_>>();
        store.ingest_events(&refs)?;
        store.finish_scan(scan_id, "completed", None, promote)?;
        store
            .snapshot_id_for_source("scan", scan_id)?
            .context("completed scan produced no snapshot")
    }

    #[test]
    fn retention_gc_keeps_recent_anonymous_named_current_and_reclaims_space() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let db_path = temp.path().join("graph.db");
        let mut store = Store::open(&db_path)?;
        let root = Path::new("/fixture/repo");
        let padding = "x".repeat(4096);

        let mut snapshot_ids = Vec::new();
        for index in 0..8 {
            let scan_id = format!("scan-{index:02}");
            let snapshot_id =
                stage_and_finish_scan(&mut store, &scan_id, root, 32, &padding, true)?;
            snapshot_ids.push(snapshot_id);
        }
        // Name an older snapshot (`scan-01`) to verify named preservation.
        store.create_snapshot_name("baseline", &snapshot_ids[1])?;

        // Dry run must leave everything untouched.
        let dry_report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 2,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: true,
            vacuum: RetentionVacuumMode::ForceFull,
        })?;
        assert!(dry_report.dry_run);
        assert_eq!(dry_report.snapshots_deleted, 5);
        assert_eq!(dry_report.scans_deleted, 5);
        assert_eq!(dry_report.vacuum_executed, "none");
        assert_eq!(
            store
                .connection
                .query_row("SELECT COUNT(*) FROM completed_snapshots", [], |row| row
                    .get::<_, u64>(0))?,
            8
        );

        // Flush WAL into the main DB file so `before_bytes` reflects real stored data.
        store
            .connection
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
        let before_bytes = std::fs::metadata(&db_path)?.len();
        let report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 2,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::ForceFull,
        })?;
        assert!(!report.dry_run);
        // Retained: named `snapshot_ids[1]` + recent 2 anonymous (`snapshot_ids[6]`, `snapshot_ids[7]`, which includes current).
        assert_eq!(report.protected_snapshots, 3);
        assert_eq!(report.snapshots_deleted, 5);
        assert_eq!(report.scans_deleted, 5);
        assert_eq!(report.vacuum_executed, "full");
        assert_eq!(report.freelist_pages_after, 0);
        let after_bytes = std::fs::metadata(&db_path)?.len();
        assert!(
            after_bytes < before_bytes,
            "expected physical DB size to shrink: before={before_bytes}, after={after_bytes}"
        );

        for kept in [&snapshot_ids[1], &snapshot_ids[6], &snapshot_ids[7]] {
            assert!(store.completed_snapshot(kept)?.is_some());
            assert!(store.verify_snapshot_integrity(kept)?.valid);
            store.completed_snapshot_details(kept)?;
            store.load_completed_snapshot(kept)?;
        }
        for deleted in [
            &snapshot_ids[0],
            &snapshot_ids[2],
            &snapshot_ids[3],
            &snapshot_ids[4],
            &snapshot_ids[5],
        ] {
            assert!(store.completed_snapshot(deleted)?.is_none());
        }
        assert_eq!(
            store.current_snapshot_id()?.as_deref(),
            Some(snapshot_ids[7].as_str())
        );

        let inspected = inspect_store_metadata_read_only(&db_path)?;
        assert_eq!(inspected.schema_version, STORE_SCHEMA_VERSION);
        assert_eq!(
            inspected.scan_roots,
            vec![root.to_string_lossy().into_owned()]
        );
        assert_eq!(inspected.completed_snapshot_count, 3);
        assert_eq!(inspected.named_snapshot_count, 1);
        Ok(())
    }

    pub(crate) fn build_runtime_delta(
        store: &Store,
        base_snapshot_id: &str,
        session_id: &str,
        trace_digest_char: &str,
    ) -> Result<RuntimeSessionDelta> {
        let base = store.load_completed_snapshot(base_snapshot_id)?;
        let effective_input_id = canonical_effective_input_id(&base.profiles[0]);
        let profile_id = format!("web:runtime:{session_id}");
        let profile = ProfileRecord {
            id: profile_id.clone(),
            language: "typescript".to_owned(),
            toolchain: None,
            command: None,
            target: Some("server".to_owned()),
            features: Vec::new(),
            environment: json!({"name": "prod"}),
            source_revision: Some("runtime".to_owned()),
            properties: json!({
                "profile_phase": "runtime",
                "parent_profile_id": "web:production:server",
                "effective_input_id": effective_input_id,
                "profile_status": "resolved",
                "profile_reason": null,
            }),
            coverage: None,
        };
        let session = RuntimeSessionRecord {
            id: session_id.to_owned(),
            base_snapshot_id: base_snapshot_id.to_owned(),
            source_session_id: format!("src-{session_id}"),
            schema_version: "1.0".to_owned(),
            status: "completed".to_owned(),
            trace_digest: format!("runtime-trace:sha256:{}", trace_digest_char.repeat(64)),
            profile_id,
            parent_profile_id: Some("web:production:server".to_owned()),
            profile_status: "resolved".to_owned(),
            profile_reason: None,
            profile,
            environment: json!({"name": "prod"}),
            redaction: json!({"redacted_value_count": 0}),
            started_at: "2026-01-01T00:00:00.000Z".to_owned(),
            ended_at: Some("2026-01-01T00:00:01.000Z".to_owned()),
            first_observed_at: "2026-01-01T00:00:00.000Z".to_owned(),
            last_observed_at: "2026-01-01T00:00:01.000Z".to_owned(),
            event_count: 1,
            observation_count: 1,
            resolved_targets: 0,
            external_targets: 0,
            unresolved_targets: 0,
            redacted_values: 0,
            coverage: CoverageRecord {
                profiles: 1,
                project_code_executed: true,
                completeness: vec!["runtime-observed".to_owned()],
                ..CoverageRecord::default()
            },
            created_at: "2026-01-01T00:00:01.000Z".to_owned(),
        };
        Ok(RuntimeSessionDelta {
            session,
            nodes: Vec::new(),
            sites: Vec::new(),
            edges: Vec::new(),
            evidence: Vec::new(),
            diagnostics: Vec::new(),
        })
    }

    #[test]
    fn retention_gc_protects_runtime_closures_and_staging_parent_references() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let root = Path::new("/fixture/runtime-repo");

        // Snapshot 0: base of an old runtime session that will NOT be protected.
        let s0 = stage_and_finish_scan(&mut store, "scan-0", root, 2, "a", true)?;
        let old_delta = build_runtime_delta(&store, &s0, "runtime-session-old", "1")?;
        let old_runtime = store.import_runtime_session(&s0, old_delta)?;

        // Snapshot 1: base of a named runtime snapshot (`named-rt`).
        let s1 = stage_and_finish_scan(&mut store, "scan-1", root, 2, "b", true)?;
        let kept_delta = build_runtime_delta(&store, &s1, "runtime-session-kept", "2")?;
        let kept_runtime = store.import_runtime_session(&s1, kept_delta)?;
        store.create_snapshot_name("named-rt", &kept_runtime.snapshot_id)?;

        // Snapshot 2: referenced as parent of a staging scan.
        let s2 = stage_and_finish_scan(&mut store, "scan-2", root, 2, "c", true)?;
        store.start_scan("staging-child", root, false)?;

        // Snapshot 3 & 4: newer scans, with current = s4.
        let s3 = stage_and_finish_scan(&mut store, "scan-3", root, 2, "d", true)?;
        let s4 = stage_and_finish_scan(&mut store, "scan-4", root, 2, "e", true)?;

        // Default retention (`include_runtime_sessions: false`) preserves even
        // older unnamed runtime snapshots and their base scan closures.
        let safe_report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 1,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::None,
        })?;
        assert_eq!(safe_report.snapshots_deleted, 1);
        assert_eq!(safe_report.runtime_sessions_deleted, 0);
        assert_eq!(safe_report.runtime_imports_deleted, 0);
        assert!(store.completed_snapshot(&s0)?.is_some());
        assert!(
            store
                .completed_snapshot(&old_runtime.snapshot_id)?
                .is_some()
        );
        assert!(store.completed_snapshot(&s3)?.is_none());

        // Explicit `include_runtime_sessions: true` prunes older unnamed runtime
        // snapshots while keeping named/current/staging closures intact.
        let report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 1,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: true,
            dry_run: false,
            vacuum: RetentionVacuumMode::None,
        })?;
        // Deleted: s0, old_runtime.snapshot_id => 2 snapshots (`s3` was already pruned above).
        // Protected: s1 (parent of named-rt), kept_runtime.snapshot_id (named-rt), s2 (parent of staging-child), s4 (current & recent 1).
        assert_eq!(report.snapshots_deleted, 2);
        assert_eq!(report.runtime_sessions_deleted, 1);
        assert_eq!(report.runtime_imports_deleted, 1);
        assert!(store.completed_snapshot(&s0)?.is_none());
        assert!(
            store
                .completed_snapshot(&old_runtime.snapshot_id)?
                .is_none()
        );

        for protected in [&s1, &kept_runtime.snapshot_id, &s2, &s4] {
            assert!(store.completed_snapshot(protected)?.is_some());
            assert!(store.verify_snapshot_integrity(protected)?.valid);
            store.completed_snapshot_details(protected)?;
            store.load_completed_snapshot(protected)?;
        }
        let remaining_sessions: u64 = store.connection.query_row(
            "SELECT COUNT(*) FROM runtime_sessions WHERE id='runtime-session-kept'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(remaining_sessions, 1);
        assert_eq!(
            store.scan("staging-child")?.context("staging scan")?.status,
            "staging"
        );
        Ok(())
    }

    #[test]
    fn v19_store_migrates_to_v20_reseals_and_allows_retention_pruning() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("v19.db");
        let root = Path::new("/fixture/v19");
        let (s1, s2, s3) = {
            let mut store = Store::open(&path)?;
            let s1 = stage_and_finish_scan(&mut store, "v19-s1", root, 2, "a", true)?;
            let s2 = stage_and_finish_scan(&mut store, "v19-s2", root, 2, "b", true)?;
            let s3 = stage_and_finish_scan(&mut store, "v19-s3", root, 2, "c", true)?;
            (s1, s2, s3)
        };
        // Downgrade seals to v2 and schema to v19.
        let conn = Connection::open(&path)?;
        conn.execute_batch(
            "DROP TABLE completed_snapshot_seals;
             CREATE TABLE completed_snapshot_seals (
                 snapshot_id TEXT PRIMARY KEY
                     REFERENCES completed_snapshots(id) ON DELETE CASCADE,
                 seal_version INTEGER NOT NULL CHECK (seal_version = 2),
                 seal_sha256 TEXT NOT NULL
                     CHECK (length(seal_sha256) = 64
                         AND seal_sha256 NOT GLOB '*[^0-9a-f]*')
             );
             PRAGMA user_version=19;",
        )?;
        for id in [&s1, &s2, &s3] {
            let seal =
                crate::snapshot::completed_snapshot_storage_seal_with_version(&conn, id, 2, true)?;
            conn.execute(
                "INSERT INTO completed_snapshot_seals(snapshot_id, seal_version, seal_sha256)
                 VALUES (?1, 2, ?2)",
                rusqlite::params![id, seal],
            )?;
        }
        drop(conn);

        // Read-only dry-run must preview pruning counts WITHOUT migrating schema 19 -> 20.
        let preview = Store::preview_anonymous_snapshots_read_only(
            &path,
            SnapshotRetentionOptions {
                keep_recent_anonymous: 1,
                prune_unreferenced_attempts: true,
                include_runtime_sessions: false,
                dry_run: true,
                vacuum: RetentionVacuumMode::ForceFull,
            },
        )?;
        assert!(preview.dry_run);
        assert_eq!(preview.snapshots_deleted, 2);
        let version_after_preview: i64 = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?
        .query_row("PRAGMA user_version", [], |row| row.get(0))?;
        assert_eq!(version_after_preview, 19);

        let mut store = Store::open(&path)?;
        assert_eq!(store.schema_version()?, 20);
        let report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 1,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::ForceFull,
        })?;
        assert_eq!(report.snapshots_deleted, 2);
        assert!(store.completed_snapshot(&s3)?.is_some());
        assert!(store.verify_snapshot_integrity(&s3)?.valid);
        store.completed_snapshot_details(&s3)?;
        Ok(())
    }

    #[test]
    fn retention_gc_auto_vacuum_runs_incremental_vacuum_above_threshold() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let db_path = temp.path().join("incremental.db");
        let mut store = Store::open(&db_path)?;
        let root = Path::new("/fixture/inc-vac");
        let padding = "y".repeat(4096);
        for index in 0..6 {
            let scan_id = format!("inc-scan-{index:02}");
            stage_and_finish_scan(&mut store, &scan_id, root, 16, &padding, true)?;
        }
        let report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 1,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::Auto {
                min_freelist_percent: 10,
            },
        })?;
        assert_eq!(report.snapshots_deleted, 5);
        assert_eq!(report.vacuum_executed, "incremental");
        assert_eq!(
            report.freelist_pages_after,
            0,
            "before_freelist={} after_freelist={} pages={}->{}",
            report.freelist_pages_before,
            report.freelist_pages_after,
            report.page_count_before,
            report.page_count_after
        );
        assert!(report.page_count_after < report.page_count_before);
        Ok(())
    }

    #[test]
    fn retention_gc_prunes_old_current_build_successful_generations() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let root = Path::new("/fixture/build-gen");
        let mut build_snapshots = Vec::new();
        for index in 0..6 {
            let scan_id = format!("bscan-{index:02}");
            let base_id = stage_and_finish_scan(&mut store, &scan_id, root, 1, "x", true)?;
            let base = store.load_completed_snapshot(&base_id)?;
            let effective_input_id = canonical_effective_input_id(&base.profiles[0]);
            let run_id = format!("brun-{index:02}");
            let audit = json!({
                "schema_version": "1.0",
                "run_id": run_id,
                "adapter": "build-observer",
                "adapter_version": "0.1.0",
                "profile_id": "web:build",
                "command_plan_digest": "a".repeat(64),
                "toolchain_executable_digest": "b".repeat(64),
                "environment_key_set_digest": "c".repeat(64),
                "validated_output_digest": "d".repeat(64),
                "outcome": "completed",
                "started_at": "2026-07-22T00:00:00.000Z",
                "finished_at": "2026-07-22T00:00:01.000Z",
                "environment_keys": ["PATH"]
            });
            store.save_build_audit(&audit)?;
            let attempt_id = store.start_build_attempt(&scan_id, &audit)?;
            let ndjson = format!(
                "{}\n{}\n{}\n{}\n",
                json!({
                    "event": "scan_started",
                    "protocol_version": "1.0",
                    "scan_id": attempt_id,
                    "adapter": "build-observer",
                    "adapter_version": "0.1.0",
                    "seq": 1,
                    "root": root.to_string_lossy(),
                    "safe_mode": false,
                    "project_code_executed": true
                }),
                json!({
                    "event": "profile_declared",
                    "protocol_version": "1.0",
                    "scan_id": attempt_id,
                    "adapter": "build-observer",
                    "adapter_version": "0.1.0",
                    "seq": 2,
                    "profile": {
                        "id": "web:build",
                        "language": "typescript",
                        "toolchain": "typescript 5.8",
                        "command": "build",
                        "target": "server",
                        "features": [],
                        "environment": {"mode": "production"},
                        "source_revision": scan_id,
                        "properties": {
                            "profile_contract": "phase-parent-effective-v1",
                            "profile_phase": "build",
                            "parent_profile_id": "web:production:server",
                            "effective_input_id": effective_input_id
                        }
                    }
                }),
                json!({
                    "event": "profile_completed",
                    "protocol_version": "1.0",
                    "scan_id": attempt_id,
                    "adapter": "build-observer",
                    "adapter_version": "0.1.0",
                    "seq": 3,
                    "profile_id": "web:build",
                    "coverage": {
                        "profiles": 1,
                        "files_discovered": 0,
                        "files_analyzed": 0,
                        "files_skipped": 0,
                        "dependency_sites": 0,
                        "resolved": 0,
                        "candidates": 0,
                        "external": 0,
                        "unresolved": 0,
                        "unsupported_syntax": 0,
                        "project_code_executed": true,
                        "completeness": ["build-observed"],
                        "reasons": []
                    }
                }),
                json!({
                    "event": "scan_completed",
                    "protocol_version": "1.0",
                    "scan_id": attempt_id,
                    "adapter": "build-observer",
                    "adapter_version": "0.1.0",
                    "seq": 4,
                    "coverage": {
                        "profiles": 1,
                        "files_discovered": 0,
                        "files_analyzed": 0,
                        "files_skipped": 0,
                        "dependency_sites": 0,
                        "resolved": 0,
                        "candidates": 0,
                        "external": 0,
                        "unresolved": 0,
                        "unsupported_syntax": 0,
                        "project_code_executed": true,
                        "completeness": ["build-observed"],
                        "reasons": []
                    }
                }),
            );
            let protocol = depgraph_protocol::validate_build_ndjson(std::io::Cursor::new(ndjson))?;
            store.save_build_delta(&attempt_id, &protocol)?;
            store.finish_build_attempt(&attempt_id, "completed", None, true)?;
            let build_snapshot_id = store
                .current_snapshot_id()?
                .context("missing promoted build snapshot")?;
            build_snapshots.push(build_snapshot_id);
        }

        let report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 2,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::None,
        })?;
        // 12 snapshots total (6 scan + 6 build); keep 2 most recent (`s5`, `b5` -> wait: `b5` pulls `s5` anyway; or `b4`/`s4`/`b5`/`s5`), so at least 8 older snapshots are pruned.
        assert!(report.snapshots_deleted >= 8);
        assert!(report.build_attempts_deleted >= 4);
        assert!(report.scans_deleted >= 4);
        let latest = build_snapshots.last().expect("latest build snapshot");
        assert!(store.verify_snapshot_integrity(latest)?.valid);
        Ok(())
    }

    #[test]
    fn retention_gc_allows_integrity_verification_after_pruning_full_ancestor_of_semantic_noop()
    -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let root = Path::new("/fixture/noop-prune");
        let f1 = stage_and_finish_scan(&mut store, "full-1", root, 1, "a", true)?;
        let f2 = stage_and_finish_scan(&mut store, "full-2", root, 1, "b", true)?;

        // Stage a semantic no-op overlay on top of full-2.
        let mut projection = store
            .semantic_noop_delta_base(&f2, "src/file_0.ts")?
            .context("semantic noop delta base")?;
        let expected_node_id = depgraph_protocol::stable_id_from_value(
            "file",
            &json!({"scan_id": "full-2", "path": "src/file_0.ts", "idx": 0}),
        );
        let mut node = projection
            .nodes
            .get(&expected_node_id)
            .context("file node")?
            .clone();
        node.properties.insert(
            "content_hash".to_owned(),
            json!(format!("sha256:{}", "9".repeat(64))),
        );
        let scope = depgraph_protocol::DeltaScope {
            paths: vec!["src/file_0.ts".to_owned()],
            package_locators: Vec::new(),
            profile_ids: Vec::new(),
            artifact_node_ids: Vec::new(),
            adapters: vec!["web".to_owned()],
        };
        let common = |seq| depgraph_protocol::CommonFields {
            protocol_version: "1.0".to_owned(),
            scan_id: "noop-overlay".to_owned(),
            adapter: "web".to_owned(),
            adapter_version: "1.0.0".to_owned(),
            seq,
        };
        let mutation =
            depgraph_protocol::DeltaEvent::NodeUpsert(depgraph_protocol::DeltaNodeUpsert {
                common: common(2),
                node: node.clone(),
            });
        let delta_id = depgraph_protocol::build_delta_stable_id(
            &projection.snapshot_id,
            &projection.graph_digest,
            &scope,
            [&mutation],
        )?;
        projection.nodes.insert(node.id.clone(), node);
        let result_graph_digest = depgraph_protocol::delta_graph_digest(&projection);
        let base_for_validator = store
            .semantic_noop_delta_base(&f2, "src/file_0.ts")?
            .context("base for validator")?;
        let mut validator = depgraph_protocol::DeltaValidator::new(base_for_validator)?;
        for event in [
            depgraph_protocol::DeltaEvent::DeltaStarted(depgraph_protocol::DeltaStarted {
                common: common(1),
                delta_contract_version: depgraph_protocol::DELTA_CONTRACT_VERSION.to_owned(),
                delta_id: delta_id.clone(),
                base_snapshot_id: projection.snapshot_id.clone(),
                base_graph_digest: projection.graph_digest.clone(),
                scope,
            }),
            mutation,
            depgraph_protocol::DeltaEvent::DeltaCompleted(depgraph_protocol::DeltaCompleted {
                common: common(3),
                delta_contract_version: depgraph_protocol::DELTA_CONTRACT_VERSION.to_owned(),
                delta_id,
                mutation_count: 1,
                result_graph_digest,
            }),
        ] {
            validator.push(event)?;
        }
        let validated_delta = validator.finish()?;
        let provenance = crate::ScanHealthProvenance {
            policy_config_digest: format!("policy-config:sha256:{}", "0".repeat(64)),
            analyzer_version: "health-analyzer-v1".to_owned(),
            finding_contract_version: "health-finding-v1".to_owned(),
        };
        let n1 = store.commit_semantic_noop_delta(
            "noop-overlay",
            root,
            false,
            &f2,
            Some("rev-noop"),
            &provenance,
            &validated_delta,
            "",
            false,
        )?;

        let report = store.prune_anonymous_snapshots(SnapshotRetentionOptions {
            keep_recent_anonymous: 1,
            prune_unreferenced_attempts: true,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::None,
        })?;
        // F1 is pruned; F2 (semantic noop's parent) and N1 remain.
        assert_eq!(report.snapshots_deleted, 1);
        assert!(store.completed_snapshot(&f1)?.is_none());
        assert!(store.completed_snapshot(&f2)?.is_some());
        assert!(store.verify_snapshot_integrity(&n1)?.valid);
        Ok(())
    }

    #[test]
    fn the_rows_of_a_removed_scan_are_found_by_an_index() -> Result<()> {
        let store = Store::open_in_memory()?;
        for table in GRAPH_TABLES {
            let plan: String = store.connection.query_row(
                &format!("EXPLAIN QUERY PLAN {}", delete_rows_of_scan(table)),
                ["scan"],
                |row| row.get(3),
            )?;
            assert!(
                plan.starts_with(&format!("SEARCH {table} USING ")) && plan.contains("(scan_id=?)"),
                "{plan}"
            );
        }
        Ok(())
    }

    fn scan_ids(store: &Store) -> Result<Vec<String>> {
        Ok(store
            .connection
            .prepare("SELECT id FROM scans ORDER BY id")?
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    #[test]
    fn the_next_retention_finishes_one_that_was_interrupted() -> Result<()> {
        let mut store = Store::open_in_memory()?;
        let root = Path::new("/fixture");
        stage_fixture(&mut store, "old")?;
        let old = store.validate_scan_for_completion("old")?;
        store.finish_validated_scan(old, true)?;
        stage_and_finish_scan(&mut store, "current", root, 5, "", true)?;
        store.connection.execute(
            "INSERT INTO scan_operation_staging(
                 operation_id, scan_id, repository_binding_digest, configuration_digest,
                 strict, cache_enabled, created_at)
             VALUES ('operation', 'old', zeroblob(32), zeroblob(32), 0, 0, 'now')",
            [],
        )?;
        store.start_scan("stopped", root, false)?;
        store.finish_scan("stopped", "cancelled", Some("cancelled by the user"), false)?;
        let options = SnapshotRetentionOptions {
            keep_recent_anonymous: 1,
            prune_unreferenced_attempts: false,
            include_runtime_sessions: false,
            dry_run: false,
            vacuum: RetentionVacuumMode::None,
        };

        let transaction = store.connection.transaction()?;
        let report = compute_retention_report(&transaction, options, 0, 0, None)?;
        assert_eq!(report.scans_deleted, 1);
        assert_eq!(remove_unprotected_snapshots(&transaction)?, ["old"]);
        drop_temp_gc_tables(&transaction)?;
        transaction.commit()?;
        assert!(store.snapshot_id_for_source("scan", "old")?.is_none());
        assert!(
            store
                .pending_cancelled_scan_operations()?
                .operation_ids()
                .is_empty()
        );
        assert!(store.scan("old")?.is_none());
        assert!(store.scan_attempt_summary("old").is_err());
        assert!(crate::snapshot::load_scan_record(&store.connection, "old").is_err());
        assert_eq!(scan_ids(&store)?, ["current", "old", "stopped"]);
        let rows_of_others = |store: &Store| {
            GRAPH_TABLES
                .iter()
                .map(|table| {
                    let count = format!("SELECT count(*) FROM {table} WHERE scan_id<>'current'");
                    Ok(store.connection.query_row(&count, [], |row| row.get(0))?)
                })
                .collect::<Result<Vec<u64>>>()
        };
        assert!(!rows_of_others(&store)?.contains(&0));

        let report = store.prune_anonymous_snapshots(options)?;
        assert_eq!((report.snapshots_deleted, report.scans_deleted), (0, 1));
        assert_eq!(scan_ids(&store)?, ["current", "stopped"]);
        assert_eq!(rows_of_others(&store)?, [0; 4]);
        Ok(())
    }

    #[test]
    fn delete_unprotected_rows_uses_deleted_scans_index_seek_on_edges_and_sites() -> Result<()> {
        let store = Store::open_in_memory()?;
        store.connection.execute_batch(
            "CREATE TEMP TABLE _gc_deleted_scans (id TEXT PRIMARY KEY);
             INSERT INTO temp._gc_deleted_scans(id) VALUES ('scan-1');",
        )?;
        for table in ["edges", "sites"] {
            let plan = store
                .connection
                .prepare(&format!(
                    "EXPLAIN QUERY PLAN
                     DELETE FROM {table}
                      WHERE scan_id IN (SELECT id FROM temp._gc_deleted_scans)"
                ))?
                .query_map([], |row| row.get::<_, String>(3))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            assert!(
                plan.iter().any(|step| {
                    step.contains(&format!("SEARCH {table} USING ")) && step.contains("(scan_id=?)")
                }),
                "{table} GC delete must seek via scan_id index: {plan:?}"
            );
            assert!(
                !plan
                    .iter()
                    .any(|step| step.contains(&format!("SCAN {table}"))),
                "{table} GC delete must not full-scan {table}: {plan:?}"
            );
        }
        Ok(())
    }
}
