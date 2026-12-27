//! Storing the graph rows of a large worker result before it is complete.
//!
//! They stay in an open transaction. It ends with [`Store::finish_rows_ahead`]
//! once the result has passed its checks, or with [`Store::discard_rows_ahead`].

use anyhow::{Context, Result};
use serde_json::Value;

use crate::{
    AnalysisUnitResult, Store, drop_graph_indexes, ensure_scan_staging, ingest_around_graph,
    ingest_graph_events_in_transaction, is_rebuilding_faster, stored_graph_rows,
};

/// What is left to do for the rows of a result that is not complete yet.
pub(crate) struct RowsAhead {
    scan_id: String,
    next_diagnostic_ordinal: Option<i64>,
    stored_before: usize,
    expected: usize,
    ingested: usize,
    /// The statements that create the indexes that were dropped.
    dropped_indexes: Option<Vec<String>>,
}

impl Store {
    /// Starts to store the rows of one worker result, which will be about
    /// `expected` or more.
    pub fn start_rows_ahead(&mut self, scan_id: &str, expected: usize) -> Result<()> {
        self.discard_rows_ahead()?;
        ensure_scan_staging(&self.connection, scan_id)?;
        let stored_before = stored_graph_rows(&self.connection)?;
        self.connection.execute_batch("SAVEPOINT rows_ahead")?;
        self.rows_ahead = Some(RowsAhead {
            scan_id: scan_id.to_owned(),
            next_diagnostic_ordinal: None,
            stored_before,
            expected,
            ingested: 0,
            dropped_indexes: None,
        });
        Ok(())
    }

    /// Stores graph events, which are the next ones of the result.
    pub fn ingest_rows_ahead<T: AsRef<str> + Sync>(&mut self, graph_events: &[T]) -> Result<()> {
        let rows = self.rows_ahead.as_mut().context("no rows were started")?;
        rows.ingested += graph_events.len();
        if rows.dropped_indexes.is_none()
            && is_rebuilding_faster(rows.stored_before, rows.expected.max(rows.ingested))
        {
            rows.dropped_indexes = Some(drop_graph_indexes(&self.connection)?);
        }
        ingest_graph_events_in_transaction(
            &self.connection,
            graph_events,
            &rows.scan_id,
            &mut rows.next_diagnostic_ordinal,
        )
    }

    /// Whether rows wait for the end of their result.
    #[must_use]
    pub fn has_rows_ahead(&self) -> bool {
        self.rows_ahead.is_some()
    }

    /// Keeps the rows that were stored ahead, like [`Self::ingest_graph_events`]
    /// after all of them.
    pub fn finish_rows_ahead(
        &mut self,
        before: &[Value],
        after: &[Value],
        unit: Option<&AnalysisUnitResult<'_>>,
    ) -> Result<()> {
        if let Some(unit) = unit {
            unit.validate()?;
        }
        let rows = self.rows_ahead.as_mut().context("no rows were started")?;
        let scan_id = rows.scan_id.clone();
        let ordinal = rows.next_diagnostic_ordinal;
        let dropped_indexes = rows.dropped_indexes.take().unwrap_or_default();
        self.change_staging_scan(&scan_id, |tx| {
            ingest_around_graph(tx, &scan_id, before, after, unit, ordinal, |_| {
                Ok(dropped_indexes)
            })
        })?;
        self.connection.execute_batch("RELEASE rows_ahead")?;
        self.rows_ahead = None;
        self.request_background_checkpoint();
        Ok(())
    }

    /// Takes back the rows that were stored ahead, and every other change since,
    /// if there are any.
    pub fn discard_rows_ahead(&mut self) -> Result<()> {
        // After some errors, like a full disk, SQLite has ended the transaction.
        if self.rows_ahead.take().is_some() && !self.connection.is_autocommit() {
            self.connection
                .execute_batch("ROLLBACK TO rows_ahead; RELEASE rows_ahead")?;
        }
        Ok(())
    }
}
