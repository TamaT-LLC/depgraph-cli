//! Reading all rows of one scan from a table.
//!
//! The rows of a scan are reached through its primary key index one table
//! lookup at a time. Reading the table itself front to back visits every page
//! once instead, so a full read is several times faster even when the caller
//! then has to sort the records.

use std::ops::Range;

use anyhow::Result;
use rusqlite::{
    Connection, OptionalExtension, Params, Row,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};
use serde::Deserialize;

use crate::parallel::{CHUNK_ITEMS, produce_then_map};

/// The rowids between which all rows of `scan_id` lie. Rows of other scans may
/// lie between them as well.
fn rowid_range(connection: &Connection, table: &str, scan_id: &str) -> Result<Option<(i64, i64)>> {
    let holds_other_scans = connection
        .prepare_cached(&format!(
            "SELECT EXISTS(SELECT 1 FROM {table} WHERE scan_id<?1)
                 OR EXISTS(SELECT 1 FROM {table} WHERE scan_id>?1)"
        ))?
        .query_row([scan_id], |row| row.get::<_, bool>(0))?;
    // SQLite finds the first and the last rowid of a table directly, but walks
    // the whole index entry range of one scan.
    let sql = if holds_other_scans {
        format!("SELECT min(rowid), max(rowid) FROM {table} WHERE scan_id=?1 HAVING count(*) > 0")
    } else {
        format!(
            "SELECT (SELECT min(rowid) FROM {table}), (SELECT max(rowid) FROM {table})
              WHERE EXISTS(SELECT 1 FROM {table} WHERE scan_id=?1)"
        )
    };
    Ok(connection
        .prepare_cached(&sql)?
        .query_row([scan_id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?)
}

/// Visits the rows of `scan_id` in storage order.
pub(crate) fn visit_rows(
    connection: &Connection,
    table: &str,
    columns: &str,
    scan_id: &str,
    visit: &mut dyn FnMut(&Row<'_>) -> Result<()>,
) -> Result<()> {
    match rowid_range(connection, table, scan_id)? {
        Some(range) => visit_rows_between(connection, table, columns, scan_id, range, visit),
        None => Ok(()),
    }
}

fn visit_rows_between(
    connection: &Connection,
    table: &str,
    columns: &str,
    scan_id: &str,
    (first, last): (i64, i64),
    visit: &mut dyn FnMut(&Row<'_>) -> Result<()>,
) -> Result<()> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {columns} FROM {table} NOT INDEXED
          WHERE rowid BETWEEN ?2 AND ?3 AND scan_id=?1 ORDER BY rowid"
    ))?;
    let mut rows = statement.query(rusqlite::params![scan_id, first, last])?;
    while let Some(row) = rows.next()? {
        visit(row)?;
    }
    Ok(())
}

/// A table of graph records and how its rows are read.
pub(crate) struct RecordTable {
    pub(crate) name: &'static str,
    pub(crate) columns: &'static [&'static str],
    /// The columns that order the records of one scan.
    pub(crate) key: &'static str,
}

impl RecordTable {
    pub(crate) fn column_list(&self) -> String {
        self.columns.join(", ")
    }
}

#[derive(Clone)]
enum Cell {
    Null,
    Integer(i64),
    Real(f64),
    Text(Range<usize>),
    Blob(Range<usize>),
}

/// Rows of a [`RecordTable`] copied out of SQLite, so that they can be decoded
/// later or on another thread.
pub(crate) struct RowBatch {
    columns: &'static [&'static str],
    bytes: Vec<u8>,
    cells: Vec<Cell>,
}

impl RowBatch {
    pub(crate) fn new(table: &RecordTable) -> Self {
        Self {
            columns: table.columns,
            bytes: Vec::new(),
            cells: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, row: &Row<'_>) -> Result<()> {
        for column in 0..self.columns.len() {
            let from = self.bytes.len();
            let cell = match row.get_ref(column)? {
                ValueRef::Null => Cell::Null,
                ValueRef::Integer(value) => Cell::Integer(value),
                ValueRef::Real(value) => Cell::Real(value),
                ValueRef::Text(value) => {
                    self.bytes.extend_from_slice(value);
                    Cell::Text(from..self.bytes.len())
                }
                ValueRef::Blob(value) => {
                    self.bytes.extend_from_slice(value);
                    Cell::Blob(from..self.bytes.len())
                }
            };
            self.cells.push(cell);
        }
        Ok(())
    }

    /// The size of the texts and blobs.
    pub(crate) fn byte_len(&self) -> usize {
        self.bytes.len()
    }

    fn len(&self) -> usize {
        self.cells.len() / self.columns.len()
    }

    pub(crate) fn rows(&self) -> impl Iterator<Item = RowCells<'_>> {
        self.cells
            .chunks_exact(self.columns.len())
            .map(|cells| RowCells { batch: self, cells })
    }

    pub(crate) fn decode<T>(&self, decode: impl Fn(RowCells<'_>) -> Result<T>) -> Result<Vec<T>> {
        self.rows().map(decode).collect()
    }
}

/// A copied row. Its cells convert like those of a [`Row`], errors included.
#[derive(Clone, Copy)]
pub(crate) struct RowCells<'a> {
    batch: &'a RowBatch,
    cells: &'a [Cell],
}

impl<'a> RowCells<'a> {
    fn value(self, column: usize) -> ValueRef<'a> {
        match &self.cells[column] {
            Cell::Null => ValueRef::Null,
            Cell::Integer(value) => ValueRef::Integer(*value),
            Cell::Real(value) => ValueRef::Real(*value),
            Cell::Text(range) => ValueRef::Text(&self.batch.bytes[range.clone()]),
            Cell::Blob(range) => ValueRef::Blob(&self.batch.bytes[range.clone()]),
        }
    }

    /// Does what [`Row::get`] does with a failed conversion.
    fn converted<T>(self, column: usize, value: FromSqlResult<T>) -> rusqlite::Result<T> {
        value.map_err(|error| {
            let found = self.value(column).data_type();
            match error {
                FromSqlError::InvalidType => rusqlite::Error::InvalidColumnType(
                    column,
                    self.batch.columns[column].to_owned(),
                    found,
                ),
                FromSqlError::OutOfRange(value) => {
                    rusqlite::Error::IntegralValueOutOfRange(column, value)
                }
                FromSqlError::Other(error) => {
                    rusqlite::Error::FromSqlConversionFailure(column, found, error)
                }
                error => rusqlite::Error::FromSqlConversionFailure(column, found, Box::new(error)),
            }
        })
    }

    pub(crate) fn get<T: FromSql>(self, column: usize) -> rusqlite::Result<T> {
        self.converted(column, T::column_result(self.value(column)))
    }

    pub(crate) fn text(self, column: usize) -> rusqlite::Result<&'a str> {
        self.converted(column, self.value(column).as_str())
    }

    pub(crate) fn optional_text(self, column: usize) -> rusqlite::Result<Option<&'a str>> {
        self.converted(column, self.value(column).as_str_or_null())
    }

    pub(crate) fn json_text(self, column: usize) -> Result<&'a str> {
        Ok(self.value(column).as_str()?)
    }

    pub(crate) fn json<T: Deserialize<'a>>(self, column: usize) -> Result<T> {
        Ok(serde_json::from_str(self.json_text(column)?)?)
    }
}

/// Loads every record of `scan_id`, decoding on several threads when there are
/// enough rows. The records come in storage order.
pub(crate) fn load_records<T: Send>(
    connection: &Connection,
    table: &RecordTable,
    scan_id: &str,
    decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    load_some_records(connection, table, scan_id, |row| decode(row).map(Some))
}

/// [`load_records`] without the rows for which `decode` returns `None`.
pub(crate) fn load_some_records<T: Send>(
    connection: &Connection,
    table: &RecordTable,
    scan_id: &str,
    decode: impl Fn(RowCells<'_>) -> Result<Option<T>> + Sync,
) -> Result<Vec<T>> {
    let Some((first, last)) = rowid_range(connection, table.name, scan_id)? else {
        return Ok(Vec::new());
    };
    let columns = table.column_list();
    produce_then_map(
        usize::try_from(last.abs_diff(first)).unwrap_or(usize::MAX),
        |hand_over| {
            in_batches(table, hand_over, |visit| {
                visit_rows_between(
                    connection,
                    table.name,
                    &columns,
                    scan_id,
                    (first, last),
                    visit,
                )
            })
        },
        |batch| batch.decode(&decode),
        Vec::new(),
        |records, batch| {
            records.extend(batch.into_iter().flatten());
            Ok(())
        },
    )
}

/// Runs the statement `SELECT <columns of table> FROM <table> WHERE
/// <condition>` once for each of `parameters` and decodes the rows it finds.
pub(crate) fn select_records<T, P: Params>(
    connection: &Connection,
    table: &RecordTable,
    condition: &str,
    parameters: impl IntoIterator<Item = P>,
    decode: impl Fn(RowCells<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let mut statement = connection.prepare_cached(&format!(
        "SELECT {} FROM {} WHERE {condition}",
        table.column_list(),
        table.name
    ))?;
    let mut records = Vec::new();
    in_batches(
        table,
        &mut |batch| {
            records.append(&mut batch.decode(&decode)?);
            Ok(())
        },
        |visit| {
            for parameters in parameters {
                let mut rows = statement.query(parameters)?;
                while let Some(row) = rows.next()? {
                    visit(row)?;
                }
            }
            Ok(())
        },
    )?;
    Ok(records)
}

/// Maps the rows of `scan_id` that fulfil `filter`, a further SQL condition
/// such as `AND id>'a'`, in key order, a batch at a time and on several
/// threads when there are enough rows, and consumes the results in that order.
pub(crate) fn map_ordered_rows<R: Send, O: Send>(
    connection: &Connection,
    table: &RecordTable,
    scan_id: &str,
    filter: &str,
    map: impl Fn(&RowBatch) -> Result<R> + Sync,
    output: O,
    consume: impl FnMut(&mut O, R) -> Result<()> + Send,
) -> Result<O> {
    let (name, columns, key) = (table.name, table.column_list(), table.key);
    let most_rows = connection
        .prepare_cached(&format!("SELECT ifnull(max(rowid), 0) FROM {name}"))?
        .query_row([], |row| row.get::<_, i64>(0))?;
    produce_then_map(
        usize::try_from(most_rows).unwrap_or_default(),
        |hand_over| {
            in_batches(table, hand_over, |visit| {
                let mut statement = connection.prepare_cached(&format!(
                    "SELECT {columns} FROM {name} WHERE scan_id=?1 {filter} ORDER BY {key}"
                ))?;
                let mut rows = statement.query([scan_id])?;
                while let Some(row) = rows.next()? {
                    visit(row)?;
                }
                Ok(())
            })
        },
        |batch| map(&batch),
        output,
        consume,
    )
}

/// A batch ends with the row that reaches this many bytes, so that the batches
/// in flight stay small when the rows are large.
const BATCH_BYTES: usize = 16 * 1024;

fn in_batches(
    table: &RecordTable,
    hand_over: &mut dyn FnMut(RowBatch) -> Result<()>,
    visit_rows: impl FnOnce(&mut dyn FnMut(&Row<'_>) -> Result<()>) -> Result<()>,
) -> Result<()> {
    let mut batch = RowBatch::new(table);
    let visited = visit_rows(&mut |row| {
        batch.push(row)?;
        if batch.len() == CHUNK_ITEMS || batch.byte_len() >= BATCH_BYTES {
            hand_over(std::mem::replace(&mut batch, RowBatch::new(table)))?;
        }
        Ok(())
    });
    // The rows before a failure may hold an earlier one.
    hand_over(batch)?;
    visited
}
