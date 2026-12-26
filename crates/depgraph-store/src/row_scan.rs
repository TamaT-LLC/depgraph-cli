//! Reading all rows of one scan from a table.
//!
//! The rows of a scan are reached through its primary key index one table
//! lookup at a time. Reading the table itself front to back visits every page
//! once instead, so a full read is several times faster even when the caller
//! then has to sort the records.

use anyhow::{Context, Result};
use rusqlite::{
    Connection, OptionalExtension, Params, Row,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};
use serde::Deserialize;

use crate::{
    parallel::produce_then_map,
    parallel_scan::{Readers, connections_for, open_readers, read_parts},
};
use depgraph_protocol::parallel::{CHUNK_ITEMS, thread_count};

/// The rowids between which all rows of `scan_id` lie. Rows of other scans may
/// lie between them as well.
pub(crate) fn rowid_range(
    connection: &Connection,
    table: &str,
    scan_id: &str,
) -> Result<Option<(i64, i64)>> {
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

pub(crate) fn visit_rows_between(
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

    /// The place of the column `name` in a row.
    pub(crate) fn column(&self, name: &str) -> usize {
        self.columns
            .iter()
            .position(|column| *column == name)
            .expect("a column of the table")
    }

    /// The statement that reads the rows for which `condition` holds.
    pub(crate) fn select(&self, condition: &str) -> String {
        format!(
            "SELECT {} FROM {} WHERE {condition}",
            self.column_list(),
            self.name
        )
    }
}

#[derive(Clone, Copy)]
enum CellKind {
    Null,
    Integer,
    Real,
    Text,
    Blob,
}

/// A value among the bytes of its batch.
#[derive(Clone, Copy)]
struct Cell {
    start: u32,
    end: u32,
    kind: CellKind,
}

/// Rows of a [`RecordTable`] copied out of SQLite, so that they can be decoded
/// later or on another thread. Many columns repeat the value of the row before,
/// which is then stored once.
pub(crate) struct RowBatch {
    columns: &'static [&'static str],
    bytes: Vec<u8>,
    cells: Vec<Cell>,
    value_bytes: usize,
}

impl RowBatch {
    pub(crate) fn new(table: &RecordTable) -> Self {
        Self {
            columns: table.columns,
            bytes: Vec::new(),
            cells: Vec::new(),
            value_bytes: 0,
        }
    }

    /// An empty batch with room for rows like those of this one.
    fn successor(&self) -> Self {
        Self {
            columns: self.columns,
            bytes: Vec::with_capacity(self.bytes.len()),
            cells: Vec::with_capacity(self.cells.len()),
            value_bytes: 0,
        }
    }

    pub(crate) fn push(&mut self, row: &Row<'_>) -> Result<()> {
        for column in 0..self.columns.len() {
            let value = row.get_ref(column)?;
            let above = self.cells.len().checked_sub(self.columns.len());
            let cell = match above {
                // Zeros of either sign are equal but differ in their bytes.
                Some(above)
                    if self.value(above) == value && !matches!(value, ValueRef::Real(_)) =>
                {
                    self.cells[above]
                }
                _ => self.append(value)?,
            };
            self.value_bytes += (cell.end - cell.start) as usize;
            self.cells.push(cell);
        }
        Ok(())
    }

    fn append(&mut self, value: ValueRef<'_>) -> Result<Cell> {
        let start = self.bytes.len();
        let kind = match value {
            ValueRef::Null => CellKind::Null,
            ValueRef::Integer(value) => {
                self.bytes.extend_from_slice(&value.to_le_bytes());
                CellKind::Integer
            }
            ValueRef::Real(value) => {
                self.bytes.extend_from_slice(&value.to_le_bytes());
                CellKind::Real
            }
            ValueRef::Text(value) => {
                self.bytes.extend_from_slice(value);
                CellKind::Text
            }
            ValueRef::Blob(value) => {
                self.bytes.extend_from_slice(value);
                CellKind::Blob
            }
        };
        let offset = |bytes| u32::try_from(bytes).context("too many bytes in a row batch");
        Ok(Cell {
            start: offset(start)?,
            end: offset(self.bytes.len())?,
            kind,
        })
    }

    /// Gives back the memory reserved for further rows.
    pub(crate) fn shrink(&mut self) {
        self.bytes.shrink_to_fit();
        self.cells.shrink_to_fit();
    }

    fn value(&self, cell: usize) -> ValueRef<'_> {
        let Cell { start, end, kind } = self.cells[cell];
        let bytes = &self.bytes[start as usize..end as usize];
        let number = || bytes.try_into().expect("a number has eight bytes");
        match kind {
            CellKind::Null => ValueRef::Null,
            CellKind::Integer => ValueRef::Integer(i64::from_le_bytes(number())),
            CellKind::Real => ValueRef::Real(f64::from_le_bytes(number())),
            CellKind::Text => ValueRef::Text(bytes),
            CellKind::Blob => ValueRef::Blob(bytes),
        }
    }

    /// The size of all values, however often one repeats.
    pub(crate) fn value_bytes(&self) -> usize {
        self.value_bytes
    }

    /// The memory that the rows take.
    pub(crate) fn stored_bytes(&self) -> usize {
        self.bytes.len() + self.cells.len() * size_of::<Cell>()
    }

    pub(crate) fn len(&self) -> usize {
        self.cells.len() / self.columns.len()
    }

    pub(crate) fn rows(&self) -> impl Iterator<Item = RowCells<'_>> {
        (0..self.cells.len())
            .step_by(self.columns.len())
            .map(|first_cell| RowCells {
                batch: self,
                first_cell,
            })
    }

    pub(crate) fn decode<T>(
        &self,
        decode: impl FnMut(RowCells<'_>) -> Result<T>,
    ) -> Result<Vec<T>> {
        self.rows().map(decode).collect()
    }
}

/// A copied row. Its cells convert like those of a [`Row`], errors included.
#[derive(Clone, Copy)]
pub(crate) struct RowCells<'a> {
    batch: &'a RowBatch,
    first_cell: usize,
}

impl<'a> RowCells<'a> {
    fn value(self, column: usize) -> ValueRef<'a> {
        assert!(column < self.batch.columns.len(), "a column of the row");
        self.batch.value(self.first_cell + column)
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
    map_rows(
        connection,
        table,
        scan_id,
        |batch| {
            let mut records = Vec::new();
            for row in batch.rows() {
                records.extend(decode(row)?);
            }
            Ok(records)
        },
        Vec::new(),
        |records, mut batch| {
            records.append(&mut batch);
            Ok(())
        },
    )
}

/// Maps the rows of `scan_id` in storage order, a batch at a time and on
/// several threads when there are enough rows, and consumes the results in that
/// order.
pub(crate) fn map_rows<R: Send, O: Send>(
    connection: &Connection,
    table: &RecordTable,
    scan_id: &str,
    map: impl Fn(&RowBatch) -> Result<R> + Sync,
    mut output: O,
    mut consume: impl FnMut(&mut O, R) -> Result<()> + Send,
) -> Result<O> {
    let Some((first, last)) = rowid_range(connection, table.name, scan_id)? else {
        return Ok(output);
    };
    let columns = table.column_list();
    let read = |connection: &Connection,
                rowids: (i64, i64),
                hand_over: &mut dyn FnMut(RowBatch) -> Result<()>| {
        in_batches(table, hand_over, |visit| {
            visit_rows_between(connection, table.name, &columns, scan_id, rowids, visit)
        })
    };
    let rows = usize::try_from(last.abs_diff(first)).unwrap_or(usize::MAX);
    // Mapping takes longer than reading, so fewer connections than mapping
    // threads would be slower than one connection.
    let readers = if connections_for(rows) < thread_count(rows) {
        Readers::default()
    } else {
        open_readers(connection, scan_id, rows)
    };
    if readers.is_empty() {
        return produce_then_map(
            rows,
            |hand_over| read(connection, (first, last), hand_over),
            |batch| map(&batch),
            output,
            consume,
        );
    }
    let parts = read_parts(connection, readers, (first, last), |connection, rowids| {
        let mut results = Vec::new();
        read(connection, rowids, &mut |batch| {
            results.push(map(&batch)?);
            Ok(())
        })?;
        Ok(results)
    })?;
    let mut results = parts.into_iter().flatten();
    results.try_for_each(|result| consume(&mut output, result))?;
    Ok(output)
}

/// Reads the rows for which `condition` holds, once for each of `parameters`,
/// and decodes them.
pub(crate) fn select_records<T, P: Params>(
    connection: &Connection,
    table: &RecordTable,
    condition: &str,
    parameters: impl IntoIterator<Item = P>,
    mut decode: impl FnMut(RowCells<'_>) -> Result<T>,
) -> Result<Vec<T>> {
    let mut records = Vec::new();
    select_batches(connection, table, condition, parameters, &mut |batch| {
        records.append(&mut batch.decode(&mut decode)?);
        Ok(())
    })?;
    Ok(records)
}

/// [`select_records`], decoding on several threads when the table is large.
pub(crate) fn select_many_records<T: Send, P: Params>(
    connection: &Connection,
    table: &RecordTable,
    condition: &str,
    parameters: impl IntoIterator<Item = P>,
    decode: impl Fn(RowCells<'_>) -> Result<T> + Sync,
) -> Result<Vec<T>> {
    produce_then_map(
        most_rows(connection, table)?,
        |hand_over| select_batches(connection, table, condition, parameters, hand_over),
        |batch| batch.decode(&decode),
        Vec::new(),
        |records, mut batch| {
            records.append(&mut batch);
            Ok(())
        },
    )
}

fn select_batches<P: Params>(
    connection: &Connection,
    table: &RecordTable,
    condition: &str,
    parameters: impl IntoIterator<Item = P>,
    hand_over: &mut dyn FnMut(RowBatch) -> Result<()>,
) -> Result<()> {
    let mut statement = connection.prepare_cached(&table.select(condition))?;
    in_batches(table, hand_over, |visit| {
        for parameters in parameters {
            let mut rows = statement.query(parameters)?;
            while let Some(row) = rows.next()? {
                visit(row)?;
            }
        }
        Ok(())
    })
}

/// At least the number of rows of `table`, known without counting them.
pub(crate) fn most_rows(connection: &Connection, table: &RecordTable) -> Result<usize> {
    let last = connection
        .prepare_cached(&format!("SELECT ifnull(max(rowid), 0) FROM {}", table.name))?
        .query_row([], |row| row.get::<_, i64>(0))?;
    Ok(usize::try_from(last).unwrap_or_default())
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
    let ordered = format!("scan_id=?1 {filter} ORDER BY {}", table.key);
    produce_then_map(
        most_rows(connection, table)?,
        |hand_over| select_batches(connection, table, &ordered, [[scan_id]], hand_over),
        |batch| map(&batch),
        output,
        consume,
    )
}

/// A batch ends with the row whose values reach this many bytes, so that the
/// batches in flight, and what is made of them, stay small when the rows are
/// large.
const BATCH_BYTES: usize = 16 * 1024;

fn in_batches(
    table: &RecordTable,
    hand_over: &mut dyn FnMut(RowBatch) -> Result<()>,
    visit_rows: impl FnOnce(&mut dyn FnMut(&Row<'_>) -> Result<()>) -> Result<()>,
) -> Result<()> {
    let mut batch = RowBatch::new(table);
    let visited = visit_rows(&mut |row| {
        batch.push(row)?;
        if batch.len() == CHUNK_ITEMS || batch.value_bytes() >= BATCH_BYTES {
            let successor = batch.successor();
            hand_over(std::mem::replace(&mut batch, successor))?;
        }
        Ok(())
    });
    // The rows before a failure may hold an earlier one.
    hand_over(batch)?;
    visited
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_batch_returns_the_values_of_every_row() -> Result<()> {
        const TABLE: RecordTable = RecordTable {
            name: "rows",
            columns: &["value", "text"],
            key: "value",
        };
        let connection = Connection::open_in_memory()?;
        connection.execute_batch(
            "CREATE TABLE rows (value, text);
             INSERT INTO rows VALUES
                 (1, 'same'), (1, 'same'), ('1', 'other'), (x'31', 'other'), (NULL, ''),
                 (0.0, 'same'), (-0.0, 'same'), (-0.0, 'same'), (0, NULL), (NULL, NULL);",
        )?;
        let mut statement = connection.prepare("SELECT value, text FROM rows ORDER BY rowid")?;
        let mut batch = RowBatch::new(&TABLE);
        let mut expected = Vec::new();
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            batch.push(row)?;
            for column in 0..2 {
                expected.push(format!("{:?}", row.get_ref(column)?));
            }
        }
        let found = batch
            .rows()
            .flat_map(|row| (0..2).map(move |column| format!("{:?}", row.value(column))))
            .collect::<Vec<_>>();
        assert_eq!(found, expected);
        assert!(expected.contains(&"Real(-0.0)".to_owned()));
        Ok(())
    }
}
