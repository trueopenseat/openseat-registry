//! Many rows in few statements (E09 story 3). Each backend takes them the
//! way that is cheap for it: SQLite as `VALUES` with a parameter per cell,
//! Postgres as one JSON parameter (planning a statement of thousands of
//! parameters costs it more than reading the JSON). Neither depends on how
//! many rows there are for its limit of parameters: 32 766 on SQLite,
//! 65 535 on Postgres.

use super::{Backend, SqlStore, map_error};
use crate::repo::StoreResult;
use serde_json::{Map, Value};
use sqlx::{Any, Transaction};
use std::fmt::Write as _;

/// Parameters of one SQLite statement, at most.
const PARAMETERS: usize = 2_000;
/// Rows and bytes of JSON of one Postgres statement, at most; a single row
/// larger than that has a statement of its own.
const ROWS: usize = 2_000;
const BYTES: usize = 4 << 20;

/// A column's type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Text,
    Int,
}

/// A value of a row; `None` is `NULL`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Cell {
    Text(Option<String>),
    Int(Option<i64>),
}

impl Cell {
    pub(crate) fn text(t: impl Into<String>) -> Self {
        Self::Text(Some(t.into()))
    }

    pub(crate) fn int(n: i64) -> Self {
        Self::Int(Some(n))
    }
}

/// The rows to write, laid out before their transaction begins, so that
/// nothing waits for it.
pub(crate) enum Rows {
    /// Rows of cells, per statement.
    Values(Vec<Vec<Vec<Cell>>>),
    /// A JSON array of rows, per statement.
    Json(Vec<String>),
}

impl Rows {
    pub(crate) fn of(store: &SqlStore, rows: Vec<Vec<Cell>>) -> Self {
        match store.backend {
            Backend::Sqlite => {
                let per = rows.first().map_or(1, |r| (PARAMETERS / r.len()).max(1));
                let mut out = Vec::with_capacity(rows.len().div_ceil(per));
                let mut rows = rows.into_iter().peekable();
                while rows.peek().is_some() {
                    out.push(rows.by_ref().take(per).collect());
                }
                Self::Values(out)
            }
            Backend::Postgres => {
                let mut out = Vec::new();
                let (mut text, mut n) = (String::new(), 0);
                for row in rows {
                    if n == ROWS || text.len() >= BYTES {
                        text.push(']');
                        out.push(std::mem::take(&mut text));
                        n = 0;
                    }
                    let row: Map<String, Value> = row
                        .into_iter()
                        .enumerate()
                        .filter_map(|(i, c)| {
                            let v = match c {
                                Cell::Text(t) => Value::from(t?),
                                Cell::Int(n) => Value::from(n?),
                            };
                            Some((format!("c{i}"), v))
                        })
                        .collect();
                    text.push(if n == 0 { '[' } else { ',' });
                    let _ = write!(text, "{}", Value::Object(row));
                    n += 1;
                }
                if n > 0 {
                    text.push(']');
                    out.push(text);
                }
                Self::Json(out)
            }
        }
    }
}

/// Inserts `rows`, laid out for `table`'s `columns` in their order, with
/// `on_conflict` as each statement's `ON CONFLICT` clause.
pub(crate) async fn insert(
    tx: &mut Transaction<'static, Any>,
    table: &str,
    columns: &[(&str, Kind)],
    rows: Rows,
    on_conflict: &str,
) -> StoreResult<()> {
    let names: Vec<&str> = columns.iter().map(|(n, _)| *n).collect();
    let names = names.join(", ");
    match rows {
        Rows::Values(statements) => {
            // Unnamed parameters: SQLite looks a named one up among all
            // the others.
            let one = format!("({})", vec!["?"; columns.len()].join(", "));
            let full = PARAMETERS / columns.len();
            for rows in statements {
                let whole = rows.len() == full;
                let sql = format!(
                    "INSERT INTO {table} ({names}) VALUES {} {on_conflict}",
                    vec![one.as_str(); rows.len()].join(", ")
                );
                let mut q = sqlx::query(sqlx::AssertSqlSafe(sql));
                for cell in rows.into_iter().flatten() {
                    q = match cell {
                        Cell::Text(t) => q.bind(t),
                        Cell::Int(n) => q.bind(n),
                    };
                }
                // Only the statement that comes again is kept prepared.
                q.persistent(whole)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_error)?;
            }
        }
        Rows::Json(statements) => {
            let mut record = String::new();
            let mut cells = String::new();
            for (i, (_, kind)) in columns.iter().enumerate() {
                let sep = if i == 0 { "" } else { ", " };
                let kind = match kind {
                    Kind::Text => "TEXT",
                    Kind::Int => "BIGINT",
                };
                let _ = write!(record, "{sep}c{i} {kind}");
                let _ = write!(cells, "{sep}r.c{i}");
            }
            let sql = format!(
                "INSERT INTO {table} ({names})
                 SELECT {cells} FROM json_to_recordset($1::json) AS r({record}) {on_conflict}"
            );
            for json in statements {
                sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                    .bind(json)
                    .execute(&mut **tx)
                    .await
                    .map_err(map_error)?;
            }
        }
    }
    Ok(())
}
