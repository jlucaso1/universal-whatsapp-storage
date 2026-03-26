//! Shared SQL load/write helpers to reduce boilerplate across SQLite-based parsers
//! (whatsapp-rust and whatsmeow).

use rusqlite::Connection;
use tracing::debug;

/// Load a collection from a SQLite table, filtering by a single parameter.
/// Silently returns empty vec on query errors (graceful degradation for missing tables).
pub fn load_collection<T, P, F>(
    conn: &Connection,
    sql: &str,
    param: P,
    map_fn: F,
    table_name: &str,
) -> Vec<T>
where
    P: rusqlite::ToSql,
    F: FnMut(&rusqlite::Row) -> rusqlite::Result<Option<T>>,
{
    load_collection_inner(
        conn,
        sql,
        &[&param as &dyn rusqlite::ToSql],
        map_fn,
        table_name,
    )
}

/// Load a collection with no filter parameter (e.g., lid_mappings not scoped to device).
pub fn load_collection_no_param<T, F>(
    conn: &Connection,
    sql: &str,
    map_fn: F,
    table_name: &str,
) -> Vec<T>
where
    F: FnMut(&rusqlite::Row) -> rusqlite::Result<Option<T>>,
{
    load_collection_inner(conn, sql, &[], map_fn, table_name)
}

fn load_collection_inner<T, F>(
    conn: &Connection,
    sql: &str,
    params: &[&dyn rusqlite::ToSql],
    mut map_fn: F,
    table_name: &str,
) -> Vec<T>
where
    F: FnMut(&rusqlite::Row) -> rusqlite::Result<Option<T>>,
{
    let mut result = Vec::new();
    let Ok(mut stmt) = conn.prepare(sql) else {
        return result;
    };
    let Ok(rows) = stmt.query_map(params, |row| map_fn(row)) else {
        return result;
    };

    result.extend(rows.flatten().flatten());
    debug!("Loaded {} {} entries", result.len(), table_name);
    result
}

/// Write a collection to a SQLite table using a prepared INSERT statement.
/// The `bind_fn` maps each item + scope param to rusqlite params and executes.
pub fn write_collection<T, F>(
    conn: &Connection,
    sql: &str,
    items: &[T],
    mut bind_fn: F,
) -> crate::Result<()>
where
    F: FnMut(&mut rusqlite::Statement, &T) -> rusqlite::Result<usize>,
{
    let mut stmt = conn.prepare(sql)?;
    for item in items {
        bind_fn(&mut stmt, item)?;
    }
    Ok(())
}
