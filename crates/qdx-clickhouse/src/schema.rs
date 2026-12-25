//! The reads of the server's `system` catalog: its version, its databases, and the tables
//! and columns of each.

use std::collections::BTreeMap;
use std::time::Instant;

use qdx_core::{
    ConnectionHealth, ContainerKind, ContainerNode, DataValue, FieldInfo, NamespaceKind,
    NamespaceNode, ObjectSchema, ObjectStats, QdxError, Result, SchemaTree,
};

use crate::client::{
    Decoded, Endpoint, MAX_CATALOG_ROWS, METADATA_TIMEOUT_MS, Request, decode, is_nullable,
};

/// The databases that hold the server's own catalog. They are left out of the schema tree
/// unless the profile asks for every database.
pub(crate) const HIDDEN_DATABASES: &[&str] =
    &["system", "INFORMATION_SCHEMA", "information_schema"];

/// Ends the statements of this module, so that each answers in `JSONCompact` on its own.
const FORMAT: &str = "FORMAT JSONCompact";

/// Asks the server for its version.
pub(crate) async fn health_check(endpoint: &Endpoint, database: &str) -> Result<ConnectionHealth> {
    let start = Instant::now();
    let decoded = catalog(
        endpoint,
        database,
        &format!("SELECT version() {FORMAT}"),
        &[],
        1,
    )
    .await?;
    let driver_version = decoded
        .rows
        .first()
        .and_then(|row| row.first())
        .map(DataValue::to_display_string)
        .unwrap_or_default();
    Ok(ConnectionHealth {
        driver_version,
        latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Lists the databases a profile is shown: every one but the server's own, unless the
/// profile asks for all of them.
pub(crate) async fn list_databases(
    endpoint: &Endpoint,
    database: &str,
    show_all_databases: bool,
) -> Result<Vec<String>> {
    let decoded = catalog(
        endpoint,
        database,
        &format!("SELECT name FROM system.databases ORDER BY name {FORMAT}"),
        &[],
        MAX_CATALOG_ROWS,
    )
    .await?;
    Ok(decoded
        .rows
        .iter()
        .filter_map(|row| text(row.first()))
        .filter(|name| show_all_databases || !is_hidden(name))
        .collect())
}

/// The databases with their tables and views, in name order.
pub(crate) async fn introspect_schema(
    endpoint: &Endpoint,
    database: &str,
    show_all_databases: bool,
) -> Result<SchemaTree> {
    let db_trimmed = database.trim();
    let (sql, params): (String, Vec<(&str, &str)>) = if !show_all_databases && !db_trimmed.is_empty()
    {
        (
            format!(
                "SELECT database, name, engine, total_rows FROM system.tables WHERE database = \
                 {{database:String}} ORDER BY database, name {FORMAT}"
            ),
            vec![("database", db_trimmed)],
        )
    } else {
        (
            format!(
                "SELECT database, name, engine, total_rows FROM system.tables ORDER BY database, \
                 name {FORMAT}"
            ),
            Vec::new(),
        )
    };
    let decoded = catalog(endpoint, database, &sql, &params, MAX_CATALOG_ROWS).await?;
    let mut by_database: BTreeMap<String, Vec<ContainerNode>> = BTreeMap::new();
    for row in &decoded.rows {
        let (Some(row_db), Some(name)) = (text(row.first()), text(row.get(1))) else {
            continue;
        };
        if !show_all_databases && (is_hidden(&row_db) || (!db_trimmed.is_empty() && row_db != db_trimmed)) {
            continue;
        }
        by_database
            .entry(row_db)
            .or_default()
            .push(ContainerNode {
                kind: container_kind(text(row.get(2)).as_deref()),
                estimated_rows: number(row.get(3)),
                name,
            });
    }
    Ok(SchemaTree {
        namespaces: by_database
            .into_iter()
            .map(|(name, containers)| NamespaceNode {
                name,
                kind: NamespaceKind::Database,
                containers,
            })
            .collect(),
    })
}

/// The columns of one table or view, with the key columns it is sorted by.
pub(crate) async fn describe_object(
    endpoint: &Endpoint,
    namespace: &str,
    name: &str,
) -> Result<ObjectSchema> {
    let params = [("database", namespace), ("table", name)];
    let columns = catalog(
        endpoint,
        namespace,
        &format!(
            "SELECT name, type, default_expression, comment, is_in_primary_key FROM \
             system.columns WHERE database = {{database:String}} AND table = {{table:String}} \
             ORDER BY position {FORMAT}"
        ),
        &params,
        MAX_CATALOG_ROWS,
    )
    .await?;
    if columns.received == 0 {
        return Err(QdxError::Query(format!(
            "object '{namespace}.{name}' has no columns: it does not exist, or this profile may \
             not read it"
        )));
    }
    let table = catalog(
        endpoint,
        namespace,
        &format!(
            "SELECT engine, total_rows FROM system.tables WHERE database = {{database:String}} \
             AND name = {{table:String}} {FORMAT}"
        ),
        &params,
        1,
    )
    .await?;
    let (kind, estimated_rows) = match table.rows.first() {
        Some(row) => (
            container_kind(text(row.first()).as_deref()),
            number(row.get(1)),
        ),
        None => (ContainerKind::Table, None),
    };
    let fields: Vec<FieldInfo> = columns
        .rows
        .iter()
        .filter_map(|row| {
            let data_type = text(row.get(1))?;
            Some(FieldInfo {
                is_primary_key: flag(row.get(4)),
                nullable: is_nullable(&data_type),
                default_value: text(row.get(2)).filter(|value| !value.is_empty()),
                comment: text(row.get(3)).filter(|value| !value.is_empty()),
                name: text(row.first())?,
                data_type,
            })
        })
        .collect();
    let primary_key = fields
        .iter()
        .filter(|field| field.is_primary_key)
        .map(|field| field.name.clone())
        .collect();
    Ok(ObjectSchema {
        namespace: namespace.to_string(),
        name: name.to_string(),
        kind,
        fields,
        primary_key,
        foreign_keys: Vec::new(),
        indexes: Vec::new(),
        estimated_rows,
        sampled_docs: None,
    })
}

/// How many rows `namespace.name` holds and how much space they take.
pub(crate) async fn object_stats(
    endpoint: &Endpoint,
    namespace: &str,
    name: &str,
) -> Result<ObjectStats> {
    let params = [("database", namespace), ("table", name)];
    let decoded = catalog(
        endpoint,
        namespace,
        &format!(
            "SELECT total_rows, total_bytes FROM system.tables WHERE database = \
             {{database:String}} AND name = {{table:String}} {FORMAT}"
        ),
        &params,
        1,
    )
    .await?;
    let Some(row) = decoded.rows.first() else {
        return Err(QdxError::Query(format!(
            "object '{namespace}.{name}' was not found"
        )));
    };
    let bytes = number(row.get(1));
    Ok(ObjectStats {
        namespace: namespace.to_string(),
        name: name.to_string(),
        estimated_rows: number(row.first()),
        table_size_bytes: bytes,
        index_size_bytes: None,
        total_size_bytes: bytes,
    })
}

/// Runs one of the fixed statements the catalog is read with, and returns its rows. `params`
/// are sent as ClickHouse query parameters: no name is ever spliced into the statement text.
async fn catalog(
    endpoint: &Endpoint,
    database: &str,
    sql: &str,
    params: &[(&str, &str)],
    max_rows: usize,
) -> Result<Decoded> {
    let request = Request::new(sql, database, METADATA_TIMEOUT_MS, max_rows)
        .readonly()
        .with_params(params);
    let reply = endpoint.send(&request).await?;
    decode(&reply.body, max_rows)?.ok_or_else(|| {
        QdxError::Query("ClickHouse sent no result set for a read of its catalog".into())
    })
}

/// The kind of object an engine builds.
fn container_kind(engine: Option<&str>) -> ContainerKind {
    match engine {
        Some("View" | "LiveView" | "WindowView") => ContainerKind::View,
        Some("MaterializedView") => ContainerKind::MaterializedView,
        _ => ContainerKind::Table,
    }
}

fn is_hidden(database: &str) -> bool {
    HIDDEN_DATABASES
        .iter()
        .any(|hidden| database.eq_ignore_ascii_case(hidden))
}

/// The text of a cell that holds one.
fn text(cell: Option<&DataValue>) -> Option<String> {
    match cell {
        Some(DataValue::String(text)) => Some(text.clone()),
        _ => None,
    }
}

/// The whole number in a cell that holds one, or `None` for a cell the server left empty.
fn number(cell: Option<&DataValue>) -> Option<u64> {
    match cell {
        Some(DataValue::Int(number)) => u64::try_from(*number).ok(),
        Some(DataValue::Decimal(number)) => number.parse().ok(),
        Some(DataValue::Float(number)) if *number >= 0.0 => Some(*number as u64),
        _ => None,
    }
}

fn flag(cell: Option<&DataValue>) -> bool {
    match cell {
        Some(DataValue::Bool(flag)) => *flag,
        Some(DataValue::Int(number)) => *number != 0,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engines_and_databases_are_sorted_into_kinds() {
        for (engine, kind) in [
            ("MergeTree", ContainerKind::Table),
            ("Distributed", ContainerKind::Table),
            ("View", ContainerKind::View),
            ("LiveView", ContainerKind::View),
            ("MaterializedView", ContainerKind::MaterializedView),
        ] {
            assert_eq!(container_kind(Some(engine)), kind, "{engine}");
        }
        assert_eq!(container_kind(None), ContainerKind::Table);
        for hidden in [
            "system",
            "SYSTEM",
            "information_schema",
            "INFORMATION_SCHEMA",
        ] {
            assert!(is_hidden(hidden), "{hidden}");
        }
        assert!(!is_hidden("analytics"));
    }

    #[test]
    fn cells_are_read_by_what_they_hold() {
        assert_eq!(
            text(Some(&DataValue::String("x".into()))).as_deref(),
            Some("x")
        );
        assert_eq!(text(Some(&DataValue::Int(1))), None);
        assert_eq!(number(Some(&DataValue::Int(-1))), None);
        assert_eq!(
            number(Some(&DataValue::Decimal("18446744073709551615".into()))),
            Some(u64::MAX)
        );
        assert_eq!(number(Some(&DataValue::Float(2.5))), Some(2));
        assert!(flag(Some(&DataValue::Int(1))) && !flag(Some(&DataValue::Int(0))));
        assert!(!flag(None));
    }
}
