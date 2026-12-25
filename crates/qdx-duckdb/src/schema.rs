//! Reading the structure of the database: its objects, and their columns, keys and indexes.
//!
//! Everything here is driver-authored SQL with every name passed as a bound parameter, run
//! under the read-only rules of the connection ([`Slot::read`]). The objects are those of the
//! database the connection opened (`current_database()`): its schemas are the namespaces, and
//! nothing of the engine's own `system` and `temp` catalogs is listed.

use std::sync::Arc;
use std::time::Instant;

use duckdb::Connection;
use duckdb::types::Value as DuckValue;
use qdx_core::{
    ConnectionHealth, ContainerKind, ContainerNode, FieldInfo, ForeignKeyInfo, IndexInfo,
    JoinSuggestion, NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats, QdxError, Result,
    SchemaTree,
};

use crate::conn::{METADATA_TIMEOUT_MS, OpError, OpResult, Slot};
use crate::query::{json_of, qualified, qualified_column};

/// Most join suggestions reported.
const MAX_JOIN_SUGGESTIONS: usize = 100;

/// The index type DuckDB builds: every explicit index is an ART.
const ART_INDEX: &str = "ART";

/// Answers with the version of DuckDB that runs the database and how long that took.
pub(crate) async fn health_check(slot: &Arc<Slot>) -> Result<ConnectionHealth> {
    let start = Instant::now();
    let version = slot
        .read(METADATA_TIMEOUT_MS, |conn| {
            Ok(conn.query_row("SELECT version()", [], |row| row.get::<_, String>(0))?)
        })
        .await?;
    Ok(ConnectionHealth {
        driver_version: format!("DuckDB {version}"),
        latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Lists the databases the connection holds, other than the engine's own.
pub(crate) async fn list_databases(slot: &Arc<Slot>) -> Result<Vec<String>> {
    slot.read(METADATA_TIMEOUT_MS, |conn| {
        let mut stmt = conn.prepare(
            "SELECT database_name FROM duckdb_databases() WHERE NOT internal ORDER BY database_name",
        )?;
        let names = stmt.query_map([], |row| row.get::<_, String>(0))?;
        names
            .collect::<duckdb::Result<Vec<_>>>()
            .map_err(OpError::from)
    })
    .await
}

/// Lists the schemas of the database, each with its tables and views.
pub(crate) async fn introspect_schema(slot: &Arc<Slot>) -> Result<SchemaTree> {
    slot.read(METADATA_TIMEOUT_MS, |conn| namespaces(conn))
        .await
}

/// Every user schema of the database, in order, with the tables and then the views each one
/// holds (a schema with nothing in it is still listed). What the engine keeps for itself
/// (`system`, `temp`, and the internal schemas) is left out.
fn namespaces(conn: &Connection) -> OpResult<SchemaTree> {
    let mut schemas_stmt = conn.prepare(
        "SELECT schema_name FROM duckdb_schemas() \
         WHERE database_name = current_database() \
           AND (NOT internal OR schema_name = 'main') \
         ORDER BY schema_name",
    )?;
    let schemas = schemas_stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<duckdb::Result<Vec<_>>>()
        .map_err(OpError::from)?;
    drop(schemas_stmt);
    let containers = containers(conn)?;
    let namespaces = schemas
        .into_iter()
        .map(|schema| {
            let held = containers.iter().filter(|(held, _)| *held == schema);
            let containers = held
                .map(|(_, container)| container.clone())
                .collect::<Vec<_>>();
            NamespaceNode {
                kind: NamespaceKind::Schema,
                name: schema,
                containers,
            }
        })
        .collect();
    Ok(SchemaTree { namespaces })
}

/// The tables and then the views of every user schema, each run ordered by schema and name.
fn containers(conn: &Connection) -> OpResult<Vec<(String, ContainerNode)>> {
    let mut out = Vec::new();
    for (source, object, kind) in [
        ("duckdb_tables", "table_name", ContainerKind::Table),
        ("duckdb_views", "view_name", ContainerKind::View),
    ] {
        // DuckDB keeps the row count of every table; a view has none of its own, and the
        // column stands in so that both reads have the same shape.
        let size = if kind == ContainerKind::Table {
            "estimated_size"
        } else {
            "CAST(NULL AS BIGINT) AS estimated_size"
        };
        let mut stmt = conn.prepare(&format!(
            "SELECT schema_name, {object}, {size} FROM {source}() \
             WHERE database_name = current_database() AND NOT temporary \
               AND (NOT internal OR schema_name = 'main') \
             ORDER BY schema_name, {object}"
        ))?;
        let rows = stmt.query_map([], |row| {
            let estimated_rows = row
                .get::<_, Option<i64>>(2)
                .ok()
                .flatten()
                .and_then(|size| u64::try_from(size.max(0)).ok());
            Ok((
                row.get::<_, String>(0)?,
                ContainerNode {
                    name: row.get(1)?,
                    kind,
                    estimated_rows,
                },
            ))
        })?;
        for row in rows {
            out.push(row?);
        }
    }
    Ok(out)
}

/// Describes one table or view: its columns, primary key, foreign keys and indexes.
pub(crate) async fn describe_object(
    slot: &Arc<Slot>,
    namespace: &str,
    name: &str,
) -> Result<ObjectSchema> {
    let namespace = namespace.to_string();
    let name = name.to_string();
    slot.read(METADATA_TIMEOUT_MS, move |conn| {
        describe(conn, &namespace, &name)
    })
    .await
}

/// Refuses a namespace that is not a schema of the database.
pub(crate) fn ensure_schema(conn: &Connection, namespace: &str) -> OpResult<()> {
    if schema_exists(conn, namespace)? {
        return Ok(());
    }
    Err(QdxError::Query(format!(
        "unknown schema '{namespace}': it is not a schema of this DuckDB database"
    ))
    .into())
}

/// Lets a query asked for one row answer with none (the extension trait of rusqlite).
trait OptionalRow {
    type Value;
    fn optional_(self) -> duckdb::Result<Option<Self::Value>>;
}

impl<T> OptionalRow for duckdb::Result<T> {
    type Value = T;

    fn optional_(self) -> duckdb::Result<Option<T>> {
        optional(self)
    }
}

/// A query that was asked for one row, as `None` when it returned none.
fn optional<T>(queried: duckdb::Result<T>) -> duckdb::Result<Option<T>> {
    match queried {
        Ok(value) => Ok(Some(value)),
        Err(duckdb::Error::QueryReturnedNoRows) => Ok(None),
        Err(err) => Err(err),
    }
}

fn schema_exists(conn: &Connection, namespace: &str) -> OpResult<bool> {
    let count: i64 = conn.query_row(
        "SELECT count(*) FROM duckdb_schemas() \
         WHERE database_name = current_database() AND lower(schema_name) = lower(?1)",
        [namespace],
        |row| row.get(0),
    )?;
    Ok(count > 0)
}

/// The kind of the object called `name` in `namespace`, with the schema and name as the
/// database spells them; `None` when there is no such table or view.
fn object_kind(
    conn: &Connection,
    namespace: &str,
    name: &str,
) -> OpResult<Option<(ContainerKind, String, String)>> {
    for (source, object, kind) in [
        ("duckdb_tables", "table_name", ContainerKind::Table),
        ("duckdb_views", "view_name", ContainerKind::View),
    ] {
        let found: Option<(String, String)> = conn
            .query_row(
                &format!(
                    "SELECT schema_name, {object} FROM {source}() \
                     WHERE database_name = current_database() AND NOT temporary \
                       AND lower(schema_name) = lower(?1) AND lower({object}) = lower(?2)"
                ),
                [namespace, name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional_()?;
        if let Some((schema, name)) = found {
            return Ok(Some((kind, schema, name)));
        }
    }
    Ok(None)
}

fn describe(conn: &Connection, namespace: &str, name: &str) -> OpResult<ObjectSchema> {
    ensure_schema(conn, namespace)?;
    let (kind, namespace, name) = object_kind(conn, namespace, name)?
        .ok_or_else(|| QdxError::Query(format!("object '{namespace}.{name}' not found")))?;

    let mut fields = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT column_name, data_type, is_nullable, column_default, comment \
             FROM duckdb_columns() \
             WHERE database_name = current_database() AND schema_name = ?1 AND table_name = ?2 \
               AND NOT internal \
             ORDER BY column_index",
        )?;
        let rows = stmt.query_map([&namespace, &name], |row| {
            Ok(FieldInfo {
                name: row.get(0)?,
                data_type: row.get::<_, String>(1)?.trim().to_string(),
                nullable: row.get(2)?,
                default_value: row.get::<_, Option<String>>(3)?,
                is_primary_key: false,
                comment: row.get(4)?,
            })
        })?;
        for row in rows {
            fields.push(row?);
        }
    }

    let constraints = table_constraints(conn, &namespace, &name)?;
    let primary_key: Vec<String> = constraints
        .iter()
        .filter(|key| key.kind == "PRIMARY KEY")
        .flat_map(|key| key.columns.iter().cloned())
        .collect();
    for field in &mut fields {
        field.is_primary_key = primary_key
            .iter()
            .any(|column| column.eq_ignore_ascii_case(&field.name));
    }

    let mut foreign_keys = Vec::new();
    for key in constraints.iter().filter(|key| key.kind == "FOREIGN KEY") {
        // A key spanning several columns is one reference per pair of columns.
        for (column, referenced) in key.columns.iter().zip(&key.referenced_columns) {
            let (referenced_schema, referenced_table) = parent_of(conn, &key.referenced_table)?;
            foreign_keys.push(ForeignKeyInfo {
                name: key.name.clone(),
                column: column.clone(),
                referenced_schema,
                referenced_table,
                referenced_column: referenced.clone(),
            });
        }
    }

    let mut indexes = Vec::new();
    {
        let mut stmt = conn.prepare(
            "SELECT index_name, expressions, is_unique, is_primary FROM duckdb_indexes() \
             WHERE database_name = current_database() AND schema_name = ?1 AND table_name = ?2 \
             ORDER BY index_name",
        )?;
        let rows = stmt.query_map([&namespace, &name], |row| {
            Ok(IndexInfo {
                name: row.get(0)?,
                columns: index_columns(&row.get::<_, String>(1)?),
                is_unique: row.get(2)?,
                is_primary: row.get(3)?,
                index_type: Some(ART_INDEX.into()),
            })
        })?;
        for row in rows {
            indexes.push(row?);
        }
    }
    // The indexes DuckDB keeps for the key constraints are not listed as indexes; the
    // constraints themselves say what they cover.
    for key in constraints
        .iter()
        .filter(|key| matches!(key.kind.as_str(), "PRIMARY KEY" | "UNIQUE"))
    {
        indexes.push(IndexInfo {
            name: key.name.clone(),
            columns: key.columns.clone(),
            is_unique: true,
            is_primary: key.kind == "PRIMARY KEY",
            index_type: None,
        });
    }

    let estimated_rows = if kind == ContainerKind::Table {
        table_size(conn, &namespace, &name)?
    } else {
        None
    };
    Ok(ObjectSchema {
        namespace: namespace.clone(),
        name: name.clone(),
        kind,
        fields,
        primary_key,
        foreign_keys,
        indexes,
        estimated_rows,
        sampled_docs: None,
    })
}

/// Counts nothing, reads what DuckDB keeps: the row count of a table. DuckDB records no
/// sizes per object, so none is reported.
pub(crate) async fn object_stats(
    slot: &Arc<Slot>,
    namespace: &str,
    name: &str,
) -> Result<ObjectStats> {
    let namespace = namespace.to_string();
    let name = name.to_string();
    slot.read(METADATA_TIMEOUT_MS, move |conn| {
        ensure_schema(conn, &namespace)?;
        let Some((kind, schema, table)) = object_kind(conn, &namespace, &name)? else {
            return Err(QdxError::Query(format!("object '{namespace}.{name}' not found")).into());
        };
        let estimated_rows = if kind == ContainerKind::Table {
            table_size(conn, &schema, &table)?
        } else {
            None
        };
        Ok(ObjectStats {
            namespace: schema,
            name: table,
            estimated_rows,
            table_size_bytes: None,
            index_size_bytes: None,
            total_size_bytes: None,
        })
    })
    .await
}

/// The rows of one table as DuckDB counts them.
fn table_size(conn: &Connection, schema: &str, table: &str) -> OpResult<Option<u64>> {
    let size: Option<i64> = conn
        .query_row(
            "SELECT estimated_size FROM duckdb_tables() \
             WHERE database_name = current_database() AND schema_name = ?1 AND table_name = ?2",
            [schema, table],
            |row| row.get(0),
        )
        .optional_()?;
    Ok(size.and_then(|size| u64::try_from(size.max(0)).ok()))
}

/// One constraint of a table: what it covers, and for a foreign key what it references.
struct Constraint {
    kind: String,
    name: String,
    columns: Vec<String>,
    /// The table a foreign key references, as the catalog spells it (a name, or
    /// `schema.table` when it is in another schema).
    referenced_table: Option<String>,
    referenced_columns: Vec<String>,
}

fn table_constraints(conn: &Connection, schema: &str, table: &str) -> OpResult<Vec<Constraint>> {
    let mut stmt = conn.prepare(
        "SELECT constraint_type, constraint_name, constraint_column_names, referenced_table, \
                referenced_column_names \
         FROM duckdb_constraints() \
         WHERE database_name = current_database() AND schema_name = ?1 AND table_name = ?2 \
         ORDER BY constraint_index",
    )?;
    let rows = stmt.query_map([schema, table], |row| {
        Ok(Constraint {
            kind: row.get(0)?,
            name: row.get(1)?,
            columns: string_list(&row.get::<_, DuckValue>(2)?),
            referenced_table: row.get(3)?,
            referenced_columns: string_list(&row.get::<_, DuckValue>(4)?),
        })
    })?;
    rows.collect::<duckdb::Result<Vec<_>>>()
        .map_err(OpError::from)
}

/// The schema and name of the table a foreign key references: a `schema.table` names both,
/// a bare name is looked up where it is, next to the referencing table first.
fn parent_of(conn: &Connection, referenced: &Option<String>) -> OpResult<(String, String)> {
    let referenced = referenced.clone().unwrap_or_default();
    let (named_schema, table) = match referenced.rsplit_once('.') {
        Some((schema, table)) => (Some(schema.to_string()), table.to_string()),
        None => (None, referenced),
    };
    if let Some(schema) = named_schema
        && schema_exists(conn, &schema)?
    {
        return Ok((schema, table));
    }
    let mut stmt = conn.prepare(
        "SELECT schema_name, table_name FROM duckdb_tables() \
         WHERE database_name = current_database() AND NOT temporary \
           AND (NOT internal OR schema_name = 'main') AND lower(table_name) = lower(?1) \
         ORDER BY schema_name",
    )?;
    let found: Option<(String, String)> = stmt
        .query_row([table.as_str()], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional_()?;
    Ok(found.unwrap_or_else(|| (String::new(), table)))
}

/// The elements of a list column as text, each as DuckDB prints it.
fn string_list(value: &DuckValue) -> Vec<String> {
    match value {
        DuckValue::List(items) | DuckValue::Array(items) => items
            .iter()
            .map(|item| match item {
                DuckValue::Text(text) => text.clone(),
                other => json_of(other).to_string(),
            })
            .collect(),
        DuckValue::Null => Vec::new(),
        other => vec![json_of(other).to_string()],
    }
}

/// The columns an index covers, read from the list the catalog prints: `['"name"']` and
/// `[id]` for a column, and an expression as the text of it. A quote around a name is
/// dropped, and a doubled quote inside one is a single quote.
fn index_columns(expressions: &str) -> Vec<String> {
    let inner = expressions
        .trim()
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(expressions);
    let mut columns = Vec::new();
    let mut current = String::new();
    let mut depth = 0usize;
    let mut chars = inner.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' | '"' => {
                let mut text = String::new();
                loop {
                    match chars.next() {
                        Some(next) if next == ch => {
                            if chars.peek() == Some(&ch) {
                                chars.next();
                                text.push(ch);
                            } else {
                                break;
                            }
                        }
                        Some(next) => text.push(next),
                        None => break,
                    }
                }
                // A quoted name is kept as the name, with its doubled quotes made single.
                // The catalog writes a name it had to quote as a string holding the quoted
                // name (`'"name"'`): the quotes go, a doubled one inside is made single.
                match text
                    .strip_prefix('"')
                    .and_then(|name| name.strip_suffix('"'))
                {
                    Some(name) if ch == '\'' => current.push_str(&name.replace("\"\"", "\"")),
                    _ => current.push_str(&text),
                }
            }
            '(' | '[' | '{' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '}' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => columns.push(std::mem::take(&mut current).trim().to_string()),
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        columns.push(current.trim().to_string());
    }
    columns
}

/// Suggests joins along the foreign keys of `object` in `namespace`, or of every table when
/// no object is named.
pub(crate) async fn suggest_joins(
    slot: &Arc<Slot>,
    namespace: Option<&str>,
    object: Option<&str>,
) -> Result<Vec<JoinSuggestion>> {
    let namespace = namespace.map(ToString::to_string);
    let object = object.map(ToString::to_string);
    slot.read(METADATA_TIMEOUT_MS, move |conn| {
        joins(conn, namespace.as_deref(), object.as_deref())
    })
    .await
}

fn joins(
    conn: &Connection,
    namespace: Option<&str>,
    object: Option<&str>,
) -> OpResult<Vec<JoinSuggestion>> {
    // Asked for a schema the database does not have, there is nothing to suggest.
    if let Some(namespace) = namespace.filter(|namespace| !namespace.is_empty())
        && !schema_exists(conn, namespace)?
    {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT schema_name, table_name, constraint_name, constraint_column_names, \
                referenced_table, referenced_column_names \
         FROM duckdb_constraints() \
         WHERE database_name = current_database() AND constraint_type = 'FOREIGN KEY' \
         ORDER BY schema_name, table_name, constraint_index",
    )?;
    let rows = stmt.query_map([], |row| {
        let place = (row.get::<_, String>(0)?, row.get::<_, String>(1)?);
        let key = Constraint {
            kind: "FOREIGN KEY".into(),
            name: row.get(2)?,
            columns: string_list(&row.get::<_, DuckValue>(3)?),
            referenced_table: row.get(4)?,
            referenced_columns: string_list(&row.get::<_, DuckValue>(5)?),
        };
        Ok((place, key))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let ((schema, table), key) = row?;
        let (parent_schema, parent) = parent_of(conn, &key.referenced_table)?;
        // Only the first column of a key spanning several joins anything by itself.
        let (Some(column), Some(referenced)) =
            (key.columns.first(), key.referenced_columns.first())
        else {
            continue;
        };
        let asked_for = |schema: &str, name: &str| {
            object.is_none_or(|object| object.eq_ignore_ascii_case(name))
                && namespace.is_none_or(|namespace| namespace.eq_ignore_ascii_case(schema))
        };
        if !asked_for(&schema, &table) && !asked_for(&parent_schema, &parent) {
            continue;
        }
        // A key whose parent table is missing joins nothing.
        if parent.is_empty() {
            continue;
        }
        out.push(JoinSuggestion {
            from_namespace: schema.clone(),
            from_object: table.clone(),
            from_field: column.clone(),
            to_namespace: parent_schema.clone(),
            to_object: parent.clone(),
            to_field: referenced.clone(),
            constraint_name: key.name.clone(),
            snippet: format!(
                "JOIN {} ON {} = {}",
                qualified(&parent_schema, &parent),
                qualified_column(&schema, &table, column),
                qualified_column(&parent_schema, &parent, referenced)
            ),
        });
    }
    out.truncate(MAX_JOIN_SUGGESTIONS);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_columns_are_read_from_the_catalog_list() {
        assert_eq!(index_columns("['\"name\"']"), ["name"]);
        assert_eq!(index_columns("[id]"), ["id"]);
        assert_eq!(
            index_columns("[(a + b), \"c\", lower(d)]"),
            ["(a + b)", "c", "lower(d)"]
        );
        assert_eq!(index_columns("[]"), Vec::<String>::new());
        assert_eq!(index_columns("['it''s']"), ["it's"]);
        // Text that is no list is kept as the one thing it says.
        assert_eq!(index_columns("x"), ["x"]);
    }

    #[test]
    fn lists_are_read_as_text() {
        assert_eq!(
            string_list(&DuckValue::List(vec![
                DuckValue::Text("id".into()),
                DuckValue::Int(2)
            ])),
            ["id", "2"]
        );
        assert_eq!(string_list(&DuckValue::Null), Vec::<String>::new());
    }
}
