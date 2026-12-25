//! Reading the structure of the database: its objects, and their columns, keys and indexes.
//!
//! Everything here is driver-authored SQL with every name passed as a bound parameter, run
//! under the read-only rules of the connection ([`Slot::read`]).

use std::sync::Arc;
use std::time::Instant;

use qdx_core::{
    ConnectionHealth, ContainerKind, ContainerNode, FieldInfo, ForeignKeyInfo, IndexInfo,
    JoinSuggestion, NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats, QdxError, Result,
    SchemaTree,
};
use rusqlite::{Connection, OptionalExtension};

use crate::NAMESPACE;
use crate::conn::{METADATA_TIMEOUT_MS, OpError, OpResult, Slot};
use crate::query::{qualified, qualified_column};

/// Most join suggestions reported.
const MAX_JOIN_SUGGESTIONS: usize = 100;

/// Answers with the version of SQLite that runs the database and how long that took.
pub(crate) async fn health_check(slot: &Arc<Slot>) -> Result<ConnectionHealth> {
    let start = Instant::now();
    let version = slot
        .read(METADATA_TIMEOUT_MS, |conn| {
            Ok(conn.query_row("SELECT sqlite_version()", [], |row| row.get::<_, String>(0))?)
        })
        .await?;
    Ok(ConnectionHealth {
        driver_version: format!("SQLite {version}"),
        latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Lists the tables and views of the database under its one schema.
pub(crate) async fn introspect_schema(slot: &Arc<Slot>) -> Result<SchemaTree> {
    let containers = slot
        .read(METADATA_TIMEOUT_MS, |conn| {
            let mut stmt = conn.prepare(
                "SELECT name, type FROM sqlite_master \
                 WHERE type IN ('table', 'view') AND substr(name, 1, 7) <> 'sqlite_' \
                 ORDER BY name",
            )?;
            let rows = stmt.query_map([], |row| {
                let kind = match row.get::<_, String>(1)?.as_str() {
                    "view" => ContainerKind::View,
                    _ => ContainerKind::Table,
                };
                Ok(ContainerNode {
                    name: row.get(0)?,
                    kind,
                    // SQLite keeps no row counts of its own, and counting every table on
                    // each refresh would read each one whole.
                    estimated_rows: None,
                })
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
                .map_err(OpError::from)
        })
        .await?;
    Ok(SchemaTree {
        namespaces: vec![NamespaceNode {
            name: NAMESPACE.into(),
            kind: NamespaceKind::Schema,
            containers,
        }],
    })
}

/// Describes one table or view: its columns, primary key, foreign keys and indexes.
pub(crate) async fn describe_object(slot: &Arc<Slot>, name: &str) -> Result<ObjectSchema> {
    let name = name.to_string();
    slot.read(METADATA_TIMEOUT_MS, move |conn| describe(conn, &name))
        .await
}

fn describe(conn: &Connection, name: &str) -> OpResult<ObjectSchema> {
    let kind = object_kind(conn, name)?
        .ok_or_else(|| QdxError::Query(format!("object '{NAMESPACE}.{name}' not found")))?;

    let fields = table_info(conn, name)?;
    let primary_key: Vec<String> = {
        let mut keyed: Vec<(i64, String)> = fields
            .iter()
            .filter(|column| column.field.is_primary_key)
            .map(|column| (column.pk_position, column.field.name.clone()))
            .collect();
        keyed.sort();
        keyed.into_iter().map(|(_, name)| name).collect()
    };

    let mut foreign_keys = Vec::new();
    for key in foreign_key_rows(conn, name)? {
        let referenced_column = referenced_column(conn, &key.parent, key.to.as_deref())?;
        foreign_keys.push(ForeignKeyInfo {
            // SQLite foreign keys are unnamed; this is the name PostgreSQL would give one.
            name: format!("fk_{}_{}", name, key.from),
            column: key.from.clone(),
            referenced_schema: NAMESPACE.into(),
            referenced_table: key.parent.clone(),
            referenced_column,
        });
    }

    let mut indexes = Vec::new();
    for (index_name, unique, origin) in index_list(conn, name)? {
        let columns = index_columns(conn, &index_name)?;
        indexes.push(IndexInfo {
            name: index_name,
            columns,
            is_unique: unique,
            is_primary: origin == "pk",
            // SQLite records where an index came from (`c`, `u`, `pk`), not what kind it is.
            index_type: None,
        });
    }

    let fields = fields.into_iter().map(|column| column.field).collect();
    Ok(ObjectSchema {
        namespace: NAMESPACE.into(),
        name: name.to_string(),
        kind,
        fields,
        primary_key,
        foreign_keys,
        indexes,
        estimated_rows: None,
        sampled_docs: None,
    })
}

/// Counts the rows of one table or view. SQLite keeps no size per object, so none is reported.
pub(crate) async fn object_stats(slot: &Arc<Slot>, name: &str) -> Result<ObjectStats> {
    let name = name.to_string();
    slot.read(METADATA_TIMEOUT_MS, move |conn| {
        if object_kind(conn, &name)?.is_none() {
            return Err(QdxError::Query(format!("object '{NAMESPACE}.{name}' not found")).into());
        }
        let sql = format!("SELECT COUNT(*) FROM {}", qualified(NAMESPACE, &name));
        let count: i64 = conn.query_row(&sql, [], |row| row.get(0))?;
        Ok(ObjectStats {
            namespace: NAMESPACE.into(),
            name,
            estimated_rows: Some(u64::try_from(count.max(0)).unwrap_or(0)),
            table_size_bytes: None,
            index_size_bytes: None,
            total_size_bytes: None,
        })
    })
    .await
}

/// The kind of the object called `name`, or `None` when the database has no such table or
/// view.
fn object_kind(conn: &Connection, name: &str) -> OpResult<Option<ContainerKind>> {
    let kind: Option<String> = conn
        .query_row(
            "SELECT type FROM sqlite_master WHERE name = ?1",
            [name],
            |row| row.get(0),
        )
        .optional()?;
    Ok(kind.map(|kind| match kind.as_str() {
        "view" => ContainerKind::View,
        _ => ContainerKind::Table,
    }))
}

/// One column of a table or view, with the position (counted from 1) it holds in the primary
/// key, or 0 when it is not part of it.
struct Column {
    field: FieldInfo,
    pk_position: i64,
}

/// The columns of `table` in their declared order, as `PRAGMA table_info` reports them.
fn table_info(conn: &Connection, table: &str) -> OpResult<Vec<Column>> {
    let mut stmt = conn.prepare(
        "SELECT name, type, \"notnull\", dflt_value, pk FROM pragma_table_info(?1) ORDER BY cid",
    )?;
    let rows = stmt.query_map([table], |row| {
        let pk_position: i64 = row.get(4)?;
        Ok(Column {
            field: FieldInfo {
                name: row.get(0)?,
                // A column may be declared without a type at all.
                data_type: row.get::<_, Option<String>>(1)?.unwrap_or_default(),
                // A key column of a `WITHOUT ROWID` table never holds NULL, whether or not
                // it says `NOT NULL`.
                nullable: row.get::<_, i64>(2)? == 0 && pk_position == 0,
                default_value: row.get(3)?,
                is_primary_key: pk_position > 0,
                comment: None,
            },
            pk_position,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(OpError::from)
}

/// One column of a foreign key of a table. A key spanning several columns has one row per
/// column, numbered by `seq` from 0.
struct ForeignKeyRow {
    seq: i64,
    parent: String,
    from: String,
    /// The column of the parent table the key points at, when the key names it.
    to: Option<String>,
}

fn foreign_key_rows(conn: &Connection, table: &str) -> OpResult<Vec<ForeignKeyRow>> {
    let mut stmt = conn.prepare(
        "SELECT seq, \"table\", \"from\", \"to\" FROM pragma_foreign_key_list(?1) ORDER BY id, seq",
    )?;
    let rows = stmt.query_map([table], |row| {
        Ok(ForeignKeyRow {
            seq: row.get(0)?,
            parent: row.get(1)?,
            from: row.get(2)?,
            to: row.get(3)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(OpError::from)
}

/// The column of `parent` a foreign key points at: the one it names, or else the parent's own
/// primary key (its first column), or its `rowid` when it declares none.
fn referenced_column(conn: &Connection, parent: &str, to: Option<&str>) -> OpResult<String> {
    if let Some(to) = to.filter(|to| !to.is_empty()) {
        return Ok(to.to_string());
    }
    Ok(table_info(conn, parent)?
        .into_iter()
        .filter(|column| column.field.is_primary_key)
        .min_by_key(|column| column.pk_position)
        .map(|column| column.field.name)
        .unwrap_or_else(|| "rowid".into()))
}

/// The indexes of `table`: each one's name, whether it is unique, and where SQLite says it
/// came from (`c` created, `u` a UNIQUE constraint, `pk` the primary key).
fn index_list(conn: &Connection, table: &str) -> OpResult<Vec<(String, bool, String)>> {
    let mut stmt =
        conn.prepare("SELECT name, \"unique\", origin FROM pragma_index_list(?1) ORDER BY seq")?;
    let rows = stmt.query_map([table], |row| {
        Ok((row.get(0)?, row.get::<_, i64>(1)? != 0, row.get(2)?))
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(OpError::from)
}

/// The indexed columns in their order inside the index. An index on an expression has no
/// column to name.
fn index_columns(conn: &Connection, index: &str) -> OpResult<Vec<String>> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")?;
    let names = stmt.query_map([index], |row| row.get::<_, Option<String>>(0))?;
    names
        .map(|name| Ok(name?.unwrap_or_else(|| "(expression)".into())))
        .collect::<rusqlite::Result<Vec<_>>>()
        .map_err(OpError::from)
}

/// Suggests joins along the foreign keys of `object`, or of every table when no object is
/// named; only the first column of a key spanning several takes part.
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
    // The database has one schema: asked for another, there is nothing to suggest.
    if namespace.is_some_and(|namespace| !namespace.eq_ignore_ascii_case(NAMESPACE)) {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND substr(name, 1, 7) <> 'sqlite_' ORDER BY name",
    )?;
    let tables = stmt
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let asked_for = |name: &str| object.is_none_or(|object| object.eq_ignore_ascii_case(name));
    let mut out = Vec::new();
    for table in &tables {
        for key in foreign_key_rows(conn, table)?
            .into_iter()
            .filter(|key| key.seq == 0)
        {
            if !asked_for(table) && !asked_for(&key.parent) {
                continue;
            }
            // A key whose parent table is missing (or belongs to SQLite itself) joins nothing.
            if !tables
                .iter()
                .any(|other| other.eq_ignore_ascii_case(&key.parent))
            {
                continue;
            }
            let to = referenced_column(conn, &key.parent, key.to.as_deref())?;
            out.push(JoinSuggestion {
                from_namespace: NAMESPACE.into(),
                from_object: table.clone(),
                from_field: key.from.clone(),
                to_namespace: NAMESPACE.into(),
                to_object: key.parent.clone(),
                to_field: to.clone(),
                // SQLite foreign keys are unnamed; this is the name PostgreSQL would give one.
                constraint_name: format!("fk_{table}_{}", key.from),
                snippet: format!(
                    "JOIN {} ON {} = {}",
                    qualified(NAMESPACE, &key.parent),
                    qualified_column(NAMESPACE, table, &key.from),
                    qualified_column(NAMESPACE, &key.parent, &to)
                ),
            });
        }
    }
    out.truncate(MAX_JOIN_SUGGESTIONS);
    Ok(out)
}
