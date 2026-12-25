//! The reads of the server's `information_schema` catalog: its version, its databases, and
//! the tables, columns, keys and indexes of each.
//!
//! Names from the caller reach a statement only as literals built by [`literal`]: a quote is
//! doubled, and a backslash is written with `CHAR(92)`, because whether a backslash escapes
//! depends on the server's `sql_mode` (`NO_BACKSLASH_ESCAPES`), which qdx cannot see.

use std::time::Instant;

use qdx_core::{
    ConnectionHealth, ContainerKind, ContainerNode, DataValue, FieldInfo, ForeignKeyInfo,
    IndexInfo, JoinSuggestion, NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats, QdxError,
    Result, SchemaTree,
};

use crate::client::{
    MAX_CATALOG_ROWS, MAX_RESULT_BYTES, METADATA_TIMEOUT_MS, Outcome, Session, call,
};
use crate::decode::ByteBudget;

/// The databases that hold the server's own catalog and configuration. They are left out of
/// the schema tree unless the profile asks for every database.
pub(crate) const HIDDEN_DATABASES: &[&str] =
    &["information_schema", "mysql", "performance_schema", "sys"];

/// Whether `name` is one of [`HIDDEN_DATABASES`], however the server spells its case.
pub(crate) fn is_hidden_database(name: &str) -> bool {
    HIDDEN_DATABASES
        .iter()
        .any(|hidden| name.eq_ignore_ascii_case(hidden))
}

/// The SQL string literal for `value`, exact under either backslash reading of the server.
#[must_use]
pub(crate) fn literal(value: &str) -> String {
    let quoted = |part: &str| format!("'{}'", part.replace('\'', "''"));
    if !value.contains('\\') {
        return quoted(value);
    }
    let mut parts = Vec::new();
    for (ix, part) in value.split('\\').enumerate() {
        if ix > 0 {
            parts.push("CHAR(92)".to_string());
        }
        if !part.is_empty() {
            parts.push(quoted(part));
        }
    }
    format!("CONCAT({})", parts.join(", "))
}

/// Asks the server for its version.
pub(crate) async fn health_check(
    endpoint: &crate::client::Endpoint,
    database: Option<&str>,
) -> Result<ConnectionHealth> {
    let start = Instant::now();
    let rows = read(endpoint, database, "SELECT VERSION()", 1).await?;
    let driver_version = rows
        .first()
        .and_then(|row| row.first())
        .map(DataValue::to_display_string)
        .unwrap_or_default();
    Ok(ConnectionHealth {
        driver_version,
        latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
    })
}

/// Lists the databases the profile is shown: every one it may see but the server's own,
/// unless the profile asks for all of them.
pub(crate) async fn list_databases(
    endpoint: &crate::client::Endpoint,
    database: Option<&str>,
    show_all: bool,
) -> Result<Vec<String>> {
    let rows = read(endpoint, database, "SHOW DATABASES", MAX_CATALOG_ROWS).await?;
    Ok(rows
        .iter()
        .filter_map(|row| text(row.first()))
        .filter(|name| show_all || !is_hidden_database(name))
        .collect())
}

/// The databases with their tables and views, in name order.
pub(crate) async fn introspect_schema(
    endpoint: &crate::client::Endpoint,
    database: Option<&str>,
    show_all: bool,
) -> Result<SchemaTree> {
    let hidden = HIDDEN_DATABASES
        .iter()
        .map(|hidden| literal(hidden))
        .collect::<Vec<_>>()
        .join(", ");
    let scope = if show_all {
        String::new()
    } else if let Some(db) = database.map(str::trim).filter(|db| !db.is_empty()) {
        format!("WHERE TABLE_SCHEMA = {} ", literal(db))
    } else {
        format!("WHERE TABLE_SCHEMA NOT IN ({hidden}) ")
    };
    let rows = read(
        endpoint,
        database,
        &format!(
            "SELECT TABLE_SCHEMA, TABLE_NAME, TABLE_TYPE, TABLE_ROWS FROM \
             information_schema.TABLES {scope}ORDER BY TABLE_SCHEMA, TABLE_NAME"
        ),
        MAX_CATALOG_ROWS,
    )
    .await?;
    let mut namespaces: Vec<NamespaceNode> = Vec::new();
    for row in &rows {
        let (Some(schema), Some(name)) = (text(row.first()), text(row.get(1))) else {
            continue;
        };
        let container = ContainerNode {
            kind: container_kind(text(row.get(2)).as_deref()),
            estimated_rows: number(row.get(3)),
            name,
        };
        match namespaces.last_mut().filter(|last| last.name == schema) {
            Some(last) => last.containers.push(container),
            None => namespaces.push(NamespaceNode {
                name: schema,
                kind: NamespaceKind::Database,
                containers: vec![container],
            }),
        }
    }
    Ok(SchemaTree { namespaces })
}

/// The columns, keys and foreign keys of one table or view, with the indexes over it.
pub(crate) async fn describe_object(
    endpoint: &crate::client::Endpoint,
    namespace: &str,
    name: &str,
) -> Result<ObjectSchema> {
    let scope = format!(
        "TABLE_SCHEMA = {} AND TABLE_NAME = {}",
        literal(namespace),
        literal(name)
    );
    let columns = read(
        endpoint,
        Some(namespace),
        &format!(
            "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COLUMN_KEY, COLUMN_DEFAULT, \
             COLUMN_COMMENT FROM information_schema.COLUMNS WHERE {scope} ORDER BY \
             ORDINAL_POSITION"
        ),
        MAX_CATALOG_ROWS,
    )
    .await?;
    if columns.is_empty() {
        return Err(QdxError::Query(format!(
            "object '{namespace}.{name}' has no columns: it does not exist, or this profile may \
             not read it"
        )));
    }
    let table = read(
        endpoint,
        Some(namespace),
        &format!("SELECT TABLE_TYPE, TABLE_ROWS FROM information_schema.TABLES WHERE {scope}"),
        1,
    )
    .await?;
    let fields: Vec<FieldInfo> = columns
        .iter()
        .filter_map(|row| {
            Some(FieldInfo {
                is_primary_key: text(row.get(3)).is_some_and(|key| key == "PRI"),
                nullable: text(row.get(2)).is_some_and(|nullable| nullable == "YES"),
                default_value: text(row.get(4)),
                comment: text(row.get(5)).filter(|comment| !comment.is_empty()),
                data_type: text(row.get(1))?,
                name: text(row.first())?,
            })
        })
        .collect();
    let primary_key = fields
        .iter()
        .filter(|field| field.is_primary_key)
        .map(|field| field.name.clone())
        .collect();

    let stats = read(
        endpoint,
        Some(namespace),
        &format!(
            "SELECT INDEX_NAME, COLUMN_NAME, SEQ_IN_INDEX, NON_UNIQUE, INDEX_TYPE FROM \
             information_schema.STATISTICS WHERE {scope} ORDER BY INDEX_NAME, SEQ_IN_INDEX"
        ),
        MAX_CATALOG_ROWS,
    )
    .await?;
    let foreign_keys = read(
        endpoint,
        Some(namespace),
        &format!(
            "SELECT CONSTRAINT_NAME, COLUMN_NAME, ORDINAL_POSITION, REFERENCED_TABLE_SCHEMA, \
             REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM \
             information_schema.KEY_COLUMN_USAGE WHERE {scope} AND REFERENCED_TABLE_NAME IS NOT \
             NULL ORDER BY CONSTRAINT_NAME, ORDINAL_POSITION"
        ),
        MAX_CATALOG_ROWS,
    )
    .await?;
    let Some(row) = table.first() else {
        return Err(not_found(namespace, name));
    };
    Ok(ObjectSchema {
        namespace: namespace.to_string(),
        name: name.to_string(),
        kind: container_kind(text(row.first()).as_deref()),
        fields,
        primary_key,
        foreign_keys: foreign_keys
            .iter()
            .filter_map(|row| foreign_key(row))
            .collect(),
        indexes: indexes(stats),
        estimated_rows: number(row.get(1)),
        sampled_docs: None,
    })
}

/// How many rows `namespace.name` holds and how much space they take.
pub(crate) async fn object_stats(
    endpoint: &crate::client::Endpoint,
    namespace: &str,
    name: &str,
) -> Result<ObjectStats> {
    let Some(row) = read(
        endpoint,
        Some(namespace),
        &format!(
            "SELECT TABLE_ROWS, DATA_LENGTH, INDEX_LENGTH FROM information_schema.TABLES WHERE \
             TABLE_SCHEMA = {} AND TABLE_NAME = {}",
            literal(namespace),
            literal(name)
        ),
        1,
    )
    .await?
    .into_iter()
    .next() else {
        return Err(not_found(namespace, name));
    };
    let data = number(row.get(1));
    let index = number(row.get(2));
    Ok(ObjectStats {
        namespace: namespace.to_string(),
        name: name.to_string(),
        estimated_rows: number(row.first()),
        table_size_bytes: data,
        index_size_bytes: index,
        total_size_bytes: data
            .zip(index)
            .map(|(data, index)| data.saturating_add(index)),
    })
}

/// The joins the foreign keys of `namespace` (or of every database shown) suggest, narrowed
/// to the ones that touch `object` when it is named.
pub(crate) async fn suggest_joins(
    endpoint: &crate::client::Endpoint,
    database: Option<&str>,
    namespace: Option<&str>,
    object: Option<&str>,
) -> Result<Vec<JoinSuggestion>> {
    let mut scope = vec!["REFERENCED_TABLE_NAME IS NOT NULL".to_string()];
    if let Some(namespace) = namespace.map(str::trim).filter(|s| !s.is_empty()) {
        scope.push(format!("TABLE_SCHEMA = {}", literal(namespace)));
    }
    if let Some(object) = object.map(str::trim).filter(|s| !s.is_empty()) {
        scope.push(format!("TABLE_NAME = {}", literal(object)));
    }
    let rows = read(
        endpoint,
        database,
        &format!(
            "SELECT TABLE_SCHEMA, TABLE_NAME, COLUMN_NAME, CONSTRAINT_NAME, \
             REFERENCED_TABLE_SCHEMA, REFERENCED_TABLE_NAME, REFERENCED_COLUMN_NAME FROM \
             information_schema.KEY_COLUMN_USAGE WHERE {} ORDER BY TABLE_SCHEMA, TABLE_NAME, \
             CONSTRAINT_NAME, ORDINAL_POSITION",
            scope.join(" AND ")
        ),
        MAX_CATALOG_ROWS,
    )
    .await?;
    Ok(rows.iter().filter_map(|row| join_suggestion(row)).collect())
}

fn not_found(namespace: &str, name: &str) -> QdxError {
    QdxError::Query(format!("object '{namespace}.{name}' was not found"))
}

fn container_kind(table_type: Option<&str>) -> ContainerKind {
    match table_type {
        Some("VIEW") | Some("SYSTEM VIEW") => ContainerKind::View,
        _ => ContainerKind::Table,
    }
}

/// One foreign key column of a row of `KEY_COLUMN_USAGE`.
fn foreign_key(row: &[DataValue]) -> Option<ForeignKeyInfo> {
    Some(ForeignKeyInfo {
        name: text(row.first())?,
        column: text(row.get(1))?,
        referenced_schema: text(row.get(3))?,
        referenced_table: text(row.get(4))?,
        referenced_column: text(row.get(5))?,
    })
}

/// The rows of `STATISTICS`, several per composite index, grouped into one index each.
fn indexes(rows: Vec<Vec<DataValue>>) -> Vec<IndexInfo> {
    let mut indexes: Vec<IndexInfo> = Vec::new();
    for row in &rows {
        let (Some(name), Some(column)) = (text(row.first()), text(row.get(1))) else {
            continue;
        };
        let unique = text(row.get(3)).is_some_and(|non_unique| non_unique == "0");
        let position = usize::try_from(number(row.get(2)).unwrap_or(0)).unwrap_or(usize::MAX);
        let index_type = text(row.get(4));
        match indexes.last_mut().filter(|last| last.name == name) {
            Some(last) => {
                if position < usize::MAX {
                    let at = (position.saturating_sub(1)).min(last.columns.len());
                    last.columns.insert(at, column);
                }
            }
            None => indexes.push(IndexInfo {
                is_primary: name == "PRIMARY",
                name,
                columns: vec![column],
                is_unique: unique,
                index_type,
            }),
        }
    }
    indexes
}

fn join_suggestion(row: &[DataValue]) -> Option<JoinSuggestion> {
    let (from_namespace, from_object, from_field) =
        (text(row.first())?, text(row.get(1))?, text(row.get(2))?);
    let (to_namespace, to_object, to_field) =
        (text(row.get(4))?, text(row.get(5))?, text(row.get(6))?);
    let snippet = format!(
        "JOIN {} ON {} = {}",
        qualified(&to_namespace, &to_object),
        qualified_column(&from_namespace, &from_object, &from_field),
        qualified_column(&to_namespace, &to_object, &to_field)
    );
    Some(JoinSuggestion {
        from_namespace,
        from_object,
        from_field,
        to_namespace,
        to_object,
        to_field,
        constraint_name: text(row.get(3))?,
        snippet,
    })
}

fn qualified(namespace: &str, name: &str) -> String {
    format!("{}.{}", quote_ident(namespace), quote_ident(name))
}

fn qualified_column(namespace: &str, table: &str, column: &str) -> String {
    format!("{}.{}", qualified(namespace, table), quote_ident(column))
}

/// Quotes an identifier with backticks, doubling any embedded backtick.
pub(crate) fn quote_ident(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

fn text(cell: Option<&DataValue>) -> Option<String> {
    match cell {
        None | Some(DataValue::Null) => None,
        Some(DataValue::Bytes(bytes)) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Some(cell) => Some(cell.to_display_string()),
    }
}

fn number(cell: Option<&DataValue>) -> Option<u64> {
    match cell {
        Some(DataValue::Int(number)) => Some(u64::try_from(*number).unwrap_or(0)),
        Some(DataValue::Float(number)) => Some(number.max(0.0) as u64),
        Some(other) => text(Some(other)).and_then(|text| text.trim().parse().ok()),
        None => None,
    }
}

/// Runs one of the fixed statements the catalog is read with, on a connection of its own
/// bounded by the metadata deadline, and returns its rows.
async fn read(
    endpoint: &crate::client::Endpoint,
    database: Option<&str>,
    sql: &str,
    max_rows: usize,
) -> Result<Vec<Vec<DataValue>>> {
    call(
        endpoint,
        database,
        METADATA_TIMEOUT_MS,
        async |session: &mut Session| {
            session.run_drop("START TRANSACTION READ ONLY").await?;
            let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
            let outcome = session.run(sql, max_rows, &mut budget, false).await?;
            let _ = session.run_drop("COMMIT").await;
            match outcome {
                Outcome::Rows(fetched) => {
                    let rows = fetched.into_rows();
                    Ok(rows)
                }
                Outcome::Mutation(_) => Err(QdxError::Query(
                    "the server answered a catalog read without a result set".into(),
                )),
            }
        },
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decode::decode_cells;
    use mysql_async::Value;
    use mysql_async::consts::{ColumnFlags, ColumnType};

    #[test]
    fn literals_stay_exact_under_either_backslash_reading() {
        assert_eq!(literal("shop"), "'shop'");
        assert_eq!(literal("it's"), "'it''s'");
        assert_eq!(literal("a'b"), "'a''b'");
        assert_eq!(literal(r"a\nb"), r"CONCAT('a', CHAR(92), 'nb')");
        assert_eq!(literal(r"C:\new"), r"CONCAT('C:', CHAR(92), 'new')");
        assert_eq!(literal("\\"), "CONCAT(CHAR(92))");
        assert_eq!(literal("\\\\"), "CONCAT(CHAR(92), CHAR(92))");
        assert_eq!(literal(r"it'\s"), r"CONCAT('it''', CHAR(92), 's')");
    }

    #[test]
    fn system_databases_are_hidden_however_their_case() {
        for hidden in ["information_schema", "MySQL", "PERFORMANCE_SCHEMA", "sys"] {
            assert!(is_hidden_database(hidden), "{hidden}");
        }
        for shown in ["shop", "mysql_backup", "system"] {
            assert!(!is_hidden_database(shown), "{shown}");
        }
        assert_eq!(quote_ident("a`b"), "`a``b`");
    }

    #[test]
    fn catalog_rows_are_shaped_into_indexes_and_foreign_keys() {
        let s = |text: &str| DataValue::String(text.to_string());
        let n = |number: u8| DataValue::Int(i64::from(number));
        // Two rows of one composite index, then a single-column unique index.
        let stats = vec![
            vec![s("PRIMARY"), s("tenant_id"), n(1), s("0"), s("BTREE")],
            vec![s("PRIMARY"), s("id"), n(2), s("0"), s("BTREE")],
            vec![s("email"), s("email"), n(1), s("1"), s("BTREE")],
        ];
        let indexes = indexes(stats);
        assert_eq!(indexes.len(), 2);
        assert_eq!(indexes[0].name, "PRIMARY");
        assert!(indexes[0].is_primary && indexes[0].is_unique);
        assert_eq!(indexes[0].columns, ["tenant_id", "id"]);
        assert_eq!(indexes[1].name, "email");
        assert!(!indexes[1].is_unique && !indexes[1].is_primary);
        assert_eq!(indexes[1].index_type.as_deref(), Some("BTREE"));

        let usage = vec![
            s("fk_customer"),
            s("customer_id"),
            s("1"),
            s("shop"),
            s("customers"),
            s("id"),
        ];
        let foreign = foreign_key(&usage).unwrap();
        assert_eq!(foreign.name, "fk_customer");
        assert_eq!(foreign.referenced_table, "customers");

        let suggestion = join_suggestion(&[
            s("shop"),
            s("orders"),
            s("customer_id"),
            s("fk_customer"),
            s("shop"),
            s("customers"),
            s("id"),
        ])
        .unwrap();
        assert_eq!(
            suggestion.snippet,
            "JOIN `shop`.`customers` ON `shop`.`orders`.`customer_id` = `shop`.`customers`.`id`"
        );
        assert_eq!(suggestion.from_object, "orders");
        assert_eq!(suggestion.to_object, "customers");
        assert_eq!(container_kind(Some("VIEW")), ContainerKind::View);
        assert_eq!(container_kind(Some("BASE TABLE")), ContainerKind::Table);
        let _ = (ColumnType::MYSQL_TYPE_LONGLONG, ColumnFlags::empty());
    }

    #[test]
    fn catalog_rows_are_typed_by_their_wire_columns() {
        let cells = decode_cells(
            &[Some(&Value::Bytes(b"42".to_vec()))],
            &[mysql_async::Column::new(ColumnType::MYSQL_TYPE_LONGLONG)],
            &mut 0,
        );
        assert_eq!(cells, vec![DataValue::Int(42)]);
        assert_eq!(number(Some(&DataValue::Decimal("42".into()))), Some(42));
        assert_eq!(number(Some(&DataValue::Float(2.5))), Some(2));
        assert_eq!(number(Some(&DataValue::Null)), None);
        assert_eq!(
            text(Some(&DataValue::Bytes("é".as_bytes().to_vec()))).as_deref(),
            Some("é")
        );
    }
}
