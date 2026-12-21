use std::collections::{BTreeMap, HashMap};

use qdx_core::{
    ContainerKind, ContainerNode, FieldInfo, ForeignKeyInfo, IndexInfo, JoinSuggestion,
    NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats, QdxError, Result, SchemaTree,
};
use tokio_postgres::Client;

pub async fn list_databases(client: &Client) -> Result<Vec<String>> {
    let rows = client
        .query(
            r#"
            SELECT datname
            FROM pg_catalog.pg_database
            WHERE datistemplate = false AND datallowconn = true
            ORDER BY (datname = current_database()) DESC, datname ASC
            "#,
            &[],
        )
        .await
        .map_err(|err| {
            QdxError::Query(format!(
                "listing databases failed: {}",
                crate::query::format_pg_error(&err)
            ))
        })?;

    Ok(rows.into_iter().map(|row| row.get(0)).collect())
}

pub async fn introspect_schema(client: &Client) -> Result<SchemaTree> {
    let rows = client
        .query(
            r#"
            SELECT
                n.nspname AS schema_name,
                c.relname AS object_name,
                c.relkind::text AS relkind,
                GREATEST(c.reltuples::bigint, 0) AS est_rows
            FROM pg_catalog.pg_namespace n
            LEFT JOIN pg_catalog.pg_class c
                ON c.relnamespace = n.oid
                AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
            WHERE n.nspname NOT LIKE 'pg\_%' ESCAPE '\'
              AND n.nspname <> 'information_schema'
            ORDER BY
                CASE WHEN n.nspname = 'public' THEN 0 ELSE 1 END,
                n.nspname,
                c.relname
            "#,
            &[],
        )
        .await
        .map_err(|err| {
            QdxError::Query(format!(
                "schema introspection failed: {}",
                crate::query::format_pg_error(&err)
            ))
        })?;

    let mut grouped: BTreeMap<String, Vec<ContainerNode>> = BTreeMap::new();
    for row in rows {
        let schema: String = row.get(0);
        let entry = grouped.entry(schema).or_default();
        let object_name: Option<String> = row.get(1);
        if let Some(name) = object_name {
            let relkind: String = row.get(2);
            let est_rows: Option<i64> = row.get(3);
            let kind = match relkind.as_str() {
                "v" => ContainerKind::View,
                "m" => ContainerKind::MaterializedView,
                _ => ContainerKind::Table,
            };
            entry.push(ContainerNode {
                name,
                kind,
                estimated_rows: est_rows.and_then(|v| u64::try_from(v).ok()),
            });
        }
    }

    // Put `public` first if present
    let mut namespaces = Vec::with_capacity(grouped.len());
    if let Some(public_containers) = grouped.remove("public") {
        namespaces.push(NamespaceNode {
            name: "public".into(),
            kind: NamespaceKind::Schema,
            containers: public_containers,
        });
    }
    for (name, containers) in grouped {
        namespaces.push(NamespaceNode {
            name,
            kind: NamespaceKind::Schema,
            containers,
        });
    }

    Ok(SchemaTree { namespaces })
}

pub async fn describe_object(client: &Client, namespace: &str, name: &str) -> Result<ObjectSchema> {
    let meta_row = client
        .query_opt(
            r#"
            SELECT c.oid, c.relkind::text, GREATEST(c.reltuples::bigint, 0)
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1 AND c.relname = $2
            "#,
            &[&namespace, &name],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?
        .ok_or_else(|| QdxError::Query(format!("object '{namespace}.{name}' not found")))?;

    let rel_oid: u32 = meta_row.get(0);
    let relkind: String = meta_row.get(1);
    let est_rows: Option<i64> = meta_row.get(2);
    let kind = match relkind.as_str() {
        "v" => ContainerKind::View,
        "m" => ContainerKind::MaterializedView,
        _ => ContainerKind::Table,
    };

    // Primary key columns
    let pk_rows = client
        .query(
            r#"
            SELECT a.attname
            FROM pg_catalog.pg_constraint con
            JOIN pg_catalog.pg_attribute a
              ON a.attrelid = con.conrelid
             AND a.attnum = ANY(con.conkey)
            WHERE con.conrelid = $1 AND con.contype = 'p'
            ORDER BY array_position(con.conkey, a.attnum)
            "#,
            &[&rel_oid],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?;
    let primary_key: Vec<String> = pk_rows.into_iter().map(|r| r.get(0)).collect();

    // Columns
    let col_rows = client
        .query(
            r#"
            SELECT
                a.attname,
                pg_catalog.format_type(a.atttypid, a.atttypmod) AS data_type,
                NOT a.attnotnull AS nullable,
                pg_catalog.pg_get_expr(ad.adbin, ad.adrelid) AS default_expr,
                pg_catalog.col_description(a.attrelid, a.attnum) AS comment
            FROM pg_catalog.pg_attribute a
            LEFT JOIN pg_catalog.pg_attrdef ad
              ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
            WHERE a.attrelid = $1
              AND a.attnum > 0
              AND NOT a.attisdropped
            ORDER BY a.attnum
            "#,
            &[&rel_oid],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?;

    let fields = col_rows
        .into_iter()
        .map(|row| {
            let col_name: String = row.get(0);
            FieldInfo {
                is_primary_key: primary_key.contains(&col_name),
                name: col_name,
                data_type: row.get(1),
                nullable: row.get(2),
                default_value: row.get(3),
                comment: row.get(4),
            }
        })
        .collect();

    // Foreign keys
    let fk_rows = client
        .query(
            r#"
            SELECT
                con.conname,
                la.attname AS local_col,
                rn.nspname AS ref_schema,
                rc.relname AS ref_table,
                ra.attname AS ref_col
            FROM pg_catalog.pg_constraint con
            JOIN pg_catalog.pg_attribute la
              ON la.attrelid = con.conrelid AND la.attnum = con.conkey[1]
            JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
            JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
            JOIN pg_catalog.pg_attribute ra
              ON ra.attrelid = con.confrelid AND ra.attnum = con.confkey[1]
            WHERE con.conrelid = $1 AND con.contype = 'f'
            ORDER BY con.conname
            "#,
            &[&rel_oid],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?;

    let foreign_keys = fk_rows
        .into_iter()
        .map(|row| ForeignKeyInfo {
            name: row.get(0),
            column: row.get(1),
            referenced_schema: row.get(2),
            referenced_table: row.get(3),
            referenced_column: row.get(4),
        })
        .collect();

    // Indexes
    let idx_rows = client
        .query(
            r#"
            SELECT
                ic.relname AS index_name,
                ix.indisunique,
                ix.indisprimary,
                am.amname,
                a.attname
            FROM pg_catalog.pg_index ix
            JOIN pg_catalog.pg_class ic ON ic.oid = ix.indexrelid
            JOIN pg_catalog.pg_am am ON am.oid = ic.relam
            JOIN pg_catalog.pg_attribute a
              ON a.attrelid = ix.indrelid
             AND a.attnum = ANY(ix.indkey)
            WHERE ix.indrelid = $1
            ORDER BY ic.relname, array_position(ix.indkey, a.attnum)
            "#,
            &[&rel_oid],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?;

    let mut idx_map: HashMap<String, IndexInfo> = HashMap::new();
    let mut idx_order: Vec<String> = Vec::new();
    for row in idx_rows {
        let idx_name: String = row.get(0);
        let is_unique: bool = row.get(1);
        let is_primary: bool = row.get(2);
        let amname: String = row.get(3);
        let col_name: String = row.get(4);
        let entry = idx_map.entry(idx_name.clone()).or_insert_with(|| {
            idx_order.push(idx_name.clone());
            IndexInfo {
                name: idx_name,
                columns: Vec::new(),
                is_unique,
                is_primary,
                index_type: Some(amname),
            }
        });
        entry.columns.push(col_name);
    }

    let indexes = idx_order
        .into_iter()
        .filter_map(|name| idx_map.remove(&name))
        .collect();

    Ok(ObjectSchema {
        namespace: namespace.to_string(),
        name: name.to_string(),
        kind,
        fields,
        primary_key,
        foreign_keys,
        indexes,
        estimated_rows: est_rows.and_then(|v| u64::try_from(v).ok()),
        sampled_docs: None,
    })
}

pub async fn object_stats(client: &Client, namespace: &str, name: &str) -> Result<ObjectStats> {
    let row = client
        .query_opt(
            r#"
            SELECT
                GREATEST(c.reltuples::bigint, 0) AS est_rows,
                pg_catalog.pg_relation_size(c.oid)::bigint AS table_bytes,
                pg_catalog.pg_indexes_size(c.oid)::bigint AS index_bytes,
                pg_catalog.pg_total_relation_size(c.oid)::bigint AS total_bytes
            FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = $1 AND c.relname = $2
            "#,
            &[&namespace, &name],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?
        .ok_or_else(|| QdxError::Query(format!("object '{namespace}.{name}' not found")))?;

    let est_rows: Option<i64> = row.get(0);
    let table_bytes: Option<i64> = row.get(1);
    let index_bytes: Option<i64> = row.get(2);
    let total_bytes: Option<i64> = row.get(3);

    Ok(ObjectStats {
        namespace: namespace.to_string(),
        name: name.to_string(),
        estimated_rows: est_rows.and_then(|v| u64::try_from(v).ok()),
        table_size_bytes: table_bytes.and_then(|v| u64::try_from(v).ok()),
        index_size_bytes: index_bytes.and_then(|v| u64::try_from(v).ok()),
        total_size_bytes: total_bytes.and_then(|v| u64::try_from(v).ok()),
    })
}

pub async fn suggest_joins(
    client: &Client,
    namespace: Option<&str>,
    object: Option<&str>,
) -> Result<Vec<JoinSuggestion>> {
    let rows = client
        .query(
            r#"
            SELECT
                con.conname,
                ln.nspname AS from_schema,
                lc.relname AS from_table,
                la.attname AS from_col,
                rn.nspname AS to_schema,
                rc.relname AS to_table,
                ra.attname AS to_col
            FROM pg_catalog.pg_constraint con
            JOIN pg_catalog.pg_class lc ON lc.oid = con.conrelid
            JOIN pg_catalog.pg_namespace ln ON ln.oid = lc.relnamespace
            JOIN pg_catalog.pg_attribute la
              ON la.attrelid = con.conrelid AND la.attnum = con.conkey[1]
            JOIN pg_catalog.pg_class rc ON rc.oid = con.confrelid
            JOIN pg_catalog.pg_namespace rn ON rn.oid = rc.relnamespace
            JOIN pg_catalog.pg_attribute ra
              ON ra.attrelid = con.confrelid AND ra.attnum = con.confkey[1]
            WHERE con.contype = 'f'
              AND ($1::text IS NULL OR (ln.nspname = $1 OR rn.nspname = $1))
              AND ($2::text IS NULL OR (lc.relname = $2 OR rc.relname = $2))
            ORDER BY ln.nspname, lc.relname, con.conname
            LIMIT 100
            "#,
            &[&namespace, &object],
        )
        .await
        .map_err(|err| QdxError::Query(crate::query::format_pg_error(&err)))?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let constraint_name: String = row.get(0);
        let from_ns: String = row.get(1);
        let from_obj: String = row.get(2);
        let from_col: String = row.get(3);
        let to_ns: String = row.get(4);
        let to_obj: String = row.get(5);
        let to_col: String = row.get(6);
        let snippet = format!(
            "JOIN \"{to_ns}\".\"{to_obj}\" ON \"{from_ns}\".\"{from_obj}\".\"{from_col}\" = \"{to_ns}\".\"{to_obj}\".\"{to_col}\""
        );
        out.push(JoinSuggestion {
            from_namespace: from_ns,
            from_object: from_obj,
            from_field: from_col,
            to_namespace: to_ns,
            to_object: to_obj,
            to_field: to_col,
            constraint_name,
            snippet,
        });
    }
    Ok(out)
}
