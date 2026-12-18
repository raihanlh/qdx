use std::collections::{BTreeMap, BTreeSet};

use futures::TryStreamExt;
use mongodb::Client;
use mongodb::bson::{Bson, Document, doc};
use qdx_core::{
    ColumnMeta, ContainerKind, ContainerNode, FieldInfo, IndexInfo, JoinSuggestion, NamespaceKind,
    NamespaceNode, ObjectSchema, ObjectStats, QdxError, Result, SchemaTree, redact_secrets,
};
use serde_json::Value;

const SAMPLE_LIMIT: i64 = 100;

pub async fn list_databases(
    client: &Client,
    default_db: &str,
    _secret_to_redact: &str,
) -> Result<Vec<String>> {
    let mut names = match client.list_database_names().await {
        Ok(list) => list
            .into_iter()
            .filter(|n| n == default_db || !matches!(n.as_str(), "admin" | "local" | "config"))
            .collect::<Vec<_>>(),
        Err(_) => Vec::new(),
    };

    if !default_db.is_empty() && !names.iter().any(|n| n == default_db) {
        names.push(default_db.to_string());
    }
    names.sort_by(|a, b| {
        let a_def = a == default_db;
        let b_def = b == default_db;
        b_def.cmp(&a_def).then_with(|| a.cmp(b))
    });
    names.dedup();
    Ok(names)
}

pub async fn introspect_schema(
    client: &Client,
    default_db: &str,
    secret_to_redact: &str,
) -> Result<SchemaTree> {
    let db = client.database(default_db);
    let coll_names = db
        .list_collection_names()
        .await
        .map_err(|err| QdxError::Query(redact_secrets(&err.to_string(), &[secret_to_redact])))?;

    let mut containers = Vec::with_capacity(coll_names.len());
    for coll_name in coll_names {
        if coll_name.starts_with("system.") {
            continue;
        }
        let est = db
            .collection::<Document>(&coll_name)
            .estimated_document_count()
            .await
            .ok();
        containers.push(ContainerNode {
            name: coll_name,
            kind: ContainerKind::Collection,
            estimated_rows: est,
        });
    }
    containers.sort_by(|a, b| a.name.cmp(&b.name));

    Ok(SchemaTree {
        namespaces: vec![NamespaceNode {
            name: default_db.to_string(),
            kind: NamespaceKind::Database,
            containers,
        }],
    })
}

pub async fn describe_object(
    client: &Client,
    namespace: &str,
    collection_name: &str,
    secret_to_redact: &str,
) -> Result<ObjectSchema> {
    let db = client.database(namespace);
    let coll = db.collection::<Document>(collection_name);

    let est_rows = coll.estimated_document_count().await.ok();

    let mut cursor = coll
        .find(doc! {})
        .limit(SAMPLE_LIMIT)
        .await
        .map_err(|err| QdxError::Query(redact_secrets(&err.to_string(), &[secret_to_redact])))?;

    let mut sampled_docs = Vec::new();
    while let Some(doc) = cursor
        .try_next()
        .await
        .map_err(|err| QdxError::Query(redact_secrets(&err.to_string(), &[secret_to_redact])))?
    {
        sampled_docs.push(bson_doc_to_json(&doc));
    }

    let fields = infer_fields_from_docs(&sampled_docs);
    let primary_key = if fields.iter().any(|f| f.name == "_id") || !sampled_docs.is_empty() {
        vec!["_id".to_string()]
    } else {
        Vec::new()
    };

    let mut indexes = Vec::new();
    if let Ok(mut idx_cursor) = coll.list_indexes().await {
        while let Ok(Some(idx_model)) = idx_cursor.try_next().await {
            let keys: Vec<String> = idx_model.keys.keys().cloned().collect();
            let opts = idx_model.options.as_ref();
            let name = opts
                .and_then(|o| o.name.clone())
                .unwrap_or_else(|| keys.join("_"));
            let is_unique = opts.and_then(|o| o.unique).unwrap_or(false) || name == "_id_";
            let is_primary = name == "_id_";
            indexes.push(IndexInfo {
                name,
                columns: keys,
                is_unique,
                is_primary,
                index_type: Some("btree".to_string()),
            });
        }
    }

    Ok(ObjectSchema {
        namespace: namespace.to_string(),
        name: collection_name.to_string(),
        kind: ContainerKind::Collection,
        fields,
        primary_key,
        foreign_keys: Vec::new(),
        indexes,
        estimated_rows: est_rows,
        sampled_docs: Some(sampled_docs.len()),
    })
}

pub async fn object_stats(
    client: &Client,
    namespace: &str,
    collection_name: &str,
    secret_to_redact: &str,
) -> Result<ObjectStats> {
    let db = client.database(namespace);
    let coll = db.collection::<Document>(collection_name);

    let pipeline = vec![doc! { "$collStats": { "storageStats": {} } }];
    if let Ok(mut cursor) = coll.aggregate(pipeline).await
        && let Ok(Some(stat_doc)) = cursor.try_next().await
        && let Ok(storage) = stat_doc.get_document("storageStats")
    {
        let est = bson_u64(storage.get("count"));
        let table_size = bson_u64(storage.get("size"));
        let index_size = bson_u64(storage.get("totalIndexSize"));
        let total_size = table_size.and_then(|t| index_size.map(|i| t.saturating_add(i)));
        return Ok(ObjectStats {
            namespace: namespace.to_string(),
            name: collection_name.to_string(),
            estimated_rows: est,
            table_size_bytes: table_size,
            index_size_bytes: index_size,
            total_size_bytes: total_size,
        });
    }

    let est_rows = coll
        .estimated_document_count()
        .await
        .map_err(|err| QdxError::Query(redact_secrets(&err.to_string(), &[secret_to_redact])))?;
    Ok(ObjectStats {
        namespace: namespace.to_string(),
        name: collection_name.to_string(),
        estimated_rows: Some(est_rows),
        table_size_bytes: None,
        index_size_bytes: None,
        total_size_bytes: None,
    })
}

fn bson_u64(val: Option<&Bson>) -> Option<u64> {
    match val {
        Some(Bson::Int32(n)) if *n >= 0 => u64::try_from(*n).ok(),
        Some(Bson::Int64(n)) if *n >= 0 => u64::try_from(*n).ok(),
        Some(Bson::Double(f)) if *f >= 0.0 => Some(*f as u64),
        _ => None,
    }
}

pub async fn suggest_joins(
    client: &Client,
    default_db: &str,
    namespace: Option<&str>,
    object: Option<&str>,
    secret_to_redact: &str,
) -> Result<Vec<JoinSuggestion>> {
    let ns = namespace.filter(|s| !s.is_empty()).unwrap_or(default_db);
    let db = client.database(ns);
    let collections = db
        .list_collection_names()
        .await
        .map_err(|err| QdxError::Query(redact_secrets(&err.to_string(), &[secret_to_redact])))?;

    let mut suggestions = Vec::new();
    let targets: Vec<String> = match object.filter(|s| !s.is_empty()) {
        Some(o) => vec![o.to_string()],
        None => collections.iter().take(10).cloned().collect(),
    };

    for from_coll in targets {
        let coll = db.collection::<Document>(&from_coll);
        let Ok(mut cursor) = coll.find(doc! {}).limit(25).await else {
            continue;
        };
        let mut docs = Vec::new();
        while let Ok(Some(doc)) = cursor.try_next().await {
            docs.push(bson_doc_to_json(&doc));
        }
        let fields = infer_fields_from_docs(&docs);
        for f in fields {
            let Some(stem) = f
                .name
                .strip_suffix("_id")
                .or_else(|| f.name.strip_suffix("Id"))
            else {
                continue;
            };
            if stem.is_empty() {
                continue;
            }
            let lower = stem.to_ascii_lowercase();
            let candidate_plural = format!("{lower}s");
            if let Some(target_coll) = collections
                .iter()
                .find(|c| *c == &lower || *c == &candidate_plural)
            {
                let snippet = serde_json::to_string_pretty(&serde_json::json!({
                    "$lookup": {
                        "from": target_coll,
                        "localField": f.name,
                        "foreignField": "_id",
                        "as": target_coll,
                    }
                }))
                .unwrap_or_default();
                suggestions.push(JoinSuggestion {
                    from_namespace: ns.to_string(),
                    from_object: from_coll.clone(),
                    from_field: f.name,
                    to_namespace: ns.to_string(),
                    to_object: target_coll.clone(),
                    to_field: "_id".to_string(),
                    constraint_name: format!("inferred_{from_coll}_{target_coll}"),
                    snippet,
                });
            }
        }
    }

    Ok(suggestions)
}

/// Converts a BSON document into a clean JSON value for normalized `QueryResult::Documents`.
#[must_use]
pub fn bson_doc_to_json(doc: &Document) -> Value {
    bson_to_json(&Bson::Document(doc.clone()))
}

#[must_use]
pub fn bson_to_json(bson: &Bson) -> Value {
    match bson {
        Bson::Double(v) => serde_json::Number::from_f64(*v)
            .map_or_else(|| Value::String(v.to_string()), Value::Number),
        Bson::String(s) | Bson::Symbol(s) => Value::String(s.clone()),
        Bson::Array(arr) => Value::Array(arr.iter().map(bson_to_json).collect()),
        Bson::Document(doc) => {
            let mut map = serde_json::Map::new();
            for (k, v) in doc {
                map.insert(k.clone(), bson_to_json(v));
            }
            Value::Object(map)
        }
        Bson::Boolean(b) => Value::Bool(*b),
        Bson::Null | Bson::Undefined => Value::Null,
        Bson::Int32(i) => Value::from(*i),
        Bson::Int64(i) => Value::from(*i),
        Bson::ObjectId(oid) => Value::String(oid.to_hex()),
        Bson::DateTime(dt) => Value::String(
            dt.try_to_rfc3339_string()
                .unwrap_or_else(|_| dt.timestamp_millis().to_string()),
        ),
        Bson::Decimal128(d) => Value::String(d.to_string()),
        Bson::Binary(bin) => Value::String(format!("<{} bytes>", bin.bytes.len())),
        Bson::RegularExpression(re) => Value::String(format!("/{}/{}", re.pattern, re.options)),
        other => Value::String(other.to_string()),
    }
}

/// Infers normalized table columns from a slice of JSON documents.
#[must_use]
pub fn infer_columns_from_docs(docs: &[Value]) -> Vec<ColumnMeta> {
    infer_fields_from_docs(docs)
        .into_iter()
        .map(|f| ColumnMeta {
            name: f.name,
            data_type: f.data_type,
            nullable: f.nullable,
            is_primary_key: f.is_primary_key,
        })
        .collect()
}

fn infer_fields_from_docs(docs: &[Value]) -> Vec<FieldInfo> {
    struct Accum {
        types: BTreeSet<&'static str>,
        seen_count: usize,
    }

    let mut fields: BTreeMap<String, Accum> = BTreeMap::new();
    for doc in docs {
        let Some(obj) = doc.as_object() else {
            continue;
        };
        for (k, v) in obj {
            let ty = json_type_name(v);
            let entry = fields.entry(k.clone()).or_insert_with(|| Accum {
                types: BTreeSet::new(),
                seen_count: 0,
            });
            entry.types.insert(ty);
            entry.seen_count += 1;
        }
    }

    let total = docs.len();
    let mut out = Vec::with_capacity(fields.len());

    // Ensure `_id` appears first when present.
    if let Some(id_acc) = fields.remove("_id") {
        let ty = id_acc.types.into_iter().collect::<Vec<_>>().join(" | ");
        out.push(FieldInfo {
            name: "_id".into(),
            data_type: ty,
            nullable: false,
            default_value: None,
            is_primary_key: true,
            comment: None,
        });
    }

    for (name, acc) in fields {
        let nullable = acc.seen_count < total || acc.types.contains("null");
        let ty = acc.types.into_iter().collect::<Vec<_>>().join(" | ");
        out.push(FieldInfo {
            name,
            data_type: ty,
            nullable,
            default_value: None,
            is_primary_key: false,
            comment: None,
        });
    }

    out
}

fn json_type_name(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(n) => {
            if n.is_i64() {
                "int64"
            } else {
                "double"
            }
        }
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_union_types_and_id_first() {
        let docs = vec![
            serde_json::json!({"_id": "abc", "age": 30, "name": "Ada"}),
            serde_json::json!({"_id": "def", "age": null, "name": "Linus", "role": "admin"}),
        ];
        let cols = infer_columns_from_docs(&docs);
        assert_eq!(cols[0].name, "_id");
        assert!(cols[0].is_primary_key);

        let age = cols.iter().find(|c| c.name == "age").unwrap();
        assert!(age.nullable);
        assert_eq!(age.data_type, "int64 | null");

        let role = cols.iter().find(|c| c.name == "role").unwrap();
        assert!(role.nullable);
    }
}
