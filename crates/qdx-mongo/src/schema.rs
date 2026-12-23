use std::collections::{BTreeMap, BTreeSet};

use futures::TryStreamExt;
use mongodb::Client;
use mongodb::bson::{Bson, Document, doc};
use qdx_core::{
    ColumnMeta, ContainerKind, ContainerNode, FieldInfo, IndexInfo, JoinSuggestion, NamespaceKind,
    NamespaceNode, ObjectSchema, ObjectStats, QdxError, Result, SchemaTree, redact_secrets,
};
use serde_json::Value;

use crate::client::{METADATA_TIMEOUT, METADATA_TIMEOUT_MS, metadata_call};
use crate::query::drain_cursor;

const SAMPLE_LIMIT: i64 = 100;

pub async fn list_databases(
    client: &Client,
    default_db: &str,
    _secret_to_redact: &str,
) -> Result<Vec<String>> {
    metadata_call(list_databases_catalog(client, default_db)).await
}

async fn list_databases_catalog(client: &Client, default_db: &str) -> Result<Vec<String>> {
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
    metadata_call(introspect_schema_catalog(client, default_db, secret_to_redact)).await
}

async fn introspect_schema_catalog(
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
    metadata_call(describe_object_catalog(
        client,
        namespace,
        collection_name,
        secret_to_redact,
    ))
    .await
}

async fn describe_object_catalog(
    client: &Client,
    namespace: &str,
    collection_name: &str,
    secret_to_redact: &str,
) -> Result<ObjectSchema> {
    let db = client.database(namespace);
    let coll = db.collection::<Document>(collection_name);

    let est_rows = coll.estimated_document_count().await.ok();

    let cursor = coll
        .find(doc! {})
        .limit(SAMPLE_LIMIT)
        .max_time(METADATA_TIMEOUT)
        .await
        .map_err(|err| QdxError::Query(redact_secrets(&err.to_string(), &[secret_to_redact])))?;
    // The sample is bounded in bytes as well as in documents, and every oversized string
    // in it is cut, so a collection of huge documents cannot inflate a describe.
    let sampled_docs = drain_cursor(
        cursor,
        METADATA_TIMEOUT,
        METADATA_TIMEOUT_MS,
        secret_to_redact,
    )
    .await?
    .docs;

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
    metadata_call(object_stats_catalog(client, namespace, collection_name, secret_to_redact))
        .await
}

async fn object_stats_catalog(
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
    metadata_call(suggest_joins_catalog(
        client,
        default_db,
        namespace,
        object,
        secret_to_redact,
    ))
    .await
}

async fn suggest_joins_catalog(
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
        let Ok(cursor) = coll
            .find(doc! {})
            .limit(25)
            .max_time(METADATA_TIMEOUT)
            .await
        else {
            continue;
        };
        let Ok(drained) =
            drain_cursor(cursor, METADATA_TIMEOUT, METADATA_TIMEOUT_MS, secret_to_redact).await
        else {
            continue;
        };
        let docs = drained.docs;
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
    // Walked in place rather than through a `Bson::Document` clone, so a large document is
    // not duplicated once more on its way to JSON.
    let mut map = serde_json::Map::new();
    for (key, value) in doc {
        map.insert(key.clone(), bson_to_json(value));
    }
    Value::Object(map)
}

/// Heap bytes one JSON node counts for in [`json_value_bytes`], and is charged before the
/// budgeted BSON-to-JSON conversion builds it.
const JSON_NODE_BYTES: usize = std::mem::size_of::<Value>();

/// Takes `bytes` out of `remaining`, or gives up (`None`) when they do not fit.
fn charge(remaining: &mut usize, bytes: usize) -> Option<()> {
    *remaining = remaining.checked_sub(bytes)?;
    Some(())
}

/// Copies `text` into the budget: its bytes are charged, or the conversion is given up.
fn copy_text(text: &str, remaining: &mut usize) -> Option<String> {
    charge(remaining, text.len())?;
    Some(text.to_string())
}

/// [`bson_doc_to_json`] under a byte budget: gives up (`None`) as soon as the tree being
/// built would outgrow `remaining`, leaving nothing of it behind. Every node is charged
/// what [`json_value_bytes`] counts for it, so a document the budget can hold comes back
/// in full while one of millions of tiny elements never becomes a `Value` tree that costs
/// several times its BSON size on the heap.
pub(crate) fn bson_doc_to_json_budgeted(doc: &Document, remaining: &mut usize) -> Option<Value> {
    charge(remaining, JSON_NODE_BYTES)?;
    let mut map = serde_json::Map::new();
    for (key, value) in doc {
        let json = bson_to_json_budgeted(value, remaining)?;
        charge(remaining, key.len())?;
        map.insert(key.clone(), json);
    }
    Some(Value::Object(map))
}

/// [`bson_to_json`] under a byte budget; see [`bson_doc_to_json_budgeted`]. `remaining` is
/// left at what the finished tree does not use.
pub(crate) fn bson_to_json_budgeted(bson: &Bson, remaining: &mut usize) -> Option<Value> {
    // The node is charged before anything it holds is converted, so a long array or a deep
    // document runs the budget out within its first elements instead of at the end.
    charge(remaining, JSON_NODE_BYTES)?;
    match bson {
        Bson::Double(v) => Some(match serde_json::Number::from_f64(*v) {
            Some(number) => Value::Number(number),
            None => Value::String(copy_text(&v.to_string(), remaining)?),
        }),
        Bson::String(s) | Bson::Symbol(s) => Some(Value::String(copy_text(s, remaining)?)),
        // Grown by pushing what has already been charged rather than sized up front.
        Bson::Array(arr) => {
            let mut items = Vec::new();
            for item in arr {
                items.push(bson_to_json_budgeted(item, remaining)?);
            }
            Some(Value::Array(items))
        }
        Bson::Document(doc) => {
            let mut map = serde_json::Map::new();
            for (k, v) in doc {
                let json = bson_to_json_budgeted(v, remaining)?;
                charge(remaining, k.len())?;
                map.insert(k.clone(), json);
            }
            Some(Value::Object(map))
        }
        Bson::Boolean(b) => Some(Value::Bool(*b)),
        Bson::Null | Bson::Undefined => Some(Value::Null),
        Bson::Int32(i) => Some(Value::from(*i)),
        Bson::Int64(i) => Some(Value::from(*i)),
        Bson::ObjectId(oid) => Some(Value::String(copy_text(&oid.to_hex(), remaining)?)),
        Bson::DateTime(dt) => Some(Value::String(copy_text(
            &dt
                .try_to_rfc3339_string()
                .unwrap_or_else(|_| dt.timestamp_millis().to_string()),
            remaining,
        )?)),
        Bson::Decimal128(d) => Some(Value::String(copy_text(&d.to_string(), remaining)?)),
        Bson::Binary(bin) => Some(Value::String(copy_text(
            &format!("<{} bytes>", bin.bytes.len()),
            remaining,
        )?)),
        Bson::RegularExpression(re) => Some(Value::String(copy_text(
            &format!("/{}/{}", re.pattern, re.options),
            remaining,
        )?)),
        other => Some(Value::String(copy_text(&other.to_string(), remaining)?)),
    }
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

/// Approximate heap footprint of a JSON value: the bytes of every string it holds plus a
/// fixed cost per node, walked without allocating.
#[must_use]
pub fn json_value_bytes(value: &Value) -> usize {
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => JSON_NODE_BYTES,
        Value::String(s) => JSON_NODE_BYTES + s.len(),
        Value::Array(items) => {
            JSON_NODE_BYTES + items.iter().map(json_value_bytes).sum::<usize>()
        }
        Value::Object(map) => {
            JSON_NODE_BYTES + map.iter().map(|(k, v)| k.len() + json_value_bytes(v)).sum::<usize>()
        }
    }
}

/// Cuts `value` to at most `max_bytes`, on a character boundary, ending it with `marker`
/// whenever anything was cut. A value that already fits is returned untouched.
#[must_use]
fn truncate_utf8(value: String, max_bytes: usize, marker: &str) -> String {
    if value.len() <= max_bytes {
        return value;
    }
    let mut keep = max_bytes.saturating_sub(marker.len()).min(value.len());
    while !value.is_char_boundary(keep) {
        keep -= 1;
    }
    let mut out = String::with_capacity(keep + marker.len());
    out.push_str(&value[..keep]);
    out.push_str(marker);
    out
}

/// Cuts every string inside `value` down to `max_bytes` in place, counting the fields that
/// had to be shortened in `capped`. Values that already fit are not touched or copied.
pub fn cap_json_strings(value: &mut Value, max_bytes: usize, capped: &mut usize) {
    match value {
        Value::String(s) => {
            if s.len() > max_bytes {
                *capped += 1;
                let marker = format!("…[truncated from {} bytes]", s.len());
                *s = truncate_utf8(std::mem::take(s), max_bytes, &marker);
            }
        }
        Value::Array(items) => {
            for item in items {
                cap_json_strings(item, max_bytes, capped);
            }
        }
        Value::Object(map) => {
            for field in map.values_mut() {
                cap_json_strings(field, max_bytes, capped);
            }
        }
        _ => {}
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
    use std::str::FromStr;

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

    #[test]
    fn bson_doc_to_json_matches_the_generic_bson_conversion() {
        let doc = doc! { "_id": "abc", "n": 1, "nested": { "ok": true }, "list": ["a", 2] };
        assert_eq!(bson_doc_to_json(&doc), bson_to_json(&Bson::Document(doc)));
    }

    #[test]
    fn budgeted_conversion_matches_the_plain_one_and_charges_its_exact_footprint() {
        let bson = Bson::Document(doc! {
            "_id": "abc",
            "n": 1,
            "big": 9_007_199_254_740_992i64,
            "f": 1.5,
            "nan": Bson::Double(f64::NAN),
            "list": ["a", 2, [true, null]],
            "nested": { "ok": true, "undef": Bson::Undefined },
            "oid": Bson::ObjectId(
                mongodb::bson::oid::ObjectId::from_str("507f1f77bcf86cd799439011").unwrap(),
            ),
            "when": Bson::DateTime(mongodb::bson::DateTime::from_millis(0)),
            "dec": Bson::Decimal128(mongodb::bson::Decimal128::from_str("1").unwrap()),
            "bin": Bson::Binary(mongodb::bson::Binary {
                subtype: mongodb::bson::spec::BinarySubtype::Generic,
                bytes: vec![1, 2],
            }),
            "re": Bson::RegularExpression(mongodb::bson::Regex {
                pattern: "^a".into(),
                options: "i".into(),
            }),
            "sym": Bson::Symbol("s".into()),
        });
        let plain = bson_to_json(&bson);
        let footprint = json_value_bytes(&plain);

        // Given exactly its footprint, the whole tree comes back and nothing is left over,
        // from either entry point.
        let mut remaining = footprint;
        assert_eq!(bson_to_json_budgeted(&bson, &mut remaining), Some(plain.clone()));
        assert_eq!(remaining, 0);
        let mut remaining = footprint;
        assert_eq!(
            bson_doc_to_json_budgeted(bson.as_document().unwrap(), &mut remaining),
            Some(plain)
        );
        assert_eq!(remaining, 0);

        // One byte short of it, or far shorter: no partly built tree is kept.
        for short in [footprint - 1, footprint / 2, 0] {
            let mut remaining = short;
            assert!(
                bson_to_json_budgeted(&bson, &mut remaining).is_none(),
                "budget {short}"
            );
        }
    }

    #[test]
    fn budgeted_conversion_gives_up_as_soon_as_the_tree_outgrows_the_budget() {
        // 200k four-byte elements: under 1 MiB of BSON, several times that as a JSON tree.
        // The conversion must stop part-way instead of building the whole tree to reject it.
        let elements: Vec<Bson> = (0..200_000).map(Bson::Int32).collect();
        let bson = Bson::Array(elements);
        assert!(json_value_bytes(&bson_to_json(&bson)) > 4 * 1024 * 1024);
        let mut remaining = 1024 * 1024;
        assert!(bson_to_json_budgeted(&bson, &mut remaining).is_none());
        let mut remaining = 1024 * 1024;
        assert!(bson_doc_to_json_budgeted(&doc! { "list": bson.clone() }, &mut remaining).is_none());

        // A nested document is abandoned at the first element the budget cannot hold.
        let nested = Bson::Document(doc! { "a": 1, "b": { "c": [1, 2, 3], "d": "text" }, "e": 2 });
        let full = json_value_bytes(&bson_to_json(&nested));
        let mut remaining = full - JSON_NODE_BYTES;
        assert!(bson_to_json_budgeted(&nested, &mut remaining).is_none());

        // The budget that is left is what the finished tree does not use, node by node.
        let mut remaining = full;
        assert!(bson_to_json_budgeted(&nested, &mut remaining).is_some());
        assert_eq!(remaining, 0);
    }

    #[test]
    fn json_value_bytes_counts_strings_keys_and_nodes() {
        let node = json_value_bytes(&Value::Null);
        assert_eq!(json_value_bytes(&serde_json::json!(true)), node);
        assert_eq!(json_value_bytes(&serde_json::json!("abcd")), node + 4);
        assert_eq!(json_value_bytes(&serde_json::json!({ "a": ["xy", 1] })), 4 * node + 1 + 2);
    }

    #[test]
    fn cap_json_strings_cuts_only_oversized_strings_at_any_depth() {
        let mut capped = 0usize;
        let mut doc = serde_json::json!({
            "_id": "keep",
            "small": "fits",
            "big": "x".repeat(5_000),
            "nested": { "also_big": "é".repeat(3_000) },
            "list": [{ "deep_big": "y".repeat(2_000) }, 7, null],
        });
        cap_json_strings(&mut doc, 1_024, &mut capped);

        assert_eq!(capped, 3);
        assert_eq!(doc["_id"], "keep");
        assert_eq!(doc["small"], "fits");
        assert_eq!(doc["list"][1], 7);
        assert!(doc["list"][2].is_null());

        // Each cut string keeps the longest prefix that fits next to its marker.
        let marker = "…[truncated from 5000 bytes]";
        assert_eq!(
            doc["big"].as_str().unwrap(),
            format!("{}{marker}", "x".repeat(1_024 - marker.len()))
        );
        let marker = "…[truncated from 2000 bytes]";
        assert_eq!(
            doc["list"][0]["deep_big"].as_str().unwrap(),
            format!("{}{marker}", "y".repeat(1_024 - marker.len()))
        );

        // Two-byte characters: the cut backs up to a boundary and still fills the budget.
        let also_big = doc["nested"]["also_big"].as_str().unwrap();
        assert_eq!(also_big.len(), 1_024);
        assert!(also_big.starts_with("éé"));
        assert!(also_big.ends_with("…[truncated from 6000 bytes]"));
    }

    #[test]
    fn cap_json_strings_leaves_a_fitting_document_alone() {
        let original = serde_json::json!({ "a": "short", "b": [1, 2.5, false] });
        let mut doc = original.clone();
        let mut capped = 0usize;
        cap_json_strings(&mut doc, 16, &mut capped);
        assert_eq!(capped, 0);
        assert_eq!(doc, original);
    }

    #[test]
    fn truncate_utf8_backs_up_to_a_character_boundary() {
        assert_eq!(truncate_utf8("éééé".to_string(), 7, "…"), "éé…");
        assert_eq!(truncate_utf8("short".to_string(), 32, "…"), "short");
        // A multi-byte character never straddles the cut, and the result stays within budget.
        let cut = truncate_utf8("日".repeat(10_000), 4_096, "…");
        assert!(cut.len() <= 4_096);
        assert!(cut.ends_with('…'));
    }
}
