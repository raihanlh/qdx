use std::str::FromStr;
use std::time::{Duration, Instant};

use futures::TryStreamExt;
use mongodb::Client;
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use qdx_core::{
    BrowseRequest, DataValue, DocumentResult, ExecutionPolicy, ExplainNode, ExplainPlan,
    MongoCommand, MutationResult, QdxError, QueryResult, QueryResultKind, Result, StagedEdit,
    parse_and_validate_mongo_command, redact_secrets, validate_mongo_filter_readonly,
};
use serde_json::Value;

use crate::schema::{bson_doc_to_json, bson_to_json, infer_columns_from_docs};

fn scrub(err: impl ToString, secret: &str) -> QdxError {
    QdxError::Query(redact_secrets(&err.to_string(), &[secret]))
}

pub fn json_map_to_bson_doc(map: &serde_json::Map<String, Value>) -> Result<Document> {
    let value = Value::Object(map.clone());
    mongodb::bson::to_document(&value)
        .map_err(|err| QdxError::Query(format!("invalid BSON document: {err}")))
}

pub fn json_to_bson_doc(value: &Value) -> Result<Document> {
    mongodb::bson::to_document(value)
        .map_err(|err| QdxError::Query(format!("invalid BSON stage document: {err}")))
}

pub async fn execute_query(
    client: &Client,
    default_db: &str,
    query: &str,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<Vec<QueryResult>> {
    let cmd = parse_and_validate_mongo_command(query, policy)?;
    let db = client.database(default_db);
    let max_time = Duration::from_millis(policy.timeout_ms);
    let start = Instant::now();

    let result = match cmd {
        MongoCommand::Find {
            collection,
            filter,
            projection,
            sort,
            limit,
            skip,
        } => {
            let coll = db.collection::<Document>(&collection);
            let filter_doc = json_map_to_bson_doc(&filter)?;
            let effective_limit = limit
                .and_then(|l| usize::try_from(l).ok())
                .unwrap_or(policy.max_rows)
                .min(policy.max_rows);
            let fetch_limit = i64::try_from(effective_limit.saturating_add(1)).unwrap_or(1001);

            let mut find = coll.find(filter_doc).limit(fetch_limit).max_time(max_time);
            if let Some(proj) = projection {
                find = find.projection(json_map_to_bson_doc(&proj)?);
            }
            if let Some(s) = sort {
                find = find.sort(json_map_to_bson_doc(&s)?);
            }
            if let Some(sk) = skip {
                find = find.skip(sk);
            }

            let mut cursor = find.await.map_err(|err| scrub(err, secret_to_redact))?;
            let mut docs = Vec::new();
            while let Some(doc) = cursor
                .try_next()
                .await
                .map_err(|err| scrub(err, secret_to_redact))?
            {
                docs.push(bson_doc_to_json(&doc));
            }
            build_doc_query_result(docs, effective_limit, start.elapsed())
        }
        MongoCommand::Aggregate {
            collection,
            pipeline,
        } => {
            let coll = db.collection::<Document>(&collection);
            let mut bson_pipeline: Vec<Document> = pipeline
                .iter()
                .map(json_to_bson_doc)
                .collect::<Result<Vec<_>>>()?;

            let fetch_limit = i64::try_from(policy.max_rows.saturating_add(1)).unwrap_or(1001);
            bson_pipeline.push(doc! { "$limit": fetch_limit });

            let mut cursor = coll
                .aggregate(bson_pipeline)
                .max_time(max_time)
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            let mut docs = Vec::new();
            while let Some(doc) = cursor
                .try_next()
                .await
                .map_err(|err| scrub(err, secret_to_redact))?
            {
                docs.push(bson_doc_to_json(&doc));
            }
            build_doc_query_result(docs, policy.max_rows, start.elapsed())
        }
        MongoCommand::Count { collection, filter } => {
            let coll = db.collection::<Document>(&collection);
            let filter_doc = json_map_to_bson_doc(&filter)?;
            let count = coll
                .count_documents(filter_doc)
                .max_time(max_time)
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            let docs = vec![serde_json::json!({ "count": count })];
            build_doc_query_result(docs, policy.max_rows, start.elapsed())
        }
        MongoCommand::Distinct {
            collection,
            field,
            filter,
        } => {
            let coll = db.collection::<Document>(&collection);
            let filter_doc = json_map_to_bson_doc(&filter)?;
            let values = coll
                .distinct(&field, filter_doc)
                .max_time(max_time)
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            let docs: Vec<Value> = values
                .into_iter()
                .take(policy.max_rows)
                .map(|v| serde_json::json!({ field.clone(): bson_to_json(&v) }))
                .collect();
            build_doc_query_result(docs, policy.max_rows, start.elapsed())
        }
        MongoCommand::InsertOne {
            collection,
            document,
        } => {
            let coll = db.collection::<Document>(&collection);
            let doc_to_insert = json_map_to_bson_doc(&document)?;
            coll.insert_one(doc_to_insert)
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            QueryResult {
                statement_index: 0,
                elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: 1,
                    summary: format!("Inserted 1 document into '{collection}'"),
                }),
                warnings: Vec::new(),
            }
        }
        MongoCommand::UpdateOne {
            collection,
            filter,
            update,
        } => {
            let coll = db.collection::<Document>(&collection);
            let res = coll
                .update_one(
                    json_map_to_bson_doc(&filter)?,
                    json_map_to_bson_doc(&update)?,
                )
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            QueryResult {
                statement_index: 0,
                elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: res.modified_count,
                    summary: format!(
                        "Matched {} document(s), modified {} in '{}'",
                        res.matched_count, res.modified_count, collection
                    ),
                }),
                warnings: Vec::new(),
            }
        }
        MongoCommand::UpdateMany {
            collection,
            filter,
            update,
        } => {
            let coll = db.collection::<Document>(&collection);
            let res = coll
                .update_many(
                    json_map_to_bson_doc(&filter)?,
                    json_map_to_bson_doc(&update)?,
                )
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            QueryResult {
                statement_index: 0,
                elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: res.modified_count,
                    summary: format!(
                        "Matched {} document(s), modified {} in '{}'",
                        res.matched_count, res.modified_count, collection
                    ),
                }),
                warnings: Vec::new(),
            }
        }
        MongoCommand::DeleteOne { collection, filter } => {
            let coll = db.collection::<Document>(&collection);
            let res = coll
                .delete_one(json_map_to_bson_doc(&filter)?)
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            QueryResult {
                statement_index: 0,
                elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: res.deleted_count,
                    summary: format!(
                        "Deleted {} document(s) from '{}'",
                        res.deleted_count, collection
                    ),
                }),
                warnings: Vec::new(),
            }
        }
        MongoCommand::DeleteMany { collection, filter } => {
            let coll = db.collection::<Document>(&collection);
            let res = coll
                .delete_many(json_map_to_bson_doc(&filter)?)
                .await
                .map_err(|err| scrub(err, secret_to_redact))?;
            QueryResult {
                statement_index: 0,
                elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: res.deleted_count,
                    summary: format!(
                        "Deleted {} document(s) from '{}'",
                        res.deleted_count, collection
                    ),
                }),
                warnings: Vec::new(),
            }
        }
    };

    Ok(vec![result])
}

fn build_doc_query_result(mut docs: Vec<Value>, limit: usize, elapsed: Duration) -> QueryResult {
    let truncated = docs.len() > limit;
    if truncated {
        docs.truncate(limit);
    }
    let inferred_columns = infer_columns_from_docs(&docs);
    let mut warnings = Vec::new();
    if truncated {
        warnings.push(format!("Result truncated at {limit} document limit"));
    }

    QueryResult {
        statement_index: 0,
        elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        result: QueryResultKind::Documents(DocumentResult {
            total_docs: (!truncated).then_some(u64::try_from(docs.len()).unwrap_or(u64::MAX)),
            documents: docs,
            inferred_columns,
            truncated,
        }),
        warnings,
    }
}

pub async fn browse_object(
    client: &Client,
    req: &BrowseRequest,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<QueryResult> {
    let db = client.database(&req.namespace);
    let coll = db.collection::<Document>(&req.container);

    let filter_doc = match req
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            let val: Value = serde_json::from_str(raw)
                .map_err(|err| QdxError::Query(format!("invalid MongoDB filter JSON: {err}")))?;
            json_to_bson_doc(&val)?
        }
        None => doc! {},
    };

    let effective_limit = req.limit.min(policy.max_rows);
    let fetch_limit = i64::try_from(effective_limit.saturating_add(1)).unwrap_or(1001);
    let max_time = Duration::from_millis(policy.timeout_ms);

    let mut find = coll
        .find(filter_doc)
        .limit(fetch_limit)
        .skip(u64::try_from(req.offset).unwrap_or(0))
        .max_time(max_time);

    if let Some(order_raw) = req
        .order_by
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let sort_val: Value = serde_json::from_str(order_raw)
            .map_err(|err| QdxError::Query(format!("invalid MongoDB sort JSON: {err}")))?;
        find = find.sort(json_to_bson_doc(&sort_val)?);
    }

    let start = Instant::now();
    let mut cursor = find.await.map_err(|err| scrub(err, secret_to_redact))?;
    let mut docs = Vec::new();
    while let Some(doc) = cursor
        .try_next()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?
    {
        docs.push(bson_doc_to_json(&doc));
    }

    Ok(build_doc_query_result(
        docs,
        effective_limit,
        start.elapsed(),
    ))
}

pub async fn explain_query(
    client: &Client,
    default_db: &str,
    query: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<ExplainPlan> {
    let cmd = parse_and_validate_mongo_command(query, policy)?;
    let db = client.database(default_db);

    let explain_target = match &cmd {
        MongoCommand::Find {
            collection,
            filter,
            sort,
            limit,
            ..
        } => {
            let mut inner = doc! {
                "find": collection.as_str(),
                "filter": json_map_to_bson_doc(filter)?,
            };
            if let Some(s) = sort {
                inner.insert("sort", json_map_to_bson_doc(s)?);
            }
            if let Some(l) = limit {
                inner.insert("limit", i64::try_from(*l).unwrap_or(100));
            }
            inner
        }
        MongoCommand::Aggregate {
            collection,
            pipeline,
        } => {
            let stages: Vec<Document> = pipeline
                .iter()
                .map(json_to_bson_doc)
                .collect::<Result<Vec<_>>>()?;
            doc! {
                "aggregate": collection.as_str(),
                "pipeline": stages,
                "cursor": {}
            }
        }
        MongoCommand::Count { collection, filter } => {
            doc! {
                "count": collection.as_str(),
                "query": json_map_to_bson_doc(filter)?,
            }
        }
        MongoCommand::Distinct {
            collection,
            field,
            filter,
        } => {
            doc! {
                "distinct": collection.as_str(),
                "key": field.as_str(),
                "query": json_map_to_bson_doc(filter)?,
            }
        }
        _ => {
            return Err(QdxError::Query(
                "explain is supported for find, aggregate, count, and distinct commands".into(),
            ));
        }
    };

    let verbosity = if analyze {
        "executionStats"
    } else {
        "queryPlanner"
    };

    let explain_doc = doc! {
        "explain": explain_target,
        "verbosity": verbosity,
    };

    let raw_doc = db
        .run_command(explain_doc)
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    let raw_json = bson_doc_to_json(&raw_doc);

    Ok(parse_mongo_explain(&raw_json))
}

#[must_use]
pub fn parse_mongo_explain(raw: &Value) -> ExplainPlan {
    let winning = raw
        .get("queryPlanner")
        .and_then(|qp| qp.get("winningPlan"))
        .or_else(|| {
            raw.get("stages")
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|s| s.get("$cursor"))
                .and_then(|c| c.get("queryPlanner"))
                .and_then(|qp| qp.get("winningPlan"))
        });

    let exec_stats = raw.get("executionStats");
    let exec_time_ms = exec_stats
        .and_then(|s| s.get("executionTimeMillis"))
        .and_then(Value::as_f64);
    let actual_rows = exec_stats
        .and_then(|s| s.get("nReturned"))
        .and_then(Value::as_u64);

    let mut root = winning.map_or_else(
        || ExplainNode {
            operation: "Pipeline / Command".to_string(),
            relation: None,
            startup_cost: None,
            total_cost: None,
            estimated_rows: None,
            actual_time_ms: exec_time_ms,
            actual_rows,
            detail: None,
            children: Vec::new(),
        },
        parse_winning_plan,
    );

    if root.actual_time_ms.is_none() {
        root.actual_time_ms = exec_time_ms;
    }
    if root.actual_rows.is_none() {
        root.actual_rows = actual_rows;
    }

    ExplainPlan {
        root,
        total_cost: None,
        execution_time_ms: exec_time_ms,
        raw_json: raw.clone(),
    }
}

fn parse_winning_plan(plan: &Value) -> ExplainNode {
    let stage = plan
        .get("stage")
        .and_then(Value::as_str)
        .unwrap_or("STAGE")
        .to_string();
    let index_name = plan
        .get("indexName")
        .and_then(Value::as_str)
        .map(|s| format!("Index: {s}"));

    let mut children = Vec::new();
    if let Some(input) = plan.get("inputStage") {
        children.push(parse_winning_plan(input));
    }
    if let Some(inputs) = plan.get("inputStages").and_then(Value::as_array) {
        for inp in inputs {
            children.push(parse_winning_plan(inp));
        }
    }

    ExplainNode {
        operation: stage,
        relation: None,
        startup_cost: None,
        total_cost: None,
        estimated_rows: None,
        actual_time_ms: None,
        actual_rows: None,
        detail: index_name,
        children,
    }
}

pub async fn apply_staged_edits(
    client: &Client,
    edits: &[StagedEdit],
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<MutationResult> {
    if policy.readonly {
        return Err(QdxError::ReadOnlyViolation(
            "cannot apply staged edits while connection is readonly".into(),
        ));
    }
    if edits.is_empty() {
        return Ok(MutationResult {
            affected_rows: 0,
            summary: "No staged edits to apply".into(),
        });
    }

    let mut total_modified = 0u64;
    for edit in edits {
        let db = client.database(&edit.namespace);
        let coll = db.collection::<Document>(&edit.container);

        let mut filter = Document::new();
        for (pk_col, pk_val) in &edit.primary_key {
            let bson_pk = match pk_val {
                DataValue::ObjectId(hex) => ObjectId::from_str(hex)
                    .map(Bson::ObjectId)
                    .unwrap_or_else(|_| Bson::String(hex.clone())),
                DataValue::String(s) if pk_col == "_id" && s.len() == 24 => ObjectId::from_str(s)
                    .map(Bson::ObjectId)
                    .unwrap_or_else(|_| Bson::String(s.clone())),
                other => data_value_to_bson(other),
            };
            filter.insert(pk_col, bson_pk);
        }

        let update = doc! {
            "$set": {
                edit.column.as_str(): data_value_to_bson(&edit.new_value)
            }
        };

        let res = coll
            .update_one(filter, update)
            .await
            .map_err(|err| scrub(err, secret_to_redact))?;
        total_modified = total_modified.saturating_add(res.modified_count);
    }

    Ok(MutationResult {
        affected_rows: total_modified,
        summary: format!(
            "Applied {} staged edit(s); {} document(s) modified",
            edits.len(),
            total_modified
        ),
    })
}

pub async fn count_rows(
    client: &Client,
    namespace: &str,
    collection: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<u64> {
    let filter_doc = match filter.map(str::trim).filter(|s| !s.is_empty()) {
        None => doc! {},
        Some(raw) => {
            let val: Value = serde_json::from_str(raw)
                .map_err(|err| QdxError::Query(format!("invalid MongoDB JSON filter: {err}")))?;
            let obj = val
                .as_object()
                .ok_or_else(|| QdxError::Query("MongoDB filter must be a JSON object".into()))?;
            validate_mongo_filter_readonly(obj, policy)?;
            json_map_to_bson_doc(obj)?
        }
    };
    let db = client.database(namespace);
    let coll = db.collection::<Document>(collection);
    coll.count_documents(filter_doc)
        .max_time(Duration::from_millis(policy.timeout_ms))
        .await
        .map_err(|err| scrub(err, secret_to_redact))
}

fn data_value_to_bson(val: &DataValue) -> Bson {
    match val {
        DataValue::Null => Bson::Null,
        DataValue::Bool(b) => Bson::Boolean(*b),
        DataValue::Int(i) => Bson::Int64(*i),
        DataValue::Float(f) => Bson::Double(*f),
        DataValue::Decimal(d)
        | DataValue::String(d)
        | DataValue::Timestamp(d)
        | DataValue::Uuid(d) => Bson::String(d.clone()),
        DataValue::ObjectId(hex) => ObjectId::from_str(hex)
            .map(Bson::ObjectId)
            .unwrap_or_else(|_| Bson::String(hex.clone())),
        DataValue::Bytes(bytes) => Bson::Binary(mongodb::bson::Binary {
            subtype: mongodb::bson::spec::BinarySubtype::Generic,
            bytes: bytes.clone(),
        }),
        DataValue::Json(v) => mongodb::bson::to_bson(v).unwrap_or(Bson::Null),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mongo_explain_winning_plan() {
        let raw = serde_json::json!({
            "queryPlanner": {
                "winningPlan": {
                    "stage": "FETCH",
                    "inputStage": {
                        "stage": "IXSCAN",
                        "indexName": "status_1"
                    }
                }
            },
            "executionStats": {
                "executionTimeMillis": 2.0,
                "nReturned": 15
            }
        });
        let plan = parse_mongo_explain(&raw);
        assert_eq!(plan.root.operation, "FETCH");
        assert_eq!(plan.root.children.len(), 1);
        assert_eq!(plan.root.children[0].operation, "IXSCAN");
        assert_eq!(plan.execution_time_ms, Some(2.0));
        assert_eq!(plan.root.actual_rows, Some(15));
    }
}
