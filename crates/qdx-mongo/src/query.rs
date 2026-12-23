use std::str::FromStr;
use std::time::{Duration, Instant};

use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use mongodb::{Client, Cursor, Database};
use qdx_core::{
    BrowseRequest, DataValue, DocumentResult, ExecutionPolicy, ExplainNode, ExplainPlan,
    MongoCommand, MutationResult, QdxError, QueryResult, QueryResultKind, Result, StagedEdit,
    parse_and_validate_mongo_command, parse_mongo_browse_filter, redact_secrets,
    validate_mongo_filter_readonly,
};
use serde_json::Value;

use crate::client::bounded;
use crate::schema::{
    bson_doc_to_json, bson_doc_to_json_budgeted, bson_to_json, cap_json_strings,
    infer_columns_from_docs, json_value_bytes,
};

/// Total decoded bytes one request may keep before the rest of its documents are dropped.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest string field kept inside a document; anything larger is cut down to this size.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Largest wire document that is decoded at all. A bigger one is skipped before it becomes
/// a `Document` and a JSON tree, which cost several times its BSON size on the heap.
pub const MAX_DOCUMENT_BYTES: usize = MAX_CELL_BYTES * 4;

fn scrub(err: impl ToString, secret: &str) -> QdxError {
    QdxError::Query(redact_secrets(&err.to_string(), &[secret]))
}

/// Client-side deadline of one policy-bound operation.
fn policy_timeout(policy: &ExecutionPolicy) -> Duration {
    Duration::from_millis(policy.timeout_ms)
}

/// Documents drained from a cursor, already capped and measured against the byte budget.
#[derive(Debug)]
pub struct DrainedDocs {
    pub docs: Vec<Value>,
    remaining_bytes: usize,
    /// The budget ran out before the cursor did; the documents left behind were dropped.
    pub byte_truncated: bool,
    /// Documents dropped because their raw BSON was longer than [`MAX_DOCUMENT_BYTES`].
    pub oversized_docs: usize,
    /// String fields cut down to [`MAX_CELL_BYTES`].
    pub capped_cells: usize,
}

impl DrainedDocs {
    fn with_budget(limit: usize) -> Self {
        Self {
            docs: Vec::new(),
            remaining_bytes: limit,
            byte_truncated: false,
            oversized_docs: 0,
            capped_cells: 0,
        }
    }

    fn remaining_bytes(&self) -> usize {
        self.remaining_bytes
    }

    /// Decides on the wire size of a document before it is materialised: one longer than
    /// [`MAX_DOCUMENT_BYTES`], or than the budget that is left, is dropped without ever
    /// becoming a `Document`. Returns `false` when the drain must stop.
    pub fn admit_raw_len(&mut self, raw_len: usize) -> bool {
        if raw_len > MAX_DOCUMENT_BYTES {
            self.oversized_docs += 1;
            return false;
        }
        if raw_len > self.remaining_bytes {
            self.byte_truncated = true;
            return false;
        }
        true
    }

    /// [`Self::admit`] for a document still in BSON: the conversion to JSON gives up as
    /// soon as the tree would outgrow the budget that is left, so a document of millions of
    /// tiny fields is never built in full only to be dropped. Returns `false` when the
    /// drain must stop.
    pub fn admit_bson(&mut self, doc: &Document) -> bool {
        let mut remaining = self.remaining_bytes;
        match bson_doc_to_json_budgeted(doc, &mut remaining) {
            Some(json) => self.admit(json),
            None => {
                self.byte_truncated = true;
                false
            }
        }
    }

    /// Keeps `doc` after capping its oversized strings, unless it would push the request
    /// past the byte budget. Returns `false` when the budget is exhausted, which is the
    /// signal for the caller to stop draining.
    pub fn admit(&mut self, mut doc: Value) -> bool {
        cap_json_strings(&mut doc, MAX_CELL_BYTES, &mut self.capped_cells);
        match self.remaining_bytes.checked_sub(json_value_bytes(&doc)) {
            Some(left) => {
                self.remaining_bytes = left;
                self.docs.push(doc);
                true
            }
            None => {
                self.byte_truncated = true;
                false
            }
        }
    }
}

/// Drains `cursor` into JSON documents under a client-side deadline and the byte budget.
///
/// Every document is sized on the wire first: one that cannot be kept is skipped before it
/// is materialised, and the JSON conversion of the rest stops as soon as it would outgrow
/// the budget. The cursor is moved in, so an expired deadline drops it — with the pooled
/// connection it holds — instead of leaving a tailable stream open; the same goes for the
/// documents past [`MAX_RESULT_BYTES`] once the budget stops the drain.
pub async fn drain_cursor(
    cursor: Cursor<Document>,
    timeout: Duration,
    timeout_ms: u64,
    secret_to_redact: &str,
) -> Result<DrainedDocs> {
    bounded(timeout, timeout_ms, async move {
        let mut cursor = cursor;
        let mut drained = DrainedDocs::with_budget(MAX_RESULT_BYTES);
        while cursor
            .advance()
            .await
            .map_err(|err| scrub(err, secret_to_redact))?
        {
            let raw_len = cursor.current().as_bytes().len();
            if !drained.admit_raw_len(raw_len) {
                tracing::warn!(
                    raw_len = raw_len,
                    document_limit = MAX_DOCUMENT_BYTES,
                    remaining = drained.remaining_bytes(),
                    "document too large to decode; stopping the cursor drain"
                );
                break;
            }
            let doc: Document = cursor
                .deserialize_current()
                .map_err(|err| scrub(err, secret_to_redact))?;
            if !drained.admit_bson(&doc) {
                break;
            }
        }
        Ok(drained)
    })
    .await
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
    // One deadline for the whole operation: it bounds the server-side command (`maxTimeMS`)
    // and, through `bounded`, the client-side wait for that command's reply as well as every
    // cursor `getMore`.
    let max_time = policy_timeout(policy);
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

            // The first round trip is bounded client-side too: `maxTimeMS` alone would let a
            // stalled reply hold the handler and its pooled connection indefinitely.
            let cursor = bounded(max_time, policy.timeout_ms, async {
                find.await.map_err(|err| scrub(err, secret_to_redact))
            })
            .await?;
            let drained =
                drain_cursor(cursor, max_time, policy.timeout_ms, secret_to_redact).await?;
            build_doc_query_result(drained, effective_limit, start.elapsed())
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

            let cursor = bounded(max_time, policy.timeout_ms, async {
                coll.aggregate(bson_pipeline)
                    .max_time(max_time)
                    .await
                    .map_err(|err| scrub(err, secret_to_redact))
            })
            .await?;
            // The drain is bounded client-side too: a tailable cursor (for example a
            // change stream) would otherwise issue `getMore` forever, since `maxTimeMS`
            // only covers the `aggregate` command itself.
            let drained =
                drain_cursor(cursor, max_time, policy.timeout_ms, secret_to_redact).await?;
            build_doc_query_result(drained, policy.max_rows, start.elapsed())
        }
        MongoCommand::Count { collection, filter } => {
            let coll = db.collection::<Document>(&collection);
            let filter_doc = json_map_to_bson_doc(&filter)?;
            let count = bounded(max_time, policy.timeout_ms, async {
                coll.count_documents(filter_doc)
                    .max_time(max_time)
                    .await
                    .map_err(|err| scrub(err, secret_to_redact))
            })
            .await?;
            let mut drained = DrainedDocs::with_budget(MAX_RESULT_BYTES);
            drained.admit(serde_json::json!({ "count": count }));
            build_doc_query_result(drained, policy.max_rows, start.elapsed())
        }
        MongoCommand::Distinct {
            collection,
            field,
            filter,
        } => {
            let coll = db.collection::<Document>(&collection);
            let filter_doc = json_map_to_bson_doc(&filter)?;
            let values = bounded(max_time, policy.timeout_ms, async {
                coll.distinct(&field, filter_doc)
                    .max_time(max_time)
                    .await
                    .map_err(|err| scrub(err, secret_to_redact))
            })
            .await?;
            let mut drained = DrainedDocs::with_budget(MAX_RESULT_BYTES);
            for value in values {
                if !drained.admit(serde_json::json!({ field.clone(): bson_to_json(&value) })) {
                    break;
                }
            }
            build_doc_query_result(drained, policy.max_rows, start.elapsed())
        }
        MongoCommand::InsertOne {
            collection,
            document,
        } => {
            let doc_to_insert = json_map_to_bson_doc(&document)?;
            run_write_command(
                &db,
                insert_command(&collection, doc_to_insert, policy.timeout_ms),
                max_time,
                policy.timeout_ms,
                secret_to_redact,
            )
            .await?;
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
            let reply = run_write_command(
                &db,
                update_command(
                    &collection,
                    json_map_to_bson_doc(&filter)?,
                    json_map_to_bson_doc(&update)?,
                    false,
                    policy.timeout_ms,
                ),
                max_time,
                policy.timeout_ms,
                secret_to_redact,
            )
            .await?;
            update_result(&reply, &collection, start.elapsed())
        }
        MongoCommand::UpdateMany {
            collection,
            filter,
            update,
        } => {
            let reply = run_write_command(
                &db,
                update_command(
                    &collection,
                    json_map_to_bson_doc(&filter)?,
                    json_map_to_bson_doc(&update)?,
                    true,
                    policy.timeout_ms,
                ),
                max_time,
                policy.timeout_ms,
                secret_to_redact,
            )
            .await?;
            update_result(&reply, &collection, start.elapsed())
        }
        MongoCommand::DeleteOne { collection, filter } => {
            let reply = run_write_command(
                &db,
                delete_command(
                    &collection,
                    json_map_to_bson_doc(&filter)?,
                    false,
                    policy.timeout_ms,
                ),
                max_time,
                policy.timeout_ms,
                secret_to_redact,
            )
            .await?;
            delete_result(&reply, &collection, start.elapsed())
        }
        MongoCommand::DeleteMany { collection, filter } => {
            let reply = run_write_command(
                &db,
                delete_command(
                    &collection,
                    json_map_to_bson_doc(&filter)?,
                    true,
                    policy.timeout_ms,
                ),
                max_time,
                policy.timeout_ms,
                secret_to_redact,
            )
            .await?;
            delete_result(&reply, &collection, start.elapsed())
        }
    };

    Ok(vec![result])
}

/// Turns drained documents into the result, reporting every reason it is incomplete: the
/// document cap, the byte budget, a document too large to decode, and any field that had to
/// be cut.
fn build_doc_query_result(drained: DrainedDocs, limit: usize, elapsed: Duration) -> QueryResult {
    let DrainedDocs {
        mut docs,
        byte_truncated,
        oversized_docs,
        capped_cells,
        ..
    } = drained;
    let doc_truncated = docs.len() > limit;
    let truncated = byte_truncated || oversized_docs > 0 || doc_truncated;

    let mut warnings = Vec::new();
    if doc_truncated {
        warnings.push(format!("Result truncated at {limit} document limit"));
    }
    if oversized_docs > 0 {
        warnings.push(format!(
            "{oversized_docs} document(s) exceeded the {} MiB per-document limit and were dropped; project fewer or smaller fields",
            MAX_DOCUMENT_BYTES / (1024 * 1024)
        ));
    }
    if byte_truncated {
        warnings.push(format!(
            "Result truncated at the {} MiB result-size limit; narrow the query",
            MAX_RESULT_BYTES / (1024 * 1024)
        ));
    }
    if capped_cells > 0 {
        warnings.push(format!(
            "{capped_cells} oversized field(s) were cut to the {} MiB per-field limit",
            MAX_CELL_BYTES / (1024 * 1024)
        ));
    }

    docs.truncate(limit);
    let inferred_columns = infer_columns_from_docs(&docs);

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

// The writes in `execute_query` and `apply_staged_edits` go out as the wire commands the
// driver's typed write APIs wrap, with `maxTimeMS` added: those APIs (`insert_one`,
// `update_one`, `update_many`, `delete_one`, `delete_many`) expose no server-side time bound,
// so a write the client had stopped waiting for used to run on in the server for as long as
// it took.

/// Largest `maxTimeMS` a wire command accepts. MongoDB takes the field as a signed 32-bit
/// integer and refuses a larger value with `BadValue` instead of bounding the operation.
const MAX_TIME_MS_CEILING: i64 = i32::MAX as i64;

/// Clamps a policy timeout to the range a wire command accepts as `maxTimeMS`. Zero would
/// lift the server-side bound, so it becomes the shortest real one; a budget above the
/// ceiling is lowered to it.
fn clamp_max_time_ms(timeout_ms: u64) -> i64 {
    i64::try_from(timeout_ms)
        .unwrap_or(i64::MAX)
        .clamp(1, MAX_TIME_MS_CEILING)
}

/// Puts the server-side time bound on a wire command, overwriting any `maxTimeMS` it
/// arrived with so that only the policy decides it.
fn with_max_time_ms(mut cmd: Document, timeout_ms: u64) -> Document {
    cmd.insert("maxTimeMS", clamp_max_time_ms(timeout_ms));
    cmd
}

/// The wire form of `insert_one`.
fn insert_command(collection: &str, document: Document, timeout_ms: u64) -> Document {
    with_max_time_ms(
        doc! {
            "insert": collection,
            "documents": vec![document],
            "ordered": true,
        },
        timeout_ms,
    )
}

/// The wire form of `update_one` (`multi` off) and `update_many` (`multi` on).
fn update_command(
    collection: &str,
    filter: Document,
    update: Document,
    multi: bool,
    timeout_ms: u64,
) -> Document {
    let statement = doc! {
        "q": filter,
        "u": update,
        "upsert": false,
        "multi": multi,
    };
    with_max_time_ms(
        doc! {
            "update": collection,
            "updates": vec![statement],
            "ordered": true,
        },
        timeout_ms,
    )
}

/// The wire form of `delete_one` (`multi` off) and `delete_many` (`multi` on). One
/// statement removes either a single document (`limit` 1) or every match (`limit` 0).
fn delete_command(collection: &str, filter: Document, multi: bool, timeout_ms: u64) -> Document {
    let limit: i32 = if multi { 0 } else { 1 };
    let statement = doc! { "q": filter, "limit": limit };
    with_max_time_ms(
        doc! {
            "delete": collection,
            "deletes": vec![statement],
            "ordered": true,
        },
        timeout_ms,
    )
}

/// Sends a write wire command under both time bounds and checks its reply. The command
/// carries the server-side bound from its builder, which stops the write at the policy
/// deadline even once the client has given up on it; `bounded` holds the client-side one,
/// which that bound cannot replace: a stalled reply would otherwise hold the handler and its
/// pooled connection indefinitely.
async fn run_write_command(
    db: &Database,
    cmd: Document,
    timeout: Duration,
    timeout_ms: u64,
    secret_to_redact: &str,
) -> Result<Document> {
    let reply = bounded(timeout, timeout_ms, async {
        db.run_command(cmd)
            .await
            .map_err(|err| scrub(err, secret_to_redact))
    })
    .await?;
    check_write_reply(&reply, secret_to_redact)?;
    Ok(reply)
}

/// Rejects a write command's reply when the write failed, which `run_command` alone does
/// not do: it turns an `ok: 0` reply into an error, but `insert`, `update` and `delete`
/// report a failed statement under `writeErrors` and an unmet write concern under
/// `writeConcernError`, both inside an `ok: 1` reply.
fn check_write_reply(reply: &Document, secret_to_redact: &str) -> Result<()> {
    let statement_error = reply
        .get("writeErrors")
        .and_then(Bson::as_array)
        .and_then(|errors| errors.first())
        .and_then(Bson::as_document);
    let concern_error = reply.get("writeConcernError").and_then(Bson::as_document);
    if let Some(err) = statement_error {
        return Err(write_failure("write", err, secret_to_redact));
    }
    if let Some(err) = concern_error {
        return Err(write_failure("write concern", err, secret_to_redact));
    }
    // A reply that is not `ok` got past `run_command` somehow: report it rather than count
    // the write as done.
    if !reply_is_ok(reply) {
        return Err(write_failure("write", reply, secret_to_redact));
    }
    Ok(())
}

/// Whether a wire reply says `ok: 1`. The server sends `ok` as a double; an integer or a
/// boolean means the same.
fn reply_is_ok(reply: &Document) -> bool {
    match reply.get("ok") {
        Some(Bson::Double(ok)) => *ok == 1.0,
        Some(Bson::Int32(ok)) => *ok == 1,
        Some(Bson::Int64(ok)) => *ok == 1,
        Some(Bson::Boolean(ok)) => *ok,
        _ => false,
    }
}

/// The error for a write the server reports as failed, quoting its description of the
/// failure (`code`, `codeName` and `errmsg`, minus the connection secret) for the user to
/// act on.
fn write_failure(kind: &str, err: &Document, secret_to_redact: &str) -> QdxError {
    let code = match (err.get("code"), err.get_str("codeName").ok()) {
        (Some(code), Some(name)) => format!(" ({code}, {name})"),
        (Some(code), None) => format!(" ({code})"),
        (None, Some(name)) => format!(" ({name})"),
        (None, None) => String::new(),
    };
    let message = err.get_str("errmsg").unwrap_or("no error message");
    scrub(format!("MongoDB {kind} failed{code}: {message}"), secret_to_redact)
}

/// Reads a document count out of a wire reply. MongoDB sends counts as `int` on some server
/// versions and `long` on others, so unlike `Document::get_i64` this accepts either; `None`
/// covers a reply that does not carry the field.
fn reply_count(reply: &Document, key: &str) -> Option<u64> {
    match reply.get(key)? {
        Bson::Int32(n) => u64::try_from(*n).ok(),
        Bson::Int64(n) => u64::try_from(*n).ok(),
        _ => None,
    }
}

/// Result of an `update` reply, whose `n` counts the matched documents and `nModified` the
/// ones the update changed. The reply has passed [`check_write_reply`], so the write is done:
/// a count it does not carry is reported as zero rather than as a failure, which would invite
/// repeating a write that already happened.
fn update_result(reply: &Document, collection: &str, elapsed: Duration) -> QueryResult {
    let matched_count = reply_count(reply, "n").unwrap_or(0);
    let modified_count = reply_count(reply, "nModified").unwrap_or(0);
    QueryResult {
        statement_index: 0,
        elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        result: QueryResultKind::Mutation(MutationResult {
            affected_rows: modified_count,
            summary: format!(
                "Matched {} document(s), modified {} in '{}'",
                matched_count, modified_count, collection
            ),
        }),
        warnings: Vec::new(),
    }
}

/// Result of a `delete` reply, whose `n` counts the documents removed.
fn delete_result(reply: &Document, collection: &str, elapsed: Duration) -> QueryResult {
    let deleted_count = reply_count(reply, "n").unwrap_or(0);
    QueryResult {
        statement_index: 0,
        elapsed_ms: u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX),
        result: QueryResultKind::Mutation(MutationResult {
            affected_rows: deleted_count,
            summary: format!(
                "Deleted {} document(s) from '{}'",
                deleted_count, collection
            ),
        }),
        warnings: Vec::new(),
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
            let map = parse_mongo_browse_filter(raw, policy.readonly)?;
            json_map_to_bson_doc(&map)?
        }
        None => doc! {},
    };

    let effective_limit = req.limit.min(policy.max_rows);
    let fetch_limit = i64::try_from(effective_limit.saturating_add(1)).unwrap_or(1001);
    let max_time = policy_timeout(policy);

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
        let sort_map = parse_mongo_browse_filter(order_raw, false)?;
        find = find.sort(json_map_to_bson_doc(&sort_map)?);
    }

    let start = Instant::now();
    // Bounded client-side like the query paths: a stalled reply to the first `find` must
    // not hold the handler and its pooled connection indefinitely.
    let cursor = bounded(max_time, policy.timeout_ms, async {
        find.await.map_err(|err| scrub(err, secret_to_redact))
    })
    .await?;
    let drained = drain_cursor(cursor, max_time, policy.timeout_ms, secret_to_redact).await?;
    Ok(build_doc_query_result(
        drained,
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

    let explain_doc = explain_command(explain_target, verbosity, policy.timeout_ms);

    let raw_doc = bounded(policy_timeout(policy), policy.timeout_ms, async {
        db.run_command(explain_doc)
            .await
            .map_err(|err| scrub(err, secret_to_redact))
    })
    .await?;
    let raw_json = bson_doc_to_json(&raw_doc);

    Ok(parse_mongo_explain(&raw_json))
}

/// Wraps `explain_target` in an `explain` command bounded by `maxTimeMS`, so the server
/// enforces the policy timeout even when `executionStats` runs the query for real.
fn explain_command(explain_target: Document, verbosity: &str, timeout_ms: u64) -> Document {
    doc! {
        "explain": explain_target,
        "verbosity": verbosity,
        "maxTimeMS": i64::try_from(timeout_ms).unwrap_or(i64::MAX),
    }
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

        // The `Update` action has no server-side `maxTimeMS` option, so the write goes out
        // as the wire command carrying it: the server stops the write at the policy deadline
        // even after the client has given up on it. `bounded` keeps the client-side bound as
        // well: a write that has not answered within it fails as a timeout instead of
        // holding the connection (and the UI) indefinitely.
        let reply = run_write_command(
            &db,
            update_command(&edit.container, filter, update, false, policy.timeout_ms),
            policy_timeout(policy),
            policy.timeout_ms,
            secret_to_redact,
        )
        .await?;
        total_modified = total_modified
            .saturating_add(reply_count(&reply, "nModified").unwrap_or(0));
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
    bounded(policy_timeout(policy), policy.timeout_ms, async {
        coll.count_documents(filter_doc)
            .max_time(policy_timeout(policy))
            .await
            .map_err(|err| scrub(err, secret_to_redact))
    })
    .await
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

    /// Wire length of `doc`: what `drain_cursor` measures from the cursor before deciding to
    /// decode a document.
    fn wire_len(doc: &Document) -> usize {
        mongodb::bson::to_vec(doc).unwrap().len()
    }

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

    #[test]
    fn explain_command_is_bounded_by_the_policy_timeout() {
        for verbosity in ["queryPlanner", "executionStats"] {
            let cmd = explain_command(doc! { "find": "users" }, verbosity, 2_500);
            assert_eq!(cmd.get_str("verbosity"), Ok(verbosity));
            assert_eq!(cmd.get_i64("maxTimeMS"), Ok(2_500));
            let target = cmd.get_document("explain").expect("explain target");
            assert_eq!(target.get_str("find"), Ok("users"));
        }
    }

    #[test]
    fn explain_command_saturates_instead_of_overflowing() {
        let cmd = explain_command(doc! {}, "queryPlanner", u64::MAX);
        assert_eq!(cmd.get_i64("maxTimeMS"), Ok(i64::MAX));
    }

    fn doc_of(bytes: usize) -> Value {
        serde_json::json!({ "_id": 1, "blob": "x".repeat(bytes) })
    }

    fn drained_all(docs: Vec<Value>) -> DrainedDocs {
        let mut drained = DrainedDocs::with_budget(usize::MAX);
        for doc in docs {
            assert!(drained.admit(doc));
        }
        drained
    }

    fn documents_of(result: &QueryResult) -> &DocumentResult {
        match &result.result {
            QueryResultKind::Documents(documents) => documents,
            _ => panic!("expected a document result"),
        }
    }

    #[test]
    fn drained_docs_keep_documents_until_the_byte_budget_runs_out() {
        let mut drained = DrainedDocs::with_budget(1_000);
        assert!(drained.admit(doc_of(100)));
        assert!(drained.admit(doc_of(100)));
        assert_eq!(drained.docs.len(), 2);
        assert!(!drained.byte_truncated);

        // The document that would cross the budget is dropped rather than kept, and the
        // `false` tells the drain to stop fetching.
        assert!(!drained.admit(doc_of(5_000)));
        assert!(drained.byte_truncated);
        assert_eq!(drained.docs.len(), 2);
    }

    #[test]
    fn drained_docs_cut_oversized_strings_before_charging_the_budget() {
        let mut drained = DrainedDocs::with_budget(2 * MAX_CELL_BYTES);
        assert!(drained.admit(doc_of(8 * MAX_CELL_BYTES)));
        assert_eq!(drained.capped_cells, 1);
        assert!(!drained.byte_truncated, "a cut cell is charged at its cut size");
        assert!(drained.docs[0]["blob"].as_str().unwrap().len() <= MAX_CELL_BYTES);
    }

    #[test]
    fn bson_documents_are_converted_under_the_budget_that_is_left() {
        let doc = json_to_bson_doc(&doc_of(2 * MAX_CELL_BYTES)).unwrap();

        // Plenty of budget: the document is kept, its oversized string cut as before.
        let mut drained = DrainedDocs::with_budget(usize::MAX);
        assert!(drained.admit_bson(&doc));
        assert_eq!(drained.docs.len(), 1);
        assert_eq!(drained.docs[0]["_id"], 1);
        assert!(drained.docs[0]["blob"].as_str().unwrap().len() <= MAX_CELL_BYTES);
        assert_eq!(drained.capped_cells, 1);

        // A JSON tree that cannot fit what is left is never built in full: the document is
        // reported as over budget and the drain stops.
        let mut drained = DrainedDocs::with_budget(json_value_bytes(&doc_of(0)) + 512);
        assert!(!drained.admit_bson(&doc));
        assert!(drained.byte_truncated);
        assert!(drained.docs.is_empty());

        // 100k tiny fields: little BSON, far more JSON than a tight budget holds.
        let wide = json_to_bson_doc(&serde_json::json!({
            "_id": 1,
            "items": (0..100_000).collect::<Vec<i64>>(),
        }))
        .unwrap();
        let mut drained = DrainedDocs::with_budget(1024 * 1024);
        assert!(!drained.admit_bson(&wide));
        assert!(drained.byte_truncated);
        assert!(drained.docs.is_empty());
    }

    #[test]
    fn oversized_documents_are_dropped_on_their_wire_length_before_decoding() {
        let mut drained = DrainedDocs::with_budget(MAX_RESULT_BYTES);
        assert!(
            drained.admit_raw_len(MAX_DOCUMENT_BYTES),
            "the limit itself is still decoded"
        );
        assert!(!drained.admit_raw_len(MAX_DOCUMENT_BYTES + 1));
        assert_eq!(drained.oversized_docs, 1);
        assert!(
            !drained.byte_truncated,
            "the per-document limit, not the budget, rejected it"
        );

        // A document that cannot fit what is left of the budget is skipped for that reason:
        // under the per-document limit, only the budget refuses it.
        let budget = MAX_DOCUMENT_BYTES / 2;
        let mut drained = DrainedDocs::with_budget(budget);
        assert!(drained.admit_raw_len(budget));
        assert!(!drained.admit_raw_len(budget + 1));
        assert!(drained.byte_truncated);
        assert_eq!(drained.oversized_docs, 0);
    }

    #[test]
    fn a_kept_document_is_charged_to_the_budget_exactly_once() {
        // The steps `drain_cursor` takes for one document: the wire length only decides
        // whether it is decoded, the budgeted conversion builds it against a copy of what
        // is left, and keeping it is the one step that charges the budget.
        let doc = json_to_bson_doc(&doc_of(1_000)).unwrap();
        let mut drained = DrainedDocs::with_budget(MAX_RESULT_BYTES);
        let before = drained.remaining_bytes();

        assert!(drained.admit_raw_len(wire_len(&doc)));
        assert!(drained.admit_bson(&doc));
        assert_eq!(drained.docs.len(), 1);
        assert_eq!(drained.remaining_bytes(), before - json_value_bytes(&drained.docs[0]));
    }

    #[test]
    fn a_rejected_document_leaves_the_budget_and_the_kept_documents_untouched() {
        // Short on the wire, so it is decoded; far too large as a JSON tree for what is
        // left, so the conversion gives up on it instead of building it in full.
        let wide = json_to_bson_doc(&serde_json::json!({
            "_id": 2,
            "items": (0..100_000_i32).collect::<Vec<i32>>(),
        }))
        .unwrap();
        let mut drained = DrainedDocs::with_budget(2 * 1024 * 1024);
        assert!(drained.admit(doc_of(1)));
        let before = drained.remaining_bytes();

        assert!(drained.admit_raw_len(wire_len(&wide)));
        assert!(!drained.admit_bson(&wide));
        assert!(drained.byte_truncated, "the budget, not the document limit, stopped it");
        assert_eq!(drained.oversized_docs, 0);
        assert_eq!(drained.remaining_bytes(), before);
        assert_eq!(drained.docs.len(), 1, "documents kept before it survive");
    }

    #[test]
    fn doc_results_report_a_document_too_large_to_decode() {
        let mut docs = drained_all(vec![doc_of(1)]);
        assert!(!docs.admit_raw_len(MAX_DOCUMENT_BYTES + 1));
        let result = build_doc_query_result(docs, 100, Duration::ZERO);
        let documents = documents_of(&result);

        assert!(documents.truncated);
        assert_eq!(documents.total_docs, None);
        assert_eq!(
            documents.documents.len(),
            1,
            "documents drained before it survive"
        );
        assert_eq!(result.warnings.len(), 1, "{:?}", result.warnings);
        assert!(
            result.warnings[0].contains("1 document(s) exceeded the 4 MiB per-document limit"),
            "{}",
            result.warnings[0]
        );
    }

    #[test]
    fn doc_results_report_the_document_cap_and_nothing_else() {
        let two = || drained_all(vec![doc_of(1), doc_of(1)]);
        let result = build_doc_query_result(two(), 10, Duration::from_millis(5));
        let documents = documents_of(&result);
        assert!(!documents.truncated);
        assert_eq!(documents.total_docs, Some(2));
        assert!(result.warnings.is_empty());
        assert_eq!(result.elapsed_ms, 5);

        // The extra document that proves the cap was hit is dropped and reported.
        let result = build_doc_query_result(two(), 1, Duration::ZERO);
        let documents = documents_of(&result);
        assert!(documents.truncated);
        assert_eq!(documents.total_docs, None);
        assert_eq!(documents.documents.len(), 1);
        assert_eq!(result.warnings, ["Result truncated at 1 document limit"]);
    }

    #[test]
    fn doc_results_report_the_byte_budget_even_below_the_document_cap() {
        let mut docs = drained_all(vec![doc_of(1)]);
        docs.byte_truncated = true;
        docs.capped_cells = 2;
        let result = build_doc_query_result(docs, 100, Duration::ZERO);
        let documents = documents_of(&result);

        assert!(documents.truncated);
        assert_eq!(documents.total_docs, None);
        assert_eq!(result.warnings.len(), 2, "{:?}", result.warnings);
        assert!(result.warnings[0].contains("16 MiB result-size limit"));
        assert!(result.warnings[1].contains("2 oversized field(s)"));
        assert!(result.warnings[1].contains("1 MiB per-field limit"));
    }

    #[test]
    fn byte_limits_are_the_documented_sizes() {
        assert_eq!(MAX_RESULT_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_CELL_BYTES, 1024 * 1024);
        assert_eq!(MAX_DOCUMENT_BYTES, 4 * 1024 * 1024);
    }

    fn mutation_of(result: &QueryResult) -> &MutationResult {
        match &result.result {
            QueryResultKind::Mutation(mutation) => mutation,
            _ => panic!("expected a mutation result"),
        }
    }

    /// Stands in for the connection secret a write failure must never echo.
    const SECRET: &str = "X9mP2qL7vR4tZ8wK";

    /// One entry of a reply's `writeErrors`, as the server describes a failed statement.
    fn write_error(code: i32, code_name: &str, errmsg: &str) -> Document {
        doc! {
            "index": 0_i32,
            "code": code,
            "codeName": code_name,
            "errmsg": errmsg,
        }
    }

    #[test]
    fn max_time_ms_is_clamped_to_what_a_wire_command_accepts() {
        let ceiling = u64::try_from(i32::MAX).expect("i32::MAX is non-negative");
        assert_eq!(MAX_TIME_MS_CEILING, i64::from(i32::MAX));
        assert_eq!(clamp_max_time_ms(ceiling), MAX_TIME_MS_CEILING);
        // Zero would lift the server-side bound, so it is raised to the shortest real one.
        assert_eq!(clamp_max_time_ms(0), 1);
        assert_eq!(clamp_max_time_ms(2_500), 2_500);
        // Above the ceiling the server refuses the value instead of bounding the command,
        // so the budget is lowered to the ceiling rather than sent as is.
        assert_eq!(clamp_max_time_ms(ceiling + 1), MAX_TIME_MS_CEILING);
        assert_eq!(clamp_max_time_ms(u64::MAX), MAX_TIME_MS_CEILING);
    }

    #[test]
    fn with_max_time_ms_bounds_a_wire_command_and_only_the_policy_decides_it() {
        let cmd = with_max_time_ms(doc! { "ping": 1 }, 7_000);
        assert_eq!(cmd.get_i64("maxTimeMS"), Ok(7_000));
        assert_eq!(cmd.len(), 2);

        // A command that arrived with its own `maxTimeMS` is re-bounded, not trusted.
        let cmd = with_max_time_ms(doc! { "maxTimeMS": 1_i64 }, 9_000);
        assert_eq!(cmd.len(), 1);
        assert_eq!(cmd.get_i64("maxTimeMS"), Ok(9_000));
    }

    #[test]
    fn insert_command_is_insert_one_under_max_time_ms() {
        let document = doc! { "_id": 1, "name": "ada" };
        let cmd = insert_command("users", document.clone(), 2_500);

        assert_eq!(cmd.get_str("insert"), Ok("users"));
        assert_eq!(cmd.get_bool("ordered"), Ok(true));
        assert_eq!(cmd.get_i64("maxTimeMS"), Ok(2_500));
        let documents = cmd.get_array("documents").expect("documents");
        assert_eq!(documents.len(), 1);
        assert_eq!(documents[0].as_document(), Some(&document));
    }

    #[test]
    fn update_command_is_update_one_or_update_many_under_max_time_ms() {
        for multi in [false, true] {
            let filter = doc! { "status": "active" };
            let update = doc! { "$set": { "status": "idle" } };
            let cmd = update_command("users", filter.clone(), update.clone(), multi, 2_500);

            assert_eq!(cmd.get_str("update"), Ok("users"));
            assert_eq!(cmd.get_bool("ordered"), Ok(true));
            assert_eq!(cmd.get_i64("maxTimeMS"), Ok(2_500));
            let statements = cmd.get_array("updates").expect("updates");
            assert_eq!(statements.len(), 1);
            let statement = statements[0].as_document().expect("one update statement");
            assert_eq!(statement.get_document("q"), Ok(&filter));
            assert_eq!(statement.get_document("u"), Ok(&update));
            assert_eq!(statement.get_bool("multi"), Ok(multi));
            assert_eq!(statement.get_bool("upsert"), Ok(false));
        }
    }

    #[test]
    fn delete_command_is_delete_one_or_delete_many_under_max_time_ms() {
        // One statement, removing either a single document or every match.
        for (multi, limit) in [(false, 1), (true, 0)] {
            let filter = doc! { "status": "inactive" };
            let cmd = delete_command("users", filter.clone(), multi, 2_500);

            assert_eq!(cmd.get_str("delete"), Ok("users"));
            assert_eq!(cmd.get_bool("ordered"), Ok(true));
            assert_eq!(cmd.get_i64("maxTimeMS"), Ok(2_500));
            let statements = cmd.get_array("deletes").expect("deletes");
            assert_eq!(statements.len(), 1);
            let statement = statements[0].as_document().expect("one delete statement");
            assert_eq!(statement.get_document("q"), Ok(&filter));
            assert_eq!(statement.get_i32("limit"), Ok(limit));
        }
    }

    #[test]
    fn reply_counts_are_read_whether_the_server_sent_them_as_int_or_long() {
        assert_eq!(reply_count(&doc! { "n": 3_i32 }, "n"), Some(3));
        assert_eq!(reply_count(&doc! { "n": 3_i64 }, "n"), Some(3));
        // Not carried, carried as text, or negative.
        assert_eq!(reply_count(&doc! { "n": 3_i32 }, "nModified"), None);
        assert_eq!(reply_count(&doc! { "n": "3" }, "n"), None);
        assert_eq!(reply_count(&doc! { "n": -3_i32 }, "n"), None);
    }

    #[test]
    fn mutation_results_report_the_counts_of_the_write_reply() {
        let reply = doc! { "n": 7_i32, "nModified": 2_i64, "ok": 1.0 };
        let result = update_result(&reply, "users", Duration::from_millis(5));
        let mutation = mutation_of(&result);
        assert_eq!(mutation.affected_rows, 2);
        assert_eq!(mutation.summary, "Matched 7 document(s), modified 2 in 'users'");
        assert_eq!(result.elapsed_ms, 5);

        let result = delete_result(&doc! { "n": 4_i64, "ok": 1.0 }, "users", Duration::ZERO);
        let mutation = mutation_of(&result);
        assert_eq!(mutation.affected_rows, 4);
        assert_eq!(mutation.summary, "Deleted 4 document(s) from 'users'");
        assert!(result.warnings.is_empty());
    }

    #[test]
    fn a_write_reply_that_reports_no_failure_is_accepted() {
        for reply in [
            doc! { "n": 1_i32, "ok": 1.0 },
            doc! { "n": 1_i64, "nModified": 0_i32, "ok": 1 },
            doc! { "n": 0_i32, "ok": true },
        ] {
            assert!(check_write_reply(&reply, SECRET).is_ok(), "{reply:?}");
        }
    }

    #[test]
    fn a_failed_statement_inside_an_ok_reply_is_reported_as_the_write_failing() {
        // A write command answers `ok: 1` even when its statement failed, and describes the
        // failure under `writeErrors`.
        let errors = vec![write_error(
            11000,
            "DuplicateKey",
            "E11000 duplicate key error collection: shop.users index: _id_ dup key: { _id: 1 }",
        )];
        let reply = doc! { "n": 0_i32, "writeErrors": errors, "ok": 1.0 };
        let message = check_write_reply(&reply, SECRET).unwrap_err().to_string();
        assert_eq!(
            message,
            "query error: MongoDB write failed (11000, DuplicateKey): E11000 duplicate key error collection: shop.users index: _id_ dup key: { _id: 1 }"
        );
    }

    #[test]
    fn an_unmet_write_concern_is_reported_as_the_write_failing() {
        let concern_error = doc! {
            "code": 100_i32,
            "codeName": "UnsatisfiableWriteConcern",
            "errmsg": "Not enough data-bearing nodes",
        };
        let reply = doc! { "n": 1_i32, "writeConcernError": concern_error, "ok": 1.0 };
        let message = check_write_reply(&reply, SECRET).unwrap_err().to_string();
        assert_eq!(
            message,
            "query error: MongoDB write concern failed (100, UnsatisfiableWriteConcern): Not enough data-bearing nodes"
        );
    }

    #[test]
    fn a_reply_that_is_not_ok_is_reported_as_the_write_failing() {
        // `run_command` rejects this one first; the check must not count it as done either.
        let reply = doc! {
            "ok": 0.0,
            "code": 50_i32,
            "codeName": "MaxTimeMSExpired",
            "errmsg": "operation exceeded time limit",
        };
        let message = check_write_reply(&reply, SECRET).unwrap_err().to_string();
        assert_eq!(
            message,
            "query error: MongoDB write failed (50, MaxTimeMSExpired): operation exceeded time limit"
        );
    }

    #[test]
    fn write_failures_do_not_echo_the_connection_secret() {
        let errors = vec![write_error(
            18,
            "AuthenticationFailed",
            &format!("bad password {SECRET} for user 'app'"),
        )];
        let reply = doc! { "n": 0_i32, "writeErrors": errors, "ok": 1.0 };
        let message = check_write_reply(&reply, SECRET).unwrap_err().to_string();

        assert!(message.contains("AuthenticationFailed"), "{message}");
        assert!(!message.contains(SECRET), "{message}");
    }
}
