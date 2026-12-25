//! The calls that run caller-supplied SQL: ad-hoc statement batches, the browse and count
//! queries, query plans, and the staged cell edits.

use std::time::Instant;

use mysql_async::Value;
use qdx_core::{
    BrowseRequest, DataValue, DriverKind, ExecutionPolicy, ExplainNode, ExplainPlan,
    MutationResult, QdxError, QueryResult, QueryResultKind, Result, StagedEdit, TabularResult,
    build_sql_browse_query_for_driver, normalize_sql_where_clause,
    validate_sql_statements_for_driver,
};
use serde_json::{Value as Json, json};

use crate::client::{Endpoint, MAX_CATALOG_ROWS, MAX_RESULT_BYTES, Outcome, Session, call};
use crate::decode::ByteBudget;
use crate::schema::quote_ident;

/// Most staged edits a single transaction applies.
pub const MAX_STAGED_EDITS: usize = 500;
/// Most plan rows an `EXPLAIN` may list before the server stops at the cap.
const MAX_PLAN_ROWS: usize = MAX_CATALOG_ROWS;
/// Most lines of an `EXPLAIN ANALYZE` outline that are read as steps. The rest is left out,
/// and the plan ends in a step that says how many.
const MAX_OUTLINE_LINES: usize = 4096;
/// Most levels an outline is nested to. A step indented under the deepest level hangs beside
/// the step there instead, and the plan says so.
const MAX_OUTLINE_DEPTH: usize = 64;

/// Whether a call may change the database: only when both the policy and the profile say so.
fn allows_writes(policy: &ExecutionPolicy, profile_readonly: bool) -> Result<bool> {
    if policy.readonly {
        return Ok(false);
    }
    if profile_readonly {
        return Err(QdxError::ReadOnlyViolation(
            "cannot run a write on a readonly connection profile".into(),
        ));
    }
    Ok(true)
}

/// Runs a caller's statement batch. Nothing but the statements the policy hands back run,
/// each exactly as rendered, on one connection that is dropped afterwards.
pub(crate) async fn execute_query(
    endpoint: &Endpoint,
    database: Option<&str>,
    sql: &str,
    policy: &ExecutionPolicy,
    profile_readonly: bool,
) -> Result<Vec<QueryResult>> {
    let may_write = allows_writes(policy, profile_readonly)?;
    // Validated before the connection is opened, so a rejected batch never waits for one. A
    // readonly profile is held to the readonly rules whatever policy the caller carries.
    let statements = validate_sql_statements_for_driver(
        endpoint.kind(),
        sql,
        &ExecutionPolicy {
            readonly: !may_write,
            ..*policy
        },
    )?;
    call(
        endpoint,
        database,
        policy.timeout_ms,
        async |session: &mut Session| {
            run_batch(session, &statements, may_write, policy.max_rows).await
        },
    )
    .await
}

/// Runs a statement batch on one connection.
///
/// A readonly batch runs inside `START TRANSACTION READ ONLY`, so the server itself refuses
/// every change to data. Several statements that may write are one transaction, so a
/// statement that fails, or a batch that runs out of time, leaves none of the earlier ones
/// applied; a batch that begins or ends transactions of its own is left to do so, and
/// whatever transaction it leaves open is rolled back when the connection closes.
async fn run_batch(
    session: &mut Session,
    statements: &[String],
    may_write: bool,
    max_rows: usize,
) -> Result<Vec<QueryResult>> {
    let own_transaction = if may_write {
        statements.len() > 1 && !statements.iter().any(|stmt| controls_transaction(stmt))
    } else {
        session.run_drop("START TRANSACTION READ ONLY").await?;
        false
    };
    if own_transaction {
        session.run_drop("START TRANSACTION").await?;
    }
    let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
    let outcome = run_statements(session, statements, may_write, max_rows, &mut budget).await;
    // Whatever became of the batch, the transaction is ended here and now: it must not be
    // left to the next call, which starts afresh.
    let end = match (may_write, outcome.is_ok()) {
        (false, _) | (true, true) => "COMMIT",
        (true, false) => "ROLLBACK",
    };
    let ended = session.run_drop(end).await;
    let mut results = outcome?;
    ended?;
    if may_write && !own_transaction && statements.iter().any(|stmt| opens_transaction(stmt)) {
        // A transaction the batch may have left open was closed by `COMMIT` above or, if the
        // batch had already failed, by `ROLLBACK`: say which.
        if let Some(last) = results.last_mut() {
            last.warnings.push(
                "The batch manages transactions of its own; a transaction it left open ended \
                 with the batch"
                    .into(),
            );
        }
    }
    Ok(results)
}

/// Runs the statements one after the other and reports each one, all charged to the batch's
/// shared byte `budget`.
async fn run_statements(
    session: &mut Session,
    statements: &[String],
    may_write: bool,
    max_rows: usize,
    budget: &mut ByteBudget,
) -> Result<Vec<QueryResult>> {
    let mut results = Vec::with_capacity(statements.len());
    for (ix, sql) in statements.iter().enumerate() {
        let start = Instant::now();
        let last = ix + 1 == statements.len();
        // The rest of a result beyond the caps is read and discarded unless this is the last
        // statement of a readonly batch, so that the statements after it can run on the
        // connection; a write's rows are always read to the end.
        let drain = !last || may_write;
        let (result, warnings) = match session.run(sql, max_rows, budget, drain).await? {
            Outcome::Rows(fetched) => {
                let (tabular, warnings) = fetched.into_result(max_rows);
                (QueryResultKind::Tabular(tabular), warnings)
            }
            Outcome::Mutation(affected) => (
                QueryResultKind::Mutation(MutationResult {
                    affected_rows: affected,
                    summary: format!("{affected} row(s) affected"),
                }),
                Vec::new(),
            ),
        };
        results.push(QueryResult {
            statement_index: ix,
            elapsed_ms: elapsed_ms(start),
            result,
            warnings,
        });
    }
    Ok(results)
}

/// Whether a rendered statement begins or ends a transaction, or changes whether the
/// session commits by itself: a batch does such things on its own, outside any transaction
/// qdx would open for it.
fn controls_transaction(stmt: &str) -> bool {
    matches!(
        first_keyword(stmt).as_str(),
        "BEGIN" | "START" | "COMMIT" | "ROLLBACK" | "SAVEPOINT" | "SET"
    )
}

/// Whether a rendered statement could leave a transaction open for the batch to end.
fn opens_transaction(stmt: &str) -> bool {
    matches!(first_keyword(stmt).as_str(), "BEGIN" | "START" | "SET")
}

fn first_keyword(stmt: &str) -> String {
    stmt.trim_start()
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_uppercase()
}

/// Counts the rows of `namespace.name`, narrowed by `filter`. The filter is spliced into the
/// statement and the whole statement is validated under a readonly policy, whatever policy
/// the caller carries: a count never needs to change anything.
pub(crate) async fn count_rows(
    endpoint: &Endpoint,
    namespace: &str,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
) -> Result<u64> {
    ensure_named(name)?;
    let mut sql = format!("SELECT COUNT(*) FROM {}", qualified(namespace, name));
    if let Some(predicate) = filter
        .map(normalize_sql_where_clause)
        .filter(|predicate| !predicate.is_empty())
    {
        sql.push_str(" WHERE ");
        sql.push_str(predicate);
    }
    let statements = validate_sql_statements_for_driver(
        endpoint.kind(),
        &sql,
        &ExecutionPolicy {
            readonly: true,
            ..*policy
        },
    )?;
    let [statement] = statements.as_slice() else {
        return Err(QdxError::Query(format!(
            "row count must stay a single statement, got {}",
            statements.len()
        )));
    };
    let statement = statement.clone();
    call(
        endpoint,
        Some(namespace),
        policy.timeout_ms,
        async |session: &mut Session| {
            let results = run_batch(session, &[statement], false, 1).await?;
            let count = match results.first().and_then(|result| result.as_tabular()) {
                Some(tabular) => tabular
                    .rows
                    .first()
                    .and_then(|row| row.first())
                    .cloned()
                    .unwrap_or(DataValue::Null),
                None => DataValue::Null,
            };
            match count {
                DataValue::Int(count) => Ok(u64::try_from(count).unwrap_or(0)),
                DataValue::Decimal(count) => Ok(count.trim().parse().unwrap_or(0)),
                DataValue::Float(count) => Ok(count.max(0.0) as u64),
                _ => Err(QdxError::Query(
                    "the row count came back in a form qdx cannot read".into(),
                )),
            }
        },
    )
    .await
}

/// Browses one object with the query the policy builds and verifies.
pub(crate) async fn browse_object(
    endpoint: &Endpoint,
    request: &BrowseRequest,
    policy: &ExecutionPolicy,
) -> Result<QueryResult> {
    ensure_named(&request.container)?;
    let built = build_sql_browse_query_for_driver(endpoint.kind(), request, policy)?;
    let limit = request.limit.min(policy.max_rows);
    // One row more than the limit is asked for: finding it proves the object has more rows.
    let fetch = limit.saturating_add(1);
    let statement = built.sql;
    call(
        endpoint,
        Some(&request.namespace),
        policy.timeout_ms,
        async |session: &mut Session| {
            let start = Instant::now();
            session.run_drop("START TRANSACTION READ ONLY").await?;
            let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
            let outcome = session.run(&statement, fetch, &mut budget, false).await?;
            let _ = session.run_drop("COMMIT").await;
            let Outcome::Rows(fetched) = outcome else {
                return Err(QdxError::Query(
                    "the server answered the browse without a result set".into(),
                ));
            };
            let (tabular, warnings) = fetched.into_result(limit);
            Ok(QueryResult {
                statement_index: 0,
                elapsed_ms: elapsed_ms(start),
                result: QueryResultKind::Tabular(tabular),
                warnings,
            })
        },
    )
    .await
}

/// Plans a statement. `EXPLAIN ANALYZE` (MySQL 8) and `ANALYZE` (MariaDB) run the statement
/// they explain, so the statement must be a read whatever policy the caller carries; it is
/// then run under the readonly guards of every other read.
pub(crate) async fn explain_query(
    endpoint: &Endpoint,
    database: Option<&str>,
    sql: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
) -> Result<ExplainPlan> {
    let statements = validate_sql_statements_for_driver(
        endpoint.kind(),
        sql,
        &ExecutionPolicy {
            readonly: true,
            ..*policy
        },
    )?;
    let Some(target) = statements.first() else {
        return Err(QdxError::Query("nothing to explain".into()));
    };
    let mysql = endpoint.kind() == DriverKind::Mysql;
    let (preferred, fallback) = match (mysql, analyze) {
        (true, false) => ("EXPLAIN FORMAT=JSON", Some("EXPLAIN")),
        (true, true) => ("EXPLAIN ANALYZE", None),
        (false, false) => ("EXPLAIN", None),
        (false, true) => ("ANALYZE", None),
    };
    call(
        endpoint,
        database,
        policy.timeout_ms,
        async |session: &mut Session| {
            session.run_drop("START TRANSACTION READ ONLY").await?;
            let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
            let mut outcome = read_plan(session, preferred, target, &mut budget).await;
            if let (Some(fallback), Err(err)) = (fallback, &outcome) {
                // MySQL 5.6 has no `FORMAT=JSON`: it answers the plain tabular plan instead.
                if names_format(err) {
                    outcome = read_plan(session, fallback, target, &mut budget).await;
                }
            }
            let _ = session.run_drop("COMMIT").await;
            let rows = outcome?;
            Ok(plan_from(endpoint.kind(), analyze, rows))
        },
    )
    .await
}

async fn read_plan(
    session: &mut Session,
    prefix: &str,
    target: &str,
    budget: &mut ByteBudget,
) -> Result<Vec<TabularResult>> {
    let outcome = session
        .run(&format!("{prefix} {target}"), MAX_PLAN_ROWS, budget, false)
        .await?;
    match outcome {
        Outcome::Rows(fetched) => Ok(vec![fetched.into_result(MAX_PLAN_ROWS).0]),
        Outcome::Mutation(_) => Err(QdxError::Query(
            "the server answered EXPLAIN without a result set".into(),
        )),
    }
}

/// Whether an error says the server did not understand `FORMAT=JSON`.
fn names_format(err: &QdxError) -> bool {
    err.to_string().to_ascii_lowercase().contains("format")
}

/// Refuses an object that is not named.
pub(crate) fn ensure_named(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(QdxError::Query("object name must not be empty".into()));
    }
    Ok(())
}

/// Applies staged cell edits in one transaction, or none of them. Each edit is a prepared
/// statement, so no value is ever written into the text of a statement.
pub(crate) async fn apply_staged_edits(
    endpoint: &Endpoint,
    database: Option<&str>,
    edits: &[StagedEdit],
    policy: &ExecutionPolicy,
    profile_readonly: bool,
) -> Result<MutationResult> {
    if policy.readonly {
        return Err(QdxError::ReadOnlyViolation(
            "cannot apply staged edits while connection is readonly".into(),
        ));
    }
    if profile_readonly {
        return Err(QdxError::ReadOnlyViolation(
            "cannot apply staged edits: the connection profile is readonly".into(),
        ));
    }
    if edits.is_empty() {
        return Ok(MutationResult {
            affected_rows: 0,
            summary: "No staged edits to apply".into(),
        });
    }
    if edits.len() > MAX_STAGED_EDITS {
        return Err(QdxError::Query(format!(
            "too many staged edits: {} exceeds the limit of {MAX_STAGED_EDITS} per transaction",
            edits.len()
        )));
    }
    // Every statement is built, and every edit refused, before the transaction opens.
    let statements = edits
        .iter()
        .map(edit_statement)
        .collect::<Result<Vec<_>>>()?;
    call(
        endpoint,
        database,
        policy.timeout_ms,
        async |session: &mut Session| {
            session.run_drop("START TRANSACTION").await?;
            let applied = async {
                let mut affected = 0u64;
                for (sql, params) in &statements {
                    let rows = session.run_prepared(sql, params.clone()).await?;
                    if rows == 0 {
                        return Err(QdxError::Query(
                            "a staged edit matched no row: it was deleted, or its key changed, \
                         since it was read; nothing was applied"
                                .into(),
                        ));
                    }
                    affected = affected.saturating_add(rows);
                }
                Ok(affected)
            }
            .await;
            match applied {
                Ok(affected) => {
                    session.run_drop("COMMIT").await?;
                    Ok(MutationResult {
                        affected_rows: affected,
                        summary: format!(
                            "{affected} row(s) updated from {} staged edit(s)",
                            statements.len()
                        ),
                    })
                }
                Err(err) => {
                    let _ = session.run_drop("ROLLBACK").await;
                    Err(err)
                }
            }
        },
    )
    .await
}

/// The prepared statement of one staged edit and its bound values: the new cell first, then
/// the key, in the order the parameters are numbered.
fn edit_statement(edit: &StagedEdit) -> Result<(String, mysql_async::Params)> {
    if edit.primary_key.is_empty() {
        return Err(QdxError::Query(format!(
            "table '{}.{}' has no primary key for safe row update",
            edit.namespace, edit.container
        )));
    }
    let key = edit
        .primary_key
        .iter()
        .map(|(column, _)| format!("{} = ?", quote_ident(column)))
        .collect::<Vec<_>>()
        .join(" AND ");
    let sql = format!(
        "UPDATE {} SET {} = ? WHERE {key}",
        qualified(&edit.namespace, &edit.container),
        quote_ident(&edit.column)
    );
    let values: Vec<Value> = std::iter::once(bound(&edit.new_value))
        .chain(edit.primary_key.iter().map(|(_, value)| bound(value)))
        .collect();
    Ok((sql, mysql_async::Params::Positional(values)))
}

/// A cell as the server receives it in a prepared statement: strings as their own bytes, so
/// no escaping of the server's `sql_mode` is involved.
fn bound(value: &DataValue) -> Value {
    match value {
        DataValue::Null => Value::NULL,
        DataValue::Bool(flag) => Value::Int(i64::from(*flag)),
        DataValue::Int(number) => Value::Int(*number),
        DataValue::Float(number) => Value::Double(*number),
        DataValue::Bytes(bytes) => Value::Bytes(bytes.clone()),
        DataValue::Json(value) => Value::Bytes(value.to_string().into_bytes()),
        DataValue::Decimal(text)
        | DataValue::String(text)
        | DataValue::Timestamp(text)
        | DataValue::Uuid(text)
        | DataValue::ObjectId(text) => Value::Bytes(text.clone().into_bytes()),
    }
}

/// `` `namespace`.`name` ``, each part one backtick-quoted identifier.
pub(crate) fn qualified(namespace: &str, name: &str) -> String {
    format!("{}.{}", quote_ident(namespace), quote_ident(name))
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The plan in what the server answered: MySQL's JSON tree, the indented text of
/// `EXPLAIN ANALYZE`, or the tabular plan (the only one MariaDB has).
fn plan_from(kind: DriverKind, analyze: bool, rows: Vec<TabularResult>) -> ExplainPlan {
    let Some(result) = rows.into_iter().next() else {
        return plain_plan("QUERY PLAN", Vec::new(), json!([]));
    };
    if kind == DriverKind::Mysql && !analyze {
        let text: String = result
            .rows
            .iter()
            .filter_map(|row| row.first())
            .map(DataValue::to_display_string)
            .collect::<Vec<_>>()
            .join("\n");
        if let Ok(plan @ Json::Object(_)) = serde_json::from_str(&text) {
            return json_plan(&plan);
        }
    }
    // A single text column holds an outline: `EXPLAIN ANALYZE` prints one indented step per
    // line, each with its cost and row count.
    if result.columns.len() == 1 {
        let lines: Vec<String> = result
            .rows
            .iter()
            .filter_map(|row| row.first())
            .map(DataValue::to_display_string)
            .collect();
        return outline_plan(&lines);
    }
    tabular_plan(&result, analyze)
}

fn json_plan(plan: &Json) -> ExplainPlan {
    ExplainPlan {
        root: json_node(plan),
        total_cost: None,
        execution_time_ms: None,
        raw_json: plan.clone(),
    }
}

/// The tree of a `EXPLAIN FORMAT=JSON` response. A `query_block` is a select, its
/// `nested_loop` lists the tables it reads (and inner blocks, and subqueries materialized
/// first); a `table` step is named by its access type and the table it reads. What a step
/// shows beyond that is kept as its description.
fn json_node(node: &Json) -> ExplainNode {
    let table_name = |value: &Json| {
        value
            .get("table_name")
            .and_then(Json::as_str)
            .map(ToString::to_string)
    };
    let without = |value: &Json, keys: &[&str]| {
        let mut copy = value.clone();
        if let Some(object) = copy.as_object_mut() {
            for key in keys {
                object.remove(*key);
            }
        }
        copy
    };
    let rows_examined = |table: &Json| table.get("rows_examined_per_scan").and_then(Json::as_u64);
    let read_cost = |table: &Json| {
        table
            .get("cost_info")
            .and_then(|cost| cost.get("read_cost"))
            .and_then(Json::as_str)
            .and_then(|cost| cost.parse::<f64>().ok())
    };
    let (operation, relation, detail, children, cost, rows) =
        if let Some(block) = node.get("query_block") {
            let table = block.get("table").unwrap_or(block);
            let mut described = without(block, &["nested_loop", "table", "cost_info"]);
            if let (Some(detail), Some(cost)) = (
                described.as_object_mut(),
                block
                    .get("cost_info")
                    .and_then(|cost| cost.get("query_cost"))
                    .cloned(),
            ) {
                detail.insert("query_cost".into(), cost);
            }
            (
                "query_block".to_string(),
                table_name(table),
                described,
                block.get("nested_loop"),
                read_cost(table),
                rows_examined(table),
            )
        } else if let Some(table) = node.get("table") {
            (
                table
                    .get("access_type")
                    .and_then(Json::as_str)
                    .unwrap_or("table")
                    .to_string(),
                table_name(table),
                without(table, &["table_name", "access_type"]),
                None,
                read_cost(table),
                rows_examined(table),
            )
        } else if let Some(materialized) = node.get("materialized_from_subquery") {
            let block = materialized.get("query_block").unwrap_or(materialized);
            (
                "materialized_from_subquery".to_string(),
                table_name(block.get("table").unwrap_or(block)),
                without(node, &["materialized_from_subquery"]),
                block.get("nested_loop"),
                read_cost(block.get("table").unwrap_or(block)),
                rows_examined(block.get("table").unwrap_or(block)),
            )
        } else if node.get("nested_loop").is_some() {
            (
                "nested_loop".to_string(),
                None,
                without(node, &["nested_loop"]),
                node.get("nested_loop"),
                None,
                None,
            )
        } else {
            (
                node.as_object()
                    .and_then(|object| object.keys().next().cloned())
                    .unwrap_or_else(|| "step".to_string()),
                None,
                node.clone(),
                None,
                None,
                None,
            )
        };
    ExplainNode {
        operation,
        relation,
        startup_cost: None,
        total_cost: cost,
        estimated_rows: rows,
        actual_time_ms: None,
        actual_rows: None,
        detail: (!detail.is_null() && detail != json!({}))
            .then(|| serde_json::to_string(&detail).unwrap_or_default()),
        children: children
            .and_then(Json::as_array)
            .map(|items| items.iter().map(json_node).collect())
            .unwrap_or_default(),
    }
}

/// A plan as an outline of steps, each nested under the step it is indented under.
///
/// An outline is read within two caps, so that rows a server indents however it likes cannot
/// make qdx build a tree too deep to walk or to drop: its first [`MAX_OUTLINE_LINES`] steps,
/// nested no deeper than [`MAX_OUTLINE_DEPTH`] levels. A plan past either cap ends in a step
/// saying what was left out, so a cut plan never looks like a whole one.
fn outline_plan(lines: &[String]) -> ExplainPlan {
    let mut steps: Vec<(usize, &str)> = Vec::new();
    let mut omitted = 0usize;
    for line in lines {
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        if steps.len() < MAX_OUTLINE_LINES {
            steps.push((line.len() - line.trim_start().len(), text));
        } else {
            omitted += 1;
        }
    }
    let Placement { parents, flattened } = place_steps(&steps);
    let mut roots = assemble_steps(&steps, &parents);
    if let Some(note) = omitted_note(omitted, flattened) {
        roots.push(note);
    }
    ExplainPlan {
        root: match roots.len() {
            1 => roots
                .into_iter()
                .next()
                .unwrap_or_else(|| empty_node("QUERY PLAN")),
            _ => ExplainNode {
                children: roots,
                ..empty_node("QUERY PLAN")
            },
        },
        // Measured by the run, but in a form (free text per step) qdx does not reduce to
        // one number.
        total_cost: None,
        execution_time_ms: None,
        raw_json: json!(outline(&steps)),
    }
}

/// The tabular plan of a plain `EXPLAIN`, one row per table read, in the server's order.
fn tabular_plan(result: &TabularResult, analyze: bool) -> ExplainPlan {
    let columns: Vec<String> = result
        .columns
        .iter()
        .map(|column| column.name.to_ascii_lowercase())
        .collect();
    let at = |name: &str| columns.iter().position(|column| column == name);
    let cell = |row: &[DataValue], name: &str| {
        at(name)
            .and_then(|ix| row.get(ix))
            .filter(|cell| !cell.is_null())
            .map(DataValue::to_display_string)
    };
    let nodes: Vec<ExplainNode> = result
        .rows
        .iter()
        .map(|row| {
            let detail: serde_json::Map<String, Json> = result
                .columns
                .iter()
                .enumerate()
                .filter_map(|(ix, column)| {
                    let value = row.get(ix)?;
                    (!value.is_null()
                        && !matches!(
                            column.name.to_ascii_lowercase().as_str(),
                            "id" | "table" | "type"
                        ))
                    .then(|| (column.name.clone(), value.to_json_value()))
                })
                .collect();
            ExplainNode {
                operation: cell(row, "type").unwrap_or_else(|| "table".into()),
                relation: cell(row, "table"),
                startup_cost: None,
                total_cost: None,
                estimated_rows: at("rows").and_then(|ix| row.get(ix)).and_then(
                    |value| match value {
                        DataValue::Int(number) => Some(u64::try_from(*number).unwrap_or(0)),
                        DataValue::Decimal(text) => text.trim().parse().ok(),
                        DataValue::Float(number) => Some(number.max(0.0) as u64),
                        _ => None,
                    },
                ),
                actual_time_ms: cell(row, "r_total_time_ms").and_then(|text| text.parse().ok()),
                actual_rows: cell(row, "r_rows")
                    .and_then(|text| text.trim().parse::<f64>().ok())
                    .map(|rows| rows.max(0.0) as u64),
                detail: (!detail.is_empty()).then(|| Json::Object(detail).to_string()),
                children: Vec::new(),
            }
        })
        .collect();
    let _ = analyze;
    let raw = serde_json::to_value(&nodes).unwrap_or_else(|_| json!([]));
    plain_plan("QUERY PLAN", nodes, raw)
}

fn plain_plan(operation: &str, children: Vec<ExplainNode>, raw: Json) -> ExplainPlan {
    ExplainPlan {
        root: ExplainNode {
            children,
            ..empty_node(operation)
        },
        total_cost: None,
        execution_time_ms: None,
        raw_json: raw,
    }
}

fn empty_node(operation: &str) -> ExplainNode {
    ExplainNode {
        operation: operation.into(),
        relation: None,
        startup_cost: None,
        total_cost: None,
        estimated_rows: None,
        actual_time_ms: None,
        actual_rows: None,
        detail: None,
        children: Vec::new(),
    }
}

/// The plan as an outline, each step with its depth: how many distinct indentations are
/// shallower than its own, and never reported as deeper than the tree is allowed to nest.
fn outline(steps: &[(usize, &str)]) -> Vec<Json> {
    let mut levels: Vec<usize> = steps.iter().map(|(indent, _)| *indent).collect();
    levels.sort_unstable();
    levels.dedup();
    let deepest = MAX_OUTLINE_DEPTH.saturating_sub(1);
    steps
        .iter()
        .map(|(indent, text)| {
            json!({
                "depth": levels.partition_point(|level| *level < *indent).min(deepest),
                "text": text,
            })
        })
        .collect()
}

/// Where the steps of an outline hang: for each, the index of the step it hangs under (`None`
/// at the top level), and how many were too deeply nested to hang where they were indented.
struct Placement {
    parents: Vec<Option<usize>>,
    flattened: usize,
}

/// Hangs every step under the nearest step before it that is indented less.
///
/// Done iteratively: `ancestors` is the stack of the steps the one being placed hangs under,
/// and it is never longer than [`MAX_OUTLINE_DEPTH`]. A step indented under the deepest level
/// kept is hung beside the step there instead, so no tree is ever deeper than that, however
/// the server indented its rows; and no step is lost, since one indented less than the step
/// before it is simply a sibling of it. This bounds the tree for everything that walks it
/// later (serialization, the drop) as well.
fn place_steps(steps: &[(usize, &str)]) -> Placement {
    let mut parents = Vec::with_capacity(steps.len());
    // The ancestors of the step being placed, outermost first, as (indentation, index).
    let mut ancestors: Vec<(usize, usize)> = Vec::with_capacity(MAX_OUTLINE_DEPTH);
    let mut flattened = 0usize;
    for (ix, &(indent, _)) in steps.iter().enumerate() {
        while ancestors.last().is_some_and(|(outer, _)| *outer >= indent) {
            ancestors.pop();
        }
        // The step would nest under a whole chain of `MAX_OUTLINE_DEPTH` levels: it is kept
        // as a sibling of the deepest one, under that one's parent.
        if ancestors.len() >= MAX_OUTLINE_DEPTH {
            ancestors.pop();
            flattened += 1;
        }
        parents.push(ancestors.last().map(|(_, parent)| *parent));
        ancestors.push((indent, ix));
    }
    Placement { parents, flattened }
}

/// The tree of a placed outline, as the roots of it.
///
/// Assembled from the last step to the first: a parent is always placed before its children,
/// so by the time a step is taken its children are complete and it has only to hang under its
/// own parent. Nothing recurses.
fn assemble_steps(steps: &[(usize, &str)], parents: &[Option<usize>]) -> Vec<ExplainNode> {
    let mut nodes: Vec<Option<ExplainNode>> = steps
        .iter()
        .map(|(_, text)| {
            let (operation, detail) = split_step(text);
            Some(ExplainNode {
                detail,
                ..empty_node(&operation)
            })
        })
        .collect();
    let mut roots = Vec::new();
    for ix in (0..steps.len()).rev() {
        let mut node = nodes[ix].take().expect("every step is assembled once");
        // The children arrived in reverse order, each as it was assembled.
        node.children.reverse();
        match parents[ix] {
            Some(parent) => nodes[parent]
                .as_mut()
                .expect("a parent is placed before its children")
                .children
                .push(node),
            None => roots.push(node),
        }
    }
    roots.reverse();
    roots
}

/// The step that ends an outline cut short by one of its caps, saying what was left out.
fn omitted_note(omitted: usize, flattened: usize) -> Option<ExplainNode> {
    let mut said = Vec::with_capacity(2);
    if omitted > 0 {
        said.push(format!(
            "{omitted} more plan line(s) are not shown: a plan is read up to {MAX_OUTLINE_LINES} lines"
        ));
    }
    if flattened > 0 {
        said.push(format!(
            "{flattened} step(s) are nested deeper than {MAX_OUTLINE_DEPTH} levels, and hang at that level instead"
        ));
    }
    (!said.is_empty()).then(|| {
        ExplainNode {
            detail: None,
            ..empty_node(&format!("… {}", said.join("; ")))
        }
    })
}

/// Splits a step of `EXPLAIN ANALYZE` into its head and what follows in parentheses: the
/// cost and row estimates, and the measured time, rows and loops.
fn split_step(text: &str) -> (String, Option<String>) {
    let text = text.trim();
    match text.split_once("  ") {
        Some((head, rest)) if !rest.trim().is_empty() => {
            (head.trim().to_string(), Some(rest.trim().to_string()))
        }
        _ => match text.split_once(" (") {
            Some((head, rest)) if !rest.trim().is_empty() => {
                (head.trim().to_string(), Some(format!("({}", rest.trim())))
            }
            _ => (text.to_string(), None),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{ColumnMeta, ExecutionPolicy as Policy};
    use uuid::Uuid;

    fn policy(readonly: bool) -> ExecutionPolicy {
        ExecutionPolicy {
            readonly,
            max_rows: 100,
            timeout_ms: 1_000,
        }
    }

    fn edit(
        namespace: &str,
        container: &str,
        key: &[(&str, DataValue)],
        column: &str,
        new: DataValue,
    ) -> StagedEdit {
        StagedEdit {
            id: Uuid::nil(),
            namespace: namespace.into(),
            container: container.into(),
            primary_key: key
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            column: column.into(),
            old_value: DataValue::Null,
            new_value: new,
        }
    }

    #[test]
    fn staged_edits_are_prepared_statements_with_backtick_names() {
        let (sql, params) = edit_statement(&edit(
            "shop",
            "order`s",
            &[
                ("id", DataValue::Int(7)),
                ("tenant", DataValue::String("a'b".into())),
            ],
            "note",
            DataValue::String("it's \\ fine".into()),
        ))
        .unwrap();
        assert_eq!(
            sql,
            "UPDATE `shop`.`order``s` SET `note` = ? WHERE `id` = ? AND `tenant` = ?"
        );
        let mysql_async::Params::Positional(values) = params else {
            panic!("positional parameters expected");
        };
        assert_eq!(
            values,
            vec![
                Value::Bytes(b"it's \\ fine".to_vec()),
                Value::Int(7),
                Value::Bytes(b"a'b".to_vec()),
            ]
        );
        // Every kind of cell is bound as a value, never spelled as a literal.
        assert_eq!(bound(&DataValue::Bool(true)), Value::Int(1));
        assert_eq!(bound(&DataValue::Null), Value::NULL);
        assert_eq!(bound(&DataValue::Float(1.5)), Value::Double(1.5));
        assert_eq!(
            bound(&DataValue::Json(json!({"a": 1}))),
            Value::Bytes(b"{\"a\":1}".to_vec())
        );
        assert_eq!(
            bound(&DataValue::Bytes(vec![1, 2])),
            Value::Bytes(vec![1, 2])
        );
        // An edit without a key is refused before anything is sent.
        let err = edit_statement(&edit("shop", "t", &[], "c", DataValue::Int(1))).unwrap_err();
        assert!(err.to_string().contains("no primary key"), "{err}");
        assert_eq!(qualified("a`b", "c"), "`a``b`.`c`");
    }

    #[test]
    fn write_batches_tell_which_transactions_are_their_own() {
        for own in [
            "BEGIN",
            "start transaction read only",
            "COMMIT",
            "ROLLBACK",
            "SET autocommit = 0",
            "SAVEPOINT s",
        ] {
            assert!(controls_transaction(own), "{own}");
        }
        for plain in ["INSERT INTO t VALUES (1)", "SELECT 1", "UPDATE t SET a = 1"] {
            assert!(!controls_transaction(plain), "{plain}");
        }
        assert!(opens_transaction("BEGIN"));
        assert!(opens_transaction("SET autocommit = 0"));
        assert!(!opens_transaction("COMMIT"));
        assert!(ensure_named(" ").is_err());
        let _ = policy(true);
        let _ = Policy {
            readonly: true,
            max_rows: 1,
            timeout_ms: 1,
        };
    }

    #[test]
    fn plans_are_read_from_json_from_an_outline_and_from_a_table() {
        let plan = json!({
            "query_block": {
                "select_id": 1,
                "cost_info": {"query_cost": "1.00"},
                "nested_loop": [
                    {"table": {"table_name": "orders", "access_type": "ALL", "rows_examined_per_scan": 10}},
                    {"table": {"table_name": "customers", "access_type": "eq_ref", "key": "PRIMARY"}}
                ]
            }
        });
        let shown = json_plan(&plan);
        assert_eq!(shown.root.operation, "query_block");
        assert_eq!(shown.root.children.len(), 2);
        let orders = &shown.root.children[0];
        assert_eq!(orders.operation, "ALL");
        assert_eq!(orders.relation.as_deref(), Some("orders"));
        assert!(
            orders
                .detail
                .as_deref()
                .unwrap()
                .contains("rows_examined_per_scan")
        );
        assert_eq!(orders.estimated_rows, Some(10));
        assert!(shown.root.detail.as_deref().unwrap().contains("query_cost"));
        assert_eq!(shown.raw_json, plan);

        // `EXPLAIN ANALYZE` prints an indented outline with the actual timings.
        let lines = [
            "-> Nested loop inner join  (cost=12 rows=10) (actual time=0.2..1.5 rows=8 loops=1)",
            "    -> Table scan on orders  (actual time=0.1 rows=8 loops=1)",
            "    -> Single index lookup on customers  (actual time=0.1 rows=1 loops=8)",
        ]
        .map(str::to_string);
        let shown = outline_plan(&lines);
        assert_eq!(shown.root.operation, "-> Nested loop inner join");
        assert!(
            shown
                .root
                .detail
                .as_deref()
                .unwrap()
                .contains("actual time")
        );
        assert_eq!(shown.root.children.len(), 2);
        assert_eq!(
            shown.root.children[1].operation,
            "-> Single index lookup on customers"
        );

        // The tabular plan, with the measured columns MariaDB's ANALYZE adds.
        let tabular = TabularResult {
            columns: vec![
                ColumnMeta {
                    name: "id".into(),
                    data_type: "int".into(),
                    nullable: false,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "select_type".into(),
                    data_type: "varchar".into(),
                    nullable: false,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "table".into(),
                    data_type: "varchar".into(),
                    nullable: false,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "type".into(),
                    data_type: "varchar".into(),
                    nullable: false,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "rows".into(),
                    data_type: "bigint".into(),
                    nullable: true,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "r_rows".into(),
                    data_type: "double".into(),
                    nullable: true,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "r_total_time_ms".into(),
                    data_type: "double".into(),
                    nullable: true,
                    is_primary_key: false,
                },
            ],
            rows: vec![vec![
                DataValue::Int(1),
                DataValue::String("SIMPLE".into()),
                DataValue::String("orders".into()),
                DataValue::String("ref".into()),
                DataValue::Int(10),
                DataValue::String("8.0".into()),
                DataValue::String("1.25".into()),
            ]],
            total_rows: Some(1),
            truncated: false,
        };
        let plan = plan_from(DriverKind::MariaDb, true, vec![tabular]);
        assert_eq!(plan.root.operation, "QUERY PLAN");
        assert_eq!(plan.root.children.len(), 1);
        let node = &plan.root.children[0];
        assert_eq!(node.operation, "ref");
        assert_eq!(node.relation.as_deref(), Some("orders"));
        assert_eq!(node.estimated_rows, Some(10));
        assert_eq!(node.actual_rows, Some(8));
        assert_eq!(node.actual_time_ms, Some(1.25));
        assert!(node.detail.as_deref().unwrap().contains("select_type"));
        // A JSON plan reached through the tabular path (MySQL) is still a tree.
        let json_tabular = TabularResult {
            columns: vec![ColumnMeta {
                name: "EXPLAIN".into(),
                data_type: "text".into(),
                nullable: false,
                is_primary_key: false,
            }],
            rows: vec![vec![DataValue::String(
                "{\"query_block\": {\"select_id\": 1}}".into(),
            )]],
            total_rows: Some(1),
            truncated: false,
        };
        let plan = plan_from(DriverKind::Mysql, false, vec![json_tabular]);
        assert_eq!(plan.root.operation, "query_block");
        let _ = split_step("Limit  (actual time=1 rows=5)");
        assert_eq!(outline(&[]).len(), 0);
    }

    /// The operations along the chain of first children of `node`, outermost first.
    fn first_children(node: &ExplainNode) -> Vec<&str> {
        let mut chain = Vec::new();
        let mut node = node;
        loop {
            chain.push(node.operation.as_str());
            match node.children.first() {
                Some(child) => node = child,
                None => return chain,
            }
        }
    }

    /// How many steps the tree under `node` holds, counted without recursion.
    fn steps_in(node: &ExplainNode) -> usize {
        let mut stack = vec![node];
        let mut count = 0;
        while let Some(node) = stack.pop() {
            count += 1;
            stack.extend(node.children.iter());
        }
        count
    }

    /// An outline of one step per level, each indented two spaces more than the one before.
    fn nested(levels: usize) -> Vec<String> {
        (0..levels)
            .map(|ix| format!("{}step {ix}", " ".repeat(ix * 2)))
            .collect()
    }

    #[test]
    fn deeply_indented_steps_are_hung_within_the_depth_cap() {
        // More levels than any plan has, and more than a parse that recursed once per level
        // could rely on the call stack for.
        let levels = 600;
        let plan = outline_plan(&nested(levels));
        // The tree is one step; beside it the plan says what it did with the rest, so the
        // root stands for the plan as a whole.
        assert_eq!(plan.root.operation, "QUERY PLAN");
        assert_eq!(plan.root.children.len(), 2);
        let tree = &plan.root.children[0];
        // Exactly as deep as the cap, in the order the server printed the steps.
        let chain = first_children(tree);
        assert_eq!(chain.len(), MAX_OUTLINE_DEPTH);
        let deepest = format!("step {}", MAX_OUTLINE_DEPTH - 1);
        assert_eq!(chain.last().copied(), Some(deepest.as_str()));
        // Every step is kept: those past the cap are siblings of the deepest one, hung under
        // its parent.
        assert_eq!(steps_in(&plan.root), levels + 2);
        let mut node = tree;
        for _ in 0..MAX_OUTLINE_DEPTH - 2 {
            node = &node.children[0];
        }
        assert_eq!(node.operation, format!("step {}", MAX_OUTLINE_DEPTH - 2));
        assert_eq!(node.children.len(), levels - MAX_OUTLINE_DEPTH + 1);
        assert_eq!(node.children[0].operation, deepest);
        assert_eq!(node.children[1].operation, format!("step {MAX_OUTLINE_DEPTH}"));
        assert!(node.children[0].children.is_empty());
        let note = &plan.root.children[1];
        assert_eq!(
            note.operation,
            format!(
                "… {} step(s) are nested deeper than {MAX_OUTLINE_DEPTH} levels, and hang at that level instead",
                levels - MAX_OUTLINE_DEPTH
            )
        );
        assert!(note.children.is_empty());
        // The raw outline keeps every line, but claims no depth beyond the cap.
        assert_eq!(plan.raw_json.as_array().map(Vec::len), Some(levels));
        let depths = plan
            .raw_json
            .as_array()
            .unwrap()
            .iter()
            .map(|step| step["depth"].as_u64().unwrap())
            .collect::<Vec<_>>();
        assert!(depths.iter().all(|depth| *depth < MAX_OUTLINE_DEPTH as u64));
    }

    #[test]
    fn an_outline_within_the_caps_is_hung_as_indented_and_cut_beyond_them() {
        // As deep as the cap: every step under the one before it, and nothing to note.
        let plan = outline_plan(&nested(MAX_OUTLINE_DEPTH));
        assert_eq!(plan.root.operation, "step 0");
        assert_eq!(first_children(&plan.root).len(), MAX_OUTLINE_DEPTH);
        assert_eq!(steps_in(&plan.root), MAX_OUTLINE_DEPTH);
        // One level more is hung at the deepest level, and the plan says so.
        let plan = outline_plan(&nested(MAX_OUTLINE_DEPTH + 1));
        assert_eq!(plan.root.operation, "QUERY PLAN");
        assert_eq!(plan.root.children.len(), 2);
        assert_eq!(plan.root.children[0].operation, "step 0");
        assert_eq!(
            plan.root.children[1].operation,
            format!(
                "… 1 step(s) are nested deeper than {MAX_OUTLINE_DEPTH} levels, and hang at that level instead"
            )
        );
        assert_eq!(steps_in(&plan.root), MAX_OUTLINE_DEPTH + 3);

        // Lines past the line cap are left out, counted in the step that ends the plan.
        let lines: Vec<String> = (0..10_000).map(|ix| format!("step {ix}")).collect();
        let plan = outline_plan(&lines);
        assert_eq!(plan.root.operation, "QUERY PLAN");
        assert_eq!(plan.root.children.len(), MAX_OUTLINE_LINES + 1);
        let names: Vec<&str> = plan.root.children[..MAX_OUTLINE_LINES]
            .iter()
            .map(|node| node.operation.as_str())
            .collect();
        assert_eq!(names.first().copied(), Some("step 0"));
        let last = format!("step {}", MAX_OUTLINE_LINES - 1);
        assert_eq!(names.last().copied(), Some(last.as_str()));
        let note = &plan.root.children[MAX_OUTLINE_LINES];
        assert_eq!(
            note.operation,
            format!(
                "… {} more plan line(s) are not shown: a plan is read up to {MAX_OUTLINE_LINES} lines",
                10_000 - MAX_OUTLINE_LINES
            )
        );
        assert!(note.children.is_empty() && note.detail.is_none());
        assert_eq!(plan.raw_json.as_array().map(Vec::len), Some(MAX_OUTLINE_LINES));

        // Blank lines are not steps, and irregular indentation loses no step: one indented
        // less than the step before it is that step's sibling, under the step they follow.
        let lines = ["a", "      b", "   c", "", "   d"].map(str::to_string);
        let plan = outline_plan(&lines);
        assert_eq!(plan.root.operation, "a");
        let names: Vec<&str> = plan
            .root
            .children
            .iter()
            .map(|node| node.operation.as_str())
            .collect();
        assert_eq!(names, ["b", "c", "d"]);
        assert!(plan.root.children.iter().all(|node| node.children.is_empty()));
        assert_eq!(plan.raw_json.as_array().map(Vec::len), Some(4));
    }
}
