//! The calls that run caller-supplied SQL: ad-hoc statement batches, the browse and count
//! queries, query plans, and the staged cell edits.

use std::sync::Arc;
use std::time::Instant;

use qdx_core::{
    BrowseRequest, ColumnMeta, DataValue, DriverKind, ExecutionPolicy, ExplainNode, ExplainPlan,
    MutationResult, QdxError, QueryResult, QueryResultKind, Result, StagedEdit, TabularResult,
    build_sql_browse_query_for_driver, normalize_sql_where_clause,
    validate_sql_statements_for_driver,
};
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, Statement, TransactionBehavior, params_from_iter, types::ValueRef};
use serde_json::json;

use crate::NAMESPACE;
use crate::conn::{
    MAX_CELL_BYTES, MAX_COLUMNS, MAX_RESULT_BYTES, Mode, OpError, OpResult, Slot, char_boundary,
};

/// Most staged edits a single transaction applies.
pub const MAX_STAGED_EDITS: usize = 500;

/// Type label of a column that has shown no value but `NULL` (or no row at all).
const NULL_TYPE: &str = "null";

/// Runs a caller's statement batch. Nothing but the statements the policy hands back run, and
/// each runs exactly as rendered.
pub(crate) async fn execute_query(
    slot: &Arc<Slot>,
    sql: &str,
    policy: &ExecutionPolicy,
    profile_readonly: bool,
) -> Result<Vec<QueryResult>> {
    let may_write = allows_writes(policy, profile_readonly)?;
    // Validated before the connection is touched, so a rejected batch never waits for one.
    let statements = validate_sql_statements_for_driver(DriverKind::Sqlite, sql, policy)?;
    let mode = if may_write {
        Mode::ReadWrite
    } else {
        Mode::ReadOnly
    };
    let max_rows = policy.max_rows;
    slot.run(mode, policy.timeout_ms, move |conn| {
        run_batch(conn, &statements, may_write, max_rows)
    })
    .await
}

/// Counts the rows of `namespace.name`, narrowed by `filter`. The filter is spliced into the
/// statement and the whole statement is validated under a readonly policy, whatever policy
/// the caller carries: a count never needs to change anything.
pub(crate) async fn count_rows(
    slot: &Arc<Slot>,
    namespace: &str,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
) -> Result<u64> {
    let mut sql = format!("SELECT COUNT(*) FROM {}", qualified(namespace, name));
    if let Some(predicate) = filter
        .map(normalize_sql_where_clause)
        .filter(|predicate| !predicate.is_empty())
    {
        sql.push_str(" WHERE ");
        sql.push_str(predicate);
    }
    let statements = validate_sql_statements_for_driver(
        DriverKind::Sqlite,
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
    slot.read(policy.timeout_ms, move |conn| {
        let count: i64 = conn.query_row(&statement, [], |row| row.get(0))?;
        Ok(u64::try_from(count.max(0)).unwrap_or(0))
    })
    .await
}

/// Browses one object with the query the policy builds and verifies.
pub(crate) async fn browse_object(
    slot: &Arc<Slot>,
    request: &BrowseRequest,
    policy: &ExecutionPolicy,
) -> Result<QueryResult> {
    let built = build_sql_browse_query_for_driver(DriverKind::Sqlite, request, policy)?;
    let max_rows = request.limit.min(policy.max_rows);
    let start = Instant::now();
    // One statement, so the whole result-size budget is its own.
    let fetched = slot
        .read(policy.timeout_ms, move |conn| {
            let mut stmt = conn.prepare(&built.sql)?;
            fetch(
                &mut stmt,
                max_rows,
                &mut ByteBudget::new(MAX_RESULT_BYTES),
                false,
            )
        })
        .await?;
    let (tabular, warnings) = fetched.into_result(max_rows);
    Ok(QueryResult {
        statement_index: 0,
        elapsed_ms: elapsed_ms(start),
        result: QueryResultKind::Tabular(tabular),
        warnings,
    })
}

/// Plans a statement with `EXPLAIN QUERY PLAN`, which compiles it without running it.
///
/// SQLite has no `EXPLAIN ANALYZE`: it cannot run a statement and report what it actually
/// did, so a request for one is refused rather than answered with estimates.
pub(crate) async fn explain_query(
    slot: &Arc<Slot>,
    sql: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
) -> Result<ExplainPlan> {
    if analyze {
        return Err(QdxError::UnsupportedCapability(
            "SQLite has no EXPLAIN ANALYZE: it can only estimate a plan, not measure one".into(),
        ));
    }
    let statements = validate_sql_statements_for_driver(DriverKind::Sqlite, sql, policy)?;
    let Some(target) = statements.first() else {
        return Err(QdxError::Query("nothing to explain".into()));
    };
    let plan_sql = format!("EXPLAIN QUERY PLAN {target}");
    let rows = slot
        .read(policy.timeout_ms, move |conn| plan_rows(conn, &plan_sql))
        .await?;
    Ok(explain_plan(&rows))
}

/// Applies staged cell edits in one transaction, or none of them.
pub(crate) async fn apply_staged_edits(
    slot: &Arc<Slot>,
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
    let values: Vec<Vec<SqlValue>> = edits.iter().map(edit_values).collect();
    slot.run(Mode::ReadWrite, policy.timeout_ms, move |conn| {
        apply_edits(conn, &statements, &values)
    })
    .await
}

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

/// Runs a statement batch. Several statements that may write are one transaction, so a
/// statement that fails, or a batch that runs out of time, leaves none of the earlier ones
/// applied; a batch that begins and ends transactions, or attaches databases, of its own is
/// left to do so, since SQLite allows neither inside a transaction.
fn run_batch(
    conn: &mut Connection,
    statements: &[String],
    may_write: bool,
    max_rows: usize,
) -> OpResult<Vec<QueryResult>> {
    let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
    if may_write && statements.len() > 1 && !statements.iter().any(|stmt| controls_its_own(stmt)) {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // An error returns through `?` and drops `tx`, which rolls the batch back.
        let results = run_statements(&tx, statements, may_write, max_rows, &mut budget)?;
        tx.commit()?;
        return Ok(results);
    }
    let mut outcome = run_statements(conn, statements, may_write, max_rows, &mut budget);
    // Whatever became of the batch, a transaction it left open is rolled back here and now:
    // it must not hold the database for the next call, which starts afresh.
    if may_write && !conn.is_autocommit() {
        conn.execute_batch("ROLLBACK")?;
        if let Ok(results) = outcome.as_mut()
            && let Some(last) = results.last_mut()
        {
            last.warnings
                .push("The batch left a transaction open; it was rolled back".into());
        }
    }
    outcome
}

/// Whether a rendered statement begins or ends a transaction, or attaches or detaches a
/// database: things a batch does on its own, outside any transaction qdx would open for it.
fn controls_its_own(stmt: &str) -> bool {
    let keyword: String = stmt
        .trim_start()
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_uppercase();
    matches!(
        keyword.as_str(),
        "BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "ATTACH" | "DETACH"
    )
}

/// Runs the statements one after the other and reports each one, all charged to the batch's
/// shared byte `budget`.
fn run_statements(
    conn: &Connection,
    statements: &[String],
    may_write: bool,
    max_rows: usize,
    budget: &mut ByteBudget,
) -> OpResult<Vec<QueryResult>> {
    statements
        .iter()
        .enumerate()
        .map(|(ix, sql)| {
            let start = Instant::now();
            let (result, warnings) = run_statement(conn, sql, may_write, max_rows, budget)?;
            Ok(QueryResult {
                statement_index: ix,
                elapsed_ms: elapsed_ms(start),
                result,
                warnings,
            })
        })
        .collect()
}

/// Runs one rendered statement: one that returns no rows is a mutation, counted by what it
/// changed, and one that returns rows is a result set.
fn run_statement(
    conn: &Connection,
    sql: &str,
    may_write: bool,
    max_rows: usize,
    budget: &mut ByteBudget,
) -> OpResult<(QueryResultKind, Vec<String>)> {
    let mut stmt = conn.prepare(sql)?;
    if stmt.column_count() == 0 {
        // `changes()` answers for the last INSERT/UPDATE/DELETE on the connection, so a
        // CREATE TABLE right after one would report its rows; the running total cannot.
        let before = conn.total_changes();
        stmt.raw_execute()?;
        let affected = conn.total_changes().saturating_sub(before);
        return Ok((
            QueryResultKind::Mutation(MutationResult {
                affected_rows: affected,
                summary: format!("{affected} row(s) affected"),
            }),
            Vec::new(),
        ));
    }
    let fetched = fetch(&mut stmt, max_rows, budget, may_write)?;
    drop(stmt);
    let (tabular, warnings) = fetched.into_result(max_rows);
    Ok((QueryResultKind::Tabular(tabular), warnings))
}

/// The rows one statement returned, measured as they arrived and before the row cap is
/// applied. They were charged against the [`ByteBudget`] the whole batch shares.
struct Fetched {
    columns: Vec<ColumnMeta>,
    rows: Vec<Vec<DataValue>>,
    /// Rows kept before the row cap is proven to be hit: `max_rows + 1`.
    cap: usize,
    /// A row was dropped because the batch's byte budget could not fit it.
    exhausted: bool,
    /// Cells cut down to [`MAX_CELL_BYTES`].
    capped_cells: usize,
}

impl Fetched {
    fn new(columns: Vec<String>, max_rows: usize) -> Self {
        Self {
            columns: columns
                .into_iter()
                .map(|name| ColumnMeta {
                    name,
                    // A SQLite column has no fixed type: the label is settled by the first
                    // value the column shows, and any column can hold NULL.
                    data_type: NULL_TYPE.into(),
                    nullable: true,
                    is_primary_key: false,
                })
                .collect(),
            rows: Vec::with_capacity(max_rows.saturating_add(1).min(256)),
            cap: max_rows.saturating_add(1),
            exhausted: false,
            capped_cells: 0,
        }
    }

    /// Applies the row cap and spells out every reason the result is incomplete.
    fn into_result(self, max_rows: usize) -> (TabularResult, Vec<String>) {
        let mut warnings = Vec::new();
        if self.capped_cells > 0 {
            warnings.push(format!(
                "{} cell(s) exceeded the {} MiB per-cell limit and were truncated",
                self.capped_cells,
                MAX_CELL_BYTES / (1024 * 1024)
            ));
        }
        if self.exhausted {
            warnings.push(format!(
                "Result truncated at the {} MiB result-size limit for the batch; narrow the queries",
                MAX_RESULT_BYTES / (1024 * 1024)
            ));
        }
        // The statement was bounded by one row more than the cap, so a full hand means
        // rows were left behind.
        let row_truncated = self.rows.len() > max_rows;
        if row_truncated {
            warnings.push(format!("Result truncated at {max_rows} row limit"));
        }

        let rows: Vec<_> = self.rows.into_iter().take(max_rows).collect();
        let truncated = self.exhausted || row_truncated;
        (
            TabularResult {
                columns: self.columns,
                total_rows: (!truncated).then_some(u64::try_from(rows.len()).unwrap_or(u64::MAX)),
                rows,
                truncated,
            },
            warnings,
        )
    }
}

/// Memory budget shared by every statement of one batch: a batch of N statements keeps at
/// most [`MAX_RESULT_BYTES`] of rows in total rather than N times that.
///
/// It is charged cell by cell, before each cell is copied out of its row, so a row wider than
/// what is left is dropped before any more of it is held.
struct ByteBudget {
    remaining: usize,
    /// A charge did not fit. Every charge after it is refused, so the batch keeps nothing more.
    exhausted: bool,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self {
            remaining: limit,
            exhausted: false,
        }
    }

    /// Charges `bytes`, or returns `false` when they would not fit in what is left. Nothing
    /// is charged then, and the budget is exhausted: nothing more is kept in the batch.
    fn charge(&mut self, bytes: usize) -> bool {
        match self.remaining.checked_sub(bytes) {
            Some(left) if !self.exhausted => {
                self.remaining = left;
                true
            }
            _ => {
                self.exhausted = true;
                false
            }
        }
    }

    /// Whether a charge did not fit, and nothing more will.
    fn exhausted(&self) -> bool {
        self.exhausted
    }
}

/// Heap bytes a cell will occupy once decoded, known before anything of it is copied: its
/// content, cut to [`MAX_CELL_BYTES`], plus its `DataValue` slot, so the budget tracks real
/// memory rather than only the large payloads.
fn cell_bytes(value: ValueRef<'_>) -> usize {
    let content = match value {
        ValueRef::Null | ValueRef::Integer(_) | ValueRef::Real(_) => 0,
        ValueRef::Text(text) => text.len().min(MAX_CELL_BYTES),
        ValueRef::Blob(blob) => blob.len().min(MAX_CELL_BYTES),
    };
    content.saturating_add(std::mem::size_of::<DataValue>())
}

/// Decodes the rows of a prepared statement as they are produced, capping oversized cells and
/// charging each cell against the batch's `budget` before it is kept. It stops keeping rows at
/// `max_rows + 1` (the extra one proves the row cap was hit) or at the first cell that does
/// not fit the budget, which drops its row whole.
///
/// A statement that changes rows as it returns them (`RETURNING`) has only done part of its
/// work while its rows are being read, so when it may write it is read to the end, past the
/// rows kept. A statement that only reads is left unfinished instead: there is nothing to
/// finish, and reading a large table for no kept row would only burn the time budget.
fn fetch(
    stmt: &mut Statement<'_>,
    max_rows: usize,
    budget: &mut ByteBudget,
    may_write: bool,
) -> OpResult<Fetched> {
    let drain = may_write && !stmt.readonly();
    let mut fetched = Fetched::new(
        stmt.column_names().map(ToString::to_string).collect(),
        max_rows,
    );
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let beyond_cap = fetched.rows.len() >= fetched.cap;
        // The budget may have been spent by this statement or by an earlier one of the batch.
        let beyond_budget = !beyond_cap && budget.exhausted();
        if beyond_cap || beyond_budget {
            if beyond_budget {
                fetched.exhausted = true;
            }
            // Nothing more is kept: the rest is only read, when `drain` is set.
            if !drain {
                break;
            }
            continue;
        }
        match decode_row(row, &mut fetched, budget)? {
            Some(cells) => fetched.rows.push(cells),
            // A cell of the row would not fit: nothing of it was copied, the row is dropped
            // whole, and nothing more is kept.
            None => fetched.exhausted = true,
        }
    }
    // Dropped here, while the connection is still held: an unfinished statement would keep
    // its read transaction open and stand in the way of the next writer.
    drop(rows);
    Ok(fetched)
}

/// Decodes one row into cells already capped at [`MAX_CELL_BYTES`], each charged against
/// `budget` before it is copied.
///
/// Returns `None` when the next cell would not fit in what the budget has left: nothing of
/// that cell is copied, the budget is exhausted, and the row is dropped whole. A single wide
/// row therefore never holds more than the budget, however many columns it has.
fn decode_row(
    row: &rusqlite::Row<'_>,
    fetched: &mut Fetched,
    budget: &mut ByteBudget,
) -> OpResult<Option<Vec<DataValue>>> {
    let mut cells = Vec::with_capacity(fetched.columns.len());
    for ix in 0..cells.capacity() {
        let value = row.get_ref(ix)?;
        if !budget.charge(cell_bytes(value)) {
            return Ok(None);
        }
        let cell = decode_cell(value, &mut fetched.capped_cells);
        if !cell.is_null() && fetched.columns[ix].data_type == NULL_TYPE {
            fetched.columns[ix].data_type = storage_class(&cell).to_string();
        }
        cells.push(cell);
    }
    Ok(Some(cells))
}

/// Decodes one cell, cut down to [`MAX_CELL_BYTES`] when it is larger and counted in
/// `capped_cells` when it had to be cut. Text that is not UTF-8 is kept as bytes, as SQLite
/// stores it, rather than rewritten with replacement characters.
fn decode_cell(value: ValueRef<'_>, capped_cells: &mut usize) -> DataValue {
    match value {
        ValueRef::Null => DataValue::Null,
        ValueRef::Integer(v) => DataValue::Int(v),
        ValueRef::Real(v) => DataValue::Float(v),
        ValueRef::Text(text) => match std::str::from_utf8(text) {
            Ok(text) if text.len() <= MAX_CELL_BYTES => DataValue::String(text.to_string()),
            Ok(text) => {
                *capped_cells += 1;
                DataValue::String(cap_text(text))
            }
            Err(_) => decode_bytes(text, capped_cells),
        },
        ValueRef::Blob(blob) => decode_bytes(blob, capped_cells),
    }
}

fn decode_bytes(bytes: &[u8], capped_cells: &mut usize) -> DataValue {
    if bytes.len() > MAX_CELL_BYTES {
        *capped_cells += 1;
        DataValue::Bytes(bytes[..MAX_CELL_BYTES].to_vec())
    } else {
        DataValue::Bytes(bytes.to_vec())
    }
}

/// The longest prefix of `text` that, closed by a marker naming the original size, still fits
/// in [`MAX_CELL_BYTES`].
fn cap_text(text: &str) -> String {
    let marker = format!("…[truncated from {} bytes]", text.len());
    let kept = char_boundary(text, MAX_CELL_BYTES.saturating_sub(marker.len()));
    format!("{}{}", &text[..kept], marker)
}

/// SQLite's name for the kind of value a cell holds, as `typeof()` reports it.
fn storage_class(cell: &DataValue) -> &'static str {
    match cell {
        DataValue::Int(_) => "integer",
        DataValue::Float(_) => "real",
        DataValue::Bytes(_) => "blob",
        _ => "text",
    }
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// `"namespace"."name"` with every embedded quote doubled, so a crafted name stays one
/// identifier.
pub(crate) fn qualified(namespace: &str, name: &str) -> String {
    format!("{}.{}", quote_ident(namespace), quote_ident(name))
}

fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// `"namespace"."table"."column"`, each part one quoted identifier.
pub(crate) fn qualified_column(namespace: &str, table: &str, column: &str) -> String {
    format!("{}.{}", qualified(namespace, table), quote_ident(column))
}

/// One row of `EXPLAIN QUERY PLAN`: a node of the plan, the node it belongs to, and what it
/// does.
struct PlanRow {
    id: i64,
    parent: i64,
    detail: String,
}

fn plan_rows(conn: &Connection, sql: &str) -> OpResult<Vec<PlanRow>> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        Ok(PlanRow {
            id: row.get(0)?,
            parent: row.get(1)?,
            detail: row.get(3)?,
        })
    })?;
    rows.collect::<rusqlite::Result<Vec<_>>>()
        .map_err(OpError::from)
}

/// The plan as a tree. The rows whose parent is 0 are the top of the plan; a single one is
/// the root, several hang under a root standing for the plan as a whole.
fn explain_plan(rows: &[PlanRow]) -> ExplainPlan {
    let tops = nodes_under(rows, 0);
    let root = match tops.as_slice() {
        [only] => only.clone(),
        _ => ExplainNode {
            operation: "QUERY PLAN".into(),
            relation: None,
            startup_cost: None,
            total_cost: None,
            estimated_rows: None,
            actual_time_ms: None,
            actual_rows: None,
            detail: None,
            children: tops,
        },
    };
    ExplainPlan {
        root,
        // SQLite's plan is an outline of what it would do: it costs nothing out and measures
        // nothing.
        total_cost: None,
        execution_time_ms: None,
        raw_json: json!(
            rows.iter()
                .map(|row| json!({ "id": row.id, "parent": row.parent, "detail": row.detail }))
                .collect::<Vec<_>>()
        ),
    }
}

/// The nodes whose parent is `parent`, in the order the plan lists them.
fn nodes_under(rows: &[PlanRow], parent: i64) -> Vec<ExplainNode> {
    rows.iter()
        .filter(|row| row.parent == parent)
        .map(|row| {
            let (operation, relation) = split_detail(&row.detail);
            ExplainNode {
                operation,
                relation,
                startup_cost: None,
                total_cost: None,
                estimated_rows: None,
                actual_time_ms: None,
                actual_rows: None,
                detail: Some(row.detail.clone()),
                children: nodes_under(rows, row.id),
            }
        })
        .collect()
}

/// Reads the detail line of a plan node as its operation and, when the line names what the
/// node reads, that relation: `SCAN users USING INDEX ...` is a `SCAN` of `users`. A line
/// that reads nothing, such as `USE TEMP B-TREE FOR ORDER BY`, is all operation.
fn split_detail(detail: &str) -> (String, Option<String>) {
    const READS: [&str; 4] = ["SCAN", "SEARCH", "CO-ROUTINE", "MATERIALIZE"];
    let words: Vec<&str> = detail.split_whitespace().collect();
    let Some(at) = words.iter().position(|word| READS.contains(word)) else {
        return (detail.to_string(), None);
    };
    let mut relation_at = at + 1;
    // `SCAN TABLE users` (older SQLite) and `SEARCH SUBQUERY 1` name the kind of thing read
    // before the thing itself.
    if matches!(words.get(relation_at), Some(&"TABLE" | &"SUBQUERY")) {
        relation_at += 1;
    }
    let operation = words[..relation_at.min(words.len())].join(" ");
    let relation = words
        .get(relation_at)
        .map(|name| name.trim_matches(',').to_string());
    (operation, relation)
}

/// The `UPDATE` of one staged edit, with every identifier quoted and every value bound.
fn edit_statement(edit: &StagedEdit) -> Result<String> {
    if !edit.namespace.eq_ignore_ascii_case(NAMESPACE) {
        return Err(QdxError::Query(format!(
            "staged edit names schema '{}': a SQLite database has only '{NAMESPACE}'",
            edit.namespace
        )));
    }
    if edit.primary_key.is_empty() {
        return Err(QdxError::Query(format!(
            "table '{NAMESPACE}.{}' has no primary key for safe row update",
            edit.container
        )));
    }
    let key = edit
        .primary_key
        .iter()
        .enumerate()
        .map(|(ix, (column, _))| format!("{} = ?{}", quote_ident(column), ix + 2))
        .collect::<Vec<_>>()
        .join(" AND ");
    Ok(format!(
        "UPDATE {} SET {} = ?1 WHERE {key}",
        qualified(NAMESPACE, &edit.container),
        quote_ident(&edit.column)
    ))
}

/// The bound values of one staged edit: the new cell first, then the key, in the order the
/// statement's parameters are numbered.
fn edit_values(edit: &StagedEdit) -> Vec<SqlValue> {
    std::iter::once(sql_value(&edit.new_value))
        .chain(edit.primary_key.iter().map(|(_, value)| sql_value(value)))
        .collect()
}

fn sql_value(value: &DataValue) -> SqlValue {
    match value {
        DataValue::Null => SqlValue::Null,
        // SQLite keeps booleans as the integers 0 and 1.
        DataValue::Bool(v) => SqlValue::Integer(i64::from(*v)),
        DataValue::Int(v) => SqlValue::Integer(*v),
        DataValue::Float(v) => SqlValue::Real(*v),
        DataValue::Bytes(bytes) => SqlValue::Blob(bytes.clone()),
        DataValue::Json(value) => SqlValue::Text(value.to_string()),
        DataValue::Decimal(v)
        | DataValue::String(v)
        | DataValue::Timestamp(v)
        | DataValue::Uuid(v)
        | DataValue::ObjectId(v) => SqlValue::Text(v.clone()),
    }
}

fn apply_edits(
    conn: &mut Connection,
    statements: &[String],
    values: &[Vec<SqlValue>],
) -> OpResult<MutationResult> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut updated = 0u64;
    for (sql, params) in statements.iter().zip(values) {
        let before = tx.total_changes();
        tx.prepare(sql)?
            .execute(params_from_iter(params.iter().cloned()))?;
        let affected = tx.total_changes().saturating_sub(before);
        // The key identifies one row; an edit that reached more is not the one that was
        // staged.
        if affected > 1 {
            return Err(QdxError::Query(format!(
                "staged edit changed {affected} rows: its key does not identify one row"
            ))
            .into());
        }
        updated = updated.saturating_add(affected);
    }
    tx.commit()?;
    Ok(MutationResult {
        affected_rows: updated,
        summary: format!(
            "Applied {} staged edit(s); {} row(s) updated",
            statements.len(),
            updated
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_stay_one_identifier_however_they_are_written() {
        assert_eq!(qualified("main", "users"), r#""main"."users""#);
        // A name out to append a call of its own cannot close its quotes.
        assert_eq!(
            quote_ident(r#"users" SET "x" = load_extension('evil')"#),
            r#""users"" SET ""x"" = load_extension('evil')""#
        );
    }

    #[test]
    fn staged_edits_quote_identifiers_and_bind_every_value() {
        let edit = StagedEdit {
            id: uuid::Uuid::nil(),
            namespace: "main".into(),
            container: "order\"s".into(),
            primary_key: vec![
                ("id".into(), DataValue::Int(7)),
                ("kind".into(), DataValue::String("b;o'x".into())),
            ],
            column: "na\"me".into(),
            old_value: DataValue::Null,
            new_value: DataValue::Bool(true),
        };
        assert_eq!(
            edit_statement(&edit).unwrap(),
            r#"UPDATE "main"."order""s" SET "na""me" = ?1 WHERE "id" = ?2 AND "kind" = ?3"#
        );
        assert_eq!(
            edit_values(&edit),
            [
                SqlValue::Integer(1),
                SqlValue::Integer(7),
                SqlValue::Text("b;o'x".into())
            ]
        );

        let mut elsewhere = edit.clone();
        elsewhere.namespace = "public".into();
        assert!(
            edit_statement(&elsewhere)
                .unwrap_err()
                .to_string()
                .contains("only 'main'")
        );

        let mut keyless = edit;
        keyless.primary_key.clear();
        assert!(
            edit_statement(&keyless)
                .unwrap_err()
                .to_string()
                .contains("no primary key")
        );
    }

    #[test]
    fn statements_sqlite_will_not_run_inside_a_transaction_are_recognized() {
        for inside_a_transaction in [
            "INSERT INTO t VALUES (1)",
            "SAVEPOINT sp",
            "  RELEASE SAVEPOINT sp",
            "VACUUM",
        ] {
            assert!(
                !controls_its_own(inside_a_transaction),
                "{inside_a_transaction}"
            );
        }
        for own in [
            "BEGIN",
            "START TRANSACTION",
            "commit",
            "ROLLBACK",
            "END",
            "ATTACH DATABASE 'b.db' AS b",
            "detach DATABASE b",
        ] {
            assert!(controls_its_own(own), "{own}");
        }
    }

    #[test]
    fn plan_lines_split_into_operation_and_relation() {
        for (detail, operation, relation) in [
            ("SCAN users", "SCAN", Some("users")),
            (
                "SEARCH users USING INTEGER PRIMARY KEY (rowid=?)",
                "SEARCH",
                Some("users"),
            ),
            ("SCAN users AS u", "SCAN", Some("users")),
            ("SCAN TABLE users", "SCAN TABLE", Some("users")),
            ("SEARCH SUBQUERY 1 AS orders", "SEARCH SUBQUERY", Some("1")),
            (
                "USE TEMP B-TREE FOR ORDER BY",
                "USE TEMP B-TREE FOR ORDER BY",
                None,
            ),
            (
                "CORRELATED SCALAR SUBQUERY 2",
                "CORRELATED SCALAR SUBQUERY 2",
                None,
            ),
        ] {
            let (got_operation, got_relation) = split_detail(detail);
            assert_eq!(got_operation, operation, "{detail}");
            assert_eq!(got_relation.as_deref(), relation, "{detail}");
        }
    }

    #[test]
    fn plan_rows_become_a_tree_with_one_root() {
        let row = |id: i64, parent: i64, detail: &str| PlanRow {
            id,
            parent,
            detail: detail.to_string(),
        };
        let plan = explain_plan(&[
            row(2, 0, "SEARCH users USING INTEGER PRIMARY KEY (rowid=?)"),
            row(3, 0, "SCAN orders"),
            row(1, 0, "USE TEMP B-TREE FOR ORDER BY"),
        ]);
        assert_eq!(plan.root.operation, "QUERY PLAN");
        assert_eq!(plan.root.children.len(), 3);
        assert_eq!(plan.root.children[1].operation, "SCAN");
        assert_eq!(plan.root.children[1].relation.as_deref(), Some("orders"));
        assert!(plan.root.children[1].children.is_empty());
        assert!(plan.total_cost.is_none() && plan.execution_time_ms.is_none());
        assert_eq!(
            plan.raw_json[0]["detail"],
            "SEARCH users USING INTEGER PRIMARY KEY (rowid=?)"
        );

        let single = explain_plan(&[row(2, 0, "SCAN t"), row(3, 2, "SCALAR SUBQUERY")]);
        assert_eq!(single.root.operation, "SCAN");
        assert_eq!(
            single.root.children[0].detail.as_deref(),
            Some("SCALAR SUBQUERY")
        );
    }

    #[test]
    fn a_cell_is_cut_to_the_limit_with_its_marker_counted_in() {
        let text = "é".repeat(MAX_CELL_BYTES);
        let capped_cells = decode_cell(ValueRef::Text(text.as_bytes()), &mut 0);
        let DataValue::String(capped) = capped_cells else {
            panic!("text stays text");
        };
        assert!(capped.len() <= MAX_CELL_BYTES);
        assert!(capped.ends_with(&format!("…[truncated from {} bytes]", text.len())));
        assert_eq!(capped.chars().last(), Some(']'));

        // A short value is kept whole and counted as untouched.
        let mut capped = 0;
        assert_eq!(
            decode_cell(ValueRef::Blob(&[1, 2, 3]), &mut capped),
            DataValue::Bytes(vec![1, 2, 3])
        );
        assert_eq!(
            decode_cell(ValueRef::Integer(4), &mut capped),
            DataValue::Int(4)
        );
        assert_eq!(capped, 0);
    }

    /// `fetch` of `sql` on a plain in-memory connection, under `budget`.
    fn collect_rows(
        conn: &Connection,
        sql: &str,
        max_rows: usize,
        budget: &mut ByteBudget,
    ) -> Fetched {
        let mut stmt = conn.prepare(sql).unwrap();
        fetch(&mut stmt, max_rows, budget, false).unwrap()
    }

    #[test]
    fn a_row_is_charged_cell_by_cell_before_any_of_it_is_kept() {
        let conn = Connection::open_in_memory().unwrap();
        // Each cell holds sixty bytes of text, charged with its `DataValue` slot.
        let cell = 60 + std::mem::size_of::<DataValue>();
        let three_cells = format!(
            "SELECT '{}', '{}', '{}'",
            "a".repeat(60),
            "b".repeat(60),
            "c".repeat(60)
        );

        // Room for two cells and ten spare bytes: the third would not fit. Nothing of it is
        // copied, the row is dropped whole, and the budget is exhausted.
        let mut budget = ByteBudget::new(2 * cell + 10);
        let outcome = collect_rows(&conn, &three_cells, 10, &mut budget);
        assert!(outcome.exhausted && outcome.rows.is_empty());
        assert!(budget.exhausted());
        assert_eq!(budget.remaining, 10);
        let (tabular, warnings) = outcome.into_result(10);
        assert!(tabular.rows.is_empty() && tabular.truncated);
        assert!(tabular.total_rows.is_none());
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("result-size limit")),
            "{warnings:?}"
        );

        // An exact fit keeps the row, down to the budget's last byte.
        let mut budget = ByteBudget::new(3 * cell);
        let outcome = collect_rows(&conn, &three_cells, 10, &mut budget);
        assert_eq!(outcome.rows.len(), 1);
        assert!(!outcome.exhausted && !budget.exhausted());
        assert_eq!(budget.remaining, 0);

        // A budget spent by an earlier statement of the batch keeps nothing for a later one,
        // which says so rather than coming back as an empty result.
        let outcome = collect_rows(&conn, &three_cells, 10, &mut budget);
        assert!(outcome.rows.is_empty() && outcome.exhausted && budget.exhausted());

        // Row by row, the budget runs out between the rows it fits.
        let rows_of = format!(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 3) \
             SELECT '{}' FROM c",
            "a".repeat(60)
        );
        let mut budget = ByteBudget::new(3 * cell - 1);
        let outcome = collect_rows(&conn, &rows_of, 10, &mut budget);
        assert_eq!(outcome.rows.len(), 2);
        assert!(outcome.exhausted);
        let (tabular, _) = outcome.into_result(10);
        assert_eq!(tabular.rows.len(), 2);
        assert!(tabular.truncated && tabular.total_rows.is_none());

        // The row cap is a stop of its own: one row past it proves the cap, and is not kept.
        let outcome = collect_rows(&conn, &rows_of, 1, &mut ByteBudget::new(MAX_RESULT_BYTES));
        assert_eq!(outcome.rows.len(), 2);
        assert!(!outcome.exhausted);
        let (tabular, warnings) = outcome.into_result(1);
        assert_eq!(tabular.rows.len(), 1);
        assert!(tabular.truncated);
        assert!(
            warnings.iter().any(|warning| warning.contains("1 row limit")),
            "{warnings:?}"
        );
    }

    #[tokio::test]
    async fn a_row_wider_than_the_whole_budget_is_dropped_before_it_is_held() {
        let slot = Arc::new(Slot::open(":memory:", false).unwrap());
        // As many cells as a row may have, each a share of the whole result budget: the row
        // is over the budget once the cells' slots are counted.
        let sql = format!(
            "SELECT {}",
            vec![format!("zeroblob({})", MAX_RESULT_BYTES / MAX_COLUMNS); MAX_COLUMNS].join(",")
        );
        let outcome = slot
            .read(5_000, move |conn| {
                let mut stmt = conn.prepare(&sql)?;
                fetch(&mut stmt, 1, &mut ByteBudget::new(MAX_RESULT_BYTES), false)
            })
            .await
            .unwrap();
        assert!(outcome.rows.is_empty() && outcome.exhausted);
        let (tabular, warnings) = outcome.into_result(1);
        assert_eq!(tabular.columns.len(), MAX_COLUMNS);
        assert!(tabular.rows.is_empty() && tabular.truncated);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.contains("result-size limit")),
            "{warnings:?}"
        );
    }
}
