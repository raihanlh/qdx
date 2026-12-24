use std::time::{Duration, Instant};

use futures::{TryStreamExt, pin_mut};
use qdx_core::{
    BrowseRequest, ColumnMeta, DataValue, ExecutionPolicy, ExplainPlan, MutationResult, QdxError,
    QueryResult, QueryResultKind, Result, StagedEdit, TabularResult, build_sql_browse_query,
    normalize_sql_where_clause, redact_secrets, validate_sql_statements,
};
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row, RowStream};

use crate::decode::{RawPgValue, cap_cell_bytes, cell_bytes};
use crate::explain::parse_pg_explain;

/// Total decoded bytes one batch may keep before the rest of its rows are dropped. The
/// budget covers every statement in the batch, so they keep at most this much between them
/// rather than this much each.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest `String`, `Bytes` or `Json` cell kept; anything larger is cut down to this size.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Most staged edits a single transaction applies.
pub const MAX_STAGED_EDITS: usize = 500;

/// Heap bytes one decoded row occupies: every cell's content plus its `DataValue` slot, so
/// the budget tracks real memory rather than only the large payloads.
fn decoded_row_bytes(cells: &[DataValue]) -> usize {
    cells.iter().fold(0usize, |total, cell| {
        total
            .saturating_add(cell_bytes(cell))
            .saturating_add(std::mem::size_of::<DataValue>())
    })
}

/// Memory budget shared by every statement of one batch.
///
/// Each kept row is charged against `remaining` as it arrives, so a batch of N statements
/// keeps at most [`MAX_RESULT_BYTES`] of rows in total rather than N times that.
#[derive(Debug)]
struct ByteBudget {
    remaining: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Charges `row_bytes`, or returns `false` when the row would not fit in what is left;
    /// the caller then stops fetching without keeping that row, and nothing is charged.
    fn charge(&mut self, row_bytes: usize) -> bool {
        match self.remaining.checked_sub(row_bytes) {
            Some(left) => {
                self.remaining = left;
                true
            }
            None => false,
        }
    }
}

/// Rows decoded from one statement, measured as they arrived and before the row cap
/// is applied. They were charged against the [`ByteBudget`] the whole batch shares.
#[derive(Debug)]
struct FetchedRows {
    columns: Vec<ColumnMeta>,
    rows: Vec<Vec<DataValue>>,
    /// Rows this statement keeps before the row cap is proven to be hit: `max_rows + 1`.
    cap: usize,
    /// A row of this statement was dropped because the batch's budget could not fit it.
    exhausted: bool,
    /// Cells of this statement cut down to [`MAX_CELL_BYTES`].
    capped_cells: usize,
}

impl FetchedRows {
    /// The empty result of a statement allowed to keep `max_rows` rows.
    fn empty(max_rows: usize) -> Self {
        let cap = max_rows.saturating_add(1);
        Self {
            columns: Vec::new(),
            rows: Vec::with_capacity(cap.min(256)),
            cap,
            exhausted: false,
            capped_cells: 0,
        }
    }

    /// Charges one decoded row against the batch's `budget` and keeps it. Returns `false`
    /// when the row would not fit: it is dropped, the statement is marked truncated at the
    /// result-size limit, and the drain stops.
    fn keep_row(&mut self, cells: Vec<DataValue>, budget: &mut ByteBudget) -> bool {
        if !budget.charge(decoded_row_bytes(&cells)) {
            self.exhausted = true;
            return false;
        }
        self.rows.push(cells);
        true
    }

    /// True once enough rows were kept to prove the row cap was hit.
    fn row_cap_reached(&self) -> bool {
        self.rows.len() >= self.cap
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
        let row_truncated = self.rows.len() > max_rows;
        if row_truncated {
            warnings.push(format!("Result truncated at {max_rows} row limit"));
        }

        let take_count = self.rows.len().min(max_rows);
        let rows = self.rows.into_iter().take(take_count).collect();
        let truncated = self.exhausted || row_truncated;
        (
            TabularResult {
                columns: self.columns,
                rows,
                total_rows: (!truncated).then_some(u64::try_from(take_count).unwrap_or(u64::MAX)),
                truncated,
            },
            warnings,
        )
    }
}

pub fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Maximum bytes kept from a PostgreSQL error's primary message.
const MAX_PG_ERROR_MESSAGE_BYTES: usize = 4096;
/// Maximum bytes kept from secondary error fields (`detail`, `hint`).
const MAX_PG_ERROR_FIELD_BYTES: usize = 1024;
/// Maximum bytes returned by [`format_pg_error`] overall.
const MAX_PG_ERROR_TOTAL_BYTES: usize = 8192;
const TRUNCATED_SUFFIX: &str = "… [truncated]";

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + TRUNCATED_SUFFIX.len());
    out.push_str(&s[..end]);
    out.push_str(TRUNCATED_SUFFIX);
    out
}

/// Formats a `tokio_postgres::Error` with server severity, SQLSTATE code,
/// message, detail, and hint when available instead of generic `"db error"`.
/// Every field and the combined string are bounded to avoid unbounded allocation
/// from oversized database error text.
pub fn format_pg_error(err: &tokio_postgres::Error) -> String {
    if let Some(db) = err.as_db_error() {
        let severity = truncate_utf8_bytes(db.severity(), MAX_PG_ERROR_FIELD_BYTES);
        let code = truncate_utf8_bytes(db.code().code(), MAX_PG_ERROR_FIELD_BYTES);
        let message = truncate_utf8_bytes(db.message(), MAX_PG_ERROR_MESSAGE_BYTES);
        let mut msg = format!("{severity} ({code}): {message}");
        if let Some(detail) = db.detail().filter(|s| !s.is_empty()) {
            let detail = truncate_utf8_bytes(detail, MAX_PG_ERROR_FIELD_BYTES);
            msg.push_str(" — ");
            msg.push_str(&detail);
        }
        if let Some(hint) = db.hint().filter(|s| !s.is_empty()) {
            let hint = truncate_utf8_bytes(hint, MAX_PG_ERROR_FIELD_BYTES);
            msg.push_str(" (hint: ");
            msg.push_str(&hint);
            msg.push(')');
        }
        truncate_utf8_bytes(&msg, MAX_PG_ERROR_TOTAL_BYTES)
    } else {
        let base = truncate_utf8_bytes(&err.to_string(), MAX_PG_ERROR_MESSAGE_BYTES);
        if let Some(src) = std::error::Error::source(err) {
            let src_str = truncate_utf8_bytes(&src.to_string(), MAX_PG_ERROR_FIELD_BYTES);
            if !src_str.is_empty() && !base.contains(&src_str) {
                return truncate_utf8_bytes(&format!("{base}: {src_str}"), MAX_PG_ERROR_TOTAL_BYTES);
            }
        }
        truncate_utf8_bytes(&base, MAX_PG_ERROR_TOTAL_BYTES)
    }
}

pub fn scrub(err: tokio_postgres::Error, secret: &str) -> QdxError {
    QdxError::Query(redact_secrets(&format_pg_error(&err), &[secret]))
}

/// A caller batch that passed [`validate_sql_statements`], together with the wall-clock budget
/// it may run for: `policy.timeout_ms` for the whole batch, however many statements it holds.
///
/// Preparing is kept apart from running so the driver can reject a batch before a pooled
/// connection is checked out, and still owns that connection when the budget runs out.
#[derive(Debug)]
pub struct PreparedBatch {
    statements: Vec<String>,
    total_budget_ms: u64,
}

/// Why a [`PreparedBatch`] produced no results.
#[derive(Debug)]
pub enum BatchFailure {
    /// A statement failed and the batch was rolled back; the connection is still usable.
    Failed(QdxError),
    /// The total budget ran out while the batch was still running. Dropping the batch stops
    /// the client side only: the backend may still be executing a statement inside the
    /// transaction the batch opened, so the connection must not be reused as it is.
    TimedOut,
}

/// The wall-clock budget of one batch: when it started and how long it may run in total.
///
/// Every statement is handed whatever is left, so a batch of N statements still runs for at
/// most `policy.timeout_ms` on the server, never N times that.
#[derive(Debug, Clone, Copy)]
struct TimeBudget {
    started: Instant,
    total: Duration,
}

impl TimeBudget {
    fn start(total: Duration) -> Self {
        Self {
            started: Instant::now(),
            total,
        }
    }

    /// Milliseconds left at `now`, never less than one: `statement_timeout = 0` would
    /// disable the server-side timeout instead of shortening it.
    fn remaining_ms(&self, now: Instant) -> u64 {
        let left = self.total.saturating_sub(now.saturating_duration_since(self.started));
        u64::try_from(left.as_millis()).unwrap_or(u64::MAX).max(1)
    }
}

/// Bounds one statement, and only inside its transaction, to `timeout_ms` on the server.
fn statement_timeout_sql(timeout_ms: u64) -> String {
    format!("SET LOCAL statement_timeout = '{timeout_ms}ms'")
}

impl PreparedBatch {
    /// Validates `sql` under `policy` and gives the whole batch `policy.timeout_ms` to run in.
    pub fn prepare(sql: &str, policy: &ExecutionPolicy) -> Result<Self> {
        let statements = validate_sql_statements(sql, policy)?;
        Ok(Self::within_budget(statements, policy.timeout_ms))
    }

    /// A batch of `statements` that may run for `timeout_ms` in total. The statement count
    /// plays no part, so a longer batch never gets a longer budget.
    fn within_budget(statements: Vec<String>, timeout_ms: u64) -> Self {
        Self {
            statements,
            total_budget_ms: timeout_ms,
        }
    }

    /// Wall-clock budget for the whole batch, never less than one millisecond.
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.total_budget_ms.max(1))
    }

    /// The error a caller sees when the batch's total budget runs out.
    pub fn timeout_error(&self) -> QdxError {
        QdxError::Query(format!(
            "query batch exceeded total timeout of {}ms",
            self.total_budget_ms
        ))
    }

    /// Runs the batch in one transaction under its total timeout, telling a timeout apart
    /// from a failed statement so the owner of the connection can decide what becomes of it.
    pub async fn run_timed(
        &self,
        client: &mut Client,
        policy: &ExecutionPolicy,
        secret_to_redact: &str,
    ) -> std::result::Result<Vec<QueryResult>, BatchFailure> {
        // One start for the client-side stop and for every statement's server-side timeout.
        let time_budget = TimeBudget::start(self.timeout());
        let run = tokio::time::timeout(
            self.timeout(),
            self.run(client, time_budget, policy, secret_to_redact),
        )
        .await;
        match run {
            Ok(Ok(results)) => Ok(results),
            Ok(Err(err)) => Err(BatchFailure::Failed(err)),
            Err(_) => Err(BatchFailure::TimedOut),
        }
    }

    /// Runs the statements one after the other in a single transaction, with no timeout.
    async fn run(
        &self,
        client: &mut Client,
        time_budget: TimeBudget,
        policy: &ExecutionPolicy,
        secret_to_redact: &str,
    ) -> Result<Vec<QueryResult>> {
        execute_query_inner(client, &self.statements, time_budget, policy, secret_to_redact).await
    }
}

/// Validates and runs a caller batch inside the policy's total timeout.
pub async fn execute_query(
    client: &mut Client,
    sql: &str,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<Vec<QueryResult>> {
    let batch = PreparedBatch::prepare(sql, policy)?;
    match batch.run_timed(client, policy, secret_to_redact).await {
        Ok(results) => Ok(results),
        Err(BatchFailure::Failed(err)) => Err(err),
        Err(BatchFailure::TimedOut) => Err(batch.timeout_error()),
    }
}

async fn execute_query_inner(
    client: &mut Client,
    statements: &[String],
    time_budget: TimeBudget,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<Vec<QueryResult>> {
    let mut results = Vec::with_capacity(statements.len());
    // One budget for the whole batch: every statement's kept rows are charged against it,
    // so the batch keeps at most [`MAX_RESULT_BYTES`] in total.
    let mut budget = ByteBudget::new(MAX_RESULT_BYTES);

    let tx_builder = client.build_transaction().read_only(policy.readonly);
    let tx = tx_builder
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    for (ix, stmt) in statements.iter().enumerate() {
        // Each statement gets whatever is left of the batch's time budget, so N statements
        // still run for at most `policy.timeout_ms` on the server. Re-asserting before every
        // statement also undoes a `SET statement_timeout = 0` or `RESET ALL` run by an
        // earlier statement in a write-mode batch.
        let timeout_stmt = statement_timeout_sql(time_budget.remaining_ms(Instant::now()));
        if let Err(err) = tx.batch_execute(&timeout_stmt).await {
            let _ = tx.rollback().await;
            return Err(scrub(err, secret_to_redact));
        }
        let start = Instant::now();
        if !looks_like_row_returning(stmt) {
            let affected = match tx.execute(stmt, &[]).await {
                Ok(n) => n,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(scrub(err, secret_to_redact));
                }
            };
            let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            results.push(QueryResult {
                statement_index: ix,
                elapsed_ms,
                result: QueryResultKind::Mutation(MutationResult {
                    affected_rows: affected,
                    summary: format!("{affected} row(s) affected"),
                }),
                warnings: Vec::new(),
            });
            continue;
        }

        let rows_res = if can_use_server_cursor(stmt, policy.readonly) {
            fetch_via_cursor(&tx, stmt, policy.max_rows, &mut budget, secret_to_redact).await
        } else {
            fetch_bounded_stream(&tx, stmt, policy.max_rows, &mut budget, secret_to_redact).await
        };

        match rows_res {
            Ok(fetched) => {
                let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                let (tabular, warnings) = fetched.into_result(policy.max_rows);
                results.push(QueryResult {
                    statement_index: ix,
                    elapsed_ms,
                    result: QueryResultKind::Tabular(tabular),
                    warnings,
                });
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        }
    }

    if policy.readonly {
        tx.rollback()
            .await
            .map_err(|err| scrub(err, secret_to_redact))?;
    } else {
        tx.commit()
            .await
            .map_err(|err| scrub(err, secret_to_redact))?;
    }

    Ok(results)
}

async fn fetch_via_cursor(
    tx: &tokio_postgres::Transaction<'_>,
    stmt: &str,
    max_rows: usize,
    budget: &mut ByteBudget,
    secret_to_redact: &str,
) -> Result<FetchedRows> {
    let body = stmt.trim().trim_end_matches(';').trim();
    let declare_sql = format!("DECLARE _qdx_cur NO SCROLL CURSOR FOR {body}");
    tx.batch_execute(&declare_sql)
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    let fetch_limit = max_rows.saturating_add(1).min(i32::MAX as usize);
    let fetch_sql = format!("FETCH FORWARD {fetch_limit} FROM _qdx_cur");
    // `query_raw` streams the FETCH so every row is decoded and measured on arrival; the
    // rest of the response is discarded by the driver once the budget stops the drain.
    let fetched = match tx
        .query_raw(&fetch_sql, std::iter::empty::<&(dyn ToSql + Sync)>())
        .await
    {
        Ok(stream) => drain_rows(stream, max_rows, budget, secret_to_redact).await,
        Err(err) => Err(scrub(err, secret_to_redact)),
    };
    let _ = tx.batch_execute("CLOSE _qdx_cur").await;
    fetched
}

async fn fetch_bounded_stream(
    tx: &tokio_postgres::Transaction<'_>,
    stmt: &str,
    max_rows: usize,
    budget: &mut ByteBudget,
    secret_to_redact: &str,
) -> Result<FetchedRows> {
    let stream = tx
        .query_raw(stmt, std::iter::empty::<&(dyn ToSql + Sync)>())
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    drain_rows(stream, max_rows, budget, secret_to_redact).await
}

/// Decodes a streaming query row by row, capping oversized cells and charging each row
/// against the batch's shared `budget` before keeping it, and stopping at the first row that
/// does not fit or at `max_rows + 1` rows (the extra one proves the row cap was hit).
///
/// Raw `Row` messages are never accumulated: each one is decoded and measured as it
/// arrives, so at most a single row message is held unbudgeted at any time.
async fn drain_rows(
    stream: RowStream,
    max_rows: usize,
    budget: &mut ByteBudget,
    secret_to_redact: &str,
) -> Result<FetchedRows> {
    pin_mut!(stream);
    let mut fetched = FetchedRows::empty(max_rows);
    let mut columns_set = false;
    while let Some(row) = stream
        .try_next()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?
    {
        if !columns_set {
            // Taken from the first row seen rather than the first kept one, so a statement
            // whose rows no longer fit the batch budget still reports its columns.
            fetched.columns = column_metas(&row);
            columns_set = true;
        }
        let cells = decode_row(&row, &mut fetched.capped_cells)?;
        if !fetched.keep_row(cells, budget) {
            break;
        }
        if fetched.row_cap_reached() {
            break;
        }
    }
    Ok(fetched)
}

fn column_metas(row: &Row) -> Vec<ColumnMeta> {
    row.columns()
        .iter()
        .map(|c| ColumnMeta {
            name: c.name().to_string(),
            data_type: c.type_().name().to_string(),
            nullable: true,
            is_primary_key: false,
        })
        .collect()
}

/// Decodes one wire row into cells already capped at [`MAX_CELL_BYTES`], counting in
/// `capped_cells` how many of them had to be cut.
fn decode_row(row: &Row, capped_cells: &mut usize) -> Result<Vec<DataValue>> {
    let mut cells = Vec::with_capacity(row.len());
    for col_ix in 0..row.len() {
        let val: RawPgValue = row
            .try_get(col_ix)
            .map_err(|err| QdxError::Query(format!("column decode error: {err}")))?;
        cells.push(kept_cell(val, capped_cells));
    }
    Ok(cells)
}

/// Caps one decoded cell at [`MAX_CELL_BYTES`], counting it in `capped_cells` when it had to
/// be cut, whether that happened on the wire (see [`RawPgValue::truncated`]) or just here.
fn kept_cell(val: RawPgValue, capped_cells: &mut usize) -> DataValue {
    let (cell, capped) = cap_cell_bytes(val.value, MAX_CELL_BYTES);
    if capped || val.truncated {
        *capped_cells += 1;
    }
    cell
}

fn strip_leading_sql_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(after_dash) = s.strip_prefix("--") {
            match after_dash.find('\n') {
                Some(nl) => s = &after_dash[nl + 1..],
                None => return "",
            }
        } else if let Some(after_open) = s.strip_prefix("/*") {
            match after_open.find("*/") {
                Some(end) => s = &after_open[end + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

fn can_use_server_cursor(stmt: &str, readonly: bool) -> bool {
    let clean = strip_leading_sql_comments(stmt);
    let upper = clean.to_ascii_uppercase();
    if upper.starts_with("SELECT") || upper.starts_with("TABLE") || upper.starts_with("VALUES") {
        // `SELECT ... INTO` creates a table and cannot be wrapped in DECLARE CURSOR.
        return readonly || !upper.contains(" INTO ");
    }
    if upper.starts_with("WITH") {
        return readonly
            || (!upper.contains("INSERT")
                && !upper.contains("UPDATE")
                && !upper.contains("DELETE"));
    }
    false
}

fn looks_like_row_returning(stmt: &str) -> bool {
    let upper = strip_leading_sql_comments(stmt).to_ascii_uppercase();
    upper.starts_with("SELECT")
        || upper.starts_with("WITH")
        || upper.starts_with("SHOW")
        || upper.starts_with("VALUES")
        || upper.starts_with("TABLE")
        || upper.starts_with("EXPLAIN")
        || upper.contains(" RETURNING ")
}

pub async fn browse_object(
    client: &mut Client,
    req: &BrowseRequest,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<QueryResult> {
    let target = format!(
        "{}.{}",
        quote_ident(&req.namespace),
        quote_ident(&req.container)
    );
    let effective_limit = req.limit.min(policy.max_rows);
    let built = build_sql_browse_query(
        &target,
        req.filter.as_deref(),
        req.order_by.as_deref(),
        effective_limit,
        req.offset,
    )?;

    let start = Instant::now();
    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    tx.batch_execute(&statement_timeout_sql(policy.timeout_ms))
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    // One statement, so the whole result-size budget is its own.
    let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
    let fetched =
        fetch_bounded_stream(&tx, &built.sql, effective_limit, &mut budget, secret_to_redact)
            .await?;
    let (tabular, warnings) = fetched.into_result(effective_limit);
    tx.rollback()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    Ok(QueryResult {
        statement_index: 0,
        elapsed_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        result: QueryResultKind::Tabular(tabular),
        warnings,
    })
}

pub async fn explain_query(
    client: &mut Client,
    sql: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<ExplainPlan> {
    let statements = validate_sql_statements(sql, policy)?;
    let target_stmt = statements
        .first()
        .ok_or_else(|| QdxError::Query("nothing to explain".into()))?;

    let explain_sql = if analyze {
        format!("EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) {target_stmt}")
    } else {
        format!("EXPLAIN (FORMAT JSON) {target_stmt}")
    };

    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    tx.batch_execute(&statement_timeout_sql(policy.timeout_ms))
    .await
    .map_err(|err| scrub(err, secret_to_redact))?;

    let row = tx
        .query_one(&explain_sql, &[])
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    let plan_json: serde_json::Value = row.get(0);
    tx.rollback()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    parse_pg_explain(&plan_json)
}

pub async fn apply_staged_edits(
    client: &mut Client,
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
    check_edit_count(edits)?;

    let tx = client
        .transaction()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    // Every statement and lock wait in this transaction is bounded by the policy timeout,
    // like the read paths: a row locked by another session cannot pin the pooled
    // connection and its backend indefinitely.
    tx.batch_execute(&format!(
        "SET LOCAL statement_timeout = '{ms}ms'; SET LOCAL lock_timeout = '{ms}ms'",
        ms = policy.timeout_ms
    ))
    .await
    .map_err(|err| scrub(err, secret_to_redact))?;

    let mut total_affected = 0u64;
    for edit in edits {
        if edit.primary_key.is_empty() {
            let _ = tx.rollback().await;
            return Err(QdxError::Query(format!(
                "table '{}.{}' has no primary key for safe row update",
                edit.namespace, edit.container
            )));
        }

        let mut sql = format!(
            "UPDATE {}.{} SET {} = $1 WHERE ",
            quote_ident(&edit.namespace),
            quote_ident(&edit.container),
            quote_ident(&edit.column),
        );
        let mut owned_strings: Vec<String> = Vec::new();
        let mut owned_ints: Vec<i64> = Vec::new();
        let mut owned_bools: Vec<bool> = Vec::new();
        let mut owned_floats: Vec<f64> = Vec::new();

        // Collect values first so references remain valid
        enum ParamSlot {
            Null,
            Str(usize),
            Int(usize),
            Bool(usize),
            Float(usize),
        }

        let push_val = |v: &DataValue,
                        strs: &mut Vec<String>,
                        ints: &mut Vec<i64>,
                        bools: &mut Vec<bool>,
                        floats: &mut Vec<f64>|
         -> ParamSlot {
            match v {
                DataValue::Null => ParamSlot::Null,
                DataValue::Bool(b) => {
                    bools.push(*b);
                    ParamSlot::Bool(bools.len() - 1)
                }
                DataValue::Int(i) => {
                    ints.push(*i);
                    ParamSlot::Int(ints.len() - 1)
                }
                DataValue::Float(f) => {
                    floats.push(*f);
                    ParamSlot::Float(floats.len() - 1)
                }
                other => {
                    strs.push(other.to_display_string());
                    ParamSlot::Str(strs.len() - 1)
                }
            }
        };

        let mut slots = vec![push_val(
            &edit.new_value,
            &mut owned_strings,
            &mut owned_ints,
            &mut owned_bools,
            &mut owned_floats,
        )];

        for (ix, (pk_col, pk_val)) in edit.primary_key.iter().enumerate() {
            if ix > 0 {
                sql.push_str(" AND ");
            }
            let param_num = ix + 2;
            sql.push_str(&format!("{} = ${param_num}", quote_ident(pk_col)));
            slots.push(push_val(
                pk_val,
                &mut owned_strings,
                &mut owned_ints,
                &mut owned_bools,
                &mut owned_floats,
            ));
        }

        let null_opt: Option<String> = None;
        let params: Vec<&(dyn ToSql + Sync)> = slots
            .iter()
            .map(|slot| -> &(dyn ToSql + Sync) {
                match slot {
                    ParamSlot::Null => &null_opt,
                    ParamSlot::Str(i) => &owned_strings[*i],
                    ParamSlot::Int(i) => &owned_ints[*i],
                    ParamSlot::Bool(i) => &owned_bools[*i],
                    ParamSlot::Float(i) => &owned_floats[*i],
                }
            })
            .collect();

        let affected = match tx.execute(&sql, &params).await {
            Ok(n) => n,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(scrub(err, secret_to_redact));
            }
        };
        total_affected = total_affected.saturating_add(affected);
    }

    tx.commit()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;

    Ok(MutationResult {
        affected_rows: total_affected,
        summary: format!(
            "Applied {} staged edit(s); {} row(s) updated",
            edits.len(),
            total_affected
        ),
    })
}

/// Rejects an edit list longer than [`MAX_STAGED_EDITS`] before any transaction is opened,
/// so one request cannot keep a pooled connection busy with an unbounded run of statements.
fn check_edit_count(edits: &[StagedEdit]) -> Result<()> {
    if edits.len() > MAX_STAGED_EDITS {
        return Err(QdxError::Query(format!(
            "too many staged edits: {} exceeds the limit of {MAX_STAGED_EDITS} per transaction",
            edits.len()
        )));
    }
    Ok(())
}

/// The `SELECT COUNT(*)` statement over `namespace.name`, narrowed by the caller's `filter`
/// when there is one.
fn count_rows_sql(namespace: &str, name: &str, filter: Option<&str>) -> String {
    let target = format!("{}.{}", quote_ident(namespace), quote_ident(name));
    let mut sql = format!("SELECT COUNT(*)::bigint FROM {target}");
    if let Some(where_clause) = filter
        .map(normalize_sql_where_clause)
        .filter(|s| !s.is_empty())
    {
        sql.push_str(" WHERE ");
        sql.push_str(where_clause);
    }
    sql
}

/// [`count_rows_sql`] after [`validate_sql_statements`]: the single statement to execute.
///
/// The caller's filter is spliced into the statement, so it is never vetted as a fragment on
/// its own. The exact statement the server would see is validated as a whole under a
/// read-only policy, which also fails closed on backslash-quote lexing differentials, and the
/// re-verified rendered statement is what runs.
fn count_rows_statement(
    namespace: &str,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
) -> Result<String> {
    let sql = count_rows_sql(namespace, name, filter);
    let statements = validate_sql_statements(
        &sql,
        &ExecutionPolicy {
            readonly: true,
            ..policy.clone()
        },
    )?;
    match statements.as_slice() {
        [statement] => Ok(statement.clone()),
        _ => Err(QdxError::Query(format!(
            "row count must stay a single statement, got {}",
            statements.len()
        ))),
    }
}

pub async fn count_rows(
    client: &mut Client,
    namespace: &str,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
    secret_to_redact: &str,
) -> Result<u64> {
    let sql = count_rows_statement(namespace, name, filter, policy)?;

    let tx = client
        .build_transaction()
        .read_only(true)
        .start()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    tx.batch_execute(&statement_timeout_sql(policy.timeout_ms))
    .await
    .map_err(|err| scrub(err, secret_to_redact))?;

    let row = tx
        .query_one(&sql, &[])
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    let count: i64 = row.get(0);
    tx.rollback()
        .await
        .map_err(|err| scrub(err, secret_to_redact))?;
    Ok(u64::try_from(count.max(0)).unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_identifiers_safely() {
        assert_eq!(quote_ident("users"), "\"users\"");
        assert_eq!(quote_ident("bad\"name"), "\"bad\"\"name\"");
    }

    #[test]
    fn detects_cursor_eligible_and_row_returning_statements() {
        assert!(looks_like_row_returning("-- comment\nSELECT 1"));
        assert!(looks_like_row_returning(
            "/* hdr */ INSERT INTO t VALUES (1) RETURNING id"
        ));
        assert!(!looks_like_row_returning("UPDATE t SET x = 1"));

        assert!(can_use_server_cursor("SELECT * FROM big_table;", true));
        assert!(can_use_server_cursor(
            "-- lead\nWITH cte AS (SELECT 1) SELECT * FROM cte",
            true
        ));
        assert!(!can_use_server_cursor(
            "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
            false
        ));
        assert!(!can_use_server_cursor("SHOW server_version", true));
        assert!(!can_use_server_cursor("EXPLAIN SELECT 1", true));
        assert!(!can_use_server_cursor(
            "INSERT INTO t VALUES (1) RETURNING id",
            false
        ));
    }

    #[test]
    fn a_batch_without_budget_still_gets_one_millisecond() {
        let unbudgeted = PreparedBatch {
            statements: Vec::new(),
            total_budget_ms: 0,
        };
        assert_eq!(unbudgeted.timeout(), Duration::from_millis(1));
        assert_eq!(
            unbudgeted.timeout_error().to_string(),
            "query error: query batch exceeded total timeout of 0ms"
        );

        let budgeted = PreparedBatch {
            statements: vec!["SELECT 1".to_string()],
            total_budget_ms: 7_500,
        };
        assert_eq!(budgeted.timeout(), Duration::from_millis(7_500));
        assert_eq!(
            budgeted.timeout_error().to_string(),
            "query error: query batch exceeded total timeout of 7500ms"
        );
    }

    #[test]
    fn a_batch_of_statements_shares_one_time_budget() {
        // However many statements it holds, a batch is given `timeout_ms` once, not each.
        let statements: Vec<String> = (0..50).map(|_| "SELECT 1".to_string()).collect();
        let batch = PreparedBatch::within_budget(statements, 7_500);
        assert_eq!(batch.statements.len(), 50);
        assert_eq!(batch.total_budget_ms, 7_500, "not 50 x 7500ms");
        assert_eq!(batch.timeout(), Duration::from_millis(7_500));
        assert_eq!(
            batch.timeout_error().to_string(),
            "query error: query batch exceeded total timeout of 7500ms"
        );

        // The same budget for one statement or none at all.
        assert_eq!(
            PreparedBatch::within_budget(vec!["SELECT 1".to_string()], 7_500).total_budget_ms,
            7_500
        );
        assert_eq!(
            PreparedBatch::within_budget(Vec::new(), 7_500).total_budget_ms,
            7_500
        );
    }

    #[test]
    fn each_statement_is_given_what_is_left_of_the_batch_time_budget() {
        let start = Instant::now();
        let time_budget = TimeBudget {
            started: start,
            total: Duration::from_millis(7_500),
        };
        assert_eq!(time_budget.remaining_ms(start), 7_500);
        assert_eq!(
            statement_timeout_sql(time_budget.remaining_ms(start + Duration::from_millis(2_500))),
            "SET LOCAL statement_timeout = '5000ms'"
        );
        assert_eq!(
            time_budget.remaining_ms(start + Duration::from_millis(7_499)),
            1
        );

        // A leftover shorter than a millisecond rounds up, and a spent budget still yields
        // one millisecond: `0` would switch the server-side timeout off, not shorten it.
        assert_eq!(
            time_budget.remaining_ms(start + Duration::from_micros(7_499_500)),
            1
        );
        assert_eq!(
            time_budget.remaining_ms(start + Duration::from_millis(7_500)),
            1
        );
        assert_eq!(
            time_budget.remaining_ms(start + Duration::from_secs(60)),
            1
        );

        // The same holds for a batch that was given no budget at all.
        let unbudgeted = TimeBudget::start(Duration::ZERO);
        assert_eq!(unbudgeted.remaining_ms(Instant::now()), 1);
    }

    #[test]
    fn statement_timeouts_are_local_to_the_transaction() {
        assert_eq!(
            statement_timeout_sql(5_000),
            "SET LOCAL statement_timeout = '5000ms'"
        );
        assert_eq!(statement_timeout_sql(1), "SET LOCAL statement_timeout = '1ms'");
    }

    #[test]
    fn count_rows_sql_quotes_the_target_and_splices_the_filter_behind_where() {
        let plain = count_rows_sql("public", "users", None);
        assert_eq!(plain, "SELECT COUNT(*)::bigint FROM \"public\".\"users\"");

        // A hostile name can only ever name an identifier.
        assert_eq!(
            count_rows_sql("od\"d", "users\"; DROP TABLE t; --", None),
            "SELECT COUNT(*)::bigint FROM \"od\"\"d\".\"users\"\"; DROP TABLE t; --\""
        );

        // An empty filter means no WHERE clause at all.
        assert_eq!(count_rows_sql("public", "users", Some("")), plain);
        assert_eq!(count_rows_sql("public", "users", Some("   ")), plain);

        // The filter lands behind WHERE as written; `count_rows_statement` is what vets the
        // spliced statement before it is executed.
        let filtered = count_rows_sql("public", "users", Some("id = 7"));
        assert!(
            filtered.starts_with("SELECT COUNT(*)::bigint FROM \"public\".\"users\" WHERE "),
            "{filtered}"
        );
        assert!(filtered.ends_with("id = 7"), "{filtered}");
    }

    /// Replays `rows` through the same accounting `drain_rows` uses: each row that fits the
    /// shared `budget` is kept, and the first that does not, or the row cap, ends the replay.
    fn drained(budget: &mut ByteBudget, rows: Vec<Vec<DataValue>>, max_rows: usize) -> FetchedRows {
        let mut fetched = FetchedRows::empty(max_rows);
        for row in rows {
            if !fetched.keep_row(row, budget) || fetched.row_cap_reached() {
                break;
            }
        }
        fetched
    }

    fn text_row(bytes: usize) -> Vec<DataValue> {
        vec![DataValue::String("x".repeat(bytes))]
    }

    #[test]
    fn byte_budget_stops_at_the_first_row_that_does_not_fit() {
        let slot = std::mem::size_of::<DataValue>();
        let mut budget = ByteBudget::new(1_000);

        assert!(budget.charge(decoded_row_bytes(&text_row(400))));
        assert!(budget.charge(decoded_row_bytes(&text_row(400))));
        assert_eq!(budget.remaining, 1_000 - 2 * (400 + slot));

        // The row that would cross the limit is not kept, is never charged, and never makes
        // the budget negative.
        assert!(!budget.charge(decoded_row_bytes(&text_row(400))));
        assert_eq!(
            budget.remaining,
            1_000 - 2 * (400 + slot),
            "the overflowing row is not charged"
        );
    }

    #[test]
    fn byte_budget_accepts_a_row_that_exactly_fills_it() {
        let row_bytes = decoded_row_bytes(&text_row(64));
        let mut budget = ByteBudget::new(row_bytes);
        assert!(budget.charge(row_bytes));
        assert_eq!(budget.remaining, 0);
        // Nothing is left, so even the smallest row no longer fits.
        assert!(!budget.charge(1));
        assert_eq!(budget.remaining, 0);
    }

    #[test]
    fn decoded_row_bytes_counts_payloads_and_cell_slots() {
        let slot = std::mem::size_of::<DataValue>();
        let cells = vec![
            DataValue::Null,
            DataValue::Int(7),
            DataValue::String("abcd".into()),
            DataValue::Bytes(vec![0; 10]),
        ];
        assert_eq!(decoded_row_bytes(&cells), 4 * slot + 14);
        assert_eq!(decoded_row_bytes(&[]), 0);
    }

    #[test]
    fn a_cell_cut_on_the_wire_is_counted_like_one_capped_after_decoding() {
        let mut capped_cells = 0usize;
        let on_wire = RawPgValue {
            value: DataValue::Bytes(vec![7; MAX_CELL_BYTES]),
            truncated: true,
        };
        // Already within the limit when it arrives, so nothing more is cut, yet it is reported.
        assert_eq!(
            kept_cell(on_wire, &mut capped_cells),
            DataValue::Bytes(vec![7; MAX_CELL_BYTES])
        );

        let after_decode = RawPgValue {
            value: DataValue::Bytes(vec![7; MAX_CELL_BYTES + 1]),
            truncated: false,
        };
        let DataValue::Bytes(kept) = kept_cell(after_decode, &mut capped_cells) else {
            panic!("a bytes cell must stay bytes");
        };
        assert_eq!(kept.len(), MAX_CELL_BYTES);
        assert!(kept.capacity() <= MAX_CELL_BYTES, "{}", kept.capacity());

        kept_cell(
            RawPgValue {
                value: DataValue::String("fits".into()),
                truncated: false,
            },
            &mut capped_cells,
        );
        assert_eq!(capped_cells, 2, "only the cells that were cut are counted");
    }

    #[test]
    fn result_reports_the_row_cap_and_keeps_the_extra_row_out() {
        let mut budget = ByteBudget::new(1_000);
        let (result, warnings) =
            drained(&mut budget, vec![text_row(1), text_row(1)], 1).into_result(1);
        assert!(result.truncated);
        assert_eq!(result.total_rows, None);
        assert_eq!(result.rows.len(), 1);
        assert_eq!(warnings, ["Result truncated at 1 row limit"]);
    }

    #[test]
    fn result_reports_an_exhausted_byte_budget_even_below_the_row_cap() {
        // Room for exactly one small row.
        let mut budget = ByteBudget::new(decoded_row_bytes(&text_row(1)));
        let (result, warnings) =
            drained(&mut budget, vec![text_row(1), text_row(1)], 100).into_result(100);

        assert!(result.truncated);
        assert_eq!(result.total_rows, None);
        assert_eq!(result.rows.len(), 1, "rows kept before the budget ran out survive");
        assert_eq!(
            warnings,
            ["Result truncated at the 16 MiB result-size limit for the batch; narrow the queries"]
        );
    }

    #[test]
    fn result_reports_every_truncation_reason_together() {
        let mut fetched = FetchedRows::empty(1);
        fetched.rows = vec![text_row(1), text_row(1)];
        fetched.exhausted = true;
        fetched.capped_cells = 3;
        let (result, warnings) = fetched.into_result(1);

        assert!(result.truncated);
        assert_eq!(warnings.len(), 3, "{warnings:?}");
        assert!(warnings[0].contains("3 cell(s) exceeded the 1 MiB per-cell limit"));
        assert!(warnings[1].contains("16 MiB result-size limit"));
        assert!(warnings[2].contains("1 row limit"));
    }

    #[test]
    fn an_untruncated_result_carries_no_warnings() {
        let mut budget = ByteBudget::new(1_000);
        let (result, warnings) =
            drained(&mut budget, vec![text_row(1), text_row(1)], 10).into_result(10);
        assert!(!result.truncated);
        assert_eq!(result.total_rows, Some(2));
        assert!(warnings.is_empty());
    }

    #[test]
    fn a_statement_keeps_one_row_more_than_the_cap_to_prove_truncation() {
        let mut budget = ByteBudget::new(1_000);
        let fetched = drained(&mut budget, vec![text_row(1), text_row(1), text_row(1)], 1);
        assert_eq!(fetched.cap, 2);
        assert_eq!(fetched.rows.len(), 2, "the drain stops at max_rows + 1 rows");
        assert!(fetched.row_cap_reached());
        assert!(!fetched.exhausted, "the row cap, not the budget, stopped it");
    }

    #[test]
    fn a_later_statement_draws_on_what_the_earlier_ones_left() {
        let slot = std::mem::size_of::<DataValue>();
        let budget_total = 2 * (400 + slot) + (10 + slot) + 50;
        let mut batch = ByteBudget::new(budget_total);

        let first = drained(
            &mut batch,
            vec![text_row(400), text_row(400), text_row(400)],
            100,
        );
        assert_eq!(first.rows.len(), 2);
        assert!(first.exhausted);

        // The second statement does not start over with a fresh budget...
        let second = drained(&mut batch, vec![text_row(400)], 100);
        assert!(second.rows.is_empty());
        assert!(second.exhausted);

        // ...but whatever is left is still there for a row that fits.
        let third = drained(&mut batch, vec![text_row(10)], 100);
        assert_eq!(third.rows.len(), 1);
        assert!(!third.exhausted);
        assert_eq!(batch.remaining, budget_total - 2 * (400 + slot) - (10 + slot));
    }

    #[test]
    fn a_batch_keeps_at_most_max_result_bytes_in_total() {
        // Twenty statements that each want to keep four 1 MiB rows. Sixteen such rows no
        // longer fit in 16 MiB once their slots are counted, let alone eighty.
        let mut batch = ByteBudget::new(MAX_RESULT_BYTES);
        let kept: Vec<FetchedRows> = (0..20)
            .map(|_| {
                drained(
                    &mut batch,
                    (0..4).map(|_| text_row(MAX_CELL_BYTES)).collect(),
                    1_000,
                )
            })
            .collect();

        let total_kept: usize = kept
            .iter()
            .flat_map(|fetched| &fetched.rows)
            .map(|row| decoded_row_bytes(row))
            .sum::<usize>();
        assert!(total_kept <= MAX_RESULT_BYTES, "{total_kept}");
        assert_eq!(
            total_kept + batch.remaining,
            MAX_RESULT_BYTES,
            "every kept byte is charged exactly once"
        );
        assert_eq!(kept[0].rows.len(), 4, "the first statement keeps all its rows");
        let rows_kept: usize = kept.iter().map(|fetched| fetched.rows.len()).sum::<usize>();
        assert_eq!(
            rows_kept, 15,
            "sixteen 1 MiB rows plus their slots would exceed the 16 MiB budget"
        );
        assert_eq!(
            kept.iter().filter(|fetched| fetched.exhausted).count(),
            17,
            "every statement after the budget ran out is truncated"
        );
    }

    #[test]
    fn byte_limits_are_the_documented_sizes() {
        assert_eq!(MAX_RESULT_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_CELL_BYTES, 1024 * 1024);
        assert_eq!(MAX_STAGED_EDITS, 500);
    }

    fn edit() -> StagedEdit {
        StagedEdit {
            id: uuid::Uuid::nil(),
            namespace: "public".into(),
            container: "users".into(),
            primary_key: vec![("id".into(), DataValue::Int(1))],
            column: "name".into(),
            old_value: DataValue::Null,
            new_value: DataValue::String("Ada".into()),
        }
    }

    #[test]
    fn staged_edits_up_to_the_limit_are_accepted() {
        assert!(check_edit_count(&[]).is_ok());
        let edits: Vec<StagedEdit> = (0..MAX_STAGED_EDITS).map(|_| edit()).collect();
        assert!(check_edit_count(&edits).is_ok());
    }

    #[test]
    fn staged_edits_above_the_limit_are_rejected() {
        let edits: Vec<StagedEdit> = (0..=MAX_STAGED_EDITS).map(|_| edit()).collect();
        let err = check_edit_count(&edits).expect_err("one edit too many must be rejected");
        let too_many = MAX_STAGED_EDITS + 1;
        let expected_tail = format!("exceeds the limit of {MAX_STAGED_EDITS}");
        assert_eq!(
            err.to_string(),
            format!("query error: too many staged edits: {too_many} {expected_tail} per transaction")
        );
    }

    #[test]
    fn truncate_utf8_bytes_bounds_multibyte_error_text() {
        let huge_ascii = "x".repeat(2 * 1024 * 1024);
        let bounded = truncate_utf8_bytes(&huge_ascii, MAX_PG_ERROR_MESSAGE_BYTES);
        assert!(bounded.ends_with(TRUNCATED_SUFFIX));
        assert!(bounded.len() <= MAX_PG_ERROR_MESSAGE_BYTES + TRUNCATED_SUFFIX.len());

        // Multibyte UTF-8 boundary must never panic or split a code point.
        let huge_utf8 = "é".repeat(MAX_PG_ERROR_MESSAGE_BYTES);
        let bounded_utf8 = truncate_utf8_bytes(&huge_utf8, MAX_PG_ERROR_MESSAGE_BYTES - 1);
        assert!(bounded_utf8.ends_with(TRUNCATED_SUFFIX));
        assert!(bounded_utf8.len() <= MAX_PG_ERROR_MESSAGE_BYTES + TRUNCATED_SUFFIX.len());

        let short = "short error";
        assert_eq!(truncate_utf8_bytes(short, MAX_PG_ERROR_MESSAGE_BYTES), short);
    }
}
