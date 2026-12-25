//! The calls that run caller-supplied SQL: ad-hoc statement batches, the browse and count
//! queries, query plans, and the staged cell edits.

use std::sync::Arc;
use std::time::Instant;

use duckdb::core::LogicalTypeId;
use duckdb::types::{Value as DuckValue, ValueRef};
use duckdb::{Connection, Rows, Statement, params_from_iter};
use qdx_core::{
    BrowseRequest, ColumnMeta, DataValue, DriverKind, ExecutionPolicy, ExplainNode, ExplainPlan,
    MutationResult, QdxError, QueryResult, QueryResultKind, Result, StagedEdit, TabularResult,
    build_sql_browse_query_for_driver, normalize_sql_where_clause,
    validate_sql_statements_for_driver,
};
use serde_json::{Value as Json, json};

use crate::conn::{MAX_CELL_BYTES, MAX_RESULT_BYTES, Mode, OpResult, Slot, char_boundary};

/// Most staged edits a single transaction applies.
pub const MAX_STAGED_EDITS: usize = 500;

/// Type label of a column that has shown no value but `NULL` (or no row at all).
const NULL_TYPE: &str = "NULL";

/// What DuckDB names the one-column result a statement returns that changes no rows it
/// shows: a row count for a write, and `Success` for anything else.
const STATUS_COLUMNS: [&str; 2] = ["Count", "Success"];

/// Deepest a composite value may nest and still be kept as JSON: as deep as `serde_json`
/// itself parses a JSON column, and as deep as anything here walks into one.
const MAX_JSON_DEPTH: usize = 128;

/// Bytes one `serde_json::Value` takes on its own, whatever it holds.
const JSON_NODE_BYTES: usize = std::mem::size_of::<serde_json::Value>();

/// Bytes charged for every heap block a JSON tree allocates on top of what it holds: the
/// allocator's own bookkeeping, and the slack a `String` or a `Vec` rounds its request up to.
const JSON_ALLOC_BYTES: usize = 32;

/// Bytes one object entry takes beyond its key's text and its value: the key's `String`
/// header, and the links the map keeps the entry on its tree or in its table with.
const JSON_ENTRY_BYTES: usize = std::mem::size_of::<String>() + 32;

/// Most elements a composite value may hold, map keys included, and still be kept as JSON: a
/// cell's worth of nodes, since every element is one.
const MAX_COMPOSITE_ELEMENTS: usize = MAX_CELL_BYTES / JSON_NODE_BYTES;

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
    let statements = validate_sql_statements_for_driver(DriverKind::DuckDb, sql, policy)?;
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
        DriverKind::DuckDb,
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
    let namespace = namespace.to_string();
    slot.read(policy.timeout_ms, move |conn| {
        crate::schema::ensure_schema(conn, &namespace)?;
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
    let built = build_sql_browse_query_for_driver(DriverKind::DuckDb, request, policy)?;
    let max_rows = request.limit.min(policy.max_rows);
    let namespace = request.namespace.clone();
    let start = Instant::now();
    // One statement, so the whole result-size budget is its own.
    let fetched = slot
        .read(policy.timeout_ms, move |conn| {
            crate::schema::ensure_schema(conn, &namespace)?;
            let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
            with_rows(conn, &built.sql, [], |rows, layout| {
                fetch(rows, layout, max_rows, &mut budget)
            })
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

/// Plans a statement with `EXPLAIN (FORMAT JSON)`, which compiles it without running it, or
/// measures it with `EXPLAIN ANALYZE (FORMAT JSON)`, which runs it and reports what it did.
///
/// The statement is validated like one to run, since measuring one runs it: under a readonly
/// policy only a verified read is ever analyzed.
pub(crate) async fn explain_query(
    slot: &Arc<Slot>,
    sql: &str,
    analyze: bool,
    policy: &ExecutionPolicy,
) -> Result<ExplainPlan> {
    let statements = validate_sql_statements_for_driver(DriverKind::DuckDb, sql, policy)?;
    let Some(target) = statements.first() else {
        return Err(QdxError::Query("nothing to explain".into()));
    };
    let mode = if analyze && !policy.readonly {
        // Measuring runs the statement, and a write policy may have handed back a write.
        Mode::ReadWrite
    } else {
        Mode::ReadOnly
    };
    let prefix = if analyze {
        "EXPLAIN ANALYZE (FORMAT JSON) "
    } else {
        "EXPLAIN (FORMAT JSON) "
    };
    let plan_sql = format!("{prefix}{target}");
    let raw = slot
        .run(mode, policy.timeout_ms, move |conn| {
            with_rows(conn, &plan_sql, [], plan_json)
        })
        .await?;
    explain_plan(&raw, analyze)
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
    let values: Vec<Vec<DuckValue>> = edits.iter().map(edit_values).collect();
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
/// applied; a batch that begins and ends transactions of its own is left to do so, since
/// DuckDB allows no transaction inside another.
fn run_batch(
    conn: &mut Connection,
    statements: &[String],
    may_write: bool,
    max_rows: usize,
) -> OpResult<Vec<QueryResult>> {
    let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
    if may_write && statements.len() > 1 && !statements.iter().any(|stmt| controls_its_own(stmt)) {
        let tx = conn.transaction()?;
        // An error returns through `?` and drops `tx`, which rolls the batch back.
        let results = run_statements(&tx, statements, max_rows, &mut budget)?;
        tx.commit()?;
        return Ok(results);
    }
    let mut outcome = run_statements(conn, statements, max_rows, &mut budget);
    // Whatever became of the batch, a transaction it left open is rolled back here and now:
    // it must not hold the database for the next call, which starts afresh.
    if may_write
        && let Ok(true) = crate::conn::rollback_if_open(conn)
        && let Ok(results) = outcome.as_mut()
        && let Some(last) = results.last_mut()
    {
        last.warnings
            .push("The batch left a transaction open; it was rolled back".into());
    }
    outcome
}

/// Whether a rendered statement begins or ends a transaction: things a batch does on its
/// own, outside any transaction qdx would open for it. (`ATTACH` and `CHECKPOINT` are other
/// statements DuckDB keeps outside a transaction; the policy never hands one to a batch that
/// may write without the words to say so.)
fn controls_its_own(stmt: &str) -> bool {
    let keyword: String = stmt
        .trim_start()
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_uppercase();
    matches!(
        keyword.as_str(),
        "BEGIN" | "START" | "COMMIT" | "END" | "ROLLBACK" | "SAVEPOINT" | "RELEASE"
    )
}

/// Runs the statements one after the other and reports each one, all charged to the batch's
/// shared byte `budget`.
fn run_statements(
    conn: &Connection,
    statements: &[String],
    max_rows: usize,
    budget: &mut ByteBudget,
) -> OpResult<Vec<QueryResult>> {
    statements
        .iter()
        .enumerate()
        .map(|(ix, sql)| {
            let start = Instant::now();
            let (result, warnings) = run_statement(conn, sql, max_rows, budget)?;
            Ok(QueryResult {
                statement_index: ix,
                elapsed_ms: elapsed_ms(start),
                result,
                warnings,
            })
        })
        .collect()
}

/// Runs one rendered statement. A query streams its rows and is left unfinished once the
/// caller has enough; anything else is run to the end first, then counted by what it changed
/// or read as the rows it returns (`RETURNING`).
fn run_statement(
    conn: &Connection,
    sql: &str,
    max_rows: usize,
    budget: &mut ByteBudget,
) -> OpResult<(QueryResultKind, Vec<String>)> {
    if shape_of(sql) == Shape::Query {
        let fetched = with_rows(conn, sql, [], |rows, layout| {
            fetch(rows, layout, max_rows, budget)
        })?;
        let (tabular, warnings) = fetched.into_result(max_rows);
        return Ok((QueryResultKind::Tabular(tabular), warnings));
    }
    let mut stmt = conn.prepare(sql)?;
    let changed = stmt.execute([])?;
    let names = stmt.column_names();
    // DuckDB answers a statement that shows no rows with one status column: a count of the
    // rows it changed, or `Success`. (A `RETURNING` clause that names its one column the
    // same is read as that status; the write is still whole, since the statement ran to the
    // end before anything was read.)
    if names.len() == 1 && STATUS_COLUMNS.contains(&names[0].as_str()) {
        return Ok((
            QueryResultKind::Mutation(MutationResult {
                affected_rows: u64::try_from(changed).unwrap_or(u64::MAX),
                summary: format!("{changed} row(s) affected"),
            }),
            Vec::new(),
        ));
    }
    let layout = column_layout(&stmt);
    let mut rows = stmt.raw_query();
    let fetched = fetch(&mut rows, &layout, max_rows, budget)?;
    drop(rows);
    drop(stmt);
    let (tabular, warnings) = fetched.into_result(max_rows);
    Ok((QueryResultKind::Tabular(tabular), warnings))
}

/// What a rendered statement returns, read off its first word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// A query: its rows are streamed and nothing it does is left half-finished by reading
    /// only some of them.
    Query,
    /// Anything else: run to the end before its rows are read.
    Statement,
}

fn shape_of(sql: &str) -> Shape {
    let first: String = sql
        .trim_start()
        .chars()
        .take_while(char::is_ascii_alphabetic)
        .collect::<String>()
        .to_ascii_uppercase();
    if matches!(
        first.as_str(),
        "SELECT"
            | "WITH"
            | "FROM"
            | "VALUES"
            | "TABLE"
            | "SHOW"
            | "DESCRIBE"
            | "DESC"
            | "SUMMARIZE"
            | "EXPLAIN"
            | "PRAGMA"
            | "PIVOT"
            | "UNPIVOT"
    ) || sql.trim_start().starts_with('(')
    {
        Shape::Query
    } else {
        Shape::Statement
    }
}

/// Runs a statement that returns rows with a *streaming* result and hands its rows to
/// `read`.
///
/// A materialized DuckDB result is built whole inside the engine before the first row is
/// seen, as large as the entire result; a streamed one is produced in chunks as it is read,
/// and stops the moment the statement is dropped, which is what lets a call stop at its row
/// or byte cap without the engine finishing a huge query. The Rust binding starts a streamed
/// execution only through its Arrow iterator, which is dropped unread here: the rows are then
/// read from the same executed statement. (A test pins that the result really does stream.)
fn with_rows<P: duckdb::Params, T>(
    conn: &Connection,
    sql: &str,
    params: P,
    read: impl FnOnce(&mut Rows<'_>, &[ColumnLayout]) -> OpResult<T>,
) -> OpResult<T> {
    let mut stmt = conn.prepare(sql)?;
    drop(stmt.stream_arrow(params)?);
    let layout = column_layout(&stmt);
    let mut rows = stmt.raw_query();
    let outcome = read(&mut rows, &layout);
    // Dropped here, while the connection is still held: DuckDB lets nothing else run on a
    // connection with an open result.
    drop(rows);
    drop(stmt);
    outcome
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
    fn new(layout: &[ColumnLayout], max_rows: usize) -> Self {
        Self {
            columns: layout
                .iter()
                .map(|column| ColumnMeta {
                    name: column.name.clone(),
                    data_type: if column.data_type.is_empty() {
                        NULL_TYPE.into()
                    } else {
                        column.data_type.clone()
                    },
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

    /// Charges one decoded row against the batch's `budget` and keeps it. Returns `false`
    /// when the row would not fit: it is dropped, the result is marked truncated at the
    /// result-size limit, and nothing more is kept.
    /// `capped` is how many of the row's cells had to be cut; it only counts for a row
    /// that is kept.
    #[cfg(test)]
    fn keep_row(&mut self, cells: Vec<DataValue>, capped: usize, budget: &mut ByteBudget) -> bool {
        if !budget.charge(decoded_row_bytes(&cells)) {
            self.exhausted = true;
            return false;
        }
        self.capped_cells += capped;
        self.rows.push(cells);
        true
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
struct ByteBudget {
    remaining: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Charges `row_bytes`, or returns `false` when the row would not fit in what is left;
    /// the caller then keeps nothing more, and nothing is charged.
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

/// Heap bytes one decoded cell occupies: its content plus its `DataValue` slot.
fn cell_bytes(cell: &DataValue) -> usize {
    let content = match cell {
        DataValue::Null | DataValue::Bool(_) | DataValue::Int(_) | DataValue::Float(_) => 0,
        DataValue::Decimal(s)
        | DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => s.len(),
        DataValue::Bytes(bytes) => bytes.len(),
        DataValue::Json(value) => json_tree_bytes(value),
    };
    content.saturating_add(std::mem::size_of::<DataValue>())
}

/// Heap bytes one decoded row occupies: every cell's content plus its `DataValue` slot, so
/// the budget tracks real memory rather than only the large payloads. A JSON cell is charged
/// by the memory its tree takes ([`json_tree_bytes`]), which is several times its text.
#[cfg(test)]
fn decoded_row_bytes(cells: &[DataValue]) -> usize {
    cells
        .iter()
        .fold(0usize, |total, cell| total.saturating_add(cell_bytes(cell)))
}

/// Fast lower-bound check on whether parsing `text` as a `serde_json::Value` tree would
/// exceed `limit` bytes in memory. Walks the raw bytes iteratively without allocating.
fn json_text_exceeds_tree_budget(text: &str, limit: usize) -> bool {
    let mut total = JSON_NODE_BYTES; // root value
    let mut in_string = false;
    let mut escape = false;
    for &b in text.as_bytes() {
        if in_string {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            total = total.saturating_add(1);
        } else {
            match b {
                b'"' => in_string = true,
                b'[' | b'{' => {
                    total = total
                        .saturating_add(JSON_NODE_BYTES)
                        .saturating_add(JSON_ALLOC_BYTES);
                }
                b',' => {
                    total = total.saturating_add(JSON_NODE_BYTES);
                }
                _ => {}
            }
        }
        if total > limit {
            return true;
        }
    }
    false
}

/// The bytes a JSON tree takes in memory, by estimate: a `serde_json::Value` for every node,
/// the text of every string and key, and the overhead of every container, entry and
/// allocation. Every node is [`JSON_NODE_BYTES`] where its text is a byte or two, so a tree
/// is several times the size of the text it serializes to, and this, not the text, is what a
/// JSON cell costs. Walked through each container's own place in it rather than by recursion,
/// so whatever its depth, nothing here grows with the value.
fn json_tree_bytes<'a>(root: &'a Json) -> usize {
    /// What is still to walk of one container.
    enum Rest<'a> {
        Array(std::slice::Iter<'a, Json>),
        Object(serde_json::map::Iter<'a>),
    }

    let mut total = 0usize;
    let mut stack: Vec<Rest<'a>> = Vec::new();
    let mut node: &'a Json = root;
    loop {
        total = total.saturating_add(JSON_NODE_BYTES);
        match node {
            Json::Null | Json::Bool(_) | Json::Number(_) => {}
            Json::String(text) => {
                total = total
                    .saturating_add(JSON_ALLOC_BYTES)
                    .saturating_add(text.len());
            }
            Json::Array(values) => {
                total = total.saturating_add(JSON_ALLOC_BYTES);
                stack.push(Rest::Array(values.iter()));
            }
            Json::Object(fields) => {
                total = total.saturating_add(JSON_ALLOC_BYTES);
                stack.push(Rest::Object(fields.iter()));
            }
        }
        // On to the next node: the next one inside the innermost container not yet done.
        loop {
            match stack.last_mut() {
                None => return total,
                Some(Rest::Array(rest)) => {
                    if let Some(next) = rest.next() {
                        node = next;
                        break;
                    }
                }
                Some(Rest::Object(rest)) => {
                    if let Some((key, next)) = rest.next() {
                        total = total
                            .saturating_add(JSON_ENTRY_BYTES)
                            .saturating_add(key.len());
                        node = next;
                        break;
                    }
                }
            }
            stack.pop();
        }
    }
}

/// Decodes the rows of a statement as they are produced, capping oversized cells and
/// charging each row against the batch's `budget` before keeping it. It stops keeping rows at
/// `max_rows + 1` (the extra one proves the row cap was hit) or at the first row that does
/// not fit the budget.
fn fetch(
    rows: &mut Rows<'_>,
    layout: &[ColumnLayout],
    max_rows: usize,
    budget: &mut ByteBudget,
) -> OpResult<Fetched> {
    let mut fetched = Fetched::new(layout, max_rows);
    while let Some(row) = rows.next()? {
        if fetched.rows.len() >= fetched.cap {
            break;
        }
        match decode_row(row, layout, budget)? {
            Some((cells, capped)) => {
                fetched.capped_cells += capped;
                fetched.rows.push(cells);
            }
            None => {
                fetched.exhausted = true;
                break;
            }
        }
    }
    Ok(fetched)
}

/// One column of a statement's result: its name, the SQL name of its type, and what its
/// cells need to become.
struct ColumnLayout {
    name: String,
    /// The type as SQL spells it (`VARCHAR`, `DECIMAL(18,3)`); empty for a column that can
    /// only be `NULL`.
    data_type: String,
    kind: CellKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CellKind {
    Plain,
    /// A `JSON` column: its text is kept as JSON.
    Json,
    /// A `UUID` column.
    Uuid,
    /// A `BIT` column, which the engine hands over as bytes.
    Bit,
    /// `TIMESTAMP WITH TIME ZONE`: the engine hands over the UTC instant, which is shown
    /// with its zone.
    Instant,
}

/// The columns of an executed statement, read from its result.
fn column_layout(stmt: &Statement<'_>) -> Vec<ColumnLayout> {
    stmt.column_names()
        .into_iter()
        .enumerate()
        .map(|(ix, name)| {
            let logical = stmt.column_logical_type(ix);
            let alias = logical.get_alias();
            let id = logical.id();
            ColumnLayout {
                name,
                data_type: type_name(&id, alias.as_deref()),
                kind: match (&id, alias.as_deref()) {
                    (_, Some("JSON")) => CellKind::Json,
                    (LogicalTypeId::Uuid, _) => CellKind::Uuid,
                    (LogicalTypeId::Bit, _) => CellKind::Bit,
                    (LogicalTypeId::TimestampTZ, _) => CellKind::Instant,
                    _ => CellKind::Plain,
                },
            }
        })
        .collect()
}

/// The SQL name of a DuckDB type, for the label a column shows.
fn type_name(id: &LogicalTypeId, alias: Option<&str>) -> String {
    if let Some(alias) = alias.filter(|alias| !alias.is_empty()) {
        return alias.to_string();
    }
    let name = match id {
        LogicalTypeId::Invalid | LogicalTypeId::SqlNull | LogicalTypeId::Any => "",
        LogicalTypeId::Boolean => "BOOLEAN",
        LogicalTypeId::Tinyint => "TINYINT",
        LogicalTypeId::Smallint => "SMALLINT",
        LogicalTypeId::Integer => "INTEGER",
        LogicalTypeId::Bigint => "BIGINT",
        LogicalTypeId::Hugeint => "HUGEINT",
        LogicalTypeId::UHugeint => "UHUGEINT",
        LogicalTypeId::UTinyint => "UTINYINT",
        LogicalTypeId::USmallint => "USMALLINT",
        LogicalTypeId::UInteger => "UINTEGER",
        LogicalTypeId::UBigint => "UBIGINT",
        LogicalTypeId::Float => "FLOAT",
        LogicalTypeId::Double => "DOUBLE",
        LogicalTypeId::Decimal => "DECIMAL",
        LogicalTypeId::Varchar => "VARCHAR",
        LogicalTypeId::Blob => "BLOB",
        LogicalTypeId::Date => "DATE",
        LogicalTypeId::Time => "TIME",
        LogicalTypeId::TimeTZ => "TIME WITH TIME ZONE",
        LogicalTypeId::Timestamp => "TIMESTAMP",
        LogicalTypeId::TimestampS => "TIMESTAMP_S",
        LogicalTypeId::TimestampMs => "TIMESTAMP_MS",
        LogicalTypeId::TimestampNs => "TIMESTAMP_NS",
        LogicalTypeId::TimestampTZ => "TIMESTAMP WITH TIME ZONE",
        LogicalTypeId::Interval => "INTERVAL",
        LogicalTypeId::Enum => "ENUM",
        LogicalTypeId::Uuid => "UUID",
        LogicalTypeId::Bit => "BIT",
        LogicalTypeId::List => "LIST",
        LogicalTypeId::Struct => "STRUCT",
        LogicalTypeId::Map => "MAP",
        LogicalTypeId::Array => "ARRAY",
        LogicalTypeId::Union => "UNION",
        // A type this build of qdx does not know by name: the engine's own word for it.
        _ => return format!("{id:?}").to_ascii_uppercase(),
    };
    name.to_string()
}

/// Decodes one row into cells already capped at [`MAX_CELL_BYTES`], charging each cell
/// against `budget.remaining` as it is decoded. Returns `None` (without modifying `budget`)
/// at the first cell that would push the row over what remains.
fn decode_row(
    row: &duckdb::Row<'_>,
    layout: &[ColumnLayout],
    budget: &mut ByteBudget,
) -> OpResult<Option<(Vec<DataValue>, usize)>> {
    let mut cells = Vec::with_capacity(layout.len());
    let mut capped = 0;
    let mut row_bytes = 0usize;
    let slot_bytes = std::mem::size_of::<DataValue>();
    for (ix, column) in layout.iter().enumerate() {
        if row_bytes.saturating_add(slot_bytes) > budget.remaining {
            return Ok(None);
        }
        let raw = row.get_ref(ix)?;
        if column.kind == CellKind::Plain {
            match raw {
                ValueRef::Text(b) | ValueRef::Blob(b) | ValueRef::Geometry(b) => {
                    let est = b.len().min(MAX_CELL_BYTES).saturating_add(slot_bytes);
                    if row_bytes.saturating_add(est) > budget.remaining {
                        return Ok(None);
                    }
                }
                _ => {}
            }
        }
        let cell = decode_cell(raw, column.kind, &mut capped);
        row_bytes = row_bytes.saturating_add(cell_bytes(&cell));
        if row_bytes > budget.remaining {
            return Ok(None);
        }
        cells.push(cell);
    }
    let _ = budget.charge(row_bytes);
    Ok(Some((cells, capped)))
}

/// Decodes one cell, cut down to [`MAX_CELL_BYTES`] when it is larger and counted in
/// `capped_cells` when it had to be cut.
fn decode_cell(value: ValueRef<'_>, kind: CellKind, capped_cells: &mut usize) -> DataValue {
    match value {
        ValueRef::Null => DataValue::Null,
        ValueRef::Boolean(v) => DataValue::Bool(v),
        ValueRef::TinyInt(v) => DataValue::Int(i64::from(v)),
        ValueRef::SmallInt(v) => DataValue::Int(i64::from(v)),
        ValueRef::Int(v) => DataValue::Int(i64::from(v)),
        ValueRef::BigInt(v) => DataValue::Int(v),
        ValueRef::HugeInt(v) => integer(v),
        ValueRef::UHugeInt(v) => integer(v),
        ValueRef::UTinyInt(v) => DataValue::Int(i64::from(v)),
        ValueRef::USmallInt(v) => DataValue::Int(i64::from(v)),
        ValueRef::UInt(v) => DataValue::Int(i64::from(v)),
        ValueRef::UBigInt(v) => integer(v),
        ValueRef::Float(v) => DataValue::Float(f64::from(v)),
        ValueRef::Double(v) => DataValue::Float(v),
        ValueRef::Decimal(v) => DataValue::Decimal(v.to_string()),
        ValueRef::Timestamp(unit, v) => DataValue::Timestamp(format_timestamp(
            unit.to_micros(v),
            kind == CellKind::Instant,
        )),
        ValueRef::Date32(days) => DataValue::String(format_date(days)),
        ValueRef::Time64(unit, v) => DataValue::String(format_time_of_day(unit.to_micros(v))),
        ValueRef::Interval {
            months,
            days,
            nanos,
        } => DataValue::String(format_interval(months, days, nanos)),
        ValueRef::Text(text) => match (std::str::from_utf8(text), kind) {
            // Too long to parse, or its parsed tree would exceed the per-cell memory limit:
            // keep it as text instead of allocating a multi-megabyte JSON tree.
            (Ok(text), CellKind::Json) if text.len() > MAX_CELL_BYTES => {
                decode_text(text, capped_cells)
            }
            (Ok(text), CellKind::Json)
                if json_text_exceeds_tree_budget(
                    text,
                    MAX_CELL_BYTES.saturating_add(JSON_NODE_BYTES + JSON_ALLOC_BYTES),
                ) =>
            {
                DataValue::String(text.to_string())
            }
            // A JSON column is kept as JSON when its text parses and its tree fits a cell.
            (Ok(text), CellKind::Json) => match serde_json::from_str::<Json>(text) {
                Ok(json)
                    if json_tree_bytes(&json)
                        <= MAX_CELL_BYTES.saturating_add(JSON_NODE_BYTES + JSON_ALLOC_BYTES) =>
                {
                    DataValue::Json(json)
                }
                Ok(_) => DataValue::String(text.to_string()),
                Err(_) => decode_text(text, capped_cells),
            },
            (Ok(text), CellKind::Plain | CellKind::Bit | CellKind::Instant) => {
                decode_text(text, capped_cells)
            }
            (Ok(_), CellKind::Uuid) | (Err(_), CellKind::Uuid) => {
                DataValue::Uuid(String::from_utf8_lossy(text).into_owned())
            }
            // Text that is not UTF-8 is kept as bytes, as the column holds it.
            (Err(_), _) => decode_bytes(text, capped_cells),
        },
        // A BIT, which the engine hands over as bytes; a geometry, as its WKB bytes.
        ValueRef::Blob(bytes) | ValueRef::Geometry(bytes) => match kind {
            CellKind::Bit => match format_bit(bytes) {
                Ok(digits) => DataValue::String(digits),
                Err(too_long) => {
                    *capped_cells += 1;
                    DataValue::String(cap_text(&too_long))
                }
            },
            _ => decode_bytes(bytes, capped_cells),
        },
        // An enum is its label; a list, struct, map, array or union is kept as JSON.
        ValueRef::Enum(..) => value
            .as_str()
            .map_or(DataValue::Null, |label| decode_text(label, capped_cells)),
        ValueRef::List(..)
        | ValueRef::Struct(..)
        | ValueRef::Map(..)
        | ValueRef::Array(..)
        | ValueRef::Union(..) => decode_composite(&value.to_owned(), capped_cells),
        _ => DataValue::String(cap_text(&format!("{value:?}"))),
    }
}

/// An integer the engine hands over wider than a cell keeps, kept as its digits instead.
fn integer<T: Copy + TryInto<i64> + std::fmt::Display>(v: T) -> DataValue {
    match v.try_into() {
        Ok(small) => DataValue::Int(small),
        Err(_) => DataValue::Decimal(v.to_string()),
    }
}

/// Text within the cap is kept whole; longer text is cut with a marker naming its size.
fn decode_text(text: &str, capped_cells: &mut usize) -> DataValue {
    if text.len() > MAX_CELL_BYTES {
        *capped_cells += 1;
        return DataValue::String(cap_text(text));
    }
    DataValue::String(text.to_string())
}

fn decode_bytes(bytes: &[u8], capped_cells: &mut usize) -> DataValue {
    if bytes.len() > MAX_CELL_BYTES {
        *capped_cells += 1;
        DataValue::Bytes(bytes[..MAX_CELL_BYTES].to_vec())
    } else {
        DataValue::Bytes(bytes.to_vec())
    }
}

/// A list, struct, map or union cell: kept as JSON while its JSON fits a cell, as text and in
/// memory, and spelled as bounded text when it does not. Nothing is built of the value, and
/// no text of it kept, before the walk that says which of the two it is.
fn decode_composite(value: &DuckValue, capped_cells: &mut usize) -> DataValue {
    let size = measure_composite(value);
    if size.fits() {
        return DataValue::Json(json_of(value));
    }
    *capped_cells += 1;
    DataValue::String(truncated_composite(value, size.text_bytes))
}

/// The text of a composite value that is not kept as JSON: its JSON text spelled straight
/// from the value into a string no longer than [`MAX_CELL_BYTES`], rather than serialized
/// whole first and cut after. Whole when all of it fits; otherwise as much of it as fits,
/// closed by a marker naming the size it was cut from.
fn truncated_composite(value: &DuckValue, text_bytes: usize) -> String {
    let marker = format!("…[truncated from {text_bytes} bytes]");
    let mut out = BoundedText::new(MAX_CELL_BYTES.saturating_sub(marker.len()));
    write_composite(value, 1, &mut out);
    if out.stopped {
        out.text.push_str(&marker);
    }
    out.text
}

/// A `String` that keeps no more than a fixed number of bytes of what is written to it. What
/// does not fit is let go as it comes, so however long the text written to it is, the string
/// never grows past its limit; `stopped` says whether any of it was left out.
struct BoundedText {
    text: String,
    /// Bytes that still fit.
    room: usize,
    /// The limit was reached, or writing was refused: what follows is left out.
    stopped: bool,
}

impl BoundedText {
    fn new(limit: usize) -> Self {
        Self {
            text: String::new(),
            room: limit,
            stopped: false,
        }
    }

    /// Keeps `text` while it fits: whole, or else its longest prefix that does, cut on a
    /// character boundary, after which nothing more is kept. Returns whether all of it was.
    fn take(&mut self, text: &str) -> bool {
        if self.stopped {
            return false;
        }
        if text.len() > self.room {
            let kept = char_boundary(text, self.room);
            self.text.push_str(&text[..kept]);
            self.room = 0;
            self.stopped = true;
            return false;
        }
        self.text.push_str(text);
        self.room -= text.len();
        true
    }
}

/// The latest index up to `end` at which `bytes` ends a UTF-8 character.
fn char_end(bytes: &[u8], end: usize) -> usize {
    let mut end = end.min(bytes.len());
    while end > 0 && bytes.get(end).is_some_and(|byte| byte & 0xC0 == 0x80) {
        end -= 1;
    }
    end
}

/// What `serde_json` writes: it spells a scalar straight into the text.
impl std::io::Write for BoundedText {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.stopped {
            return Ok(0);
        }
        // Only text is written here. The part that might fit is read up to a character
        // boundary and kept while it is UTF-8; the rest of the buffer is not looked at.
        let end = char_end(buf, self.room);
        let kept = match std::str::from_utf8(&buf[..end]) {
            Ok(text) => text,
            Err(err) => std::str::from_utf8(&buf[..err.valid_up_to()]).unwrap_or_default(),
        };
        let before = self.text.len();
        self.take(kept);
        let written = self.text.len() - before;
        // Nothing more goes in: said by the count, which a writer takes for a full sink.
        self.stopped |= written < buf.len();
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What a formatter writes: its own words, and the digits of a hex string.
impl std::fmt::Write for BoundedText {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.take(s) {
            Ok(())
        } else {
            Err(std::fmt::Error)
        }
    }
}

/// Spells `value` as the JSON text `json_of` would serialize to, straight into `out`, and
/// leaves the rest of it out once `out` is full or the value nests deeper than
/// [`MAX_JSON_DEPTH`]. It recurses no deeper than that, whatever the value. Object keys are
/// spelled in the order the value holds them, where `json_of` keeps them in the order of
/// `serde_json`'s own map: the same JSON either way.
fn write_composite(value: &DuckValue, depth: usize, out: &mut BoundedText) {
    if out.stopped || depth > MAX_JSON_DEPTH {
        out.stopped = true;
        return;
    }
    match value {
        DuckValue::List(values) | DuckValue::Array(values) => {
            out.take("[");
            for (ix, value) in values.iter().enumerate() {
                if ix > 0 {
                    out.take(",");
                }
                write_composite(value, depth + 1, out);
                if out.stopped {
                    return;
                }
            }
            out.take("]");
        }
        DuckValue::Struct(fields) => {
            out.take("{");
            for (ix, (name, value)) in fields.iter().enumerate() {
                if ix > 0 {
                    out.take(",");
                }
                write_json_string(name, out);
                out.take(":");
                write_composite(value, depth + 1, out);
                if out.stopped {
                    return;
                }
            }
            out.take("}");
        }
        DuckValue::Map(entries) => {
            out.take("{");
            for (ix, (key, value)) in entries.iter().enumerate() {
                if ix > 0 {
                    out.take(",");
                }
                // A key is the text of a string, or the JSON of anything else, spelled as a
                // string of its own: whichever `json_of` keeps it as.
                if kept_as_string(key) {
                    // The string the key is, quoted as itself.
                    write_composite(key, depth + 1, out);
                } else {
                    let mut spelled = BoundedText::new(out.room);
                    write_composite(key, depth + 1, &mut spelled);
                    write_json_string(&spelled.text, out);
                    out.stopped |= spelled.stopped;
                }
                out.take(":");
                write_composite(value, depth + 1, out);
                if out.stopped {
                    return;
                }
            }
            out.take("}");
        }
        DuckValue::Union(inner) => {
            // `json_of` spells a union as the value it wraps, one level in.
            let wrapped: &DuckValue = inner;
            write_composite(wrapped, depth + 1, out);
        }
        leaf => write_leaf(leaf, out),
    }
}

/// A string as JSON spells it: quoted and escaped by `serde_json` straight into `out`, so a
/// long one is looked at only as far as `out` takes it.
fn write_json_string(text: &str, out: &mut BoundedText) {
    // An error says only that `out` would take no more, which `out` has noted itself.
    let _ = serde_json::to_writer(out, text);
}

/// Spells a leaf the way `json_of` serializes it: a number or a constant as itself, anything
/// else as the string it is kept as.
fn write_leaf(leaf: &DuckValue, out: &mut BoundedText) {
    /// An integer: a number while it fits JSON's own, its digits as a string past that.
    fn write_integer<T: Copy + TryInto<i64> + std::fmt::Display>(v: T, out: &mut BoundedText) {
        match v.try_into() {
            Ok(small) => {
                let _ = serde_json::to_writer(out, &small);
            }
            Err(_) => write_json_string(&v.to_string(), out),
        }
    }
    /// A float: a number while it is finite, its name as a string otherwise.
    fn write_float(v: f64, out: &mut BoundedText) {
        if v.is_finite() {
            let _ = serde_json::to_writer(out, &v);
        } else {
            write_json_string(&v.to_string(), out);
        }
    }

    match leaf {
        DuckValue::Null => {
            out.take("null");
        }
        DuckValue::Boolean(v) => {
            out.take(if *v { "true" } else { "false" });
        }
        DuckValue::TinyInt(v) => write_integer(*v, out),
        DuckValue::SmallInt(v) => write_integer(*v, out),
        DuckValue::Int(v) => write_integer(*v, out),
        DuckValue::BigInt(v) => write_integer(*v, out),
        DuckValue::HugeInt(v) => write_integer(*v, out),
        DuckValue::UHugeInt(v) => write_integer(*v, out),
        DuckValue::UTinyInt(v) => write_integer(*v, out),
        DuckValue::USmallInt(v) => write_integer(*v, out),
        DuckValue::UInt(v) => write_integer(*v, out),
        DuckValue::UBigInt(v) => write_integer(*v, out),
        DuckValue::Float(v) => write_float(f64::from(*v), out),
        DuckValue::Double(v) => write_float(*v, out),
        DuckValue::Decimal(v) => write_json_string(&v.to_string(), out),
        DuckValue::Timestamp(unit, v) => {
            write_json_string(&format_timestamp(unit.to_micros(*v), false), out);
        }
        DuckValue::Text(v) => write_json_string(v, out),
        // `\x`, escaped, then two digits per byte, none spelled beyond what `out` takes.
        DuckValue::Blob(bytes) | DuckValue::Geometry(bytes) => {
            out.take("\"\\\\x");
            for byte in bytes {
                if out.stopped {
                    break;
                }
                let _ = std::fmt::write(out, format_args!("{byte:02x}"));
            }
            out.take("\"");
        }
        DuckValue::Date32(days) => {
            write_json_string(&format_date(*days), out);
        }
        DuckValue::Time64(unit, v) => {
            write_json_string(&format_time_of_day(unit.to_micros(*v)), out);
        }
        DuckValue::Interval {
            months,
            days,
            nanos,
        } => {
            write_json_string(&format_interval(*months, *days, *nanos), out);
        }
        DuckValue::Enum(label) => write_json_string(label, out),
        // A kind of value this build of qdx does not know: its engine's own words, as a string.
        other => {
            let mut words = BoundedText::new(out.room);
            let _ = std::fmt::write(&mut words, format_args!("{other:?}"));
            write_json_string(&words.text, out);
            out.stopped |= words.stopped;
        }
    }
}

/// What one walk of a composite value found it to be.
#[derive(Debug, Default)]
struct CompositeSize {
    /// Every value in it, containers and map keys included.
    elements: usize,
    /// How deep it nests; a value on its own is one deep.
    depth: usize,
    /// The bytes of the JSON text it spells.
    text_bytes: usize,
    /// The bytes its JSON tree takes in memory, by estimate.
    tree_bytes: usize,
}

impl CompositeSize {
    /// Whether the value is kept as a JSON tree: no more text and no more memory than a cell
    /// holds, no more elements than a cell is worth of nodes, and nested no deeper than JSON
    /// is kept.
    fn fits(&self) -> bool {
        self.text_bytes <= MAX_CELL_BYTES
            && self.tree_bytes <= MAX_CELL_BYTES
            && self.elements <= MAX_COMPOSITE_ELEMENTS
            && self.depth <= MAX_JSON_DEPTH
    }

    fn add(&mut self, text_bytes: usize, tree_bytes: usize) {
        self.text_bytes = self.text_bytes.saturating_add(text_bytes);
        self.tree_bytes = self.tree_bytes.saturating_add(tree_bytes);
    }
}

/// Measures a composite value in one walk that builds nothing from it: how many elements it
/// holds, how deep it nests, how long its JSON text is and how much memory its JSON tree
/// would take. Every container is walked through its own place in it rather than by
/// recursion, so the walk keeps no more than a marker per open container, whatever the value.
fn measure_composite<'v>(root: &'v DuckValue) -> CompositeSize {
    /// What is still to walk of one container.
    enum Rest<'v> {
        Elements(std::slice::Iter<'v, DuckValue>),
        Fields(Box<dyn Iterator<Item = &'v (String, DuckValue)> + 'v>),
        /// A map's entries, one at a time: the key is measured like a value, since `json_of`
        /// builds JSON of it, and the entry's value waits for its turn.
        Entries {
            rest: Box<dyn Iterator<Item = &'v (DuckValue, DuckValue)> + 'v>,
            value: Option<&'v DuckValue>,
        },
    }

    let mut size = CompositeSize::default();
    let mut stack: Vec<(Rest<'v>, usize)> = Vec::new();
    let mut node: &'v DuckValue = root;
    let mut depth = 1usize;
    loop {
        // `json_of` spells a union as the value it wraps, one level in, and keeps no node
        // of its own for it.
        if let DuckValue::Union(inner) = node {
            let wrapped: &'v DuckValue = inner;
            node = wrapped;
            depth += 1;
            continue;
        }
        size.elements = size.elements.saturating_add(1);
        size.depth = size.depth.max(depth);
        match node {
            // The brackets, and a comma between every two elements.
            DuckValue::List(values) | DuckValue::Array(values) => {
                size.add(
                    2 + values.len().saturating_sub(1),
                    JSON_NODE_BYTES + JSON_ALLOC_BYTES,
                );
                stack.push((Rest::Elements(values.iter()), depth + 1));
            }
            DuckValue::Struct(fields) => {
                size.add(
                    2 + fields.iter().count().saturating_sub(1),
                    JSON_NODE_BYTES + JSON_ALLOC_BYTES,
                );
                stack.push((Rest::Fields(Box::new(fields.iter())), depth + 1));
            }
            DuckValue::Map(entries) => {
                size.add(
                    2 + entries.iter().count().saturating_sub(1),
                    JSON_NODE_BYTES + JSON_ALLOC_BYTES,
                );
                stack.push((
                    Rest::Entries {
                        rest: Box::new(entries.iter()),
                        value: None,
                    },
                    depth + 1,
                ));
            }
            leaf => {
                let (text_bytes, tree_bytes) = leaf_bytes(leaf);
                size.add(text_bytes, tree_bytes);
            }
        }
        // On to the next value: the next one inside the innermost container not yet done.
        loop {
            match stack.last_mut() {
                None => return size,
                Some((Rest::Elements(rest), child_depth)) => {
                    if let Some(next) = rest.next() {
                        (node, depth) = (next, *child_depth);
                        break;
                    }
                }
                Some((Rest::Fields(rest), child_depth)) => {
                    if let Some((name, next)) = rest.next() {
                        // The key is spelled as a string, and kept as one by its entry.
                        size.add(escaped_len(name) + 3, name.len() + JSON_ENTRY_BYTES);
                        (node, depth) = (next, *child_depth);
                        break;
                    }
                }
                Some((Rest::Entries { rest, value }, child_depth)) => {
                    let next = match value.take() {
                        Some(next) => Some(next),
                        None => match rest.next() {
                            Some((key, next)) => {
                                *value = Some(next);
                                // The walk of the key itself counts its JSON once. A key that
                                // is a string `json_of` keeps as the text of it, so only the
                                // colon is left to count; any other it keeps as its JSON text
                                // inside quotes of its own, where every quote and backslash of
                                // that text is spelled twice.
                                let quotes = if kept_as_string(key) {
                                    1
                                } else {
                                    3 + respellings(key, *child_depth)
                                };
                                size.add(
                                    quotes,
                                    JSON_NODE_BYTES + JSON_ALLOC_BYTES + JSON_ENTRY_BYTES,
                                );
                                Some(key)
                            }
                            None => None,
                        },
                    };
                    if let Some(next) = next {
                        (node, depth) = (next, *child_depth);
                        break;
                    }
                }
            }
            stack.pop();
        }
    }
}

/// Whether `json_of` keeps `value` as a JSON string, which it does for everything but a
/// number, a constant, and a list, struct or map (a union as the value it wraps). A map key
/// is counted and spelled by which of the two it is, so this follows `json_of` case by case.
fn kept_as_string(value: &DuckValue) -> bool {
    let mut value = value;
    loop {
        match value {
            DuckValue::Union(inner) => {
                let wrapped: &DuckValue = inner;
                value = wrapped;
            }
            DuckValue::Null
            | DuckValue::Boolean(_)
            | DuckValue::TinyInt(_)
            | DuckValue::SmallInt(_)
            | DuckValue::Int(_)
            | DuckValue::BigInt(_)
            | DuckValue::UTinyInt(_)
            | DuckValue::USmallInt(_)
            | DuckValue::UInt(_)
            | DuckValue::List(_)
            | DuckValue::Array(_)
            | DuckValue::Struct(_)
            | DuckValue::Map(_) => return false,
            // Too wide for one of JSON's own numbers, or not a finite one: its digits or its
            // name.
            DuckValue::HugeInt(v) => return i64::try_from(*v).is_err(),
            DuckValue::UHugeInt(v) => return i64::try_from(*v).is_err(),
            DuckValue::UBigInt(v) => return i64::try_from(*v).is_err(),
            DuckValue::Float(v) => return !f64::from(*v).is_finite(),
            DuckValue::Double(v) => return !v.is_finite(),
            // Text, a decimal, a date or a time, a blob, a label, or a kind of value this
            // build of qdx does not know.
            _ => return true,
        }
    }
}

/// The bytes the JSON of a map key grows by when `json_of` keeps that JSON as the text of its
/// key (every key that is not a string, see [`kept_as_string`]) and it is spelled once more
/// inside quotes: every quote and backslash of it takes two, and JSON text holds nothing else
/// a JSON string escapes. The key is spelled into a scratch no longer than a cell to count
/// them; a key longer than that puts its map past the cap by what the walk counts for it
/// anyway.
fn respellings(key: &DuckValue, depth: usize) -> usize {
    let mut spelled = BoundedText::new(MAX_CELL_BYTES);
    write_composite(key, depth, &mut spelled);
    if spelled.stopped {
        return 0;
    }
    spelled
        .text
        .bytes()
        .filter(|byte| *byte == b'"' || *byte == b'\\')
        .count()
}

/// The JSON text a leaf spells and the bytes its JSON node takes in memory, none of it spelled
/// out anywhere: a string is counted as `serde_json` escapes it, a number by its digits.
fn leaf_bytes(leaf: &DuckValue) -> (usize, usize) {
    /// A string: quoted in the text, and kept by its bytes in the tree.
    fn string(text: &str) -> (usize, usize) {
        (
            escaped_len(text) + 2,
            JSON_NODE_BYTES + JSON_ALLOC_BYTES + text.len(),
        )
    }
    /// A number or a constant: spelled in the text, a node and nothing more in the tree.
    fn number(text_bytes: usize) -> (usize, usize) {
        (text_bytes, JSON_NODE_BYTES)
    }
    /// An integer: a number while it fits JSON's own, its digits as a string past that.
    fn integer<T: Copy + TryInto<i64> + std::fmt::Display>(v: T) -> (usize, usize) {
        match v.try_into() {
            Ok(small) => number(spelled_len(format_args!("{small}"))),
            Err(_) => string(&v.to_string()),
        }
    }
    /// A float: a number while it is finite, its name as a string otherwise. Its digits are
    /// counted as long as the longer of Rust's two spellings of them, and one more, which is
    /// never shorter than `serde_json`'s own.
    fn float(v: f64) -> (usize, usize) {
        if v.is_finite() {
            number(
                spelled_len(format_args!("{v:?}"))
                    .max(spelled_len(format_args!("{v}")))
                    .saturating_add(1),
            )
        } else {
            string(&v.to_string())
        }
    }

    match leaf {
        DuckValue::Null => number(4),
        DuckValue::Boolean(v) => number(if *v { 4 } else { 5 }),
        DuckValue::TinyInt(v) => integer(*v),
        DuckValue::SmallInt(v) => integer(*v),
        DuckValue::Int(v) => integer(*v),
        DuckValue::BigInt(v) => integer(*v),
        DuckValue::HugeInt(v) => integer(*v),
        DuckValue::UHugeInt(v) => integer(*v),
        DuckValue::UTinyInt(v) => integer(*v),
        DuckValue::USmallInt(v) => integer(*v),
        DuckValue::UInt(v) => integer(*v),
        DuckValue::UBigInt(v) => integer(*v),
        DuckValue::Float(v) => float(f64::from(*v)),
        DuckValue::Double(v) => float(*v),
        DuckValue::Decimal(v) => string(&v.to_string()),
        DuckValue::Timestamp(unit, v) => string(&format_timestamp(unit.to_micros(*v), false)),
        DuckValue::Text(v) => string(v),
        // `\x`, escaped, and two digits per byte, in a string.
        DuckValue::Blob(bytes) | DuckValue::Geometry(bytes) => (
            5 + 2 * bytes.len(),
            JSON_NODE_BYTES + JSON_ALLOC_BYTES + 2 + 2 * bytes.len(),
        ),
        DuckValue::Date32(days) => string(&format_date(*days)),
        DuckValue::Time64(unit, v) => string(&format_time_of_day(unit.to_micros(*v))),
        DuckValue::Interval {
            months,
            days,
            nanos,
        } => string(&format_interval(*months, *days, *nanos)),
        DuckValue::Enum(label) => string(label),
        // A kind of value this build of qdx does not know: its engine's own words, spelled as
        // a string, counted with room for every byte of them to be escaped.
        other => {
            let spelled = spelled_len(format_args!("{other:?}"));
            (
                2 * spelled + 2,
                JSON_NODE_BYTES + JSON_ALLOC_BYTES + spelled,
            )
        }
    }
}

/// The bytes `text` takes inside a JSON string, as `serde_json` escapes it: `"` and `\` as
/// two, the controls below 0x20 as two or six, and every other byte as itself.
fn escaped_len(text: &str) -> usize {
    text.bytes()
        .map(|byte| match byte {
            b'"' | b'\\' | 0x08 | 0x09 | 0x0A | 0x0C | 0x0D => 2,
            0..=0x1F => 6,
            _ => 1,
        })
        .sum::<usize>()
}

/// The bytes `args` spells, without spelling them out anywhere.
fn spelled_len(args: std::fmt::Arguments<'_>) -> usize {
    /// Counts what is written to it and keeps none of it.
    struct Counter(usize);
    impl std::fmt::Write for Counter {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            self.0 = self.0.saturating_add(s.len());
            Ok(())
        }
    }

    let mut counter = Counter(0);
    let _ = std::fmt::write(&mut counter, args);
    counter.0
}

/// A DuckDB value as JSON: what its lists, structs, maps, arrays and unions are made of.
pub(crate) fn json_of(value: &DuckValue) -> Json {
    match value {
        DuckValue::Null => Json::Null,
        DuckValue::Boolean(v) => json!(v),
        DuckValue::TinyInt(v) => json!(v),
        DuckValue::SmallInt(v) => json!(v),
        DuckValue::Int(v) => json!(v),
        DuckValue::BigInt(v) => json!(v),
        DuckValue::HugeInt(v) => integer_json(*v),
        DuckValue::UHugeInt(v) => integer_json(*v),
        DuckValue::UTinyInt(v) => json!(v),
        DuckValue::USmallInt(v) => json!(v),
        DuckValue::UInt(v) => json!(v),
        DuckValue::UBigInt(v) => integer_json(*v),
        DuckValue::Float(v) => float_json(f64::from(*v)),
        DuckValue::Double(v) => float_json(*v),
        DuckValue::Decimal(v) => json!(v.to_string()),
        DuckValue::Timestamp(unit, v) => json!(format_timestamp(unit.to_micros(*v), false)),
        DuckValue::Text(v) => json!(v),
        DuckValue::Blob(v) | DuckValue::Geometry(v) => json!(format!("\\x{}", hex(v))),
        DuckValue::Date32(days) => json!(format_date(*days)),
        DuckValue::Time64(unit, v) => json!(format_time_of_day(unit.to_micros(*v))),
        DuckValue::Interval {
            months,
            days,
            nanos,
        } => {
            json!(format_interval(*months, *days, *nanos))
        }
        DuckValue::List(values) | DuckValue::Array(values) => {
            Json::Array(values.iter().map(json_of).collect())
        }
        DuckValue::Enum(label) => json!(label),
        DuckValue::Struct(fields) => Json::Object(
            fields
                .iter()
                .map(|(name, value)| (name.clone(), json_of(value)))
                .collect(),
        ),
        DuckValue::Map(entries) => Json::Object(
            entries
                .iter()
                .map(|(key, value)| {
                    let key = match json_of(key) {
                        Json::String(text) => text,
                        other => other.to_string(),
                    };
                    (key, json_of(value))
                })
                .collect(),
        ),
        DuckValue::Union(inner) => json_of(inner),
        // A kind of value this build of qdx does not know: its engine's own words.
        other => Json::String(format!("{other:?}")),
    }
}

/// An integer too wide for JSON's own numbers is kept as its digits.
fn integer_json<T: Copy + TryInto<i64> + ToString>(v: T) -> Json {
    match v.try_into() {
        Ok(small) => json!(small),
        Err(_) => json!(v.to_string()),
    }
}

/// A float is a JSON number, unless it is a NaN or an infinity, which JSON cannot say.
fn float_json(v: f64) -> Json {
    if v.is_finite() {
        json!(v)
    } else {
        json!(v.to_string())
    }
}

/// The longest prefix of `text` that, closed by a marker naming the original size, still fits
/// in [`MAX_CELL_BYTES`].
fn cap_text(text: &str) -> String {
    let marker = format!("…[truncated from {} bytes]", text.len());
    let kept = char_boundary(text, MAX_CELL_BYTES.saturating_sub(marker.len()));
    format!("{}{}", &text[..kept], marker)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// `days` since 1970-01-01 as `YYYY-MM-DD`.
fn format_date(days: i32) -> String {
    // Civil-from-days: the date on the proleptic Gregorian calendar, shifted into the era
    // that starts on 0000-03-01 so leap days fall at the end of a year.
    let days = i64::from(days) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

/// `micros` since midnight as `HH:MM:SS`, with a fraction when there is one.
fn format_time_of_day(micros: i64) -> String {
    let seconds = micros.div_euclid(1_000_000);
    let fraction = micros.rem_euclid(1_000_000);
    format!(
        "{:02}:{:02}:{:02}{}",
        seconds / 3_600,
        (seconds % 3_600) / 60,
        seconds % 60,
        fraction_digits(fraction)
    )
}

/// `micros` since 1970-01-01 00:00:00 UTC as a timestamp.
fn format_timestamp(micros: i64, with_zone: bool) -> String {
    let days = micros.div_euclid(86_400_000_000);
    let time_of_day = micros.rem_euclid(86_400_000_000);
    let zone = if with_zone { "+00" } else { "" };
    format!(
        "{} {}{zone}",
        format_date(i32::try_from(days).unwrap_or(i32::MAX)),
        format_time_of_day(time_of_day)
    )
}

/// A fraction of a second with up to six digits, without trailing zeros; nothing when zero.
fn fraction_digits(micros: i64) -> String {
    if micros == 0 {
        return String::new();
    }
    let digits = format!("{micros:06}");
    format!(".{}", digits.trim_end_matches('0'))
}

/// An interval the way DuckDB spells one: `1 year 2 months 3 days 00:00:04`.
fn format_interval(months: i32, days: i32, nanos: i64) -> String {
    let sign = if months < 0 || days < 0 || nanos < 0 {
        "-"
    } else {
        ""
    };
    let (months, days, nanos) = (
        i64::from(months.unsigned_abs()),
        i64::from(days.unsigned_abs()),
        nanos.unsigned_abs(),
    );
    let mut parts = Vec::new();
    for (count, unit) in [(months / 12, "year"), (months % 12, "month"), (days, "day")] {
        if count > 0 {
            parts.push(format!(
                "{count} {unit}{}",
                if count == 1 { "" } else { "s" }
            ));
        }
    }
    let time = format_time_of_day(i64::try_from(nanos / 1_000).unwrap_or(i64::MAX));
    if nanos != 0 || parts.is_empty() {
        parts.push(time);
    }
    format!("{sign}{}", parts.join(" "))
}

/// A `BIT` as its digits. DuckDB keeps a bit string as the count of digits missing from its
/// first byte, then the digits themselves packed from the left-hand end, the unused bits set.
/// A bit string longer than a cell keeps comes back as the text to cut down.
fn format_bit(bytes: &[u8]) -> std::result::Result<String, String> {
    let Some((&padding, bits)) = bytes.split_first() else {
        return Ok(String::new());
    };
    if padding > 7 {
        return Ok(String::new());
    }
    let length = bits.len() * 8 - usize::from(padding);
    let room = MAX_CELL_BYTES.saturating_sub(32);
    if length > room {
        return Err("0".repeat(room));
    }
    let mut digits = String::with_capacity(length);
    for (ix, byte) in bits.iter().enumerate() {
        for bit in (0..8).rev() {
            if ix == 0 && bit as u8 + padding >= 8 {
                continue;
            }
            digits.push(if byte & (1 << bit) != 0 { '1' } else { '0' });
        }
    }
    Ok(digits)
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// `"namespace"."name"` with every embedded quote doubled, so a crafted name stays one
/// identifier.
pub(crate) fn qualified(namespace: &str, name: &str) -> String {
    format!("{}.{}", quote_ident(namespace), quote_ident(name))
}

pub(crate) fn quote_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// `"namespace"."table"."column"`, each part one quoted identifier.
pub(crate) fn qualified_column(namespace: &str, table: &str, column: &str) -> String {
    format!("{}.{}", qualified(namespace, table), quote_ident(column))
}

/// The JSON plan of one row of `EXPLAIN (FORMAT JSON)`: the text of its second column.
fn plan_json(rows: &mut Rows<'_>, layout: &[ColumnLayout]) -> OpResult<Json> {
    let Some(row) = rows.next()? else {
        return Err(QdxError::Query("DuckDB returned no plan".into()).into());
    };
    let Some(value_column) = layout
        .iter()
        .position(|column| column.name == "explain_value")
    else {
        return Err(
            QdxError::Query("DuckDB returned a plan in a shape qdx does not know".into()).into(),
        );
    };
    let ValueRef::Text(text) = row.get_ref(value_column)? else {
        return Err(QdxError::Query("DuckDB returned no plan text".into()).into());
    };
    let text = std::str::from_utf8(text)
        .map_err(|err| QdxError::Query(format!("the plan is not UTF-8: {err}")))?;
    serde_json::from_str(text)
        .map_err(|err| QdxError::Query(format!("the plan is not valid JSON: {err}")).into())
}

/// The plan as a tree of nodes. A measured plan names what it measured (rows and time per
/// operator); an estimated one only what it estimated (a cardinality per operator). DuckDB
/// has no cost model, so no node carries a cost.
fn explain_plan(raw: &Json, analyze: bool) -> Result<ExplainPlan> {
    let nodes: &[Json] = if analyze {
        if raw.get("result").is_some_and(|result| result == "error") {
            // The engine could not profile the statement: it says so, and nothing else.
            return Err(QdxError::Query(
                "DuckDB could not measure a plan for the statement (EXPLAIN ANALYZE returned \
                 no operators); use EXPLAIN without ANALYZE for the estimated plan"
                    .into(),
            ));
        }
        raw.get("operator")
            .and_then(Json::as_array)
            .ok_or_else(|| QdxError::Query("the measured plan has no operators".into()))?
    } else {
        raw.as_array()
            .ok_or_else(|| QdxError::Query("the plan is not a list of operators".into()))?
    };
    if nodes.is_empty() {
        return Err(QdxError::Query(format!(
            "the {} plan has no operators",
            if analyze { "measured" } else { "estimated" }
        )));
    }
    let root = match nodes {
        [only] => explain_node(only, analyze),
        _ => ExplainNode {
            operation: "QUERY PLAN".into(),
            relation: None,
            startup_cost: None,
            total_cost: None,
            estimated_rows: None,
            actual_time_ms: None,
            actual_rows: None,
            detail: None,
            children: nodes
                .iter()
                .map(|node| explain_node(node, analyze))
                .collect(),
        },
    };
    Ok(ExplainPlan {
        root,
        total_cost: None,
        execution_time_ms: analyze
            .then(|| raw.pointer("/query/total_time"))
            .flatten()
            .and_then(Json::as_f64)
            .map(|seconds| seconds * 1_000.0),
        raw_json: raw.clone(),
    })
}

/// One operator of a plan: its name, the table it reads when it reads one, and everything
/// else DuckDB says about it.
fn explain_node(node: &Json, analyze: bool) -> ExplainNode {
    let info = node.get("extra_info").and_then(Json::as_object);
    let relation = info
        .and_then(|info| info.get("Table"))
        .and_then(Json::as_str)
        .map(|table| table.rsplit('.').next().unwrap_or(table).to_string());
    let detail = info.map(|info| {
        info.iter()
            .map(|(key, value)| {
                let value = match value {
                    Json::String(text) => text.clone(),
                    other => other.to_string(),
                };
                format!("{key}: {value}")
            })
            .collect::<Vec<_>>()
            .join("\n")
    });
    let children = node
        .get("children")
        .and_then(Json::as_array)
        .map(|children| {
            children
                .iter()
                .map(|child| explain_node(child, analyze))
                .collect()
        })
        .unwrap_or_default();
    ExplainNode {
        operation: node
            .get("name")
            .and_then(Json::as_str)
            .unwrap_or("OPERATOR")
            .to_string(),
        relation,
        startup_cost: None,
        total_cost: None,
        estimated_rows: info
            .and_then(|info| info.get("Estimated Cardinality"))
            .and_then(Json::as_str)
            .and_then(|text| text.trim_start_matches('~').trim().parse::<u64>().ok()),
        actual_time_ms: analyze
            .then(|| node.get("timing"))
            .flatten()
            .and_then(Json::as_f64)
            .map(|seconds| seconds * 1_000.0),
        actual_rows: analyze
            .then(|| node.get("intermediate_rows"))
            .flatten()
            .and_then(Json::as_u64),
        detail,
        children,
    }
}

/// The `UPDATE` of one staged edit, with every identifier quoted and every value bound.
fn edit_statement(edit: &StagedEdit) -> Result<String> {
    if edit.primary_key.is_empty() {
        return Err(QdxError::Query(format!(
            "table '{}.{}' has no primary key for safe row update",
            edit.namespace, edit.container
        )));
    }
    let key = edit
        .primary_key
        .iter()
        .enumerate()
        .map(|(ix, (column, _))| format!("{} = ${}", quote_ident(column), ix + 2))
        .collect::<Vec<_>>()
        .join(" AND ");
    Ok(format!(
        "UPDATE {} SET {} = $1 WHERE {key}",
        qualified(&edit.namespace, &edit.container),
        quote_ident(&edit.column)
    ))
}

/// The bound values of one staged edit: the new cell first, then the key, in the order the
/// statement's parameters are numbered.
fn edit_values(edit: &StagedEdit) -> Vec<DuckValue> {
    std::iter::once(duck_value(&edit.new_value))
        .chain(edit.primary_key.iter().map(|(_, value)| duck_value(value)))
        .collect()
}

fn duck_value(value: &DataValue) -> DuckValue {
    match value {
        DataValue::Null => DuckValue::Null,
        DataValue::Bool(v) => DuckValue::Boolean(*v),
        DataValue::Int(v) => DuckValue::BigInt(*v),
        DataValue::Float(v) => DuckValue::Double(*v),
        DataValue::Bytes(bytes) => DuckValue::Blob(bytes.clone()),
        DataValue::Json(value) => DuckValue::Text(value.to_string()),
        DataValue::Decimal(v)
        | DataValue::String(v)
        | DataValue::Timestamp(v)
        | DataValue::Uuid(v)
        | DataValue::ObjectId(v) => DuckValue::Text(v.clone()),
    }
}

fn apply_edits(
    conn: &mut Connection,
    statements: &[String],
    values: &[Vec<DuckValue>],
) -> OpResult<MutationResult> {
    let tx = conn.transaction()?;
    let mut updated = 0u64;
    for (sql, params) in statements.iter().zip(values) {
        let affected = tx
            .prepare(sql)?
            .execute(params_from_iter(params.iter().cloned()))?;
        // The key identifies one row; an edit that reached more is not the one that was
        // staged.
        if affected > 1 {
            return Err(QdxError::Query(format!(
                "staged edit changed {affected} rows: its key does not identify one row"
            ))
            .into());
        }
        updated = updated.saturating_add(u64::try_from(affected).unwrap_or(u64::MAX));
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
    use std::time::Duration;

    use duckdb::types::TimeUnit;

    use super::*;

    #[test]
    fn identifiers_stay_one_identifier_however_they_are_written() {
        assert_eq!(qualified("main", "users"), r#""main"."users""#);
        // A name out to append a call of its own cannot close its quotes.
        assert_eq!(
            quote_ident(r#"users" SET "x" = read_csv('evil')"#),
            r#""users"" SET ""x"" = read_csv('evil')""#
        );
        assert_eq!(
            qualified_column("main", "order\"s", "na\"me"),
            "\"main\".\"order\"\"s\".\"na\"\"me\""
        );
    }

    #[test]
    fn staged_edits_quote_identifiers_and_bind_every_value() {
        let edit = StagedEdit {
            id: uuid::Uuid::nil(),
            namespace: "analytics".into(),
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
            r#"UPDATE "analytics"."order""s" SET "na""me" = $1 WHERE "id" = $2 AND "kind" = $3"#
        );
        assert_eq!(
            edit_values(&edit),
            [
                DuckValue::Boolean(true),
                DuckValue::BigInt(7),
                DuckValue::Text("b;o'x".into())
            ]
        );

        let mut keyless = edit.clone();
        keyless.primary_key.clear();
        assert!(
            edit_statement(&keyless)
                .unwrap_err()
                .to_string()
                .contains("no primary key")
        );
        // Every kind of cell is bound as a value DuckDB converts strictly to the column's
        // type, and a JSON cell as its text.
        assert_eq!(duck_value(&DataValue::Float(1.5)), DuckValue::Double(1.5));
        assert_eq!(duck_value(&DataValue::Null), DuckValue::Null);
        assert_eq!(
            duck_value(&DataValue::Json(json!({"k": [1]}))),
            DuckValue::Text("{\"k\":[1]}".into())
        );
        assert_eq!(
            duck_value(&DataValue::Bytes(vec![0, 255])),
            DuckValue::Blob(vec![0, 255])
        );
    }

    #[test]
    fn statements_duckdb_keeps_outside_a_transaction_are_recognized() {
        for inside_a_transaction in [
            "INSERT INTO t VALUES (1)",
            "UPDATE t SET x = 1",
            "CREATE INDEX ix ON t (x)",
            "ALTER TABLE t ADD COLUMN y INTEGER",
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
            "BEGIN TRANSACTION",
            "SAVEPOINT sp",
            "  RELEASE SAVEPOINT sp",
        ] {
            assert!(controls_its_own(own), "{own}");
        }
    }

    #[test]
    fn a_query_is_known_by_its_first_word_and_everything_else_runs_to_its_end() {
        for query in [
            "SELECT 1",
            "  select 1",
            "WITH c AS (SELECT 1) SELECT * FROM c",
            "FROM t SELECT x",
            "VALUES (1)",
            "TABLE t",
            "SHOW TABLES",
            "DESCRIBE t",
            "EXPLAIN SELECT 1",
            "EXPLAIN ANALYZE SELECT 1",
            "PRAGMA version",
            "(SELECT 1) UNION (SELECT 2)",
        ] {
            assert_eq!(shape_of(query), Shape::Query, "{query}");
        }
        for statement in [
            "INSERT INTO t VALUES (1)",
            "INSERT INTO t VALUES (1) RETURNING id",
            "UPDATE t SET x = 1 RETURNING x",
            "DELETE FROM t",
            "CREATE TABLE t(x INTEGER)",
            "DROP TABLE t",
            "SET threads = 2",
            "CHECKPOINT",
            "COPY t TO 'x.csv'",
            "ATTACH 'x' AS y",
            "CALL pragma_version()",
        ] {
            assert_eq!(shape_of(statement), Shape::Statement, "{statement}");
        }
    }

    #[test]
    fn a_cell_is_cut_to_the_limit_with_its_marker_counted_in() {
        let text = "é".repeat(MAX_CELL_BYTES);
        let mut capped_cells = 0;
        let DataValue::String(capped) = decode_cell(
            ValueRef::Text(text.as_bytes()),
            CellKind::Plain,
            &mut capped_cells,
        ) else {
            panic!("text stays text");
        };
        assert!(capped.len() <= MAX_CELL_BYTES);
        assert!(capped.ends_with(&format!("…[truncated from {} bytes]", text.len())));
        assert_eq!(capped.chars().last(), Some(']'));
        assert_eq!(capped_cells, 1);

        // A short value is kept whole and counted as untouched.
        let mut capped = 0;
        assert_eq!(
            decode_cell(ValueRef::Blob(&[1, 2, 3]), CellKind::Plain, &mut capped),
            DataValue::Bytes(vec![1, 2, 3])
        );
        assert_eq!(
            decode_cell(ValueRef::Int(4), CellKind::Plain, &mut capped),
            DataValue::Int(4)
        );
        assert_eq!(capped, 0);
    }

    #[test]
    fn cells_are_decoded_to_what_they_are() {
        let mut capped = 0;
        let mut cell = |value: ValueRef<'_>, kind| decode_cell(value, kind, &mut capped);
        assert_eq!(cell(ValueRef::Null, CellKind::Plain), DataValue::Null);
        assert_eq!(
            cell(ValueRef::HugeInt(5), CellKind::Plain),
            DataValue::Int(5)
        );
        assert_eq!(
            cell(ValueRef::UBigInt(u64::MAX), CellKind::Plain),
            DataValue::Decimal(u64::MAX.to_string())
        );
        assert_eq!(
            cell(
                ValueRef::Timestamp(TimeUnit::Second, 1_704_164_645),
                CellKind::Plain
            ),
            DataValue::Timestamp("2024-01-02 03:04:05".into())
        );
        // A `TIMESTAMP WITH TIME ZONE` column shows the instant with its zone.
        assert_eq!(
            cell(
                ValueRef::Timestamp(TimeUnit::Second, 1_704_164_645),
                CellKind::Instant
            ),
            DataValue::Timestamp("2024-01-02 03:04:05+00".into())
        );
        assert_eq!(
            cell(
                ValueRef::Timestamp(TimeUnit::Microsecond, 1_704_164_645_678_900),
                CellKind::Plain
            ),
            DataValue::Timestamp("2024-01-02 03:04:05.6789".into())
        );
        assert_eq!(
            cell(ValueRef::Date32(19_724), CellKind::Plain),
            DataValue::String("2024-01-02".into())
        );
        assert_eq!(
            cell(
                ValueRef::Time64(TimeUnit::Microsecond, 3_723_456_000),
                CellKind::Plain
            ),
            DataValue::String("01:02:03.456".into())
        );
        assert_eq!(
            cell(
                ValueRef::Interval {
                    months: 14,
                    days: 3,
                    nanos: 4_000_000_000,
                },
                CellKind::Plain
            ),
            DataValue::String("1 year 2 months 3 days 00:00:04".into())
        );
        assert_eq!(
            cell(ValueRef::Text(br#"{"k": [1, 2]}"#,), CellKind::Json),
            DataValue::Json(json!({"k": [1, 2]}))
        );
        // JSON that is not valid is still the text the column holds.
        assert_eq!(
            cell(ValueRef::Text(b"{nope"), CellKind::Json),
            DataValue::String("{nope".into())
        );
        assert_eq!(
            cell(
                ValueRef::Text(b"6ba7b810-9dad-11d1-80b4-00c04fd430c8"),
                CellKind::Uuid
            ),
            DataValue::Uuid("6ba7b810-9dad-11d1-80b4-00c04fd430c8".into())
        );
        // `bit '1011'`: four digits, the unused bits of the byte set.
        assert_eq!(
            cell(ValueRef::Blob(&[4, 0b1111_1011]), CellKind::Bit),
            DataValue::String("1011".into())
        );
        assert_eq!(
            cell(
                ValueRef::Blob(&[7, 0b1111_1111, 0b0101_0101]),
                CellKind::Bit
            ),
            DataValue::String("101010101".into())
        );
        assert_eq!(
            cell(ValueRef::Blob(&[0, 0]), CellKind::Bit),
            DataValue::String("00000000".into())
        );
        // A bit string past the cell limit is cut with a marker.
        let long = vec![0u8; 1 + MAX_CELL_BYTES / 4];
        let DataValue::String(cut) = cell(ValueRef::Blob(&long), CellKind::Bit) else {
            panic!("a long bit string is kept as text");
        };
        assert!(cut.len() <= MAX_CELL_BYTES);
        assert!(cut.ends_with(']'));
        // Text that is not UTF-8 is kept as bytes, as the column holds it.
        assert_eq!(
            cell(ValueRef::Text(&[0xff, 0xfe]), CellKind::Plain),
            DataValue::Bytes(vec![0xff, 0xfe])
        );
        // Only the long bit string had to be cut.
        assert_eq!(capped, 1);
    }

    #[test]
    fn composite_values_become_json() {
        let list = DuckValue::List(vec![
            DuckValue::Int(1),
            DuckValue::Text("a".into()),
            DuckValue::Null,
        ]);
        assert_eq!(json_of(&list), json!([1, "a", null]));
        let structure = DuckValue::Struct(vec![("k".to_string(), DuckValue::Boolean(true))].into());
        assert_eq!(json_of(&structure), json!({"k": true}));
        assert_eq!(json_of(&DuckValue::Double(f64::NAN)), json!("NaN"));
        assert_eq!(
            json_of(&DuckValue::HugeInt(i128::MAX)),
            json!(i128::MAX.to_string())
        );

        // A composite past the cap is kept as its cut text.
        let huge = DuckValue::List(vec![DuckValue::Text("x".repeat(MAX_CELL_BYTES))]);
        let mut capped = 0;
        let DataValue::String(cut) = decode_composite(&huge, &mut capped) else {
            panic!("a huge composite is kept as text");
        };
        assert!(cut.len() <= MAX_CELL_BYTES);
        assert!(cut.ends_with(']'));
        assert_eq!(capped, 1);
    }

    /// The nodes of a JSON tree, keys aside: what `json_of` builds of a composite's values.
    fn nodes(json: &Json) -> usize {
        match json {
            Json::Array(values) => 1 + values.iter().map(nodes).sum::<usize>(),
            Json::Object(fields) => 1 + fields.values().map(nodes).sum::<usize>(),
            _ => 1,
        }
    }

    #[test]
    fn a_json_column_cell_too_long_to_parse_is_kept_as_its_cut_text() {
        // Valid JSON, and longer than a cell: parsing it would build a tree of all of it
        // before any of it could be cut, so the text is cut as it is, unparsed.
        let long_json = format!("\"{}\"", "a".repeat(MAX_CELL_BYTES));
        assert!(serde_json::from_str::<Json>(&long_json).is_ok());
        let mut capped = 0;
        let DataValue::String(cut) =
            decode_cell(ValueRef::Text(long_json.as_bytes()), CellKind::Json, &mut capped)
        else {
            panic!("a JSON cell past the cap is kept as its text, never parsed");
        };
        assert!(cut.len() <= MAX_CELL_BYTES);
        assert!(cut.starts_with("\"aaaa"));
        assert!(cut.ends_with(&format!(
            "…[truncated from {} bytes]",
            long_json.len()
        )));
        assert_eq!(capped, 1);

        // Text that is not JSON comes out the same way.
        let not_json = vec![b'{'; MAX_CELL_BYTES + 1];
        let mut capped = 0;
        let DataValue::String(cut) =
            decode_cell(ValueRef::Text(&not_json), CellKind::Json, &mut capped)
        else {
            panic!("text past the cap is kept as cut text");
        };
        assert!(cut.ends_with(&format!(
            "…[truncated from {} bytes]",
            not_json.len()
        )));
        assert_eq!(capped, 1);

        // At exactly the cap the text is still parsed, and a bad one is still kept as text.
        let at_cap = format!("\"{}\"", "a".repeat(MAX_CELL_BYTES - 2));
        assert_eq!(at_cap.len(), MAX_CELL_BYTES);
        let mut capped = 0;
        assert_eq!(
            decode_cell(ValueRef::Text(at_cap.as_bytes()), CellKind::Json, &mut capped),
            DataValue::Json(Json::String("a".repeat(MAX_CELL_BYTES - 2)))
        );
        assert_eq!(
            decode_cell(ValueRef::Text(&not_json[..MAX_CELL_BYTES]), CellKind::Json, &mut capped),
            DataValue::String("{".repeat(MAX_CELL_BYTES))
        );
        assert_eq!(capped, 0);
    }

    #[test]
    fn a_composite_is_measured_to_the_byte_before_anything_is_built_of_it() {
        // The walk counts exactly what `json_of` spells, escaped strings included, and what
        // the tree of it holds; and what the cut text spells is the same text again.
        for text in [
            "",
            "plain",
            "\"\\\n\r\t\u{8}\u{c}\u{0}\u{1f}",
            "\u{7f} é 🦆 /",
            &"x".repeat(70_000),
        ] {
            let spelled = json!(text).to_string();
            assert_eq!(escaped_len(text) + 2, spelled.len(), "{text:?}");
            let mut out = BoundedText::new(MAX_CELL_BYTES);
            write_json_string(text, &mut out);
            assert!(!out.stopped);
            assert_eq!(out.text, spelled);
        }
        let values = [
            DuckValue::Null,
            DuckValue::Boolean(true),
            DuckValue::Boolean(false),
            DuckValue::TinyInt(-5),
            DuckValue::BigInt(i64::MIN),
            DuckValue::HugeInt(i128::MAX),
            DuckValue::UHugeInt(u128::MAX),
            DuckValue::UBigInt(u64::MAX),
            DuckValue::Float(f32::NEG_INFINITY),
            DuckValue::Double(f64::NAN),
            DuckValue::Text("quote\" backslash\\ newline\n control\u{1} del\u{7f} é 🦆".into()),
            DuckValue::Blob(vec![0, 255, 16]),
            DuckValue::Geometry(vec![0xde, 0xad]),
            DuckValue::Date32(19_724),
            DuckValue::Time64(TimeUnit::Microsecond, 3_723_456_000),
            DuckValue::Timestamp(TimeUnit::Second, 1_704_164_645),
            DuckValue::Interval {
                months: 14,
                days: 3,
                nanos: 4_000_000_000,
            },
            DuckValue::Enum("kind".into()),
            DuckValue::List(Vec::new()),
            DuckValue::Array(vec![DuckValue::Null].into()),
            DuckValue::List(vec![
                DuckValue::Int(1),
                DuckValue::List(vec![DuckValue::Boolean(true), DuckValue::Null]).into(),
                DuckValue::Text("a,b]\"".into()),
            ]),
            DuckValue::Struct(vec![
                ("k\"ey".into(), DuckValue::BigInt(-1)),
                ("b".into(), DuckValue::Text("x".repeat(300))),
            ]
            .into()),
            DuckValue::Union(
                DuckValue::List(vec![DuckValue::Int(7), DuckValue::Union(DuckValue::Null.into())])
                    .into(),
            ),
            DuckValue::Map(vec![
                (DuckValue::Text("a\"b".into()), DuckValue::Int(1)),
                (DuckValue::BigInt(5), DuckValue::Text("x".into())),
                (DuckValue::Enum("e".into()), DuckValue::List(vec![DuckValue::Int(2)])),
                (
                    DuckValue::List(vec![DuckValue::Text("k".into())]).into(),
                    DuckValue::Boolean(true),
                ),
            ]
            .into()),
            // Keys of every kind, each spelled as `json_of` keeps it: the text of the string
            // it is, or its own JSON inside quotes with every quote and backslash of it twice.
            DuckValue::Map(vec![
                (DuckValue::Null, DuckValue::Int(1)),
                (DuckValue::Boolean(true), DuckValue::Int(2)),
                (DuckValue::BigInt(-7), DuckValue::Int(3)),
                (DuckValue::HugeInt(5), DuckValue::Int(4)),
                (DuckValue::Double(f64::NAN), DuckValue::Int(5)),
                (DuckValue::HugeInt(i128::MIN), DuckValue::Int(6)),
                (DuckValue::Text("t\"".into()), DuckValue::Int(7)),
                (DuckValue::Enum("e".into()), DuckValue::Int(8)),
                (DuckValue::Blob(vec![0xff]), DuckValue::Int(9)),
                (DuckValue::Date32(0), DuckValue::Int(10)),
                (
                    DuckValue::Time64(TimeUnit::Microsecond, 3_723_456_000),
                    DuckValue::Int(11),
                ),
                (
                    DuckValue::Timestamp(TimeUnit::Second, 1_704_164_645),
                    DuckValue::Int(12),
                ),
                (
                    DuckValue::Interval {
                        months: 1,
                        days: 0,
                        nanos: 0,
                    },
                    DuckValue::Int(13),
                ),
                (
                    DuckValue::Union(DuckValue::Text("u".into()).into()),
                    DuckValue::Int(14),
                ),
                (
                    DuckValue::Union(DuckValue::Boolean(false).into()),
                    DuckValue::Int(15),
                ),
                (
                    DuckValue::Union(
                        DuckValue::List(vec![DuckValue::Text("q\"".into())]).into(),
                    ),
                    DuckValue::Int(16),
                ),
                (
                    DuckValue::Struct(vec![("k".into(), DuckValue::Text("\"".into()))].into()),
                    DuckValue::Int(17),
                ),
            ]
            .into()),
        ];
        for value in &values {
            let size = measure_composite(value);
            let json = json_of(value);
            let spelled = json.to_string();
            assert_eq!(size.text_bytes, spelled.len(), "{value:?}");
            assert!(size.tree_bytes >= nodes(&json) * JSON_NODE_BYTES, "{value:?}");
            // Every element is a node, except a map's keys, which `json_of` builds JSON of.
            let keys = match value {
                DuckValue::Map(entries) => entries
                    .iter()
                    .map(|(key, _)| measure_composite(key).elements)
                    .sum::<usize>(),
                _ => 0,
            };
            assert_eq!(size.elements, nodes(&json) + keys, "{value:?}");
            // Spelled straight from the value, the whole text of it comes out, its object keys
            // in the order the value holds them. (`json_of` keeps them in the order of
            // `serde_json`'s own map, which other crates of the workspace decide, so the two
            // are compared as the JSON they spell, where that order is nothing.)
            let mut whole = BoundedText::new(size.text_bytes);
            write_composite(value, 1, &mut whole);
            assert!(!whole.stopped, "{value:?}");
            assert_eq!(
                serde_json::from_str::<Json>(&whole.text).unwrap(),
                json,
                "{value:?}"
            );
            // Cut at any length, the text spelled straight from the value is the start of it.
            for room in [0, 1, 7, 64, 199, 204, 210, 1_023] {
                let room = room.min(whole.text.len());
                let mut out = BoundedText::new(room);
                write_composite(value, 1, &mut out);
                assert_eq!(
                    out.text,
                    whole.text[..char_boundary(&whole.text, room)],
                    "{value:?}"
                );
                assert_eq!(out.stopped, room < whole.text.len(), "{value:?}");
            }
        }

        // A finite float is counted as long as `serde_json` spells it, whatever its size.
        for v in [
            0.0,
            -0.0,
            1.0,
            100.0,
            0.1,
            0.3,
            1e-5,
            1.234e-7,
            123_456e-7,
            2.5e-10,
            1e15,
            1e16,
            1.2345678901234567e16,
            1e21,
            1e300,
            f64::MAX,
            f64::MIN_POSITIVE,
            1.5e-320,
        ] {
            let value = DuckValue::Double(v);
            assert!(
                measure_composite(&value).text_bytes >= json_of(&value).to_string().len(),
                "{v}"
            );
        }

        // Depth is counted through every kind of container, a union included.
        assert_eq!(measure_composite(&DuckValue::Int(1)).depth, 1);
        let nested = DuckValue::List(vec![DuckValue::Struct(
            vec![("k".into(), DuckValue::Union(DuckValue::Null.into()).into())].into(),
        )]);
        assert_eq!(measure_composite(&nested).depth, 4);
        assert_eq!(measure_composite(&nested).elements, 3);
    }

    #[test]
    fn a_composite_is_kept_as_json_only_while_it_fits_a_cell() {
        let small = DuckValue::List(vec![DuckValue::Int(1), DuckValue::Text("a".into())]);
        let mut capped = 0;
        assert!(measure_composite(&small).fits());
        assert_eq!(
            decode_composite(&small, &mut capped),
            DataValue::Json(json!([1, "a"]))
        );
        assert_eq!(capped, 0);

        // A tree past the cap is never built, however short its text: the cell is the whole
        // JSON text of the value instead, with nothing left out of it.
        let wide = DuckValue::List((0..100_000).map(DuckValue::Int).collect());
        let size = measure_composite(&wide);
        assert!(size.text_bytes < MAX_CELL_BYTES);
        assert!(size.tree_bytes > MAX_CELL_BYTES);
        assert!(!size.fits());
        let DataValue::String(text) = decode_composite(&wide, &mut capped) else {
            panic!("a composite too large in memory is kept as text");
        };
        assert_eq!(text, json_of(&wide).to_string());
        assert_eq!(capped, 1);

        // Text past the cap is spelled straight into a bounded string, cut with a marker that
        // names the size it was cut from.
        let long = DuckValue::List(vec![
            DuckValue::Text("é".repeat(MAX_CELL_BYTES)),
            DuckValue::Int(1),
        ]);
        let text_bytes = measure_composite(&long).text_bytes;
        assert!(text_bytes > MAX_CELL_BYTES);
        let DataValue::String(cut) = decode_composite(&long, &mut capped) else {
            panic!("a composite too long as text is kept as cut text");
        };
        assert!(cut.len() <= MAX_CELL_BYTES);
        let marker = format!("…[truncated from {text_bytes} bytes]");
        assert!(cut.ends_with(&marker));
        let kept = &cut[..cut.len() - marker.len()];
        assert!(json_of(&long).to_string().starts_with(kept));
        assert!(kept.ends_with('é'));
        assert_eq!(capped, 2);

        // Nested deeper than JSON is kept is cut at that depth, with the same marker.
        let mut deep = DuckValue::List(Vec::new());
        for _ in 0..200 {
            deep = DuckValue::List(vec![deep]);
        }
        let size = measure_composite(&deep);
        assert_eq!(size.depth, 201);
        assert_eq!(size.text_bytes, 402);
        let DataValue::String(cut) = decode_composite(&deep, &mut capped) else {
            panic!("a composite nested too deep is kept as cut text");
        };
        assert_eq!(
            cut,
            format!("{}…[truncated from 402 bytes]", "[".repeat(MAX_JSON_DEPTH))
        );
        assert_eq!(capped, 3);
    }

    #[test]
    fn a_json_cell_is_charged_by_its_tree_not_its_text() {
        // A thousand ones: a thousand and one nodes in the one block they sit in, many times
        // the bytes of the text they spell.
        let dense = json!((vec![1i64; 1_000]));
        let tree_bytes = 1_001 * JSON_NODE_BYTES + JSON_ALLOC_BYTES;
        assert_eq!(json_tree_bytes(&dense), tree_bytes);
        assert!(tree_bytes > 10 * serde_json::to_string(&dense).unwrap().len());
        assert_eq!(
            decoded_row_bytes(&[DataValue::Json(dense.clone())]),
            tree_bytes + std::mem::size_of::<DataValue>()
        );

        // Strings and keys are charged by their text, every object entry by its key, and
        // every container by the block it allocates.
        let object = json!({"abc": "xyz", "": []});
        assert_eq!(
            json_tree_bytes(&object),
            3 * JSON_NODE_BYTES + 3 * JSON_ALLOC_BYTES + 6 + 2 * JSON_ENTRY_BYTES
        );
        // Deep nesting is measured iteratively without growing the call stack.
        // Construct and drop iteratively with `Json::Array` so debug test stack never overflows.
        let mut deep = Json::Null;
        for _ in 0..10_000 {
            deep = Json::Array(vec![deep]);
        }
        assert_eq!(
            json_tree_bytes(&deep),
            10_001 * JSON_NODE_BYTES + 10_000 * JSON_ALLOC_BYTES
        );
        while let Json::Array(mut items) = deep {
            match items.pop() {
                Some(inner) => deep = inner,
                None => break,
            }
        }

        // So a row whose JSON cell alone is over the budget is not kept.
        let mut fetched = Fetched::new(&[], 10);
        let mut budget = ByteBudget::new(tree_bytes);
        assert!(!fetched.keep_row(vec![DataValue::Json(dense)], 0, &mut budget));
        assert!(fetched.exhausted);
        assert!(fetched.rows.is_empty());
    }

    #[test]
    fn dense_json_under_text_cap_is_kept_as_text_when_tree_exceeds_cell_limit() {
        // ~200 KiB of text, well under MAX_CELL_BYTES (1 MiB), but ~100k JSON nodes (> 3 MiB).
        let mut text = String::from("[");
        for i in 0..100_000 {
            if i > 0 {
                text.push(',');
            }
            text.push('0');
        }
        text.push(']');
        assert!(text.len() < MAX_CELL_BYTES);
        assert!(json_text_exceeds_tree_budget(&text, MAX_CELL_BYTES));

        let mut capped = 0;
        let cell = decode_cell(ValueRef::Text(text.as_bytes()), CellKind::Json, &mut capped);
        assert!(matches!(cell, DataValue::String(_)), "{cell:?}");
        assert_eq!(capped, 0);
    }

    #[test]
    fn decode_row_stops_mid_row_when_budget_is_exceeded() {
        let conn = duckdb::Connection::open_in_memory().unwrap();
        let mut stmt = conn
            .prepare("SELECT repeat('a', 100), repeat('b', 100), repeat('c', 100)")
            .unwrap();
        let mut rows = stmt.query([]).unwrap();
        let layout = column_layout(rows.as_ref().unwrap());
        let row = rows.next().unwrap().unwrap();
        let mut budget = ByteBudget::new(150);
        assert!(decode_row(row, &layout, &mut budget).unwrap().is_none());
        assert_eq!(budget.remaining, 150);
    }

    #[test]
    fn bounded_text_stops_at_its_limit_on_a_character_boundary() {
        let mut out = BoundedText::new(5);
        assert!(out.take("ab"));
        assert!(out.take("é"));
        assert!(!out.take("xy"));
        assert_eq!(out.text, "abéx");
        assert!(out.stopped);
        assert!(!out.take(""));

        // Written to by `serde_json`, a long string stops at the limit with the text it kept
        // well-formed, and the writer is told nothing more went in.
        let mut out = BoundedText::new(7);
        let _ = serde_json::to_writer(&mut out, "éééé");
        assert_eq!(out.text, "\"ééé");
        assert!(out.stopped);
        assert!(serde_json::to_writer(&mut out, "more").is_err());

        // A whole string within the limit is kept whole, and `stopped` stays unset.
        let mut out = BoundedText::new(10);
        let _ = serde_json::to_writer(&mut out, "\"\\\n");
        assert_eq!(out.text, r#""\"\\\n""#);
        assert!(!out.stopped);
        assert_eq!(char_end("éé".as_bytes(), 3), 2);
        assert_eq!(char_end("éé".as_bytes(), 99), 4);
    }

    #[test]
    fn dates_times_and_intervals_are_spelled_out() {
        assert_eq!(format_date(0), "1970-01-01");
        assert_eq!(format_date(19_723), "2024-01-01");
        assert_eq!(format_date(-1), "1969-12-31");
        assert_eq!(format_date(29_328), "2050-04-19");
        assert_eq!(format_date(-719_162), "0001-01-01");
        assert_eq!(format_time_of_day(0), "00:00:00");
        assert_eq!(format_time_of_day(86_399_999_999), "23:59:59.999999");
        assert_eq!(
            format_timestamp(1_704_164_645_678_000, false),
            "2024-01-02 03:04:05.678"
        );
        assert_eq!(
            format_timestamp(1_704_164_645_000_000, true),
            "2024-01-02 03:04:05+00"
        );
        assert_eq!(format_interval(1, 0, 0), "1 month");
        assert_eq!(format_interval(24, 0, 0), "2 years");
        assert_eq!(format_interval(0, 0, 0), "00:00:00");
        assert_eq!(
            format_interval(-13, -1, -500_000_000),
            "-1 year 1 month 1 day 00:00:00.5"
        );
    }

    #[test]
    fn types_are_named_as_sql_spells_them() {
        assert_eq!(type_name(&LogicalTypeId::Varchar, None), "VARCHAR");
        assert_eq!(type_name(&LogicalTypeId::Varchar, Some("JSON")), "JSON");
        assert_eq!(
            type_name(&LogicalTypeId::TimestampTZ, None),
            "TIMESTAMP WITH TIME ZONE"
        );
        assert_eq!(type_name(&LogicalTypeId::SqlNull, None), "");
        assert_eq!(type_name(&LogicalTypeId::Bigint, None), "BIGINT");
    }

    #[test]
    fn plan_nodes_become_a_tree() {
        let raw = json!([
            {
                "name": "PROJECTION",
                "children": [
                    { "name": "SEQ_SCAN", "children": [], "extra_info": {
                        "Table": "db.main.users", "Type": "Sequential Scan", "Estimated Cardinality": "~20" } }
                ],
                "extra_info": { "Projections": ["id"] }
            }
        ]);
        let plan = explain_plan(&raw, false).unwrap();
        assert_eq!(plan.root.operation, "PROJECTION");
        assert_eq!(plan.root.children[0].operation, "SEQ_SCAN");
        assert_eq!(plan.root.children[0].relation.as_deref(), Some("users"));
        assert_eq!(plan.root.children[0].estimated_rows, Some(20));
        // The lines of a node's detail, in whatever order the JSON map keeps its keys (that
        // depends on which crates of the workspace enable `preserve_order`).
        let detail = plan.root.children[0].detail.as_deref().unwrap();
        let lines: std::collections::BTreeSet<&str> = detail.lines().collect();
        assert_eq!(
            lines,
            [
                "Table: db.main.users",
                "Type: Sequential Scan",
                "Estimated Cardinality: ~20",
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(detail.lines().count(), 3);
        assert!(plan.root.total_cost.is_none() && plan.execution_time_ms.is_none());

        let measured = json!({
            "operator": [{
                "name": "SEQ_SCAN", "timing": 0.25, "intermediate_rows": 7, "extra_info": {"Table": "db.main.t"},
                "children": []
            }],
            "query": { "total_time": 0.5 }
        });
        let plan = explain_plan(&measured, true).unwrap();
        assert_eq!(plan.root.actual_time_ms, Some(250.0));
        assert_eq!(plan.root.actual_rows, Some(7));
        assert_eq!(plan.execution_time_ms, Some(500.0));

        // The engine says so when it could not measure anything.
        let err = explain_plan(&json!({"result": "error"}), true).unwrap_err();
        assert!(err.to_string().contains("could not measure"), "{err}");
        assert!(explain_plan(&json!({"operator": []}), true).is_err());
        assert!(explain_plan(&json!({"result": "error"}), false).is_err());
    }

    #[test]
    fn several_roots_hang_under_one_node() {
        let raw = json!([
            { "name": "A", "children": [], "extra_info": {} },
            { "name": "B", "children": [], "extra_info": {} }
        ]);
        let plan = explain_plan(&raw, false).unwrap();
        assert_eq!(plan.root.operation, "QUERY PLAN");
        assert_eq!(plan.root.children.len(), 2);
        assert_eq!(plan.raw_json, raw);
    }

    #[tokio::test]
    async fn a_streamed_result_stops_with_the_statement_that_holds_it() {
        // A materialized result would be built whole first: tens of millions of rows would
        // take seconds and gigabytes before the first row. A streamed one hands the first
        // rows over at once and ends the moment the statement is dropped.
        let slot = Arc::new(Slot::open(crate::conn::MEMORY_PATH, false).unwrap());
        let started = Instant::now();
        let count = slot
            .read(30_000, |conn| {
                with_rows(conn, "SELECT * FROM range(2_000_000_000)", [], |rows, _| {
                    let mut kept = 0;
                    while rows.next()?.is_some() {
                        kept += 1;
                        if kept == 3 {
                            break;
                        }
                    }
                    Ok(kept)
                })
            })
            .await
            .unwrap();
        assert_eq!(count, 3);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{:?}",
            started.elapsed()
        );
        // The connection is free again the moment the statement is dropped.
        let n: i64 = slot
            .read(5_000, |conn| {
                Ok(conn.query_row("SELECT 42", [], |row| row.get(0))?)
            })
            .await
            .unwrap();
        assert_eq!(n, 42);
    }
}
