//! Running Redis command batches, and browsing and counting the keys of a container.
//!
//! A command is sent only once its read is known to stay within the policy: from its
//! arguments where they fix its size, and from a sizing command the server answers first
//! where they do not.

use std::time::{Duration, Instant};

use qdx_core::{
    BrowseRequest, ColumnMeta, DataValue, DocumentResult, ExecutionPolicy, MutationResult,
    QdxError, QueryResult, QueryResultKind, QueryRiskLevel, Result, StagedEdit, TabularResult,
    parse_and_validate_redis_commands, redis_command_risk,
};
use redis::Value;
use serde_json::Value as Json;

use crate::RedisDriver;
use crate::client::truncate_utf8;
use crate::decode::{self, ByteBudget, MAX_RESULT_BYTES, Rows};
use crate::keyspace::{self, ALL_KEYS};
use crate::scan::{self, ScanEnd};

/// Longest a caller-supplied name is quoted in an error message.
const MAX_ECHOED_NAME_BYTES: usize = 64;

/// Writes whose reply is the value the caller ran the command for.
const VALUE_RETURNING_WRITES: &[&str] = &[
    "INCR",
    "DECR",
    "INCRBY",
    "DECRBY",
    "INCRBYFLOAT",
    "APPEND",
    "GETSET",
    "GETDEL",
    "LPOP",
    "RPOP",
    "LMOVE",
    "RPOPLPUSH",
    "SPOP",
    "ZPOPMIN",
    "ZPOPMAX",
    "XADD",
];

/// A Redis connection is bound to one database, so a request naming any other namespace is
/// refused rather than answered from the wrong keyspace. An empty namespace means the
/// connection's own database.
pub(crate) fn ensure_namespace(driver: &RedisDriver, namespace: &str) -> Result<()> {
    let namespace = namespace.trim();
    if namespace.is_empty() || namespace == driver.db_label() {
        return Ok(());
    }
    Err(QdxError::Forbidden(format!(
        "namespace '{}' is not the database this connection is bound to ('{}'); open the \
         connection on that database instead",
        truncate_utf8(namespace, MAX_ECHOED_NAME_BYTES),
        driver.db_label()
    )))
}

/// The container of a request: `*`, or a key prefix. It is handed on trimmed.
fn container_of(raw: &str) -> Result<&str> {
    let container = raw.trim();
    if container.is_empty() {
        return Err(QdxError::Query(
            "a Redis container is a key prefix, or '*' for every key".into(),
        ));
    }
    Ok(container)
}

/// The user's filter as a server-side `MATCH` pattern; blank means none.
fn filter_of(filter: Option<&str>) -> Option<&str> {
    filter.map(str::trim).filter(|filter| !filter.is_empty())
}

/// Builds a command from the arguments exactly as they were validated. Nothing is rendered
/// into text in between, so what reaches the server is what the policy checked.
fn command(args: &[String]) -> redis::Cmd {
    let mut cmd = redis::Cmd::new();
    for arg in args {
        cmd.arg(arg);
    }
    cmd
}

/// `SELECT` moves the shared connection to another database for every later command, so it
/// runs only where the profile opted into reaching other databases. Readonly mode refuses it
/// outright, whatever the profile says.
fn ensure_select_allowed(driver: &RedisDriver, command: &[String]) -> Result<()> {
    if driver.show_all_databases() || !command[0].eq_ignore_ascii_case("SELECT") {
        return Ok(());
    }
    Err(QdxError::Forbidden(format!(
        "SELECT would move this connection to another database; it is bound to database \
         '{}'. Enable 'show all databases' on the profile, or open the connection on that \
         database instead",
        driver.db_label()
    )))
}

/// Most keys one `MGET`-style command may name, however high the row limit is: each of them
/// brings back a value of its own, and the whole batch shares one byte budget.
const MAX_BATCH_KEYS: usize = 1000;

/// A command refused because it would read more than the policy allows.
fn refused(detail: String) -> QdxError {
    QdxError::Forbidden(detail)
}

/// The argument at `index`. A command too short to hold it is refused: the server would
/// reject it as well, and qdx does not send a command it has not checked.
fn argument(command: &[String], index: usize) -> Result<&str> {
    command.get(index).map(String::as_str).ok_or_else(|| {
        refused(format!(
            "{} has too few arguments; qdx only sends a command whose read it can bound",
            command[0].to_ascii_uppercase()
        ))
    })
}

/// An index, rank, offset or count as Redis reads it: a plain 64-bit integer. Anything else
/// is refused, since the read it names could not be bounded.
fn integer(name: &str, arg: &str) -> Result<i64> {
    arg.parse::<i64>().map_err(|_| {
        refused(format!(
            "{name} was refused: '{}' is not an integer, so the read it names cannot be bounded",
            truncate_utf8(arg, MAX_ECHOED_NAME_BYTES)
        ))
    })
}

/// An inclusive window of indexes, `start` to `end`, that returns at most the policy's limit
/// however long the value it reads is.
///
/// Redis clamps both ends to the value, so an index past its end returns nothing, and a
/// negative `start` is its beginning. But an end counted from the end (`-1` is the last
/// element) reads as far as the value goes, so the end must be a plain index; and the window
/// the two open must fit the limit: rows for a collection, bytes for a string.
fn ensure_window(name: &str, key: &str, start: i64, end: i64, max_rows: usize) -> Result<()> {
    let (collection, unit, limit) = match name {
        "LRANGE" => ("list", "elements", max_rows),
        "ZRANGE" | "ZREVRANGE" => ("sorted set", "elements", max_rows),
        "GETRANGE" | "SUBSTR" => ("string", "bytes", decode::MAX_CELL_BYTES),
        _ => return Err(refused(format!("{name} does not read a range of indexes"))),
    };
    if end < 0 {
        return Err(refused(format!(
            "{name} on '{}' was refused: its end index {end} counts from the end, so it would \
             read as far as the {collection} goes; end at a plain index instead",
            truncate_utf8(key, MAX_ECHOED_NAME_BYTES)
        )));
    }
    let span = i128::from(end) - i128::from(start.max(0)) + 1;
    let ceiling = i128::from(u64::try_from(limit).unwrap_or(u64::MAX));
    if span > ceiling {
        return Err(refused(format!(
            "{name} on '{}' was refused: it asks for up to {span} {unit}, over the limit of \
             {limit}",
            truncate_utf8(key, MAX_ECHOED_NAME_BYTES)
        )));
    }
    Ok(())
}

/// The options that may follow a `ZRANGE`'s range arguments.
#[derive(Debug, Default)]
struct RangeOptions {
    by_score: bool,
    by_lex: bool,
    rev: bool,
    /// `LIMIT offset count`; absent unless given.
    limit: Option<(i64, i64)>,
}

/// Reads the options from `from` on. Anything that is not one of them, or that is given
/// twice, is refused: the server rejects the first outright and may take the last of the
/// second, and neither can be bounded with certainty.
fn range_options(command: &[String], from: usize) -> Result<RangeOptions> {
    let name = command[0].to_ascii_uppercase();
    let mut options = RangeOptions::default();
    let mut withscores = false;
    let mut index = from;
    while let Some(arg) = command.get(index) {
        match arg.to_ascii_uppercase().as_str() {
            "BYSCORE" if !options.by_score && !options.by_lex => options.by_score = true,
            "BYLEX" if !options.by_score && !options.by_lex => options.by_lex = true,
            "REV" if !options.rev => options.rev = true,
            "WITHSCORES" if !withscores => withscores = true,
            "LIMIT" if options.limit.is_none() && index + 2 < command.len() => {
                options.limit = Some((
                    integer(&name, argument(command, index + 1)?)?,
                    integer(&name, argument(command, index + 2)?)?,
                ));
                index += 2;
            }
            _ => {
                return Err(refused(format!(
                    "{name} was refused: '{}' is not an option qdx can bound, or repeats one",
                    truncate_utf8(arg, MAX_ECHOED_NAME_BYTES)
                )));
            }
        }
        index += 1;
    }
    Ok(options)
}

/// `ZRANGE key start stop [BYSCORE | BYLEX] [REV] [LIMIT offset count] [WITHSCORES]`, with
/// the older `ZRANGEBYSCORE` and `ZREVRANGEBYSCORE`, which are the same read by score.
///
/// By rank it is a window like `LRANGE`; with `REV` the ranks are counted from the top, and
/// whichever end is ranked first is easy to get backwards, so both must be plain indexes. By
/// score or by lex no rank bounds the read at all, since how many members share a score is
/// the server's to know: a `LIMIT` with a bounded count is then required.
fn ensure_zrange_bounded(command: &[String], max_rows: usize) -> Result<()> {
    let name = command[0].to_ascii_uppercase();
    let key = argument(command, 1)?;
    let on = || format!("{} on '{}'", name, truncate_utf8(key, MAX_ECHOED_NAME_BYTES));
    let RangeOptions { by_score, by_lex, rev, limit } = range_options(command, 4)?;

    if by_score || by_lex || name != "ZRANGE" {
        // `BYSCORE`, `BYLEX` and `REV` are `ZRANGE`'s alone.
        if name != "ZRANGE" && (by_score || by_lex || rev) {
            return Err(refused(format!(
                "{name} was refused: BYSCORE, BYLEX and REV are options of ZRANGE alone"
            )));
        }
        let Some((_, count)) = limit else {
            return Err(refused(format!(
                "{} was refused: a score range covers however many members fall in it; add \
                 LIMIT offset count, with count at most {max_rows}",
                on()
            )));
        };
        let most = i64::try_from(max_rows).unwrap_or(i64::MAX);
        if !(0..=most).contains(&count) {
            return Err(refused(format!(
                "{} was refused: LIMIT count {count} {}",
                on(),
                if count < 0 {
                    "reads every member from the offset on".to_string()
                } else {
                    format!("is over the row limit of {most}")
                }
            )));
        }
        return Ok(());
    }

    if limit.is_some() {
        return Err(refused(format!(
            "{} was refused: LIMIT goes with BYSCORE or BYLEX, not with ranks",
            on()
        )));
    }
    let start = integer(&name, argument(command, 2)?)?;
    let end = integer(&name, argument(command, 3)?)?;
    if !rev {
        return ensure_window(&name, key, start, end, max_rows);
    }
    // With REV the window is the difference of the ranks, whichever way round they are.
    if start < 0 || end < 0 {
        return Err(refused(format!(
            "{} was refused: with REV both ranks must be plain indexes, not {start} and {end}",
            on()
        )));
    }
    let span = end.abs_diff(start) + 1;
    if span > u64::try_from(max_rows).unwrap_or(u64::MAX) {
        return Err(refused(format!(
            "{} was refused: it asks for up to {span} elements, over the limit of {max_rows}",
            on()
        )));
    }
    Ok(())
}

/// A command to run before one that would fetch a whole collection, since only the server
/// knows how much of it there is.
#[derive(Debug, PartialEq, Eq)]
enum Sizing {
    /// `HLEN` before a whole hash is fetched.
    Hash(String),
    /// `SCARD` before a whole set is fetched.
    Set(String),
    /// `STRLEN` before a whole string is fetched.
    String(String),
}

impl Sizing {
    /// The sizing command's arguments, as the executor sends them.
    fn args(&self) -> Vec<String> {
        let (name, key) = match self {
            Self::Hash(key) => ("HLEN", key),
            Self::Set(key) => ("SCARD", key),
            Self::String(key) => ("STRLEN", key),
        };
        vec![name.to_string(), key.clone()]
    }

    /// Checks the sizing command's reply: the collection is within what the policy allows
    /// to be fetched whole, or the read is refused. Anything but a plain non-negative
    /// integer is refused too, since its size is then not known.
    fn ensure_within(&self, reply: Value, max_rows: usize) -> Result<()> {
        let key = match self {
            Self::Hash(key) | Self::Set(key) | Self::String(key) => key.as_str(),
        };
        let named = truncate_utf8(key, MAX_ECHOED_NAME_BYTES);
        let (collection, unit, instead, limit) = match self {
            Self::Hash(_) => ("hash", "fields", "HSCAN", max_rows),
            Self::Set(_) => ("set", "members", "SSCAN", max_rows),
            Self::String(_) => ("string", "bytes", "GETRANGE", decode::MAX_CELL_BYTES),
        };
        match reply {
            Value::Int(size) if usize::try_from(size).is_ok_and(|size| size <= limit) => Ok(()),
            Value::Int(size) => Err(refused(format!(
                "the {collection} '{named}' has {size} {unit}, over the limit of {limit}; read \
                 it with {instead} instead"
            ))),
            _ => Err(refused(format!(
                "the size of the {collection} '{named}' could not be read, so it was not fetched"
            ))),
        }
    }
}

/// Checks, from its arguments alone, that a command cannot read more than the policy allows.
///
/// Every reply is capped and trimmed once decoded, but by then the server has already built
/// and sent the whole of it. A read whose size is fixed by its arguments is refused here when
/// that size is over the limit; one that would fetch a whole collection comes back with the
/// [`Sizing`] command to run first. Anything that cannot be read with certainty is refused.
fn ensure_bounded(command: &[String], max_rows: usize) -> Result<Option<Sizing>> {
    let Some(first) = command.first() else {
        return Err(refused("an empty command was refused".into()));
    };
    let name = first.to_ascii_uppercase();
    match name.as_str() {
        "KEYS" => Err(refused(
            "KEYS was refused: it walks the whole keyspace in one call and returns every \
             matching key, with no limit on how many; page through them with SCAN 0 MATCH \
             <pattern> COUNT <n> instead"
                .into(),
        )),
        "LRANGE" | "ZREVRANGE" | "GETRANGE" | "SUBSTR" => {
            let key = argument(command, 1)?;
            let start = integer(&name, argument(command, 2)?)?;
            let end = integer(&name, argument(command, 3)?)?;
            ensure_window(&name, key, start, end, max_rows)?;
            Ok(None)
        }
        "ZRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" => {
            ensure_zrange_bounded(command, max_rows)?;
            Ok(None)
        }
        "XRANGE" | "XREVRANGE" => {
            argument(command, 1)?;
            argument(command, 2)?;
            argument(command, 3)?;
            // `XRANGE key start end [COUNT count]`: without COUNT, every entry in the range.
            let count = match command.get(4..) {
                Some([option, count]) if option.eq_ignore_ascii_case("COUNT") => count.as_str(),
                _ => {
                    return Err(refused(format!(
                        "{name} was refused: without COUNT it returns every entry in the \
                         range, with no limit; add COUNT n, with n at most {max_rows}"
                    )));
                }
            };
            let count = integer(&name, count)?;
            if !(1..=i64::try_from(max_rows).unwrap_or(i64::MAX)).contains(&count) {
                return Err(refused(format!(
                    "{name} was refused: COUNT {count} is not between 1 and {max_rows}"
                )));
            }
            Ok(None)
        }
        "MGET" | "HMGET" => {
            let (first_named, named) = if name == "MGET" {
                (1, "keys")
            } else {
                (2, "fields")
            };
            let most = max_rows.min(MAX_BATCH_KEYS);
            let count = command.len().saturating_sub(first_named);
            if count > most {
                return Err(refused(format!(
                    "{name} was refused: it names {count} {named}, over the limit of {most}; \
                     fetch them in smaller batches"
                )));
            }
            Ok(None)
        }
        "HGETALL" | "HKEYS" | "HVALS" => Ok(Some(Sizing::Hash(argument(command, 1)?.to_string()))),
        "SMEMBERS" => Ok(Some(Sizing::Set(argument(command, 1)?.to_string()))),
        "GET" => Ok(Some(Sizing::String(argument(command, 1)?.to_string()))),
        _ => Ok(None),
    }
}

/// Runs a batch of line-delimited Redis commands.
///
/// The batch is validated whole before the first command is sent, and then sent argument by
/// argument. Every command shares one deadline and one byte budget, so a batch cannot take
/// longer, or keep more, than the policy allows for one. The first command the server refuses
/// ends the batch; the commands before it have run, as they would in a shell.
///
/// No command is sent until its read is known to stay within the policy (see
/// `ensure_bounded`): a command that would fetch a whole collection is sized first, and
/// refused when it is over the limit.
pub(crate) async fn execute_query(
    driver: &RedisDriver,
    query: &str,
    policy: &ExecutionPolicy,
) -> Result<Vec<QueryResult>> {
    // Validated before a connection is opened, so a refused batch never holds one; the same
    // goes for every check that needs nothing from the server.
    let commands = parse_and_validate_redis_commands(query, policy)?;
    let mut sizings = Vec::with_capacity(commands.len());
    for command in &commands {
        ensure_select_allowed(driver, command)?;
        sizings.push(ensure_bounded(command, policy.max_rows)?);
    }

    let deadline = Instant::now() + Duration::from_millis(policy.timeout_ms);
    let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
    let mut results = Vec::with_capacity(commands.len());
    // A write, an administrative command or a subscription changes what the shared connection
    // is for every later caller, so it is dropped once the batch is over.
    let mut connection_touched = false;

    let run = async {
        for (index, args) in commands.iter().enumerate() {
            if redis_command_risk(args) != QueryRiskLevel::SafeRead {
                connection_touched = true;
            }
            // A whole collection is measured first, since only the server knows how much of
            // it there is. Measuring and fetching are one round trip apart, so a collection
            // that grows in between is still trimmed on arrival, as every reply is.
            if let Some(sizing) = &sizings[index] {
                let size = driver
                    .execute(&command(&sizing.args()), deadline, policy.timeout_ms)
                    .await?;
                sizing.ensure_within(size, policy.max_rows)?;
            }
            let started = Instant::now();
            let value = driver
                .execute(&command(args), deadline, policy.timeout_ms)
                .await?;
            let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            let (shaped, remaining) = shape_reply(args, value, policy.max_rows, budget)?;
            budget = remaining;
            results.push(QueryResult {
                statement_index: index,
                elapsed_ms,
                result: shaped.kind,
                warnings: shaped.warnings,
            });
        }
        Ok(results)
    }
    .await;

    if connection_touched {
        driver.discard_connection().await;
    }
    run
}

/// A reply shaped for the caller, with the reasons it is incomplete.
struct Shaped {
    kind: QueryResultKind,
    warnings: Vec<String>,
}

type ShapedRows = (TabularResult, Vec<String>, ByteBudget);

fn shaped(rows: ShapedRows) -> (Shaped, ByteBudget) {
    let (tabular, warnings, budget) = rows;
    (
        Shaped {
            kind: QueryResultKind::Tabular(tabular),
            warnings,
        },
        budget,
    )
}

fn column(name: &str, data_type: &str) -> ColumnMeta {
    ColumnMeta {
        name: name.into(),
        data_type: data_type.into(),
        nullable: true,
        is_primary_key: false,
    }
}

fn columns(specs: &[(&str, &str)]) -> Vec<ColumnMeta> {
    specs
        .iter()
        .map(|(name, data_type)| column(name, data_type))
        .collect()
}

/// Type label of a cell, for the column it is in.
fn type_label(cell: &DataValue) -> &'static str {
    match cell {
        DataValue::Null => "null",
        DataValue::Bool(_) => "bool",
        DataValue::Int(_) => "int64",
        DataValue::Float(_) => "float64",
        DataValue::Decimal(_) => "numeric",
        DataValue::String(_)
        | DataValue::Timestamp(_)
        | DataValue::Uuid(_)
        | DataValue::ObjectId(_) => "string",
        DataValue::Bytes(_) => "binary",
        DataValue::Json(_) => "json",
    }
}

fn reply_text(value: &Value) -> Option<String> {
    match value {
        Value::BulkString(bytes) => String::from_utf8(bytes.clone()).ok(),
        Value::SimpleString(text) => Some(text.clone()),
        _ => None,
    }
}

/// Shapes one reply by the command that produced it, so that a table is only read into rows
/// where the command's shape is known: a flat `[a, b, c, d]` is two `field, value` pairs from
/// `HGETALL`, and four values from `LRANGE`.
fn shape_reply(
    command: &[String],
    value: Value,
    max_rows: usize,
    budget: ByteBudget,
) -> Result<(Shaped, ByteBudget)> {
    let name = command[0].to_ascii_uppercase();
    let subcommand = command.get(1).map(|arg| arg.to_ascii_uppercase());
    let has = |flag: &str| {
        command[1..]
            .iter()
            .any(|arg| arg.eq_ignore_ascii_case(flag))
    };
    let rows = |rows: ShapedRows| Ok(shaped(rows));

    match name.as_str() {
        "INFO" => rows(info_rows(
            reply_text(&value).as_deref().unwrap_or_default(),
            max_rows,
            budget,
        )),
        "TIME" => rows(time_row(value, budget)),
        "MGET" => rows(labeled(&command[1..], value, "key", max_rows, budget)),
        "HMGET" => rows(labeled(&command[2..], value, "field", max_rows, budget)),
        "SMISMEMBER" => rows(labeled(&command[2..], value, "member", max_rows, budget)),
        "HGETALL" => rows(pairs(value, "field", "value", max_rows, budget)),
        "CONFIG" if subcommand.as_deref() == Some("GET") => {
            rows(pairs(value, "parameter", "value", max_rows, budget))
        }
        "SCAN" => rows(cursor_page(
            value,
            "SCAN",
            &[("cursor", "string"), ("key", "string")],
            max_rows,
            budget,
        )?),
        "SSCAN" => rows(cursor_page(
            value,
            "SSCAN",
            &[("cursor", "string"), ("member", "string")],
            max_rows,
            budget,
        )?),
        "HSCAN" => rows(cursor_page(
            value,
            "HSCAN",
            &[
                ("cursor", "string"),
                ("field", "string"),
                ("value", "string"),
            ],
            max_rows,
            budget,
        )?),
        "ZSCAN" => rows(cursor_page(
            value,
            "ZSCAN",
            &[
                ("cursor", "string"),
                ("member", "string"),
                ("score", "string"),
            ],
            max_rows,
            budget,
        )?),
        "ZRANGE" | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" if has("WITHSCORES") => {
            rows(pairs(value, "member", "score", max_rows, budget))
        }
        // With or without `KEYS`, which runs where writes are allowed.
        "KEYS" | "HKEYS" | "HVALS" | "SMEMBERS" | "LRANGE" | "JSON.OBJKEYS" | "ZRANGE"
        | "ZREVRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" => rows(list(value, max_rows, budget)),
        "XRANGE" | "XREVRANGE" => rows(stream_entries(value, max_rows, budget)),
        // Replies whose shape depends on the server: kept whole as documents.
        "XINFO" => Ok(documents(value, budget)),
        "MEMORY" if subcommand.as_deref() == Some("STATS") => Ok(documents(value, budget)),
        _ => {
            // A read is always shown as its value, and so is a write whose reply is the value.
            let value_reply = redis_command_risk(command) == QueryRiskLevel::SafeRead
                || VALUE_RETURNING_WRITES.contains(&name.as_str())
                || (name == "SET" && has("GET"));
            if !value_reply && let Some(mutation) = mutation(&name, command, &value) {
                return Ok((
                    Shaped {
                        kind: QueryResultKind::Mutation(mutation),
                        warnings: Vec::new(),
                    },
                    budget,
                ));
            }
            rows(single(value, budget))
        }
    }
}

/// One reply in one cell.
fn single(value: Value, budget: ByteBudget) -> ShapedRows {
    let mut rows = Rows::new(Vec::new(), 1, budget);
    let cell = rows.cell(value);
    rows.set_columns(vec![column("value", type_label(&cell))]);
    rows.keep(vec![cell]);
    rows.into_result(1)
}

/// `TIME` as one `(seconds, microseconds)` row; anything else as a single value.
fn time_row(value: Value, budget: ByteBudget) -> ShapedRows {
    match value {
        Value::Array(items) if items.len() == 2 => {
            let mut rows = Rows::new(
                columns(&[("seconds", "string"), ("microseconds", "string")]),
                1,
                budget,
            );
            let cells: Vec<DataValue> = items.into_iter().map(|item| rows.cell(item)).collect();
            rows.keep(cells);
            rows.into_result(1)
        }
        other => single(other, budget),
    }
}

/// Every element of a flat reply as a row of one `value` column.
fn list(value: Value, max_rows: usize, budget: ByteBudget) -> ShapedRows {
    let Value::Array(values) = value else {
        return single(value, budget);
    };
    let mut rows = Rows::new(vec![column("value", "string")], max_rows, budget);
    for value in values {
        let cell = rows.cell(value);
        if !rows.keep(vec![cell]) || rows.is_full() {
            break;
        }
    }
    rows.into_result(max_rows)
}

/// A flat reply next to the names of what it lists (`MGET key1 key2`), so a `nil` can be read
/// as the key it belongs to. Names past the reply are dropped; values past the names are kept
/// unnamed.
fn labeled(
    labels: &[String],
    value: Value,
    label: &str,
    max_rows: usize,
    budget: ByteBudget,
) -> ShapedRows {
    let Value::Array(values) = value else {
        return single(value, budget);
    };
    let mut rows = Rows::new(
        columns(&[(label, "string"), ("value", "string")]),
        max_rows,
        budget,
    );
    let padded = labels.iter().map(Some).chain(std::iter::repeat(None));
    for (label, value) in padded.zip(values) {
        let label = DataValue::String(label.map_or_else(String::new, ToString::to_string));
        let cell = rows.cell(value);
        if !rows.keep(vec![label, cell]) || rows.is_full() {
            break;
        }
    }
    rows.into_result(max_rows)
}

/// A flat `[a, b, c, d]` reply as `(first, second)` rows.
fn pairs(
    value: Value,
    first: &str,
    second: &str,
    max_rows: usize,
    budget: ByteBudget,
) -> ShapedRows {
    let Value::Array(values) = value else {
        return single(value, budget);
    };
    let mut rows = Rows::new(
        columns(&[(first, "string"), (second, "string")]),
        max_rows,
        budget,
    );
    let mut values = values.into_iter();
    while let Some(left) = values.next() {
        let right = values.next().unwrap_or(Value::Nil);
        let (left, right) = (rows.cell(left), rows.cell(right));
        if !rows.keep(vec![left, right]) || rows.is_full() {
            break;
        }
    }
    rows.into_result(max_rows)
}

/// A `SCAN`-family reply, `[cursor, [item, ...]]`, as rows that each repeat the cursor the
/// caller needs to continue with. The items are grouped by the width of the page (one key,
/// a field and a value, a member and a score); a page that is empty, or ends in a partial
/// group, still yields its cursor.
fn cursor_page(
    value: Value,
    command: &str,
    specs: &[(&str, &str)],
    max_rows: usize,
    budget: ByteBudget,
) -> Result<ShapedRows> {
    let unexpected = || QdxError::Query(format!("unexpected reply to {command}"));
    let Value::Array(mut items) = value else {
        return Err(unexpected());
    };
    if items.len() != 2 {
        return Err(unexpected());
    }
    let page = match items.pop() {
        Some(Value::Array(page)) => page,
        _ => return Err(unexpected()),
    };
    let cursor = items.pop().ok_or_else(unexpected)?;

    let width = specs.len().saturating_sub(1).max(1);
    let mut rows = Rows::new(columns(specs), max_rows, budget);
    let mut group: Vec<DataValue> = Vec::with_capacity(width);
    let mut full = false;
    for item in page {
        group.push(rows.cell(item));
        if group.len() == width {
            let cells = std::iter::once(rows.cell(cursor.clone()))
                .chain(std::mem::take(&mut group))
                .collect();
            if !rows.keep(cells) || rows.is_full() {
                full = true;
                break;
            }
        }
    }
    // An empty page, or one ending in a partial group, still carries its cursor.
    if !full && (!group.is_empty() || rows.len() == 0) {
        while group.len() < width {
            group.push(DataValue::Null);
        }
        let cells: Vec<DataValue> = std::iter::once(rows.cell(cursor)).chain(group).collect();
        if !rows.keep(cells) {
            rows.mark_exhausted();
        }
    }
    Ok(rows.into_result(max_rows))
}

/// `XRANGE` entries, `[id, [field, value, ...]]`, as `(id, fields)` rows.
fn stream_entries(value: Value, max_rows: usize, budget: ByteBudget) -> ShapedRows {
    let Value::Array(entries) = value else {
        return single(value, budget);
    };
    let mut rows = Rows::new(
        columns(&[("id", "string"), ("fields", "json")]),
        max_rows,
        budget,
    );
    for entry in entries {
        let cells = match entry {
            Value::Array(mut parts) if parts.len() == 2 => {
                let fields = parts.pop().unwrap_or(Value::Nil);
                let id = parts.pop().unwrap_or(Value::Nil);
                let fields = match rows.cell(fields) {
                    DataValue::Json(json) => DataValue::Json(decode::json_pairs_to_object(json)),
                    other => other,
                };
                vec![rows.cell(id), fields]
            }
            other => vec![DataValue::Null, rows.cell(other)],
        };
        if !rows.keep(cells) || rows.is_full() {
            break;
        }
    }
    rows.into_result(max_rows)
}

/// An `INFO` reply as `(section, field, value)` rows.
fn info_rows(text: &str, max_rows: usize, budget: ByteBudget) -> ShapedRows {
    let mut rows = Rows::new(
        columns(&[
            ("section", "string"),
            ("field", "string"),
            ("value", "string"),
        ]),
        max_rows,
        budget,
    );
    for line in keyspace::parse_info(text) {
        let cells = vec![
            DataValue::String(line.section.into()),
            DataValue::String(line.field.into()),
            DataValue::String(line.value.into()),
        ];
        if !rows.keep(cells) || rows.is_full() {
            break;
        }
    }
    rows.into_result(max_rows)
}

/// A reply kept whole as documents. RESP2 sends a map as a flat `[key, value, ...]` and a list
/// of maps as a list of those; both are read back into objects here.
fn documents(value: Value, budget: ByteBudget) -> (Shaped, ByteBudget) {
    let mut budget = budget;
    let json = decode::to_json_within(&value, &mut budget, MAX_RESULT_BYTES)
        .map(flatten_maps)
        .unwrap_or_else(|| decode::truncation_marker(0));
    let documents: Vec<Json> = match json {
        Json::Object(_) => vec![json],
        Json::Array(items) if items.iter().any(|item| matches!(item, Json::Object(_))) => items
            .into_iter()
            .map(|item| match item {
                Json::Object(_) => item,
                other => serde_json::json!({ "value": other }),
            })
            .collect(),
        other => vec![serde_json::json!({ "value": other })],
    };
    let total_docs = u64::try_from(documents.len()).unwrap_or(u64::MAX);
    let inferred_columns = infer_columns(&documents);
    (
        Shaped {
            kind: QueryResultKind::Documents(DocumentResult {
                documents,
                inferred_columns,
                total_docs: Some(total_docs),
                truncated: false,
            }),
            warnings: Vec::new(),
        },
        budget,
    )
}

/// Reads flat `[key, value, ...]` arrays as objects, at every level of a reply.
fn flatten_maps(json: Json) -> Json {
    match json {
        Json::Array(items)
            if items
                .first()
                .is_some_and(|first| !matches!(first, Json::Array(_) | Json::Object(_))) =>
        {
            decode::json_pairs_to_object(Json::Array(items))
        }
        Json::Array(items) => Json::Array(items.into_iter().map(flatten_maps).collect()),
        other => other,
    }
}

fn json_type(value: &Json) -> &'static str {
    match value {
        Json::Null => "null",
        Json::Bool(_) => "bool",
        Json::Number(n) if n.is_i64() || n.is_u64() => "int64",
        Json::Number(_) => "float64",
        Json::String(_) => "string",
        Json::Array(_) | Json::Object(_) => "json",
    }
}

/// Columns shared by the documents, in the order their keys first appear; a column's type is
/// that of the first value in it that is not null.
fn infer_columns(documents: &[Json]) -> Vec<ColumnMeta> {
    let mut names: Vec<String> = Vec::new();
    let mut types: Vec<&'static str> = Vec::new();
    for document in documents {
        let Json::Object(map) = document else {
            continue;
        };
        for (key, value) in map {
            match names.iter().position(|name| name == key) {
                Some(ix) if types[ix] == "null" => types[ix] = json_type(value),
                Some(_) => {}
                None => {
                    names.push(key.clone());
                    types.push(json_type(value));
                }
            }
        }
    }
    names
        .into_iter()
        .zip(types)
        .map(|(name, data_type)| column(&name, data_type))
        .collect()
}

/// The result of a command that reports what it did: a status (`OK`), a count, or `nil` for
/// "nothing changed". A reply that carries a value instead is left to the caller to show.
fn mutation(name: &str, command: &[String], value: &Value) -> Option<MutationResult> {
    let summary = |n: i64| match name {
        "DEL" | "UNLINK" => format!("Deleted {n} key(s)"),
        "HDEL" => format!("Removed {n} hash field(s)"),
        "HSET" => format!("Hash field(s) set; {n} of them were new"),
        "SADD" => format!("Added {n} set member(s)"),
        "SREM" => format!("Removed {n} set member(s)"),
        "ZADD" => format!("Added {n} sorted-set member(s)"),
        "ZREM" => format!("Removed {n} sorted-set member(s)"),
        "XDEL" => format!("Deleted {n} stream entry(s)"),
        "XTRIM" => format!("Trimmed {n} stream entry(s)"),
        "EXPIRE" | "PEXPIRE" | "EXPIREAT" | "PEXPIREAT" | "PERSIST" => {
            format!("Applied to {n} key(s)")
        }
        other => format!("{other}: {n}"),
    };
    Some(match value {
        Value::Okay | Value::SimpleString(_) => MutationResult {
            affected_rows: 1,
            summary: match name {
                "MSET" => {
                    let keys = command.len().saturating_sub(1) / 2;
                    format!("Set {keys} key(s)")
                }
                other => format!("{other}: OK"),
            },
        },
        Value::Nil => MutationResult {
            affected_rows: 0,
            summary: format!("{name}: no change"),
        },
        Value::Int(n) => {
            let n = *n;
            // A push replies with the new length of the list, not with how much it added.
            let affected_rows = match name {
                "LPUSH" | "RPUSH" | "LPUSHX" | "RPUSHX" => {
                    u64::try_from(command.len().saturating_sub(2)).unwrap_or(0)
                }
                _ => u64::try_from(n).unwrap_or(0),
            };
            MutationResult {
                affected_rows,
                summary: summary(n),
            }
        }
        _ => return None,
    })
}

/// Lists a page of the keys of a container, each with its type, time to live and a bounded
/// preview of its value.
///
/// Keys come in the order `SCAN` returns them, which is stable for an unchanged keyspace but
/// not sorted; a page is the `offset`-th run of matching keys in that order.
pub(crate) async fn browse_object(
    driver: &RedisDriver,
    request: &BrowseRequest,
    policy: &ExecutionPolicy,
) -> Result<QueryResult> {
    let container = container_of(&request.container)?;
    let filter = filter_of(request.filter.as_deref());
    let limit = request.limit.max(1).min(policy.max_rows);
    let offset = request.offset;
    let wanted = offset.saturating_add(limit).saturating_add(1);
    let started = Instant::now();

    driver
        .within(
            Duration::from_millis(policy.timeout_ms),
            policy.timeout_ms,
            async {
                let mut keys: Vec<Vec<u8>> = Vec::new();
                let end = scan::scan_keys(
                    driver,
                    container,
                    filter,
                    keyspace::MAX_SCANNED_KEYS,
                    |key| {
                        keys.push(key);
                        keys.len() < wanted
                    },
                )
                .await?;
                let found = keys.len();
                let page: Vec<Vec<u8>> = keys.into_iter().skip(offset).take(limit).collect();

                let mut rows = Rows::new(
                    columns(&[
                        ("key", "string"),
                        ("type", "string"),
                        ("ttl", "int64"),
                        ("value", "string"),
                    ]),
                    limit,
                    ByteBudget::new(MAX_RESULT_BYTES),
                );
                for key in scan::describe_keys(driver, &page).await? {
                    let cells = vec![
                        key.key,
                        DataValue::String(key.kind),
                        DataValue::Int(key.ttl_seconds),
                        key.value,
                    ];
                    if !rows.keep(cells) {
                        break;
                    }
                }
                let (mut tabular, mut warnings, _) = rows.into_result(limit);

                // The total is only known when the keyspace was walked to its end.
                let mut complete = end == ScanEnd::Exhaustive && !tabular.truncated;
                if end == ScanEnd::Limit {
                    warnings.push(format!(
                        "Scan stopped after {} keys; narrow the pattern or filter",
                        keyspace::MAX_SCANNED_KEYS
                    ));
                }
                complete &= found <= offset.saturating_add(limit);
                tabular.truncated = !complete;
                tabular.total_rows = complete.then_some(u64::try_from(found).unwrap_or(u64::MAX));

                Ok(QueryResult {
                    statement_index: 0,
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    result: QueryResultKind::Tabular(tabular),
                    warnings,
                })
            },
        )
        .await
}

/// Keys of a container. The whole keyspace is `DBSIZE`; anything else is counted by walking
/// it once. A count may not be wrong, so the walk has no key limit and stops only when the
/// keyspace ends or the policy's deadline passes.
pub(crate) async fn count_rows(
    driver: &RedisDriver,
    name: &str,
    filter: Option<&str>,
    policy: &ExecutionPolicy,
) -> Result<u64> {
    let container = container_of(name)?;
    let filter = filter_of(filter);
    if container == ALL_KEYS && filter.is_none() {
        return driver
            .within(
                Duration::from_millis(policy.timeout_ms),
                policy.timeout_ms,
                async {
                    match driver.read(&redis::cmd("DBSIZE")).await? {
                        Value::Int(count) => u64::try_from(count)
                            .map_err(|_| QdxError::Query("unexpected reply to DBSIZE".into())),
                        _ => Err(QdxError::Query("unexpected reply to DBSIZE".into())),
                    }
                },
            )
            .await;
    }

    driver
        .within(
            Duration::from_millis(policy.timeout_ms),
            policy.timeout_ms,
            async {
                let mut count = 0u64;
                scan::scan_keys(driver, container, filter, usize::MAX, |_| {
                    count = count.saturating_add(1);
                    true
                })
                .await?;
                Ok(count)
            },
        )
        .await
}

/// The write a staged edit stands for, checked before anything is applied.
///
/// A Redis key is identified by its name alone and only a string value can be written inline;
/// any other shape is refused, so the batch is verified whole before its first write runs.
fn staged_write(driver: &RedisDriver, edit: &StagedEdit) -> Result<(String, String)> {
    let unsupported = |detail: String| QdxError::UnsupportedCapability(detail);
    ensure_namespace(driver, &edit.namespace)?;
    let [(_, DataValue::String(key))] = edit.primary_key.as_slice() else {
        return Err(unsupported(
            "a Redis key is identified by its name alone: the primary key must be exactly one \
             'key' column holding the key name"
                .into(),
        ));
    };
    if edit.column != "value" {
        return Err(unsupported(format!(
            "only the 'value' of a string key can be edited inline; column '{}' is not writable \
             here",
            truncate_utf8(&edit.column, MAX_ECHOED_NAME_BYTES)
        )));
    }
    if edit.container != ALL_KEYS && !keyspace::key_belongs(key, edit.container.trim()) {
        return Err(unsupported(
            "the key is not one of the container the edit was staged for".into(),
        ));
    }
    if edit.new_value.is_null() {
        return Err(unsupported(
            "a Redis string cannot be set to NULL; delete the key (DEL) instead".into(),
        ));
    }
    Ok((key.clone(), edit.new_value.to_display_string()))
}

/// Applies staged inline edits: each one sets a string key's value and keeps its time to live.
///
/// The value is sent as one argument, whatever it contains. A key that no longer holds a
/// string is left alone: replacing a hash or a list with a string is not what editing a cell
/// means. (`TYPE` and `SET` are two commands, so the check and the write are not atomic; the
/// window between them is one round trip.)
pub(crate) async fn apply_staged_edits(
    driver: &RedisDriver,
    edits: &[StagedEdit],
    policy: &ExecutionPolicy,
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
    let writes: Vec<(String, String)> = edits
        .iter()
        .map(|edit| staged_write(driver, edit))
        .collect::<Result<_>>()?;

    let deadline = Instant::now() + Duration::from_millis(policy.timeout_ms);
    let mut applied = 0u64;
    for (key, value) in &writes {
        let mut probe = redis::cmd("TYPE");
        probe.arg(key.as_str());
        let kind = match driver.execute(&probe, deadline, policy.timeout_ms).await? {
            Value::SimpleString(kind) => kind,
            _ => "none".into(),
        };
        if kind != "string" {
            return Err(QdxError::Query(format!(
                "key '{}' was not updated: it no longer holds a string (it is {} now)",
                truncate_utf8(key, MAX_ECHOED_NAME_BYTES),
                if kind == "none" {
                    "gone"
                } else {
                    kind.as_str()
                }
            )));
        }
        let mut set = redis::cmd("SET");
        set.arg(key.as_str()).arg(value.as_str()).arg("KEEPTTL");
        driver.execute(&set, deadline, policy.timeout_ms).await?;
        applied += 1;
    }

    Ok(MutationResult {
        affected_rows: applied,
        summary: format!("Set {applied} key(s), keeping their time to live"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{ConnectionProfile, DatabaseDriver, EnvironmentTag, SecretString, TlsMode};

    fn policy(readonly: bool) -> ExecutionPolicy {
        ExecutionPolicy {
            readonly,
            max_rows: 100,
            timeout_ms: 5_000,
        }
    }

    /// One command line, parsed exactly as the executor parses it.
    fn cmd(line: &str) -> Vec<String> {
        parse_and_validate_redis_commands(line, &policy(false))
            .unwrap()
            .remove(0)
    }

    fn reply(bytes: &[u8]) -> Value {
        redis::parse_redis_value(bytes).unwrap()
    }

    fn string(text: &str) -> DataValue {
        DataValue::String(text.into())
    }

    fn names(columns: &[ColumnMeta]) -> Vec<&str> {
        columns.iter().map(|column| column.name.as_str()).collect()
    }

    fn shape(command: &str, value: Value) -> (QueryResultKind, Vec<String>, ByteBudget) {
        let (shaped, budget) =
            shape_reply(&cmd(command), value, 100, ByteBudget::new(MAX_RESULT_BYTES)).unwrap();
        (shaped.kind, shaped.warnings, budget)
    }

    fn mutation_of(command: &str, value: Value) -> MutationResult {
        match shape(command, value).0 {
            QueryResultKind::Mutation(mutation) => mutation,
            other => panic!("expected a mutation result for {command}, got {other:?}"),
        }
    }

    fn tabular_of(command: &str, value: Value) -> TabularResult {
        match shape(command, value).0 {
            QueryResultKind::Tabular(tabular) => tabular,
            other => panic!("expected a tabular result for {command}, got {other:?}"),
        }
    }

    fn rows_of(command: &str, bytes: &[u8]) -> Vec<Vec<DataValue>> {
        tabular_of(command, reply(bytes)).rows
    }

    fn documents_of(command: &str, bytes: &[u8]) -> DocumentResult {
        match shape(command, reply(bytes)).0 {
            QueryResultKind::Documents(documents) => documents,
            other => panic!("expected documents for {command}, got {other:?}"),
        }
    }

    #[test]
    fn scalar_replies_are_one_value() {
        let ping = tabular_of("PING", reply(b"+PONG\r\n"));
        assert_eq!(names(&ping.columns), ["value"]);
        assert_eq!(ping.columns[0].data_type, "string");
        assert_eq!(ping.rows, vec![vec![string("PONG")]]);
        assert_eq!(ping.total_rows, Some(1));
        assert!(!ping.truncated);

        let size = tabular_of("DBSIZE", reply(b":42\r\n"));
        assert_eq!(size.columns[0].data_type, "int64");
        assert_eq!(size.rows, vec![vec![DataValue::Int(42)]]);

        let missing = tabular_of("GET absent", reply(b"$-1\r\n"));
        assert_eq!(missing.rows, vec![vec![DataValue::Null]]);
    }

    #[test]
    fn known_shapes_are_read_as_tables() {
        // `INFO` lines become (section, field, value) rows.
        let text = "# Server\r\nredis_version:7.2.6\r\n\r\n# Clients\r\nconnected_clients:3\r\n";
        let info = tabular_of(
            "INFO server",
            reply(format!("${}\r\n{text}\r\n", text.len()).as_bytes()),
        );
        assert_eq!(names(&info.columns), ["section", "field", "value"]);
        assert_eq!(
            info.rows,
            vec![
                vec![string("Server"), string("redis_version"), string("7.2.6")],
                vec![string("Clients"), string("connected_clients"), string("3")],
            ]
        );

        // A `nil` in an `MGET` can be read as the key it belongs to.
        assert_eq!(
            rows_of("MGET k1 k2", b"*2\r\n$-1\r\n$1\r\nv\r\n"),
            vec![
                vec![string("k1"), DataValue::Null],
                vec![string("k2"), string("v")]
            ]
        );
        // (An `MGET` always answers with an array, one entry per key.)
        assert_eq!(
            rows_of("MGET k", b"*1\r\n$-1\r\n"),
            vec![vec![string("k"), DataValue::Null]]
        );
        assert_eq!(
            names(&tabular_of("HMGET h a b", reply(b"*0\r\n")).columns),
            ["field", "value"]
        );

        // A flat reply is pairs for `HGETALL` and single values for `LRANGE`.
        let flat = b"*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$2\r\n22\r\n";
        assert_eq!(
            rows_of("HGETALL h", flat),
            vec![
                vec![string("a"), string("1")],
                vec![string("b"), string("22")]
            ]
        );
        assert_eq!(
            rows_of("LRANGE l 0 -1", flat),
            vec![
                vec![string("a")],
                vec![string("1")],
                vec![string("b")],
                vec![string("22")]
            ]
        );
        // ... and pairs for a sorted set only when scores were asked for.
        assert_eq!(
            names(&tabular_of("ZRANGE z 0 -1 WITHSCORES", reply(flat)).columns),
            ["member", "score"]
        );
        // Without scores, one member per row.
        let members = tabular_of("ZRANGE z 0 -1", reply(flat));
        assert_eq!(names(&members.columns), ["value"]);
        assert_eq!(
            members.rows.len(),
            4,
            "one row per element, not one JSON cell"
        );
        let keys = tabular_of("KEYS *", reply(flat));
        assert_eq!(keys.rows.len(), 4);

        let time = tabular_of(
            "TIME",
            reply(b"*2\r\n$10\r\n1719488000\r\n$6\r\n123456\r\n"),
        );
        assert_eq!(names(&time.columns), ["seconds", "microseconds"]);
    }

    #[test]
    fn scan_pages_repeat_their_cursor() {
        let scan = tabular_of(
            "SCAN 0 MATCH * COUNT 100",
            reply(b"*2\r\n$1\r\n7\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n"),
        );
        assert_eq!(names(&scan.columns), ["cursor", "key"]);
        assert_eq!(
            scan.rows,
            vec![
                vec![string("7"), string("a")],
                vec![string("7"), string("b")]
            ]
        );
        // An empty page still carries the cursor the caller needs to continue with.
        assert_eq!(
            rows_of("SCAN 7 MATCH * COUNT 100", b"*2\r\n$1\r\n0\r\n*0\r\n"),
            vec![vec![string("0"), DataValue::Null]]
        );
        // A field and a value per row; a partial group is padded, not dropped.
        assert_eq!(
            rows_of(
                "HSCAN h 0",
                b"*2\r\n$1\r\n0\r\n*3\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n"
            ),
            vec![
                vec![string("0"), string("a"), string("1")],
                vec![string("0"), string("b"), DataValue::Null],
            ]
        );
        assert_eq!(
            names(&tabular_of("ZSCAN z 0", reply(b"*2\r\n$1\r\n0\r\n*0\r\n")).columns),
            ["cursor", "member", "score"]
        );
        // A reply of the wrong shape is an error, never a silently empty table.
        for malformed in [b"$-1\r\n".as_slice(), b"$1\r\n0\r\n", b"*1\r\n$1\r\n0\r\n"] {
            assert!(
                shape_reply(&cmd("SCAN 0"), reply(malformed), 100, ByteBudget::new(1024)).is_err(),
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn streams_and_server_defined_replies_keep_their_structure() {
        let entries = tabular_of(
            "XRANGE s - +",
            reply(b"*1\r\n*2\r\n$15\r\n1719488000000-0\r\n*2\r\n$1\r\nf\r\n$1\r\nv\r\n"),
        );
        assert_eq!(names(&entries.columns), ["id", "fields"]);
        assert_eq!(
            entries.rows,
            vec![vec![
                string("1719488000000-0"),
                DataValue::Json(serde_json::json!({ "f": "v" }))
            ]]
        );

        // `XINFO STREAM` is a flat map on the wire: one document.
        let documents = documents_of(
            "XINFO STREAM s",
            b"*4\r\n$6\r\nlength\r\n:3\r\n$12\r\nentries-read\r\n:2\r\n",
        );
        assert_eq!(
            documents.documents,
            vec![serde_json::json!({ "length": 3, "entries-read": 2 })]
        );
        // Every key of the map becomes a column typed from its value. The order of the columns
        // is the document model's to choose (it follows how `serde_json` iterates a map, which
        // depends on the build), so they are checked by name rather than by position.
        let columns = &documents.inferred_columns;
        let mut inferred = names(columns);
        inferred.sort_unstable();
        assert_eq!(inferred, ["entries-read", "length"]);
        // The same reply projects to a table through the shared document model, each value
        // under its own column.
        let table = documents.to_tabular();
        assert_eq!(names(&table.columns), names(columns));
        assert_eq!(table.rows.len(), 1);
        for (column, value) in columns.iter().zip(&table.rows[0]) {
            let expected = match column.name.as_str() {
                "length" => 3,
                "entries-read" => 2,
                other => panic!("unexpected column {other}"),
            };
            assert_eq!(column.data_type, "int64", "{}", column.name);
            assert_eq!(*value, DataValue::Int(expected), "{}", column.name);
        }

        // A list of maps is a list of documents.
        let documents = documents_of(
            "XINFO GROUPS s",
            b"*1\r\n*4\r\n$4\r\nname\r\n$1\r\ng\r\n$9\r\nconsumers\r\n:2\r\n",
        );
        assert_eq!(
            documents.documents,
            vec![serde_json::json!({ "name": "g", "consumers": 2 })]
        );
        assert_eq!(documents.total_docs, Some(1));

        let documents = documents_of(
            "MEMORY STATS",
            b"*4\r\n$11\r\nused_memory\r\n:1\r\n$3\r\nn/a\r\n:2\r\n",
        );
        assert_eq!(
            documents.documents,
            vec![serde_json::json!({ "used_memory": 1, "n/a": 2 })]
        );

        // A reply too large for what is left of the budget is replaced by a marker that says so.
        let (Shaped { kind, .. }, _) = shape_reply(
            &cmd("XINFO STREAM s"),
            reply(b"*2\r\n$1\r\nk\r\n$1\r\nv\r\n"),
            100,
            ByteBudget::new(16),
        )
        .unwrap();
        let QueryResultKind::Documents(documents) = kind else {
            panic!("expected documents")
        };
        assert_eq!(documents.documents, vec![decode::truncation_marker(0)]);
    }

    #[test]
    fn writes_report_what_they_did_and_value_replies_show_the_value() {
        let (kind, warnings, _) = shape("SET k v", reply(b"+OK\r\n"));
        assert_eq!(
            kind,
            QueryResultKind::Mutation(MutationResult {
                affected_rows: 1,
                summary: "SET: OK".into()
            })
        );
        assert!(warnings.is_empty());

        // `SET ... NX` on an existing key does nothing.
        assert_eq!(
            mutation_of("SET k v NX", reply(b"$-1\r\n")),
            MutationResult {
                affected_rows: 0,
                summary: "SET: no change".into()
            }
        );
        // `SET ... GET` returns the old value, which is what the caller wants to see.
        assert!(matches!(
            shape("SET k v GET", reply(b"$-1\r\n")).0,
            QueryResultKind::Tabular(_)
        ));

        for (command, bytes, affected, summary) in [
            ("DEL a b", b":2\r\n".as_slice(), 2, "Deleted 2 key(s)"),
            (
                "HSET h a 1",
                b":1\r\n",
                1,
                "Hash field(s) set; 1 of them were new",
            ),
            ("EXPIRE k 60", b":1\r\n", 1, "Applied to 1 key(s)"),
            ("RPUSH l a b", b":5\r\n", 2, "RPUSH: 5"),
            ("MSET a 1 b 2", b"+OK\r\n", 1, "Set 2 key(s)"),
        ] {
            assert_eq!(
                mutation_of(command, reply(bytes)),
                MutationResult {
                    affected_rows: affected,
                    summary: summary.into()
                },
                "{command}"
            );
        }

        // A write whose reply is the value shows the value, never a row count.
        let incr = tabular_of("INCR counter", reply(b":5\r\n"));
        assert_eq!(incr.rows, vec![vec![DataValue::Int(5)]]);
        let xadd = tabular_of("XADD s * f v", reply(b"$15\r\n1719488000000-0\r\n"));
        assert_eq!(xadd.rows, vec![vec![string("1719488000000-0")]]);

        // An unrecognised command is shown as whatever it answered.
        assert_eq!(
            mutation_of("FUTURECMD a b", reply(b"+QUEUED\r\n")),
            MutationResult {
                affected_rows: 1,
                summary: "FUTURECMD: OK".into()
            }
        );
        let tabular = tabular_of("FUTURECMD a b", reply(b"*2\r\n$1\r\na\r\n$1\r\nb\r\n"));
        assert_eq!(
            tabular.rows,
            vec![vec![DataValue::Json(serde_json::json!(["a", "b"]))]]
        );
        assert_eq!(tabular.columns[0].data_type, "json");
    }

    #[test]
    fn rows_are_capped_and_the_budget_is_shared() {
        let five = || reply(b"*5\r\n$1\r\na\r\n$1\r\nb\r\n$1\r\nc\r\n$1\r\nd\r\n$1\r\ne\r\n");
        let (Shaped { kind, warnings }, _) =
            shape_reply(&cmd("SMEMBERS s"), five(), 2, ByteBudget::new(1024)).unwrap();
        let QueryResultKind::Tabular(tabular) = kind else {
            panic!("expected a tabular result")
        };
        assert_eq!(tabular.rows.len(), 2);
        assert!(tabular.truncated);
        assert_eq!(tabular.total_rows, None);
        assert_eq!(
            warnings,
            vec!["Result truncated at 2 row limit".to_string()]
        );

        // The budget comes back out of one command with what it kept taken off.
        let (_, _, left) = shape("SMEMBERS s", five());
        assert!(left.remaining() < MAX_RESULT_BYTES);

        let budget = ByteBudget::new(64);
        let (Shaped { kind, warnings }, _) =
            shape_reply(&cmd("SMEMBERS s"), five(), 100, budget).unwrap();
        let QueryResultKind::Tabular(tabular) = kind else {
            panic!("expected a tabular result")
        };
        assert!(tabular.truncated);
        assert!(tabular.rows.len() < 5);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("result-size limit"), "{warnings:?}");
    }

    /// What `execute_query` decides about one command before sending anything.
    fn bounded(line: &str, max_rows: usize) -> Result<Option<Sizing>> {
        let command: Vec<String> = line.split_whitespace().map(str::to_string).collect();
        ensure_bounded(&command, max_rows)
    }

    fn refusal_of(err: QdxError) -> String {
        match err {
            QdxError::Forbidden(detail) => detail,
            other => panic!("expected a refusal, got {other}"),
        }
    }

    fn refusal(line: &str, max_rows: usize) -> String {
        refusal_of(bounded(line, max_rows).unwrap_err())
    }

    fn is_refused(line: &str, max_rows: usize) -> bool {
        matches!(bounded(line, max_rows), Err(QdxError::Forbidden(_)))
    }

    fn sizing(line: &str) -> Sizing {
        bounded(line, 100).unwrap().expect("a command to size first")
    }

    #[test]
    fn keys_is_refused_in_favor_of_scan() {
        for line in ["KEYS *", "keys user:*"] {
            let detail = refusal(line, 100);
            assert!(detail.contains("SCAN"), "{line}: {detail}");
        }
        assert!(bounded("SCAN 0 MATCH user:* COUNT 100", 100).unwrap().is_none());
    }

    #[test]
    fn range_reads_are_bounded_by_their_indexes() {
        // A window of at most `max_rows` elements, however long the list is.
        for line in ["LRANGE l 0 99", "LRANGE l -10 9", "LRANGE l 9 0", "lrange l 5 5"] {
            assert!(bounded(line, 100).unwrap().is_none(), "{line}");
        }
        let detail = refusal("LRANGE l 0 100", 100);
        assert!(
            detail.contains("101 elements") && detail.contains("limit of 100"),
            "{detail}"
        );
        assert!(refusal("LRANGE l 0 9", 5).contains("10 elements"));

        // An end counted from the end reads as far as the list goes.
        for line in ["LRANGE l 0 -1", "LRANGE l -10 -1"] {
            let detail = refusal(line, 100);
            assert!(detail.contains("counts from the end"), "{line}: {detail}");
        }

        // A sorted set by rank is a window too.
        assert!(bounded("ZREVRANGE z 0 9 WITHSCORES", 10).unwrap().is_none());
        assert!(refusal("ZREVRANGE z 0 10", 10).contains("11 elements"));
        assert!(refusal("ZREVRANGE z 0 -1", 100).contains("counts from the end"));

        // A string is cut against the per-cell limit, whatever the row limit.
        let mib = decode::MAX_CELL_BYTES;
        assert!(bounded(&format!("GETRANGE k 0 {}", mib - 1), 1)
            .unwrap()
            .is_none());
        assert!(bounded("GETRANGE k -100 9", 1).unwrap().is_none());
        assert!(bounded("GETRANGE k 100 90", 1).unwrap().is_none());
        assert!(bounded("SUBSTR k 5 9", 1).unwrap().is_none());
        let detail = refusal(&format!("GETRANGE k 0 {mib}"), 1_000);
        assert!(detail.contains(&format!("{} bytes", mib + 1)), "{detail}");
        assert!(refusal("SUBSTR k 0 -1", 100).contains("counts from the end"));

        // What does not read as an index cannot be bounded, and is not sent.
        for line in [
            "LRANGE l 0 x",
            "LRANGE l 0",
            "LRANGE l",
            "LRANGE l 0 99999999999999999999",
        ] {
            assert!(is_refused(line, 100), "{line}");
        }
    }

    #[test]
    fn zrange_by_rank_is_a_window_and_by_score_needs_a_limit() {
        for line in [
            "ZRANGE z 0 9",
            "ZRANGE z 0 9 WITHSCORES",
            "ZRANGE z 0 9 REV",
            "ZRANGE z -5 9",
        ] {
            assert!(bounded(line, 10).unwrap().is_none(), "{line}");
        }
        assert!(refusal("ZRANGE z 0 10", 10).contains("11 elements"));
        assert!(refusal("ZRANGE z 0 -1", 100).contains("counts from the end"));
        // With REV the ranks are counted from the top: both must be plain indexes.
        assert!(refusal("ZRANGE z -5 9 REV", 100).contains("REV"));
        assert!(refusal("ZRANGE z 0 10 REV", 10).contains("11 elements"));

        // By score or by lex no rank bounds the read, so LIMIT must.
        for line in [
            "ZRANGE z -inf +inf BYSCORE",
            "ZRANGE z - + BYLEX",
            "ZRANGE z 0 100 BYSCORE",
        ] {
            let detail = refusal(line, 100);
            assert!(detail.contains("LIMIT"), "{line}: {detail}");
        }
        for line in [
            "ZRANGE z -inf +inf BYSCORE LIMIT 0 100",
            "ZRANGE z -inf +inf BYSCORE REV LIMIT 50 10 WITHSCORES",
            "ZRANGE z - + BYLEX LIMIT 0 0",
        ] {
            assert!(bounded(line, 100).unwrap().is_none(), "{line}");
        }
        assert!(refusal("ZRANGE z -inf +inf BYSCORE LIMIT 0 101", 100).contains("101"));
        // A negative count reads every member from the offset on.
        assert!(refusal("ZRANGE z -inf +inf BYSCORE LIMIT 0 -1", 100).contains("-1"));

        // What the server would reject as syntax, or take the last of, is not sent.
        for line in [
            "ZRANGE z 0 9 LIMIT 0 5",
            "ZRANGE z 0 9 BOGUS",
            "ZRANGE z 0 9 BYSCORE BYLEX LIMIT 0 5",
            "ZRANGE z 0 9 REV REV",
            "ZRANGE z 0 9 BYSCORE LIMIT 0 5 LIMIT 0 999",
            "ZRANGE z 0 9 BYSCORE LIMIT 0",
            "ZRANGE z 0 9 BYSCORE LIMIT 0 x",
            "ZRANGE z",
        ] {
            assert!(is_refused(line, 100), "{line}");
        }

        // The older spelling of the same read is bounded the same way.
        assert!(refusal("ZRANGEBYSCORE z -inf +inf", 100).contains("LIMIT"));
        assert!(refusal("ZRANGEBYSCORE z 0 100", 100).contains("LIMIT"));
        for line in [
            "ZRANGEBYSCORE z -inf +inf LIMIT 0 100 WITHSCORES",
            "ZREVRANGEBYSCORE z +inf -inf WITHSCORES LIMIT 10 100",
        ] {
            assert!(bounded(line, 100).unwrap().is_none(), "{line}");
        }
        assert!(refusal("ZRANGEBYSCORE z -inf +inf LIMIT 0 -1", 100).contains("-1"));
        assert!(refusal("ZRANGEBYSCORE z -inf +inf LIMIT 0 101", 100).contains("101"));
        assert!(is_refused("ZRANGEBYSCORE z 0 1 BYSCORE", 100));
    }

    #[test]
    fn stream_ranges_need_a_count_within_the_row_limit() {
        let detail = refusal("XRANGE s - +", 100);
        assert!(detail.contains("COUNT"), "{detail}");
        for line in [
            "XRANGE s - + COUNT 100",
            "XRANGE s 1526919030474-55 + COUNT 10",
            "XREVRANGE s + - COUNT 10",
        ] {
            assert!(bounded(line, 100).unwrap().is_none(), "{line}");
        }
        // Over the row limit, zero, or negative: none of them is a bound qdx can rely on.
        for count in ["101", "1000000", "0", "-1"] {
            let detail = refusal(&format!("XRANGE s - + COUNT {count}"), 100);
            assert!(detail.contains("COUNT"), "{count}: {detail}");
        }
        // COUNT takes a number, and is the only option.
        assert!(is_refused("XRANGE s - + COUNT x", 100));
        assert!(is_refused("XRANGE s - + LIMIT 10", 100));
        assert!(is_refused("XRANGE s - + COUNT", 100));
        assert!(is_refused("XRANGE s", 100));
    }

    #[test]
    fn multi_key_reads_name_a_bounded_number_of_keys() {
        let keys = |count: usize| {
            let names: Vec<String> = (1..=count).map(|n| format!("k{n}")).collect();
            format!("MGET {}", names.join(" "))
        };
        assert!(bounded(&keys(100), 100).unwrap().is_none());
        // 1000 is the most, however high the row limit is.
        assert!(bounded(&keys(1_000), 5_000).unwrap().is_none());
        let detail = refusal(&keys(1_001), 5_000);
        assert!(detail.contains("1001 keys") && detail.contains("1000"), "{detail}");
        // Below that, the row limit decides.
        let detail = refusal(&keys(3), 2);
        assert!(detail.contains("3 keys") && detail.contains("of 2"), "{detail}");
        // A hash's fields are counted the same way.
        assert!(bounded("HMGET h a b", 2).unwrap().is_none());
        let detail = refusal("HMGET h a b c", 2);
        assert!(detail.contains("3 fields"), "{detail}");
    }

    #[test]
    fn whole_collections_are_sized_before_they_are_fetched() {
        assert_eq!(sizing("HGETALL h"), Sizing::Hash("h".into()));
        assert_eq!(sizing("hkeys h"), Sizing::Hash("h".into()));
        assert_eq!(sizing("HVALS h"), Sizing::Hash("h".into()));
        assert_eq!(sizing("SMEMBERS s"), Sizing::Set("s".into()));
        assert_eq!(sizing("GET k"), Sizing::String("k".into()));
        assert_eq!(sizing("HGETALL h").args(), vec!["HLEN".to_string(), "h".to_string()]);
        assert_eq!(sizing("SMEMBERS s").args(), vec!["SCARD".to_string(), "s".to_string()]);
        assert_eq!(sizing("GET k").args(), vec!["STRLEN".to_string(), "k".to_string()]);

        // A read bounded by its own arguments is not sized, nor is anything else.
        for line in [
            "HGET h f",
            "SCAN 0",
            "PING",
            "LRANGE l 0 9",
            "GETRANGE k 0 9",
            "SET k v",
        ] {
            assert!(bounded(line, 100).unwrap().is_none(), "{line}");
        }
        // A command too short to name its key is refused, as is an empty one.
        assert!(is_refused("HGETALL", 100));
        assert!(is_refused("", 100));

        // The sizing command answers with a size; one over the limit refuses the read.
        let hash = sizing("HGETALL h");
        assert!(hash.ensure_within(Value::Int(100), 100).is_ok());
        let detail = refusal_of(hash.ensure_within(Value::Int(101), 100).unwrap_err());
        assert!(detail.contains("101 fields") && detail.contains("HSCAN"), "{detail}");
        // The limit is the policy's.
        assert!(hash.ensure_within(Value::Int(101), 1_000).is_ok());
        // A long key is cut short in the message.
        let wide = format!("HGETALL {}", "k".repeat(500));
        let detail = refusal_of(sizing(&wide).ensure_within(Value::Int(101), 100).unwrap_err());
        assert!(detail.len() < 200, "{detail}");

        // Whatever is not a size refuses the read: negative, or not a number at all.
        for reply in [
            Value::Int(-1),
            Value::Nil,
            Value::BulkString(b"5".to_vec()),
            Value::Array(Vec::new()),
        ] {
            let err = hash.ensure_within(reply, 100).unwrap_err();
            assert!(matches!(err, QdxError::Forbidden(_)));
        }

        let set = sizing("SMEMBERS s");
        assert!(set.ensure_within(Value::Int(100), 100).is_ok());
        let detail = refusal_of(set.ensure_within(Value::Int(5_000), 100).unwrap_err());
        assert!(detail.contains("5000 members") && detail.contains("SSCAN"), "{detail}");

        // A string is measured against the per-cell limit, whatever the row limit.
        let whole = sizing("GET k");
        let mib = i64::try_from(decode::MAX_CELL_BYTES).unwrap();
        assert!(whole.ensure_within(Value::Int(mib), 1).is_ok());
        let detail = refusal_of(whole.ensure_within(Value::Int(mib + 1), 1_000).unwrap_err());
        assert!(detail.contains("GETRANGE"), "{detail}");
    }

    #[test]
    fn unbounded_reads_are_refused_before_anything_is_sent() {
        let driver = driver();
        for query in [
            "KEYS *",
            "GET a\nLRANGE l 0 -1",
            "PING\nHGETALL h\nXRANGE s - +",
        ] {
            let run = futures::executor::block_on(execute_query(&driver, query, &policy(false)));
            let err = match run {
                Err(err) => err,
                Ok(_) => panic!("{query:?} should have been refused"),
            };
            assert!(matches!(err, QdxError::Forbidden(_)), "{query:?}: {err}");
        }
    }

    fn driver() -> RedisDriver {
        let profile = ConnectionProfile {
            name: "cache".into(),
            driver: qdx_core::DriverKind::Redis,
            env: EnvironmentTag::Local,
            readonly: false,
            show_all_databases: false,
            host: "127.0.0.1".into(),
            port: Some(6379),
            database: Some("0".into()),
            username: None,
            tls_mode: TlsMode::Disable,
            secret_key: String::new(),
            remote: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        };
        let secret = SecretString::new("redis://127.0.0.1:6379/0");
        futures::executor::block_on(RedisDriver::connect(&profile, &secret)).unwrap()
    }

    fn edit(
        namespace: &str,
        container: &str,
        key: DataValue,
        column: &str,
        new_value: DataValue,
    ) -> StagedEdit {
        StagedEdit {
            id: uuid::Uuid::new_v4(),
            namespace: namespace.into(),
            container: container.into(),
            primary_key: vec![("key".into(), key)],
            column: column.into(),
            old_value: DataValue::Null,
            new_value,
        }
    }

    #[test]
    fn staged_edits_must_target_a_string_key_of_their_own_container() {
        let driver = driver();
        let key = DataValue::String("users:1".into());
        assert_eq!(
            staged_write(
                &driver,
                &edit("0", "users", key.clone(), "value", string("new"))
            )
            .unwrap(),
            ("users:1".to_string(), "new".to_string())
        );
        assert_eq!(
            staged_write(
                &driver,
                &edit("0", "*", key.clone(), "value", DataValue::Int(7))
            )
            .unwrap(),
            ("users:1".to_string(), "7".to_string())
        );

        // Another database than the connection is bound to.
        let err = staged_write(
            &driver,
            &edit("2", "users", key.clone(), "value", string("x")),
        )
        .unwrap_err();
        assert!(matches!(err, QdxError::Forbidden(_)), "{err}");
        // Any other shape of key or column.
        let foreign_key = StagedEdit {
            primary_key: vec![("id".into(), DataValue::Int(1))],
            ..edit("0", "users", key.clone(), "value", string("x"))
        };
        for bad in [
            foreign_key,
            edit("0", "users", key.clone(), "type", string("hash")),
            edit("0", "users", key.clone(), "ttl", DataValue::Int(5)),
            edit("0", "orders", key.clone(), "value", string("x")),
            edit("0", "users", key.clone(), "value", DataValue::Null),
        ] {
            let err = staged_write(&driver, &bad).unwrap_err();
            assert!(matches!(err, QdxError::UnsupportedCapability(_)), "{err}");
        }
        // A key shown as opaque bytes can never be addressed by a staged edit.
        let binary = DataValue::Bytes(b"users:\xff".to_vec());
        assert!(staged_write(&driver, &edit("0", "users", binary, "value", string("x"))).is_err());

        assert!(ensure_namespace(&driver, "").is_ok());
        assert!(ensure_namespace(&driver, " 0 ").is_ok());
        assert!(ensure_namespace(&driver, "1").is_err());
    }

    #[test]
    fn select_is_refused_unless_the_profile_reaches_other_databases() {
        let driver = driver();
        assert!(ensure_select_allowed(&driver, &cmd("GET k")).is_ok());
        let err = ensure_select_allowed(&driver, &cmd("select 2")).unwrap_err();
        assert!(matches!(err, QdxError::Forbidden(_)), "{err}");

        // Readonly mode refuses it whatever the profile says.
        assert!(parse_and_validate_redis_commands("SELECT 2", &policy(true)).is_err());
        assert_eq!(
            driver.capabilities(),
            qdx_core::DriverCapabilities::KEY_VALUE
        );
    }
}
