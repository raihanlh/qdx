//! Running Redis command batches, and browsing and counting the keys of a container.
//!
//! A command is sent only once its read is known to stay within the policy: from its
//! arguments where they fix its size, and from sizing commands the server answers first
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
    /// `STRLEN` for each key of `MGET`, checked against `MAX_RESULT_BYTES`.
    Strings(Vec<String>),
    /// `HSTRLEN` before the value of one field of a hash is fetched.
    Field { key: String, field: String },
    /// `HSTRLEN` for each field of `HMGET`, checked against `MAX_RESULT_BYTES`.
    Fields { key: String, fields: Vec<String> },
    /// `SCARD` of every set an algebra of sets is computed from, before its reply is fetched:
    /// the reply holds at most as many members as all of them together.
    Sets(Vec<String>),
    /// `ZCARD` of every sorted set an algebra of them is computed from, likewise.
    SortedSets(Vec<String>),
    /// `MEMORY USAGE` of each collection key checked against `MAX_RESULT_BYTES`.
    Memory(Vec<String>),
}

impl Sizing {
    /// Checks every probe for this sizing rule: count probes first (when applicable), plus
    /// `MEMORY USAGE` byte probes against `MAX_RESULT_BYTES` so collection reads cannot buffer
    /// arbitrarily large elements before `shape_reply` trims them (`F-5f150793e4`).
    async fn check(
        &self,
        driver: &RedisDriver,
        deadline: Instant,
        timeout_ms: u64,
        max_rows: usize,
    ) -> Result<()> {
        let mut total = 0usize;
        for probe in self.probes() {
            let size = driver
                .execute(&command(&probe), deadline, timeout_ms)
                .await?;
            let bytes = match (self, size) {
                (Self::Memory(_), Value::Nil) => 0,
                (_, other) => self.measured(other)?,
            };
            total = total.saturating_add(bytes);
        }
        self.ensure_within(total, max_rows)?;

        // For count-measured collections, also cap total engine memory bytes at MAX_RESULT_BYTES.
        let mem_keys: Option<Vec<&str>> = match self {
            Self::Hash(k) | Self::Set(k) => Some(vec![k.as_str()]),
            Self::Sets(ks) | Self::SortedSets(ks) => {
                Some(ks.iter().map(String::as_str).collect())
            }
            Self::String(_) | Self::Strings(_) | Self::Field { .. } | Self::Fields { .. } | Self::Memory(_) => None,
        };
        if let Some(keys) = mem_keys {
            let mut mem_total = 0usize;
            for key in keys {
                let probe = vec!["MEMORY".to_string(), "USAGE".to_string(), key.to_string()];
                let reply = driver
                    .execute(&command(&probe), deadline, timeout_ms)
                    .await?;
                let bytes = match reply {
                    Value::Nil => 0,
                    Value::Int(n) => usize::try_from(n).map_err(|_| self.unreadable())?,
                    _ => return Err(self.unreadable()),
                };
                mem_total = mem_total.saturating_add(bytes);
            }
            if mem_total > decode::MAX_RESULT_BYTES {
                return Err(refused(format!(
                    "{} use(s) {mem_total} bytes, over the {} MiB result-size limit",
                    self.subject(),
                    decode::MAX_RESULT_BYTES / (1024 * 1024)
                )));
            }
        }
        Ok(())
    }
    /// The sizing commands to run first, in order: one for each collection measured.
    fn probes(&self) -> Vec<Vec<String>> {
        let probe = |name: &str, key: &str| vec![name.to_string(), key.to_string()];
        match self {
            Self::Hash(key) => vec![probe("HLEN", key.as_str())],
            Self::Set(key) => vec![probe("SCARD", key.as_str())],
            Self::String(key) => vec![probe("STRLEN", key.as_str())],
            Self::Strings(keys) => keys.iter().map(|key| probe("STRLEN", key.as_str())).collect(),
            Self::Field { key, field } => {
                vec![vec!["HSTRLEN".into(), key.clone(), field.clone()]]
            }
            Self::Fields { key, fields } => fields
                .iter()
                .map(|field| vec!["HSTRLEN".into(), key.clone(), field.clone()])
                .collect(),
            Self::Sets(keys) => keys.iter().map(|key| probe("SCARD", key.as_str())).collect(),
            Self::SortedSets(keys) => keys.iter().map(|key| probe("ZCARD", key.as_str())).collect(),
            Self::Memory(keys) => keys
                .iter()
                .map(|key| vec!["MEMORY".into(), "USAGE".into(), key.clone()])
                .collect(),
        }
    }

    /// One sizing command's reply as a size: a plain non-negative integer. Anything else means
    /// the size is not known, so the read is refused.
    fn measured(&self, reply: Value) -> Result<usize> {
        match reply {
            Value::Int(size) => usize::try_from(size).map_err(|_| self.unreadable()),
            _ => Err(self.unreadable()),
        }
    }

    /// Checks the sizes the sizing commands reported, added together: what is read is within
    /// what the policy allows to be fetched whole, or the read is refused.
    fn ensure_within(&self, total: usize, max_rows: usize) -> Result<()> {
        let (verb, unit, instead, limit) = match self {
            Self::Hash(_) => ("has", "fields", Some("HSCAN"), max_rows),
            Self::Set(_) => ("has", "members", Some("SSCAN"), max_rows),
            Self::String(_) => ("has", "bytes", Some("GETRANGE"), decode::MAX_CELL_BYTES),
            Self::Strings(_) | Self::Fields { .. } => {
                ("have", "bytes", None, decode::MAX_RESULT_BYTES)
            }
            // One value is measured against the per-cell limit, whatever the row limit.
            Self::Field { .. } => ("has", "bytes", None, decode::MAX_CELL_BYTES),
            // An algebra of collections is as large as all of them together.
            Self::Sets(_) | Self::SortedSets(_) => ("have", "members", None, max_rows),
            Self::Memory(_) => ("use", "bytes", None, decode::MAX_RESULT_BYTES),
        };
        if total <= limit {
            return Ok(());
        }
        let instead = instead.map_or_else(String::new, |command| {
            format!("; read it with {command} instead")
        });
        Err(refused(format!(
            "{} {verb} {total} {unit}, over the limit of {limit}{instead}",
            self.subject()
        )))
    }

    /// What is measured, as a refusal names it.
    fn subject(&self) -> String {
        match self {
            Self::Hash(key) => format!("the hash '{}'", truncate_utf8(key, MAX_ECHOED_NAME_BYTES)),
            Self::Set(key) => format!("the set '{}'", truncate_utf8(key, MAX_ECHOED_NAME_BYTES)),
            Self::String(key) => {
                format!("the string '{}'", truncate_utf8(key, MAX_ECHOED_NAME_BYTES))
            }
            Self::Strings(keys) => format!("the strings {}", listed(keys)),
            Self::Field { key, field } => format!(
                "field '{}' of the hash '{}'",
                truncate_utf8(field, MAX_ECHOED_NAME_BYTES),
                truncate_utf8(key, MAX_ECHOED_NAME_BYTES)
            ),
            Self::Fields { key, fields } => format!(
                "fields {} of the hash '{}'",
                listed(fields),
                truncate_utf8(key, MAX_ECHOED_NAME_BYTES)
            ),
            Self::Sets(keys) => format!("the sets {}", listed(keys)),
            Self::SortedSets(keys) => format!("the sorted sets {}", listed(keys)),
            Self::Memory(keys) => format!("the keys {}", listed(keys)),
        }
    }

    fn unreadable(&self) -> QdxError {
        refused(format!(
            "the size of {} could not be read, so it was not fetched",
            self.subject()
        ))
    }
}

/// The keys a command names, for a refusal: the first few by name, then how many more there
/// are, so that a long command does not make a long message.
fn listed(keys: &[String]) -> String {
    const SHOWN: usize = 3;
    let named: Vec<String> = keys
        .iter()
        .take(SHOWN)
        .map(|key| format!("'{}'", truncate_utf8(key, MAX_ECHOED_NAME_BYTES)))
        .collect();
    let mut listed = named.join(", ");
    let more = keys.len().saturating_sub(SHOWN);
    if more > 0 {
        listed.push_str(&format!(" and {more} more"));
    }
    listed
}

/// A refusal for an argument that is not an option qdx can bound, or that repeats one: the
/// server rejects the first outright, and may take the last of the second.
fn refused_option(name: &str, arg: &str) -> QdxError {
    refused(format!(
        "{name} was refused: '{}' is not an option qdx can bound, or repeats one",
        truncate_utf8(arg, MAX_ECHOED_NAME_BYTES)
    ))
}

/// A `COUNT` that keeps a read within the row limit: from 1 to `max_rows`. Zero and a negative
/// count are refused, since the server reads those as "however many there are", or waits for
/// them to come. A read that names no count (`None`) returns a single element, which the limit
/// still has to allow.
fn ensure_count(name: &str, what: &str, count: Option<i64>, max_rows: usize) -> Result<()> {
    let most = i64::try_from(max_rows).unwrap_or(i64::MAX);
    match count {
        Some(count) if (1..=most).contains(&count) => Ok(()),
        Some(count) => Err(refused(format!(
            "{name} was refused: {what} {count} is not between 1 and {max_rows}"
        ))),
        None if most >= 1 => Ok(()),
        None => Err(refused(format!(
            "{name} was refused: the one element it returns is over the limit of {max_rows}"
        ))),
    }
}

/// A read of some of a collection's elements, as `LPOP key [count]` and `SRANDMEMBER key
/// [count]` are: one element without a count, at most `count` with one, and nothing after it
/// but `tail`, the command's own `WITHVALUES` or `WITHSCORES`.
fn ensure_counted(command: &[String], tail: &[&str], max_rows: usize) -> Result<()> {
    let name = command[0].to_ascii_uppercase();
    argument(command, 1)?;
    let count = command.get(2).map(|count| integer(&name, count)).transpose()?;
    match command.get(3..) {
        None | Some([]) => {}
        Some([flag]) if tail.iter().any(|with| with.eq_ignore_ascii_case(flag)) => {}
        Some([flag]) => return Err(refused_option(&name, flag)),
        Some(_) => {
            return Err(refused(format!(
                "{name} was refused: it has arguments past its count that qdx cannot bound"
            )));
        }
    }
    ensure_count(&name, "COUNT", count, max_rows)
}

/// The keys a `ZUNION`, `ZINTER` or `ZDIFF` names. Each says first how many keys follow, with
/// the options after them, so that number is read as the server reads it: the sets measured
/// are the ones the server computes from.
fn algebra_keys(command: &[String]) -> Result<Vec<String>> {
    let name = command[0].to_ascii_uppercase();
    let numkeys = integer(&name, argument(command, 1)?)?;
    let given = command.len().saturating_sub(2);
    let named = usize::try_from(numkeys).unwrap_or(usize::MAX);
    if named == 0 || named > given {
        return Err(refused(format!(
            "{name} was refused: it names {numkeys} keys but gives {given}; qdx measures every \
             set it would compute from before sending it"
        )));
    }
    Ok(command[2..2 + named].to_vec())
}

/// Validates a `SCAN`-family `MATCH` pattern so the server cannot stall on backtracking
/// globs (`F-7d920bfced`): at most 64 bytes, no `?`/`[`/`]`/`\`, and `*` only as the single
/// trailing character (plain prefix match).
pub(crate) fn ensure_safe_scan_match(name: &str, pattern: &str) -> Result<()> {
    const MAX_SCAN_MATCH_BYTES: usize = 64;
    if pattern.len() > MAX_SCAN_MATCH_BYTES {
        return Err(refused(format!(
            "{name} was refused: MATCH pattern exceeds {MAX_SCAN_MATCH_BYTES} bytes"
        )));
    }
    if pattern.contains(['?', '[', ']', '\\']) {
        return Err(refused(format!(
            "{name} was refused: MATCH pattern may not contain '?', '[', ']', or '\\'"
        )));
    }
    if let Some(pos) = pattern.find('*')
        && pos != pattern.len() - 1
    {
        return Err(refused(format!(
            "{name} was refused: MATCH pattern allows '*' only as a single trailing wildcard"
        )));
    }
    Ok(())
}

/// `SCAN`, and `SSCAN`, `HSCAN` and `ZSCAN` over one key: a page of a collection per call.
///
/// A page is as long as the server chooses, and only `COUNT` says how long, so a count within
/// the row limit is required. It is a hint, which the server overshoots for a collection small
/// enough to come back in one page, so the page is trimmed on arrival as every reply is; but
/// it keeps a large one from being sent whole. The options are read as the server reads them,
/// each taking the argument after it; anything else is refused, an option given twice
/// included, since of two counts the server takes the last.
fn ensure_scan_bounded(command: &[String], max_rows: usize) -> Result<()> {
    let name = command[0].to_ascii_uppercase();
    // `SCAN` pages the whole database; the others page one key, which comes before the cursor.
    let from = if name == "SCAN" { 2 } else { 3 };
    argument(command, from - 1)?;
    let mut count = None;
    let mut matched = false;
    let mut typed = false;
    let mut no_values = false;
    let mut index = from;
    while let Some(arg) = command.get(index) {
        match arg.to_ascii_uppercase().as_str() {
            "COUNT" if count.is_none() => {
                count = Some(integer(&name, argument(command, index + 1)?)?);
                index += 1;
            }
            "MATCH" if !matched => {
                let pattern = argument(command, index + 1)?;
                ensure_safe_scan_match(&name, pattern)?;
                matched = true;
                index += 1;
            }
            // `TYPE` is `SCAN`'s alone, and `NOVALUES` `HSCAN`'s.
            "TYPE" if name == "SCAN" && !typed => {
                argument(command, index + 1)?;
                typed = true;
                index += 1;
            }
            "NOVALUES" if name == "HSCAN" && !no_values => no_values = true,
            _ => return Err(refused_option(&name, arg)),
        }
        index += 1;
    }
    let Some(count) = count else {
        return Err(refused(format!(
            "{name} was refused: without COUNT a page is as long as the server chooses, with no \
             limit; add COUNT n, with n at most {max_rows}"
        )));
    };
    ensure_count(&name, "COUNT", Some(count), max_rows)
}

/// `XREAD [COUNT count] [BLOCK ms] STREAMS key [key ...] id [id ...]`, and `XREADGROUP`, which
/// names its group and consumer first and may say `NOACK`.
///
/// Without `COUNT` every entry from each ID on is returned, and a negative count is the same,
/// since the server reads it as no limit. `BLOCK` would hold the shared connection until an
/// entry arrives, so it is refused whatever the count. Each stream named is read with the
/// same count, so all of them together have to fit the row limit.
fn ensure_xread_bounded(command: &[String], max_rows: usize) -> Result<()> {
    let name = command[0].to_ascii_uppercase();
    let group = name == "XREADGROUP";
    let mut count = None;
    let mut in_group = false;
    let mut noack = false;
    let mut streams = None;
    let mut index = 1;
    while streams.is_none() {
        let Some(arg) = command.get(index) else {
            break;
        };
        match arg.to_ascii_uppercase().as_str() {
            "BLOCK" => {
                return Err(refused(format!(
                    "{name} was refused: BLOCK would hold this connection until an entry \
                     arrives; leave it out and page with COUNT n, with n at most {max_rows}"
                )));
            }
            "COUNT" if count.is_none() => {
                count = Some(integer(&name, argument(command, index + 1)?)?);
                index += 1;
            }
            "GROUP" if group && !in_group => {
                argument(command, index + 1)?;
                argument(command, index + 2)?;
                in_group = true;
                index += 2;
            }
            "NOACK" if group && !noack => noack = true,
            "STREAMS" => streams = Some(index + 1),
            _ => return Err(refused_option(&name, arg)),
        }
        index += 1;
    }
    let Some(streams) = streams else {
        return Err(refused(format!(
            "{name} was refused: it names no STREAMS to read from"
        )));
    };
    // Every key has an ID after it.
    argument(command, streams)?;
    argument(command, streams + 1)?;
    let named = (command.len() - streams) / 2;
    let Some(count) = count else {
        return Err(refused(format!(
            "{name} was refused: without COUNT it returns every entry from each ID on, with no \
             limit; add COUNT n, with n at most {max_rows}"
        )));
    };
    ensure_count(&name, "COUNT", Some(count), max_rows)?;
    let total = count.saturating_mul(i64::try_from(named).unwrap_or(i64::MAX));
    if total > i64::try_from(max_rows).unwrap_or(i64::MAX) {
        return Err(refused(format!(
            "{name} was refused: COUNT {count} over {named} streams returns up to {total} \
             entries, over the limit of {max_rows}"
        )));
    }
    Ok(())
}

/// `SORT key [BY pattern] [LIMIT offset count] [GET pattern ...] [ASC | DESC] [ALPHA] [STORE
/// key]`, and `SORT_RO`, the same without `STORE`.
///
/// Without `LIMIT` the whole collection comes back, so one is required, with a count the row
/// limit allows; the offset only skips elements. The options are read as the server reads
/// them, each taking the arguments after it, and a second `LIMIT`, of which the server would
/// take the last, is refused.
fn ensure_sort_bounded(command: &[String], max_rows: usize) -> Result<()> {
    let name = command[0].to_ascii_uppercase();
    argument(command, 1)?;
    let mut limit = None;
    let mut index = 2;
    while let Some(arg) = command.get(index) {
        match arg.to_ascii_uppercase().as_str() {
            "LIMIT" if limit.is_none() => {
                integer(&name, argument(command, index + 1)?)?;
                limit = Some(integer(&name, argument(command, index + 2)?)?);
                index += 2;
            }
            // Each takes the argument after it for its own.
            "BY" | "GET" | "STORE" => {
                argument(command, index + 1)?;
                index += 1;
            }
            "ASC" | "DESC" | "ALPHA" => {}
            _ => return Err(refused_option(&name, arg)),
        }
        index += 1;
    }
    let Some(count) = limit else {
        return Err(refused(format!(
            "{name} was refused: without LIMIT it returns the whole collection, with no limit; \
             add LIMIT offset count, with count at most {max_rows}"
        )));
    };
    ensure_count(&name, "LIMIT count", Some(count), max_rows)
}

/// Checks, from its arguments alone, that a command cannot read more than the policy allows.
///
/// Every reply is capped and trimmed once decoded, but by then the server has already built
/// and sent the whole of it. A read whose size is fixed by its arguments is refused here when
/// that size is over the limit; one that would fetch a whole collection, or a value, comes
/// back with the [`Sizing`] commands to run first. Anything that cannot be read with
/// certainty is refused.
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
            if matches!(name.as_str(), "LRANGE" | "ZREVRANGE") {
                Ok(Some(Sizing::Memory(vec![key.to_string()])))
            } else {
                Ok(None)
            }
        }
        "ZRANGE" | "ZRANGEBYSCORE" | "ZREVRANGEBYSCORE" => {
            ensure_zrange_bounded(command, max_rows)?;
            Ok(Some(Sizing::Memory(vec![argument(command, 1)?.to_string()])))
        }
        "XRANGE" | "XREVRANGE" => {
            let key = argument(command, 1)?.to_string();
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
            ensure_count(&name, "COUNT", Some(count), max_rows)?;
            Ok(Some(Sizing::Memory(vec![key])))
        }
        "MGET" | "HMGET" => {
            let (first_named, named) = if name == "MGET" {
                argument(command, 1)?;
                (1, "keys")
            } else {
                argument(command, 1)?;
                argument(command, 2)?;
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
            if name == "MGET" {
                Ok(Some(Sizing::Strings(command[1..].to_vec())))
            } else {
                Ok(Some(Sizing::Fields {
                    key: command[1].clone(),
                    fields: command[2..].to_vec(),
                }))
            }
        }
        "HGETALL" | "HKEYS" | "HVALS" => Ok(Some(Sizing::Hash(argument(command, 1)?.to_string()))),
        "SMEMBERS" => Ok(Some(Sizing::Set(argument(command, 1)?.to_string()))),
        "GET" => Ok(Some(Sizing::String(argument(command, 1)?.to_string()))),
        // Each of these replies with the whole of the old value of the key, as `GET` does.
        "GETDEL" | "GETEX" | "GETSET" => {
            Ok(Some(Sizing::String(argument(command, 1)?.to_string())))
        }
        "HGET" => {
            let key = argument(command, 1)?.to_string();
            let field = argument(command, 2)?.to_string();
            Ok(Some(Sizing::Field { key, field }))
        }
        // An algebra of collections is as large as all of them together, so each is measured.
        "SDIFF" | "SUNION" | "SINTER" => {
            argument(command, 1)?;
            Ok(Some(Sizing::Sets(command[1..].to_vec())))
        }
        "ZDIFF" | "ZUNION" | "ZINTER" => Ok(Some(Sizing::SortedSets(algebra_keys(command)?))),
        "DUMP" => Err(refused(
            "DUMP was refused: its reply is the value as the server stores it, which is as long \
             as the value itself and holds nothing qdx can show; read the value with the \
             command for its type instead"
                .into(),
        )),
        // A page of a collection is as long as the server chooses unless COUNT says otherwise.
        "SCAN" => {
            ensure_scan_bounded(command, max_rows)?;
            Ok(None)
        }
        "SSCAN" | "HSCAN" | "ZSCAN" => {
            ensure_scan_bounded(command, max_rows)?;
            Ok(Some(Sizing::Memory(vec![argument(command, 1)?.to_string()])))
        }
        "XREAD" | "XREADGROUP" => {
            ensure_xread_bounded(command, max_rows)?;
            let streams_pos = command
                .iter()
                .position(|a| a.eq_ignore_ascii_case("STREAMS"))
                .map_or(command.len(), |i| i + 1);
            let named = command.len().saturating_sub(streams_pos) / 2;
            let keys: Vec<String> = command[streams_pos..streams_pos + named].to_vec();
            Ok(Some(Sizing::Memory(keys)))
        }
        "SORT" | "SORT_RO" => {
            ensure_sort_bounded(command, max_rows)?;
            Ok(Some(Sizing::Memory(vec![argument(command, 1)?.to_string()])))
        }
        // A read of some of a collection's elements, which says how many.
        "LPOP" | "RPOP" | "SRANDMEMBER" => {
            ensure_counted(command, &[], max_rows)?;
            Ok(Some(Sizing::Memory(vec![argument(command, 1)?.to_string()])))
        }
        "HRANDFIELD" | "ZRANDMEMBER" => {
            let tail: &[&str] = if name == "HRANDFIELD" {
                &["WITHVALUES"]
            } else {
                &["WITHSCORES"]
            };
            ensure_counted(command, tail, max_rows)?;
            Ok(Some(Sizing::Memory(vec![argument(command, 1)?.to_string()])))
        }
        "LINDEX" => {
            let key = argument(command, 1)?.to_string();
            integer(&name, argument(command, 2)?)?;
            // One element or none, which the row limit still has to allow.
            ensure_count(&name, "COUNT", None, max_rows)?;
            Ok(Some(Sizing::Memory(vec![key])))
        }
        "LPOS" => {
            argument(command, 1)?;
            argument(command, 2)?;
            let mut count = None;
            let mut seen_rank = false;
            let mut seen_maxlen = false;
            let mut idx = 3;
            while let Some(arg) = command.get(idx) {
                match arg.to_ascii_uppercase().as_str() {
                    "COUNT" if count.is_none() => {
                        count = Some(integer(&name, argument(command, idx + 1)?)?);
                        idx += 1;
                    }
                    "RANK" if !seen_rank => {
                        integer(&name, argument(command, idx + 1)?)?;
                        seen_rank = true;
                        idx += 1;
                    }
                    "MAXLEN" if !seen_maxlen => {
                        integer(&name, argument(command, idx + 1)?)?;
                        seen_maxlen = true;
                        idx += 1;
                    }
                    _ => return Err(refused_option(&name, arg)),
                }
                idx += 1;
            }
            ensure_count(&name, "COUNT", count, max_rows)?;
            Ok(None)
        }
        "GEOSEARCH" => {
            let mut count = None;
            let mut idx = 1;
            while let Some(arg) = command.get(idx) {
                if arg.eq_ignore_ascii_case("COUNT") {
                    if count.is_some() {
                        return Err(refused_option(&name, arg));
                    }
                    count = Some(integer(&name, argument(command, idx + 1)?)?);
                    idx += 1;
                }
                idx += 1;
            }
            let Some(count) = count else {
                return Err(refused(format!(
                    "{name} was refused: without COUNT it returns every matching member; add COUNT n (1..={max_rows})"
                )));
            };
            ensure_count(&name, "COUNT", Some(count), max_rows)?;
            Ok(None)
        }
        "XINFO" => {
            if command.iter().any(|a| a.eq_ignore_ascii_case("FULL")) {
                return Err(refused(
                    "XINFO ... FULL was refused because it returns the entire stream".into(),
                ));
            }
            Ok(None)
        }
        "JSON.GET" | "JSON.OBJKEYS" => Err(refused(format!(
            "{name} was refused: Redis provides no server-side size preflight for JSON reads"
        ))),
        "PING" | "ECHO" | "INFO" | "DBSIZE" | "TIME" | "TYPE" | "TTL" | "PTTL" | "EXPIRETIME"
        | "PEXPIRETIME" | "EXISTS" | "STRLEN" | "HSTRLEN" | "HLEN" | "HEXISTS" | "LLEN"
        | "SCARD" | "SISMEMBER" | "SMISMEMBER" | "ZCARD" | "ZCOUNT" | "ZSCORE" | "ZRANK"
        | "ZREVRANK" | "XLEN" | "BITCOUNT" | "GETBIT" | "PFCOUNT" | "GEOPOS" | "GEODIST"
        | "OBJECT" | "MEMORY" | "JSON.TYPE" | "JSON.OBJLEN" | "JSON.ARRLEN" | "JSON.STRLEN" => {
            Ok(None)
        }
        _ if redis_command_risk(command) == QueryRiskLevel::SafeRead => Err(refused(format!(
            "{name} was refused: no preflight bound is defined for this readonly command"
        ))),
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
            // it there is: an algebra of several in each of them, and the sizes added.
            // Measuring and fetching are one round trip apart, so a collection that grows in
            // between is still trimmed on arrival, as every reply is.
            if let Some(sizing) = &sizings[index] {
                sizing
                    .check(driver, deadline, policy.timeout_ms, policy.max_rows)
                    .await?;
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
        "MGET" => rows(labeled(
            command.get(1..).unwrap_or(&[]),
            value,
            "key",
            max_rows,
            budget,
        )),
        "HMGET" => rows(labeled(
            command.get(2..).unwrap_or(&[]),
            value,
            "field",
            max_rows,
            budget,
        )),
        "SMISMEMBER" => rows(labeled(
            command.get(2..).unwrap_or(&[]),
            value,
            "member",
            max_rows,
            budget,
        )),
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
                'chunks: for chunk in page.chunks(scan::DESCRIBE_CHUNK) {
                    for key in scan::describe_keys(driver, chunk).await? {
                        let cells = vec![
                            key.key,
                            DataValue::String(key.kind),
                            DataValue::Int(key.ttl_seconds),
                            key.value,
                        ];
                        if !rows.keep(cells) {
                            break 'chunks;
                        }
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
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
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
        assert!(matches!(
            bounded("ZREVRANGE z 0 9 WITHSCORES", 10).unwrap(),
            Some(Sizing::Memory(_))
        ));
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
            assert!(
                matches!(bounded(line, 10).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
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
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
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
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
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
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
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
        assert!(matches!(
            bounded(&keys(100), 100).unwrap(),
            Some(Sizing::Strings(ref k)) if k.len() == 100
        ));
        // 1000 is the most, however high the row limit is.
        assert!(matches!(
            bounded(&keys(1_000), 5_000).unwrap(),
            Some(Sizing::Strings(ref k)) if k.len() == 1_000
        ));
        let detail = refusal(&keys(1_001), 5_000);
        assert!(detail.contains("1001 keys") && detail.contains("1000"), "{detail}");
        // Below that, the row limit decides.
        let detail = refusal(&keys(3), 2);
        assert!(detail.contains("3 keys") && detail.contains("of 2"), "{detail}");
        // A hash's fields are counted the same way.
        assert!(matches!(
            bounded("HMGET h a b", 2).unwrap(),
            Some(Sizing::Fields { ref key, ref fields }) if key == "h" && fields.len() == 2
        ));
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
        assert_eq!(
            sizing("HGETALL h").probes(),
            vec![vec!["HLEN".to_string(), "h".to_string()]]
        );
        assert_eq!(
            sizing("SMEMBERS s").probes(),
            vec![vec!["SCARD".to_string(), "s".to_string()]]
        );
        assert_eq!(
            sizing("GET k").probes(),
            vec![vec!["STRLEN".to_string(), "k".to_string()]]
        );

        // Scalar reads, keyspace SCAN, GETRANGE, and writes do not run a MEMORY USAGE probe.
        for line in [
            "SCAN 0 MATCH * COUNT 10",
            "PING",
            "GETRANGE k 0 9",
            "SET k v",
        ] {
            assert!(bounded(line, 100).unwrap().is_none(), "{line}");
        }
        // Collection reads run a MEMORY USAGE byte probe before being sent.
        for line in ["LPOP l 5", "LRANGE l 0 9"] {
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
        }
        // A command too short to name its key is refused, as is an empty one.
        assert!(is_refused("HGETALL", 100));
        assert!(is_refused("", 100));

        // The sizing commands answer with sizes; over the limit refuses the read.
        let hash = sizing("HGETALL h");
        assert!(hash.ensure_within(100, 100).is_ok());
        let detail = refusal_of(hash.ensure_within(101, 100).unwrap_err());
        assert!(detail.contains("101 fields") && detail.contains("HSCAN"), "{detail}");
        // The limit is the policy's.
        assert!(hash.ensure_within(101, 1_000).is_ok());
        // A long key is cut short in the message.
        let wide = format!("HGETALL {}", "k".repeat(500));
        let detail = refusal_of(sizing(&wide).ensure_within(101, 100).unwrap_err());
        assert!(detail.len() < 200, "{detail}");

        // Whatever is not a size refuses the read: negative, or not a number at all.
        for reply in [
            Value::Int(-1),
            Value::Nil,
            Value::BulkString(b"5".to_vec()),
            Value::Array(Vec::new()),
        ] {
            let err = hash.measured(reply).unwrap_err();
            assert!(matches!(err, QdxError::Forbidden(_)));
        }

        let set = sizing("SMEMBERS s");
        assert!(set.ensure_within(100, 100).is_ok());
        let detail = refusal_of(set.ensure_within(5_000, 100).unwrap_err());
        assert!(detail.contains("5000 members") && detail.contains("SSCAN"), "{detail}");

        // A string is measured against the per-cell limit, whatever the row limit.
        let whole = sizing("GET k");
        let mib = decode::MAX_CELL_BYTES;
        assert!(whole.ensure_within(mib, 1).is_ok());
        let detail = refusal_of(whole.ensure_within(mib + 1, 1_000).unwrap_err());
        assert!(detail.contains("GETRANGE"), "{detail}");
    }

    #[test]
    fn scan_pages_need_a_count_within_the_row_limit() {
        // A count the row limit allows, whatever else the page asks for.
        for line in [
            "SCAN 0 MATCH user:* COUNT 100",
            "scan 0 count 1",
            "SCAN 0 TYPE hash COUNT 10",
            "SCAN 0 COUNT 10 TYPE hash",
            "SSCAN s 7 MATCH a* COUNT 10",
            "HSCAN h 0 NOVALUES COUNT 10",
            "HSCAN h 0 COUNT 10 NOVALUES",
            "ZSCAN z 0 MATCH * COUNT 10",
            // A key is not an option, whatever it is called.
            "SSCAN COUNT 0 COUNT 10",
        ] {
            let s = bounded(line, 100).unwrap();
            if line.to_ascii_uppercase().starts_with("SCAN ") {
                assert!(s.is_none(), "{line}");
            } else {
                assert!(matches!(s, Some(Sizing::Memory(_))), "{line}");
            }
        }

        // Without COUNT a page is as long as the server chooses.
        for line in [
            "SCAN 0",
            "SCAN 0 MATCH *",
            "SCAN 0 TYPE string",
            "SSCAN s 0",
            "HSCAN h 0 NOVALUES",
            "ZSCAN z 0 MATCH *",
        ] {
            let detail = refusal(line, 100);
            assert!(detail.contains("COUNT"), "{line}: {detail}");
        }
        // Zero, negative, or over the limit: none of them is a bound qdx can rely on.
        for count in ["101", "1000000", "0", "-1"] {
            let detail = refusal(&format!("SCAN 0 COUNT {count}"), 100);
            assert!(detail.contains("COUNT"), "{count}: {detail}");
        }
        assert!(refusal("SCAN 0 COUNT 101", 100).contains("between 1 and 100"));
        assert!(refusal("SSCAN s 0 COUNT 11", 10).contains("between 1 and 10"));

        // What the server would reject, or take the last of, is not sent: an option twice,
        // one that is another command's, one that is not a number, or one missing its
        // argument.
        for line in [
            "SCAN 0 COUNT 5 COUNT 1000000",
            "SCAN 0 MATCH a MATCH b COUNT 5",
            "SCAN 0 COUNT x",
            "SCAN 0 COUNT",
            "SCAN 0 MATCH",
            "SCAN 0 TYPE",
            "SCAN 0 BOGUS",
            "SCAN 0 NOVALUES COUNT 5",
            "SSCAN s 0 TYPE string COUNT 5",
            "HSCAN h 0 NOVALUES NOVALUES COUNT 5",
            "ZSCAN z 0 NOVALUES COUNT 5",
            "SCAN",
            "SSCAN s",
            "HSCAN h",
            "ZSCAN",
        ] {
            assert!(is_refused(line, 100), "{line}");
        }
    }

    #[test]
    fn one_hash_field_is_measured_by_hstrlen() {
        let field = sizing("HGET h f");
        assert_eq!(
            field,
            Sizing::Field {
                key: "h".into(),
                field: "f".into()
            }
        );
        assert_eq!(
            field.probes(),
            vec![vec!["HSTRLEN".to_string(), "h".to_string(), "f".to_string()]]
        );

        // One value is measured against the per-cell limit, whatever the row limit.
        let mib = decode::MAX_CELL_BYTES;
        assert!(field.ensure_within(mib, 1).is_ok());
        let detail = refusal_of(field.ensure_within(mib + 1, 1_000).unwrap_err());
        assert!(detail.contains(&format!("{} bytes", mib + 1)), "{detail}");
        // Whatever is not a size refuses the read.
        for reply in [Value::Int(-1), Value::Nil, Value::BulkString(b"5".to_vec())] {
            let err = field.measured(reply).unwrap_err();
            assert!(matches!(err, QdxError::Forbidden(_)));
        }
        // A key and a field too long to echo are cut short in the message.
        let wide = format!("HGET {} {}", "k".repeat(500), "f".repeat(500));
        let detail = refusal_of(sizing(&wide).ensure_within(mib + 1, 100).unwrap_err());
        assert!(detail.len() < 300, "{detail}");

        // Without a field there is nothing to measure.
        assert!(is_refused("HGET h", 100));
        assert!(is_refused("HGET", 100));
    }

    #[test]
    fn dump_is_refused() {
        let detail = refusal("DUMP k", 100);
        assert!(detail.contains("DUMP"), "{detail}");
        // However high the row limit is: a dump is one value of any size.
        assert!(is_refused("DUMP k", 1_000_000));
        assert!(is_refused("dump", 100));
    }

    #[test]
    fn an_algebra_of_sets_is_measured_in_every_set_it_names() {
        assert_eq!(sizing("SDIFF a"), Sizing::Sets(vec!["a".into()]));
        assert_eq!(sizing("SUNION a b"), Sizing::Sets(vec!["a".into(), "b".into()]));
        assert_eq!(
            sizing("sinter a b c"),
            Sizing::Sets(vec!["a".into(), "b".into(), "c".into()])
        );
        let union = sizing("SUNION a b");
        assert_eq!(
            union.probes(),
            vec![
                vec!["SCARD".to_string(), "a".to_string()],
                vec!["SCARD".to_string(), "b".to_string()],
            ]
        );
        // The reply is as large as all of the sets together, so their sizes are added.
        assert!(union.ensure_within(100, 100).is_ok());
        let detail = refusal_of(union.ensure_within(101, 100).unwrap_err());
        assert!(
            detail.contains("101 members")
                && detail.contains("'a'")
                && detail.contains("'b'"),
            "{detail}"
        );
        // A command naming many keys does not make a long message.
        let many: String = (1..=2_000).map(|n| format!(" k{n}")).collect();
        let algebra = sizing(&format!("SUNION{many}"));
        let detail = refusal_of(algebra.ensure_within(5_000, 100).unwrap_err());
        assert!(detail.contains("and 1997 more") && detail.len() < 200, "{detail}");
        // Whatever is not a size refuses the read, whichever set it was measured from.
        assert!(matches!(
            algebra.measured(Value::Nil).unwrap_err(),
            QdxError::Forbidden(_)
        ));
        // No key, nothing to measure.
        for line in ["SUNION", "SDIFF", "SINTER"] {
            assert!(is_refused(line, 100), "{line}");
        }

        // The sorted-set algebra says first how many keys it names, and its options follow.
        assert_eq!(
            sizing("ZUNION 2 a b"),
            Sizing::SortedSets(vec!["a".into(), "b".into()])
        );
        assert_eq!(
            sizing("ZUNION 2 a b WEIGHTS 1 2 AGGREGATE SUM WITHSCORES"),
            Sizing::SortedSets(vec!["a".into(), "b".into()])
        );
        assert_eq!(
            sizing("ZDIFF 2 a b WITHSCORES"),
            Sizing::SortedSets(vec!["a".into(), "b".into()])
        );
        assert_eq!(sizing("ZINTER 1 a"), Sizing::SortedSets(vec!["a".into()]));
        // A key is not an option, whatever it is called.
        assert_eq!(
            sizing("ZUNION 1 WEIGHTS"),
            Sizing::SortedSets(vec!["WEIGHTS".into()])
        );
        let zunion = sizing("ZUNION 2 a b");
        assert_eq!(
            zunion.probes(),
            vec![
                vec!["ZCARD".to_string(), "a".to_string()],
                vec!["ZCARD".to_string(), "b".to_string()],
            ]
        );
        let detail = refusal_of(zunion.ensure_within(101, 100).unwrap_err());
        assert!(
            detail.contains("sorted sets") && detail.contains("101 members"),
            "{detail}"
        );
        // A number of keys that is none, negative, or more than it gives leaves it uncertain
        // which sets the server would read, so nothing is sent.
        for line in [
            "ZUNION 0",
            "ZUNION -1 a",
            "ZUNION 3 a b",
            "ZDIFF 2 a",
            "ZINTER 2 a",
        ] {
            let detail = refusal(line, 100);
            assert!(detail.contains("keys"), "{line}: {detail}");
        }
        for line in ["ZUNION", "ZUNION x a b", "ZDIFF", "ZINTER"] {
            assert!(is_refused(line, 100), "{line}");
        }
    }

    #[test]
    fn sort_needs_a_limit_within_the_row_limit() {
        for line in [
            "SORT l LIMIT 0 100",
            "sort_ro l LIMIT 0 1",
            "SORT l BY w->* GET o->* DESC ALPHA LIMIT 10 50",
            "SORT l ALPHA LIMIT 50 50",
            "SORT s BY nosort LIMIT 0 100",
            "SORT l STORE out LIMIT 0 10",
            // The offset only skips elements, so it does not change how many come back.
            "SORT l LIMIT -5 10",
        ] {
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
        }
        // Without LIMIT the whole collection is returned.
        for line in ["SORT l", "SORT l BY w->*", "SORT_RO l ALPHA", "SORT l ASC DESC"] {
            let detail = refusal(line, 100);
            assert!(detail.contains("LIMIT"), "{line}: {detail}");
        }
        for count in ["101", "1000000", "0", "-1"] {
            let detail = refusal(&format!("SORT l LIMIT 0 {count}"), 100);
            assert!(detail.contains("LIMIT count"), "{count}: {detail}");
        }
        assert!(refusal("SORT l LIMIT 0 101", 100).contains("between 1 and 100"));
        assert!(refusal("SORT_RO l LIMIT 0 11", 10).contains("between 1 and 10"));

        // Of two LIMITs the server takes the last, so neither is sent; and an option is read
        // as the server reads it, taking the argument after it.
        for line in [
            "SORT l LIMIT 0 5 LIMIT 0 1000000",
            "SORT l BY LIMIT 0 5",
            "SORT l GET LIMIT",
            "SORT l LIMIT 0 5 BOGUS",
            "SORT l LIMIT 0",
            "SORT l LIMIT x 5",
            "SORT l LIMIT 0 x",
            "SORT l LIMIT 0 5 LIMIT",
            "SORT l BY",
            "SORT l STORE",
            "SORT",
            "SORT_RO l LIMIT 0 5 GET",
        ] {
            assert!(is_refused(line, 100), "{line}");
        }
    }

    #[test]
    fn stream_reads_refuse_block_and_need_a_count_within_the_row_limit() {
        for line in [
            "XREAD COUNT 10 STREAMS s 0",
            "XREAD COUNT 100 STREAMS s 1526919030474-55",
            "XREAD COUNT 50 STREAMS a 0 b 0",
            "XREADGROUP GROUP g c COUNT 10 STREAMS s >",
            "XREADGROUP GROUP g c COUNT 10 NOACK STREAMS s >",
            "XREADGROUP COUNT 10 GROUP g c NOACK STREAMS s >",
            // A stream is not an option, whatever it is called.
            "XREAD COUNT 5 STREAMS COUNT 0",
        ] {
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
        }

        // BLOCK would hold the shared connection until an entry arrives.
        for line in [
            "XREAD BLOCK 0 STREAMS s $",
            "XREAD COUNT 10 BLOCK 100 STREAMS s 0",
            "XREADGROUP GROUP g c BLOCK 0 COUNT 1 STREAMS s >",
        ] {
            let detail = refusal(line, 100);
            assert!(detail.contains("BLOCK"), "{line}: {detail}");
        }
        // Without COUNT every entry from the ID on is returned.
        for line in [
            "XREAD STREAMS s 0",
            "XREAD STREAMS s $",
            "XREADGROUP GROUP g c STREAMS s 0",
        ] {
            let detail = refusal(line, 100);
            assert!(detail.contains("COUNT"), "{line}: {detail}");
        }
        for count in ["101", "1000000", "0", "-1"] {
            let detail = refusal(&format!("XREAD COUNT {count} STREAMS s 0"), 100);
            assert!(detail.contains("COUNT"), "{count}: {detail}");
        }
        // Each stream is read with the same count, so all of them together have to fit.
        let detail = refusal("XREAD COUNT 100 STREAMS a 0 b 0", 100);
        assert!(
            detail.contains("2 streams")
                && detail.contains("200 entries")
                && detail.contains("over the limit of 100"),
            "{detail}"
        );

        // What the server would reject, or take the last of, is not sent.
        for line in [
            "XREAD",
            "XREAD COUNT",
            "XREAD COUNT 5",
            "XREAD COUNT x STREAMS s 0",
            "XREAD STREAMS",
            "XREAD STREAMS s",
            "XREAD COUNT 5 STREAMS s",
            "XREAD COUNT 5 BOGUS STREAMS s 0",
            "XREAD COUNT 5 COUNT 6 STREAMS s 0",
            "XREAD NOACK COUNT 5 STREAMS s 0",
            "XREAD GROUP g c COUNT 5 STREAMS s 0",
            "XREADGROUP GROUP g COUNT 5 STREAMS s 0",
            "XREADGROUP GROUP g c GROUP h d COUNT 5 STREAMS s 0",
            "XREADGROUP GROUP g c NOACK NOACK COUNT 5 STREAMS s 0",
        ] {
            assert!(is_refused(line, 100), "{line}");
        }
    }

    #[test]
    fn writes_that_reply_with_the_old_value_are_measured_by_strlen() {
        for line in ["GETDEL k", "GETEX k EX 60", "GETEX k PERSIST", "getset k v"] {
            assert_eq!(sizing(line), Sizing::String("k".into()), "{line}");
        }
        assert_eq!(
            sizing("GETSET k v").probes(),
            vec![vec!["STRLEN".to_string(), "k".to_string()]]
        );
        let old = sizing("GETDEL k");
        let mib = decode::MAX_CELL_BYTES;
        assert!(old.ensure_within(mib, 1).is_ok());
        let detail = refusal_of(old.ensure_within(mib + 1, 1_000).unwrap_err());
        assert!(detail.contains("bytes"), "{detail}");
        // Without a key there is nothing to measure.
        for line in ["GETDEL", "GETEX", "GETSET"] {
            assert!(is_refused(line, 100), "{line}");
        }
    }

    #[test]
    fn pops_and_random_reads_are_bounded_by_their_count() {
        // One element without a count, at most the count with one.
        for line in [
            "LPOP l",
            "RPOP l",
            "lpop l 5",
            "RPOP l 100",
            "SRANDMEMBER s",
            "SRANDMEMBER s 10",
            "HRANDFIELD h",
            "HRANDFIELD h 10",
            "HRANDFIELD h 10 WITHVALUES",
            "hrandfield h 10 withvalues",
            "ZRANDMEMBER z",
            "ZRANDMEMBER z 10 WITHSCORES",
            "LINDEX l 0",
            "LINDEX l -1",
        ] {
            assert!(
                matches!(bounded(line, 100).unwrap(), Some(Sizing::Memory(_))),
                "{line}"
            );
        }
        // Zero, negative, or over the limit: none is a bound. To the server a negative count is
        // "as many as there are", and to a pop, a block until one comes.
        for line in [
            "LPOP l 101",
            "RPOP l 1000000",
            "LPOP l 0",
            "LPOP l -1",
            "SRANDMEMBER s 101",
            "SRANDMEMBER s 0",
            "SRANDMEMBER s -5",
            "HRANDFIELD h 101",
            "HRANDFIELD h -5",
            "ZRANDMEMBER z 101",
            "ZRANDMEMBER z 0",
            "ZRANDMEMBER z -1",
        ] {
            let detail = refusal(line, 100);
            assert!(detail.contains("COUNT"), "{line}: {detail}");
        }
        assert!(refusal("LPOP l 101", 100).contains("between 1 and 100"));
        // The row limit decides even a single element.
        assert!(refusal("LPOP l", 0).contains("one element"));
        assert!(refusal("SRANDMEMBER s", 0).contains("one element"));
        assert!(refusal("LINDEX l 0", 0).contains("one element"));

        // Nothing follows the count but the command's own option; a count is a number, and
        // the key, the count and the index are named.
        for line in [
            "LPOP l 5 6",
            "SRANDMEMBER s 5 WITHVALUES",
            "HRANDFIELD h 5 WITHSCORES",
            "HRANDFIELD h 5 WITHVALUES extra",
            "HRANDFIELD h WITHVALUES",
            "ZRANDMEMBER z 5 WITHVALUES",
            "ZRANDMEMBER z 5 WITHSCORES WITHSCORES",
            "LPOP l x",
            "LINDEX l x",
            "LPOP",
            "SRANDMEMBER",
            "HRANDFIELD",
            "ZRANDMEMBER",
            "LINDEX l",
        ] {
            assert!(is_refused(line, 100), "{line}");
        }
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
