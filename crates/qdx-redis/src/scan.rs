//! Bounded `SCAN` walks of the keyspace, and the per-key reads that describe a key.
//!
//! Every read here is bounded when it is issued: a string is fetched with `GETRANGE`, a list
//! with `LRANGE 0 19`, a large hash or set through a first `HSCAN` / `SSCAN` page. redis-rs
//! materialises whatever a command returns before qdx sees it, so a read that is not bounded
//! on the server could not be bounded afterwards.

use qdx_core::{DataValue, QdxError, Result};
use redis::Value;
use serde_json::Value as Json;

use crate::RedisDriver;
use crate::decode::{self, ByteBudget, MAX_CELL_BYTES};
use crate::keyspace;

/// Bytes of a string value a preview shows.
pub const PREVIEW_STRING_BYTES: i64 = 4096;
/// Elements of a list or sorted set a preview shows.
pub const PREVIEW_ELEMENTS: i64 = 20;
/// Members a hash or set may have to be shown in full; past it a sample is shown.
pub const PREVIEW_MEMBERS: i64 = 100;
/// Entries of a stream a preview shows.
pub const PREVIEW_STREAM_ENTRIES: i64 = 10;

/// Keys described per pipelined round trip.
pub(crate) const DESCRIBE_CHUNK: usize = 100;

/// What ended a `SCAN` walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanEnd {
    /// The cursor came back to zero: the keyspace was walked to its end.
    Exhaustive,
    /// The visitor had seen enough.
    Enough,
    /// The walk reached [`keyspace::MAX_SCANNED_KEYS`] first, so keys may be missing.
    Limit,
}

/// Walks the keyspace with bounded `SCAN` steps and hands every key of `container` to
/// `visit` in the order the server returns them, until the visitor returns `false`.
///
/// Nothing here runs `KEYS`. `filter`, when given, is the server-side `MATCH` pattern (the
/// user's glob); the container then still decides which of the matches are kept.
///
/// `max_walked` bounds how much of the keyspace the walk may cover before it gives up with
/// [`ScanEnd::Limit`]. A listing passes [`keyspace::MAX_SCANNED_KEYS`] and reports that its
/// result is incomplete; a count, which may not be wrong, passes `usize::MAX` and relies on
/// its deadline alone.
pub(crate) async fn scan_keys(
    driver: &RedisDriver,
    container: &str,
    filter: Option<&str>,
    max_walked: usize,
    mut visit: impl FnMut(Vec<u8>) -> bool,
) -> Result<ScanEnd> {
    let filter = filter.map(str::trim).filter(|filter| !filter.is_empty());
    if let Some(f) = filter
        && f.len() > 64
    {
        return Err(QdxError::Forbidden(
            "SCAN filter exceeds 64 bytes".into(),
        ));
    }
    let mut cursor = 0u64;
    let mut walked = 0usize;

    loop {
        // Issue SCAN without server-side MATCH so a non-matching pattern cannot force Redis
        // to traverse the entire keyspace in one blocking call (`X-bf0a909ce1`).
        let mut cmd = redis::cmd("SCAN");
        cmd.arg(cursor.to_string())
            .arg("COUNT")
            .arg(keyspace::SCAN_COUNT);
        let (next, keys) = parse_scan_page(driver.read(&cmd).await?)?;

        // Filter client-side by both the container prefix and the user's filter.
        for key in keys {
            if !keyspace::key_bytes_belong(&key, container) {
                continue;
            }
            if let Some(f) = filter
                && !matches_client_glob(&key, f)
            {
                continue;
            }
            if !visit(key) {
                return Ok(ScanEnd::Enough);
            }
        }
        if next == 0 {
            return Ok(ScanEnd::Exhaustive);
        }
        // Each step asks the server for about `SCAN_COUNT` buckets, whether or not they hold
        // a matching key.
        walked += keyspace::SCAN_COUNT;
        if walked >= max_walked {
            return Ok(ScanEnd::Limit);
        }
        cursor = next;
    }
}

/// Linear-time (non-backtracking) client-side glob matcher supporting `*` and `?`.
fn matches_client_glob(key: &[u8], pattern: &str) -> bool {
    let p = pattern.as_bytes();
    let (mut ki, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ki) = (None::<usize>, 0usize);
    while ki < key.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == key[ki]) {
            ki += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_ki = ki;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ki += 1;
            ki = star_ki;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Splits a `SCAN`-family reply into its next cursor and the page of keys.
fn parse_scan_page(reply: Value) -> Result<(u64, Vec<Vec<u8>>)> {
    let unexpected = || QdxError::Query("unexpected reply to SCAN".into());
    let Value::Array(mut items) = reply else {
        return Err(unexpected());
    };
    if items.len() != 2 {
        return Err(unexpected());
    }
    let keys = match items.pop() {
        Some(Value::Array(keys)) => keys,
        _ => return Err(unexpected()),
    };
    let cursor = match items.pop() {
        // RESP2 sends the cursor as a bulk string, RESP3 as an integer.
        Some(Value::BulkString(bytes)) => String::from_utf8(bytes)
            .ok()
            .and_then(|cursor| cursor.parse::<u64>().ok()),
        Some(Value::Int(cursor)) => u64::try_from(cursor).ok(),
        _ => None,
    }
    .ok_or_else(unexpected)?;
    let keys = keys
        .into_iter()
        .filter_map(|key| match key {
            Value::BulkString(bytes) => Some(bytes),
            _ => None,
        })
        .collect();
    Ok((cursor, keys))
}

/// One key as the browse grid and the object schema describe it.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct KeyRow {
    /// The key name. One that is not valid UTF-8 is kept as opaque bytes, so it can be shown
    /// but never addressed by a staged edit under some other name.
    pub key: DataValue,
    /// The type as `TYPE` reports it: `string`, `hash`, `list`, `set`, `zset`, `stream`, the
    /// name of a module type, or `none` for a key that no longer exists.
    pub kind: String,
    /// Seconds until the key expires: `-1` when it never does, `-2` when it no longer exists.
    pub ttl_seconds: i64,
    /// A bounded preview of the value; composite types are shown as JSON.
    pub value: DataValue,
}

/// Reads type, time to live and a value preview for `keys`.
///
/// Each chunk of keys costs two round trips: one pipeline of `TYPE`, `PTTL` and a size probe
/// for every native type (all but one answer `WRONGTYPE`, which is expected and ignored), and
/// one pipeline holding, for each key, the single bounded read its type calls for.
pub(crate) async fn describe_keys(driver: &RedisDriver, keys: &[Vec<u8>]) -> Result<Vec<KeyRow>> {
    let mut rows = Vec::with_capacity(keys.len());
    for chunk in keys.chunks(DESCRIBE_CHUNK) {
        rows.extend(describe_chunk(driver, chunk).await?);
    }
    Ok(rows)
}

/// What the first pipeline learned about one key.
struct KeyFacts {
    kind: String,
    ttl_ms: i64,
    string_len: i64,
    hash_len: i64,
    list_len: i64,
    set_len: i64,
    zset_len: i64,
    stream_len: i64,
    memory_bytes: Option<i64>,
}

async fn describe_chunk(driver: &RedisDriver, chunk: &[Vec<u8>]) -> Result<Vec<KeyRow>> {
    let mut probes = redis::pipe();
    for key in chunk {
        probes.cmd("TYPE").arg(key.as_slice());
        probes.cmd("PTTL").arg(key.as_slice());
        probes.cmd("STRLEN").arg(key.as_slice());
        probes.cmd("HLEN").arg(key.as_slice());
        probes.cmd("LLEN").arg(key.as_slice());
        probes.cmd("SCARD").arg(key.as_slice());
        probes.cmd("ZCARD").arg(key.as_slice());
        probes.cmd("XLEN").arg(key.as_slice());
        probes.cmd("MEMORY").arg("USAGE").arg(key.as_slice());
    }
    // Nine probes per key, in the order they were sent.
    let replies = driver.read_pipeline(&probes).await?;
    let (probe_rows, remainder) = replies.as_chunks::<9>();
    debug_assert!(remainder.is_empty(), "nine probes were sent for every key");
    let facts: Vec<KeyFacts> = probe_rows
        .iter()
        .map(|probe| {
            let int = |ix: usize| match probe[ix] {
                Value::Int(n) => Some(n),
                _ => None,
            };
            KeyFacts {
                kind: reply_text(&probe[0]).unwrap_or_else(|| "none".into()),
                ttl_ms: int(1).unwrap_or(-2),
                string_len: int(2).unwrap_or(0),
                hash_len: int(3).unwrap_or(0),
                list_len: int(4).unwrap_or(0),
                set_len: int(5).unwrap_or(0),
                zset_len: int(6).unwrap_or(0),
                stream_len: int(7).unwrap_or(0),
                memory_bytes: int(8),
            }
        })
        .collect();

    // The preview, by type: one bounded read per key, all in one pipeline.
    // Skip collection reads whose engine memory exceeds MAX_CELL_BYTES (`F-f6b826d4fd`).
    let max_preview = i64::try_from(MAX_CELL_BYTES).unwrap_or(i64::MAX);
    let mut reads = redis::pipe();
    let mut preview_asked = Vec::with_capacity(chunk.len());
    for (key, facts) in chunk.iter().zip(&facts) {
        let key = key.as_slice();
        let before = reads.len();
        let too_large = facts.kind != "string"
            && facts.memory_bytes.is_some_and(|b| b > max_preview);
        if !too_large {
            match facts.kind.as_str() {
            "string" => {
                reads
                    .cmd("GETRANGE")
                    .arg(key)
                    .arg(0)
                    .arg(PREVIEW_STRING_BYTES - 1);
            }
            "hash" if facts.hash_len <= PREVIEW_MEMBERS => {
                reads.cmd("HGETALL").arg(key);
            }
            "hash" => {
                reads
                    .cmd("HSCAN")
                    .arg(key)
                    .arg(0)
                    .arg("COUNT")
                    .arg(PREVIEW_MEMBERS);
            }
            "list" => {
                reads
                    .cmd("LRANGE")
                    .arg(key)
                    .arg(0)
                    .arg(PREVIEW_ELEMENTS - 1);
            }
            "set" if facts.set_len <= PREVIEW_MEMBERS => {
                reads.cmd("SMEMBERS").arg(key);
            }
            "set" => {
                reads
                    .cmd("SSCAN")
                    .arg(key)
                    .arg(0)
                    .arg("COUNT")
                    .arg(PREVIEW_MEMBERS);
            }
            "zset" => {
                reads
                    .cmd("ZRANGE")
                    .arg(key)
                    .arg(0)
                    .arg(PREVIEW_ELEMENTS - 1)
                    .arg("WITHSCORES");
            }
            "stream" => {
                reads
                    .cmd("XRANGE")
                    .arg(key)
                    .arg("-")
                    .arg("+")
                    .arg("COUNT")
                    .arg(PREVIEW_STREAM_ENTRIES);
            }
            // A key that vanished needs no read, and a module type has none qdx could bound.
            _ => {}
            }
        }
        preview_asked.push(reads.len() > before);
    }
    // Every key of the chunk may have vanished, or be of a module type: nothing to send then.
    let mut replies = if reads.is_empty() {
        Vec::new()
    } else {
        driver.read_pipeline(&reads).await?
    }
    .into_iter();

    let mut rows = Vec::with_capacity(chunk.len());
    for ((key, facts), asked) in chunk.iter().zip(&facts).zip(preview_asked) {
        let reply = asked.then(|| replies.next()).flatten();
        rows.push(KeyRow {
            key: key_cell(key),
            kind: facts.kind.clone(),
            ttl_seconds: seconds_left(facts.ttl_ms),
            value: preview(facts, reply),
        });
    }
    Ok(rows)
}

/// Whether the preview of a key of this type is a read the pipeline can issue. A `none` key
/// has nothing to read and a module type has no read qdx could bound.
fn read_kind(kind: &str) -> Option<()> {
    matches!(kind, "string" | "hash" | "list" | "set" | "zset" | "stream").then_some(())
}

fn reply_text(reply: &Value) -> Option<String> {
    match reply {
        Value::BulkString(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        Value::SimpleString(text) => Some(text.clone()),
        _ => None,
    }
}

fn key_cell(key: &[u8]) -> DataValue {
    match std::str::from_utf8(key) {
        Ok(text) => DataValue::String(text.to_string()),
        Err(_) => DataValue::Bytes(key.to_vec()),
    }
}

/// Milliseconds to live, rounded up to whole seconds; the two sentinel values pass through.
fn seconds_left(ttl_ms: i64) -> i64 {
    match ttl_ms {
        -2 | -1 => ttl_ms,
        ms => ms.saturating_add(999) / 1000,
    }
}

/// Builds the preview of one key from the reply its bounded read produced.
fn preview(facts: &KeyFacts, reply: Option<Value>) -> DataValue {
    match (facts.kind.as_str(), reply) {
        ("none", _) => DataValue::Null,
        (module, _) if read_kind(module).is_none() => {
            DataValue::String(format!("<{module} value>"))
        }
        (kind, None) if kind != "string" => {
            if let Some(bytes) = facts.memory_bytes {
                DataValue::String(format!("<{bytes} bytes, too large to preview>"))
            } else {
                DataValue::Null
            }
        }
        (_, None) => DataValue::Null,
        // The key changed type between the two pipelines, or its read was refused.
        (_, Some(Value::ServerError(err))) => DataValue::String(format!(
            "<server error {}: {}>",
            err.code(),
            err.details().unwrap_or_default()
        )),
        ("string", Some(Value::BulkString(bytes))) => string_preview(&bytes, facts.string_len),
        (kind, Some(reply)) => {
            let mut budget = ByteBudget::new(MAX_CELL_BYTES);
            match (kind, decode::to_json(&reply, &mut budget)) {
                ("hash", Some(json)) => DataValue::Json(truncated_sample(
                    decode::json_pairs_to_object(inner_page(json)),
                    facts,
                )),
                ("list", Some(json)) => DataValue::Json(truncated_sample(json, facts)),
                ("set", Some(json)) => {
                    DataValue::Json(truncated_sample(sorted(inner_page(json)), facts))
                }
                ("zset", Some(json)) => {
                    DataValue::Json(truncated_sample(decode::json_pairs_to_object(json), facts))
                }
                ("stream", Some(json)) => {
                    DataValue::Json(truncated_sample(stream_entries(json), facts))
                }
                // Too large for one cell: the decoder's marker, naming the size.
                _ => decode::decode_cell(reply, &mut budget).0,
            }
        }
    }
}

fn string_preview(bytes: &[u8], string_len: i64) -> DataValue {
    match std::str::from_utf8(bytes) {
        Ok(text) if !decode::is_displayable_text(text) => {
            DataValue::String(format!("<{string_len} bytes of binary data>"))
        }
        Ok(text) if string_len > text.len() as i64 => {
            DataValue::String(format!("{text}…[truncated from {string_len} bytes]"))
        }
        Ok(text) => DataValue::String(text.to_string()),
        Err(_) => DataValue::String(format!("<{string_len} bytes of binary data>")),
    }
}

/// A `HSCAN` / `SSCAN` reply is `[cursor, [page]]`; only the page is of interest here.
fn inner_page(json: Json) -> Json {
    match json {
        Json::Array(mut items) if items.len() == 2 => items.pop().unwrap_or(Json::Null),
        other => other,
    }
}

/// Wraps `sample` in a marker naming how many elements the key holds, when the sample does
/// not hold all of them.
fn truncated_sample(sample: Json, facts: &KeyFacts) -> Json {
    let total = match facts.kind.as_str() {
        "hash" => facts.hash_len,
        "list" => facts.list_len,
        "set" => facts.set_len,
        "zset" => facts.zset_len,
        "stream" => facts.stream_len,
        _ => return sample,
    };
    let shown = match &sample {
        Json::Array(items) => Some(items.len() as i64),
        Json::Object(object) => Some(object.len() as i64),
        _ => None,
    };
    match shown {
        Some(shown) if total > shown => serde_json::json!({
            "$qdxTruncated": true,
            "totalElements": total,
            "sample": sample,
        }),
        _ => sample,
    }
}

fn sorted(json: Json) -> Json {
    match json {
        Json::Array(mut items) => {
            items.sort_by_key(|item| decode::json_key(item.clone()));
            Json::Array(items)
        }
        other => other,
    }
}

/// `[[id, [field, value, ...]], ...]` as `[{"id": ..., "fields": {...}}, ...]`.
fn stream_entries(json: Json) -> Json {
    let Json::Array(entries) = json else {
        return json;
    };
    Json::Array(
        entries
            .into_iter()
            .map(|entry| match entry {
                Json::Array(mut parts) if parts.len() == 2 => {
                    let fields = parts.pop().unwrap_or(Json::Null);
                    let id = parts.pop().unwrap_or(Json::Null);
                    serde_json::json!({ "id": id, "fields": decode::json_pairs_to_object(fields) })
                }
                other => other,
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(kind: &str, len: i64) -> KeyFacts {
        KeyFacts {
            kind: kind.into(),
            ttl_ms: -1,
            string_len: len,
            hash_len: len,
            list_len: len,
            set_len: len,
            zset_len: len,
            stream_len: len,
            memory_bytes: None,
        }
    }

    fn reply(bytes: &[u8]) -> Option<Value> {
        redis::parse_redis_value(bytes).ok()
    }

    #[test]
    fn scan_pages_split_into_cursor_and_keys() {
        let (cursor, keys) =
            parse_scan_page(reply(b"*2\r\n$1\r\n7\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n").unwrap())
                .unwrap();
        assert_eq!(cursor, 7);
        assert_eq!(keys, vec![b"a".to_vec(), b"b".to_vec()]);
        // RESP3 sends the cursor as an integer.
        let (cursor, keys) = parse_scan_page(reply(b"*2\r\n:0\r\n*0\r\n").unwrap()).unwrap();
        assert_eq!((cursor, keys), (0, Vec::<Vec<u8>>::new()));
        for malformed in [
            b"*1\r\n$1\r\n0\r\n".as_slice(),
            b"$1\r\n0\r\n",
            b"*2\r\n$1\r\nx\r\n*0\r\n",
        ] {
            assert!(
                parse_scan_page(reply(malformed).unwrap()).is_err(),
                "{malformed:?}"
            );
        }
    }

    #[test]
    fn previews_follow_the_type_of_the_key() {
        let cases: Vec<(KeyFacts, Option<Value>, DataValue)> = vec![
            (
                facts("string", 5),
                reply(b"$5\r\nhello\r\n"),
                DataValue::String("hello".into()),
            ),
            // Longer than the preview: cut, and saying so.
            (
                facts("string", 100_000),
                reply(b"$5\r\nhello\r\n"),
                DataValue::String("hello…[truncated from 100000 bytes]".into()),
            ),
            (
                facts("string", 9),
                reply(b"$3\r\n\xff\x00\x01\r\n"),
                DataValue::String("<9 bytes of binary data>".into()),
            ),
            (facts("string", 1), None, DataValue::Null),
            (
                facts("hash", 2),
                reply(b"*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$2\r\n22\r\n"),
                DataValue::Json(serde_json::json!({ "a": "1", "b": "22" })),
            ),
            // A large hash shows a first page as a sample, and says so.
            (
                facts("hash", 5_000),
                reply(b"*2\r\n$2\r\n19\r\n*2\r\n$1\r\na\r\n$1\r\n1\r\n"),
                DataValue::Json(serde_json::json!({
                    "$qdxTruncated": true, "totalElements": 5000, "sample": { "a": "1" }
                })),
            ),
            (
                facts("list", 2),
                reply(b"*2\r\n$1\r\na\r\n$1\r\nb\r\n"),
                DataValue::Json(serde_json::json!(["a", "b"])),
            ),
            (
                facts("list", 1_000),
                reply(b"*2\r\n$1\r\na\r\n$1\r\nb\r\n"),
                DataValue::Json(serde_json::json!({
                    "$qdxTruncated": true, "totalElements": 1000, "sample": ["a", "b"]
                })),
            ),
            // Sets are unordered on the server; shown sorted.
            (
                facts("set", 3),
                reply(b"*3\r\n$1\r\nc\r\n$1\r\na\r\n$1\r\nb\r\n"),
                DataValue::Json(serde_json::json!(["a", "b", "c"])),
            ),
            (
                facts("set", 9_999),
                reply(b"*2\r\n$3\r\n123\r\n*2\r\n$1\r\nb\r\n$1\r\na\r\n"),
                DataValue::Json(serde_json::json!({
                    "$qdxTruncated": true, "totalElements": 9999, "sample": ["a", "b"]
                })),
            ),
            (
                facts("zset", 2),
                reply(b"*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$3\r\n2.5\r\n"),
                DataValue::Json(serde_json::json!({ "a": "1", "b": "2.5" })),
            ),
            (
                facts("stream", 1),
                reply(b"*1\r\n*2\r\n$15\r\n1719488000000-0\r\n*2\r\n$1\r\nf\r\n$1\r\nv\r\n"),
                DataValue::Json(serde_json::json!([
                    { "id": "1719488000000-0", "fields": { "f": "v" } }
                ])),
            ),
            (facts("none", 0), None, DataValue::Null),
            (
                facts("ReJSON-RL", 0),
                None,
                DataValue::String("<ReJSON-RL value>".into()),
            ),
        ];
        for (facts, reply, expected) in cases {
            assert_eq!(preview(&facts, reply), expected, "{:?}", facts.kind);
        }

        // The key changed type between the two pipelines: the refusal is shown, not a value.
        let changed =
            reply(b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n")
                .unwrap();
        assert_eq!(
            preview(&facts("hash", 2), Some(changed)),
            DataValue::String(
                "<server error WRONGTYPE: Operation against a key holding the wrong kind of value>"
                    .into()
            )
        );
    }

    #[test]
    fn key_names_and_ttl_are_shown_safely() {
        assert_eq!(key_cell(b"users:1"), DataValue::String("users:1".into()));
        // A key that is not UTF-8 is never shown under a lossy name.
        assert_eq!(
            key_cell(b"users:\xff"),
            DataValue::Bytes(b"users:\xff".to_vec())
        );

        assert_eq!(seconds_left(-1), -1);
        assert_eq!(seconds_left(-2), -2);
        assert_eq!(seconds_left(0), 0);
        assert_eq!(seconds_left(999), 1);
        assert_eq!(seconds_left(1000), 1);
        assert_eq!(seconds_left(1001), 2);
    }
}
