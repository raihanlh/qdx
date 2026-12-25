//! Turning Redis replies into qdx cells and rows, under byte budgets.
//!
//! *Known upstream boundary:* redis-rs decodes a whole reply (one bulk string, or an entire
//! hash or list) into memory before any of this runs, so [`MAX_CELL_BYTES`] and
//! [`MAX_RESULT_BYTES`] apply immediately after that reply has been decoded: they bound what qdx
//! keeps and builds on top of it, not what the client library buffers first. The driver's own
//! reads are therefore bounded when they are *issued* (`GETRANGE`, `LRANGE 0 19`, `HSCAN ...
//! COUNT`), never by fetching a whole value to cut it down afterwards.
//!
//! Nesting is bounded on qdx's own side. A reply is walked at most [`MAX_REPLY_DEPTH`] levels
//! deep, and whatever lies below is replaced by a marker, so a deeply nested reply cannot
//! overflow the stack here. (redis-rs parses, and later drops, the same tree recursively
//! before and after; that is the upstream boundary again.)

use qdx_core::{ColumnMeta, DataValue, TabularResult};
use serde_json::{Map, Value as Json};

/// Total decoded bytes one operation may keep before the rest of its rows are dropped. For a
/// command batch the budget covers every command, so they keep at most this much between them
/// rather than this much each.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest `String`, `Bytes` or `Json` cell kept; anything larger is cut down to this size.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Deepest a reply may nest and still be shown whole. A composite reply this many levels
/// down is replaced by a marker, so no walk of a reply tree goes further than this, however
/// deeply the server nested it.
pub const MAX_REPLY_DEPTH: usize = 64;

/// Heap bytes charged for each marker that stands in for a reply left out at
/// [`MAX_REPLY_DEPTH`], so that a reply cut like this on every branch still answers to the
/// byte budget.
const DEPTH_MARKER_BYTES: usize = 256;

/// Content bytes a decoded cell keeps: the payload of every text-bearing variant plus `Bytes`
/// and the approximate footprint of `Json`, and nothing for the fixed-size variants.
#[must_use]
pub fn cell_bytes(value: &DataValue) -> usize {
    match value {
        DataValue::String(s)
        | DataValue::Decimal(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => s.len(),
        DataValue::Bytes(bytes) => bytes.len(),
        DataValue::Json(v) => json_value_bytes(v),
        DataValue::Null | DataValue::Bool(_) | DataValue::Int(_) | DataValue::Float(_) => 0,
    }
}

/// Approximate heap footprint of a JSON value: the bytes of every string it holds plus a
/// fixed cost per node, walked without allocating.
#[must_use]
pub fn json_value_bytes(value: &Json) -> usize {
    const NODE_BYTES: usize = std::mem::size_of::<Json>();
    match value {
        Json::Null | Json::Bool(_) | Json::Number(_) => NODE_BYTES,
        Json::String(s) => NODE_BYTES + s.len(),
        Json::Array(items) => items.iter().fold(NODE_BYTES, |total, item| {
            total.saturating_add(json_value_bytes(item))
        }),
        Json::Object(map) => map.iter().fold(NODE_BYTES, |total, (key, value)| {
            total
                .saturating_add(key.len())
                .saturating_add(json_value_bytes(value))
        }),
    }
}

/// Memory budget shared by every command of one operation.
#[derive(Debug)]
pub struct ByteBudget {
    remaining: usize,
}

impl ByteBudget {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self { remaining: limit }
    }

    /// Bytes still available to this operation.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.remaining
    }

    /// Charges `bytes`, or returns `false` when that would not fit in what is left; the caller
    /// then stops without keeping the row, and nothing is charged.
    pub fn charge(&mut self, bytes: usize) -> bool {
        match self.remaining.checked_sub(bytes) {
            Some(left) => {
                self.remaining = left;
                true
            }
            None => false,
        }
    }
}

/// Rows decoded from one reply, measured as they were built and before the row cap is applied.
///
/// The collector holds the operation's [`ByteBudget`] while it works and hands it back in
/// [`Self::into_result`], so a batch of commands keeps at most one budget between them.
#[derive(Debug)]
pub struct Rows {
    columns: Vec<ColumnMeta>,
    rows: Vec<Vec<DataValue>>,
    /// Rows this reply keeps before the row cap is proven to be hit: `max_rows + 1`.
    cap: usize,
    budget: ByteBudget,
    /// A row was dropped because the operation's byte budget could not fit it.
    exhausted: bool,
    /// Cells cut down to [`MAX_CELL_BYTES`].
    capped_cells: usize,
    /// Cells with subtrees left out at [`MAX_REPLY_DEPTH`].
    deep_cells: usize,
}

impl Rows {
    /// An empty collector for a reply allowed to keep `max_rows` rows, drawing on `budget`.
    #[must_use]
    pub fn new(columns: Vec<ColumnMeta>, max_rows: usize, budget: ByteBudget) -> Self {
        let cap = max_rows.saturating_add(1);
        Self {
            columns,
            rows: Vec::with_capacity(cap.min(256)),
            cap,
            budget,
            exhausted: false,
            capped_cells: 0,
            deep_cells: 0,
        }
    }

    /// Replaces the column labels, for a reply whose column types only become known from its
    /// first decoded cell.
    pub fn set_columns(&mut self, columns: Vec<ColumnMeta>) {
        self.columns = columns;
    }

    /// Decodes one reply value into a single cell, charging what it keeps.
    pub fn cell(&mut self, value: redis::Value) -> DataValue {
        let (cell, cut) = decode_cell_cut(value, &mut self.budget);
        self.capped_cells += usize::from(cut.size);
        self.deep_cells += usize::from(cut.depth);
        cell
    }

    /// Marks the reply as cut short at the result-size limit.
    pub fn mark_exhausted(&mut self) {
        self.exhausted = true;
    }

    /// Rows kept so far.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Charges one decoded row against the budget and keeps it. Returns `false` when the row
    /// would not fit: it is dropped, the reply is marked truncated at the result-size limit,
    /// and the caller stops building rows.
    pub fn keep(&mut self, cells: Vec<DataValue>) -> bool {
        let bytes = cells.iter().fold(0usize, |total, cell| {
            total
                .saturating_add(cell_bytes(cell))
                .saturating_add(std::mem::size_of::<DataValue>())
        });
        if !self.budget.charge(bytes) {
            self.exhausted = true;
            return false;
        }
        self.rows.push(cells);
        true
    }

    /// True once enough rows were kept to prove the row cap was hit; the caller then records
    /// that the rest of the reply went undecoded.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.rows.len() >= self.cap
    }

    /// Applies the row cap, spells out every reason the result is incomplete, and hands the
    /// remaining budget back for the next command of the batch.
    pub fn into_result(self, max_rows: usize) -> (TabularResult, Vec<String>, ByteBudget) {
        let mut warnings = Vec::new();
        if self.capped_cells > 0 {
            warnings.push(format!(
                "{} cell(s) exceeded the {} MiB per-cell limit and were truncated",
                self.capped_cells,
                MAX_CELL_BYTES / (1024 * 1024)
            ));
        }
        if self.deep_cells > 0 {
            warnings.push(format!(
                "{} cell(s) were nested deeper than {} levels and were truncated",
                self.deep_cells, MAX_REPLY_DEPTH
            ));
        }
        if self.exhausted {
            warnings.push(format!(
                "Result truncated at the {} MiB result-size limit; narrow the query",
                MAX_RESULT_BYTES / (1024 * 1024)
            ));
        }
        let row_truncated = self.rows.len() > max_rows;
        if row_truncated {
            warnings.push(format!("Result truncated at {max_rows} row limit"));
        }

        let take_count = self.rows.len().min(max_rows);
        let rows = self.rows.into_iter().take(take_count).collect();
        // The exact count is only known when the whole reply was decoded and kept.
        let complete = !(self.exhausted || row_truncated);
        (
            TabularResult {
                columns: self.columns,
                rows,
                total_rows: complete.then_some(u64::try_from(take_count).unwrap_or(u64::MAX)),
                truncated: !complete,
            },
            warnings,
            self.budget,
        )
    }
}

/// Length of the longest prefix of `raw` that is at most `max_bytes` long and does not end in
/// the middle of a multi-byte character.
fn utf8_prefix_len(raw: &[u8], max_bytes: usize) -> usize {
    let mut keep = max_bytes.min(raw.len());
    while keep > 0 && keep < raw.len() && raw[keep] & 0xC0 == 0x80 {
        keep -= 1;
    }
    keep
}

/// Whether text can be shown as a string: no control characters other than tab and line breaks.
pub(crate) fn is_displayable_text(text: &str) -> bool {
    !text
        .bytes()
        .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\t' | b'\r'))
}

/// What a decoded cell left out of its reply.
#[derive(Debug, Default, Clone, Copy)]
struct Cut {
    /// Content past the per-cell size limit, or past what was left of the byte budget.
    size: bool,
    /// Subtrees nested deeper than [`MAX_REPLY_DEPTH`].
    depth: bool,
}

impl Cut {
    /// Whether anything at all was left out.
    fn any(self) -> bool {
        self.size || self.depth
    }
}

/// Decodes one Redis reply into a single cell, and reports whether anything was cut.
///
/// A bulk string longer than [`MAX_CELL_BYTES`] is cut before it is copied; text that is not
/// valid UTF-8, or that carries control characters, is kept as opaque bytes rather than shown.
/// A composite reply becomes JSON, built only while it fits in the budget (and in one cell);
/// past that it is replaced by a marker naming its size. A composite reply nested deeper than
/// [`MAX_REPLY_DEPTH`] is replaced by a marker of its own, wherever it sits.
pub fn decode_cell(value: redis::Value, budget: &mut ByteBudget) -> (DataValue, bool) {
    let (cell, cut) = decode_cell_cut(value, budget);
    (cell, cut.any())
}

/// [`decode_cell`] for the row collector, which reports each limit in its own words.
fn decode_cell_cut(value: redis::Value, budget: &mut ByteBudget) -> (DataValue, Cut) {
    match value {
        redis::Value::Nil => (DataValue::Null, Cut::default()),
        redis::Value::Int(n) => (DataValue::Int(n), Cut::default()),
        redis::Value::Double(f) => (DataValue::Float(f), Cut::default()),
        redis::Value::Boolean(b) => (DataValue::Bool(b), Cut::default()),
        redis::Value::Okay => (DataValue::String("OK".into()), Cut::default()),
        redis::Value::SimpleString(text) => (DataValue::String(text), Cut::default()),
        redis::Value::VerbatimString { text, .. } => (DataValue::String(text), Cut::default()),
        redis::Value::BulkString(bytes) => {
            let (cell, size) = bulk_to_cell(bytes);
            (cell, Cut { size, depth: false })
        }
        // An integer beyond 64 bits, as the digits the server sent.
        redis::Value::BigNumber(bytes) => match String::from_utf8(bytes) {
            Ok(digits) => (DataValue::Decimal(digits), Cut::default()),
            Err(err) => (DataValue::Bytes(err.into_bytes()), Cut::default()),
        },
        redis::Value::ServerError(err) => {
            let detail = err.details().unwrap_or_default();
            (
                DataValue::String(format!("<server error {}: {detail}>", err.code())),
                Cut::default(),
            )
        }
        composite => {
            let (json, depth) = json_within(&composite, budget, MAX_CELL_BYTES);
            match json {
                Some(json) => (DataValue::Json(json), Cut { size: false, depth }),
                // Too large for what was left of the budget, or for one cell.
                None => (
                    DataValue::Json(truncation_marker(reply_bytes(&composite))),
                    Cut { size: true, depth: false },
                ),
            }
        }
    }
}

fn bulk_to_cell(bytes: Vec<u8>) -> (DataValue, bool) {
    if bytes.len() > MAX_CELL_BYTES {
        let keep = utf8_prefix_len(&bytes, MAX_CELL_BYTES);
        let mut text = String::from_utf8_lossy(&bytes[..keep]).into_owned();
        text.push_str(&format!("…[truncated from {} bytes]", bytes.len()));
        return (DataValue::String(text), true);
    }
    match String::from_utf8(bytes) {
        Ok(text) if is_displayable_text(&text) => (DataValue::String(text), false),
        Ok(text) => (DataValue::Bytes(text.into_bytes()), false),
        Err(err) => (DataValue::Bytes(err.into_bytes()), false),
    }
}

/// Estimated heap bytes of a reply tree, walked without allocating. A subtree nested past
/// [`MAX_REPLY_DEPTH`] counts as its root node alone, so the walk is bounded like every other,
/// and the total is a lower bound for a reply nested that deeply.
fn reply_bytes(value: &redis::Value) -> usize {
    reply_bytes_at(value, 0)
}

/// [`reply_bytes`] of a reply `depth` levels down.
fn reply_bytes_at(value: &redis::Value, depth: usize) -> usize {
    const NODE_BYTES: usize = std::mem::size_of::<redis::Value>();
    if depth >= MAX_REPLY_DEPTH && is_composite(value) {
        return NODE_BYTES;
    }
    let mut total = NODE_BYTES;
    match value {
        redis::Value::BulkString(bytes) | redis::Value::BigNumber(bytes) => {
            total = total.saturating_add(bytes.len());
        }
        redis::Value::SimpleString(text) | redis::Value::VerbatimString { text, .. } => {
            total = total.saturating_add(text.len());
        }
        redis::Value::Array(items) | redis::Value::Set(items) => {
            for item in items {
                total = total.saturating_add(reply_bytes_at(item, depth + 1));
            }
        }
        redis::Value::Map(pairs) => {
            for (key, item) in pairs {
                total = total
                    .saturating_add(reply_bytes_at(key, depth + 1))
                    .saturating_add(reply_bytes_at(item, depth + 1));
            }
        }
        redis::Value::Attribute { data, attributes } => {
            total = total.saturating_add(reply_bytes_at(data, depth + 1));
            for (key, item) in attributes {
                total = total
                    .saturating_add(reply_bytes_at(key, depth + 1))
                    .saturating_add(reply_bytes_at(item, depth + 1));
            }
        }
        redis::Value::Push { data, .. } => {
            for item in data {
                total = total.saturating_add(reply_bytes_at(item, depth + 1));
            }
        }
        redis::Value::ServerError(err) => {
            total = total
                .saturating_add(err.code().len())
                .saturating_add(err.details().map_or(0, str::len));
        }
        _ => {}
    }
    total
}

/// Charges `bytes` of string content, or returns `None` when that would outgrow the limit.
fn charge_text(bytes: &[u8], limit: usize, used: &mut usize) -> Option<String> {
    *used = used.saturating_add(bytes.len());
    (*used <= limit).then(|| String::from_utf8_lossy(bytes).into_owned())
}

/// Converts a composite reply to JSON, charging every node it creates against `budget`. Returns
/// `None`, charging nothing, as soon as the value would outgrow what is left of the budget or
/// the size of one cell; the caller then keeps a marker instead.
pub fn to_json(value: &redis::Value, budget: &mut ByteBudget) -> Option<Json> {
    to_json_within(value, budget, MAX_CELL_BYTES)
}

/// [`to_json`] with an explicit ceiling on the JSON built, for a reply that is shown as
/// whole documents rather than as one cell.
pub fn to_json_within(
    value: &redis::Value,
    budget: &mut ByteBudget,
    max_bytes: usize,
) -> Option<Json> {
    json_within(value, budget, max_bytes).0
}

/// [`to_json_within`] with whether a subtree was left out at [`MAX_REPLY_DEPTH`].
fn json_within(
    value: &redis::Value,
    budget: &mut ByteBudget,
    max_bytes: usize,
) -> (Option<Json>, bool) {
    let limit = budget.remaining().min(max_bytes);
    let mut used = 0usize;
    let mut deep = false;
    let json = json_node(value, limit, &mut used, 0, &mut deep);
    if json.is_some() {
        budget.charge(used);
    }
    (json, deep)
}

/// A JSON value that says a reply of `original_bytes` was too large to show.
#[must_use]
pub fn truncation_marker(original_bytes: usize) -> Json {
    serde_json::json!({ "$qdxTruncated": true, "originalBytes": original_bytes })
}

/// A JSON value that says a reply was nested deeper than [`MAX_REPLY_DEPTH`], and that
/// everything from there down was left out.
#[must_use]
fn depth_marker() -> Json {
    serde_json::json!({ "$qdxTruncated": true, "maxDepth": MAX_REPLY_DEPTH })
}

/// Whether a reply holds other replies: only these nest, so only these are depth-limited.
fn is_composite(value: &redis::Value) -> bool {
    matches!(
        value,
        redis::Value::Array(_)
            | redis::Value::Set(_)
            | redis::Value::Map(_)
            | redis::Value::Attribute { .. }
            | redis::Value::Push { .. }
    )
}

/// Flat `[field, value, ...]` JSON (or `[member, score, ...]`) as an object; any other shape
/// is returned as it is.
#[must_use]
pub fn json_pairs_to_object(json: Json) -> Json {
    let Json::Array(items) = json else {
        return json;
    };
    let mut object = Map::new();
    let mut items = items.into_iter();
    while let Some(field) = items.next() {
        let value = items.next().unwrap_or(Json::Null);
        object.insert(json_key(field), value);
    }
    Json::Object(object)
}

/// A JSON node as a map key: strings as they are, anything else in its text form.
#[must_use]
pub fn json_key(json: Json) -> String {
    match json {
        Json::String(text) => text,
        other => other.to_string(),
    }
}

/// Builds one JSON node under `limit`, adding its footprint to `used`.
///
/// A composite reply `depth` levels down (the root is 0) is replaced by [`depth_marker`] once
/// `depth` reaches [`MAX_REPLY_DEPTH`], and `deep` is set: the recursion goes no further than
/// that, whatever the server sent.
fn json_node(
    value: &redis::Value,
    limit: usize,
    used: &mut usize,
    depth: usize,
    deep: &mut bool,
) -> Option<Json> {
    const NODE_BYTES: usize = std::mem::size_of::<Json>();
    if depth >= MAX_REPLY_DEPTH && is_composite(value) {
        *deep = true;
        *used = used.saturating_add(DEPTH_MARKER_BYTES);
        return (*used <= limit).then(depth_marker);
    }
    *used = used.saturating_add(NODE_BYTES);
    if *used > limit {
        return None;
    }
    match value {
        redis::Value::Nil => Some(Json::Null),
        redis::Value::Int(n) => Some(Json::from(*n)),
        redis::Value::Double(f) => {
            Some(serde_json::Number::from_f64(*f).map_or(Json::Null, Json::Number))
        }
        redis::Value::Boolean(b) => Some(Json::Bool(*b)),
        redis::Value::Okay => Some(Json::String("OK".into())),
        redis::Value::SimpleString(text) | redis::Value::VerbatimString { text, .. } => {
            charge_text(text.as_bytes(), limit, used).map(Json::String)
        }
        redis::Value::BulkString(bytes) | redis::Value::BigNumber(bytes) => {
            charge_text(bytes, limit, used).map(Json::String)
        }
        redis::Value::ServerError(err) => {
            let detail = err.details().unwrap_or_default();
            charge_text(err.code().as_bytes(), limit, used)?;
            charge_text(detail.as_bytes(), limit, used)?;
            Some(Json::String(format!("{}: {detail}", err.code())))
        }
        redis::Value::Array(items) | redis::Value::Set(items) => {
            let mut out = Vec::new();
            for item in items {
                out.push(json_node(item, limit, used, depth + 1, deep)?);
            }
            Some(Json::Array(out))
        }
        redis::Value::Map(pairs) => pairs_to_object(pairs, limit, used, depth, deep),
        redis::Value::Attribute { data, attributes } => {
            let mut object = match pairs_to_object(attributes, limit, used, depth, deep)? {
                Json::Object(object) => object,
                _ => Map::new(),
            };
            object.insert("$value".into(), json_node(data, limit, used, depth + 1, deep)?);
            Some(Json::Object(object))
        }
        redis::Value::Push { kind, data } => {
            let mut out = Vec::new();
            for item in data {
                out.push(json_node(item, limit, used, depth + 1, deep)?);
            }
            *used = used.saturating_add(32);
            if *used > limit {
                return None;
            }
            Some(serde_json::json!({ "push": format!("{kind:?}"), "data": out }))
        }
        _ => None,
    }
}

fn pairs_to_object(
    pairs: &[(redis::Value, redis::Value)],
    limit: usize,
    used: &mut usize,
    depth: usize,
    deep: &mut bool,
) -> Option<Json> {
    let mut object = Map::new();
    for (key, value) in pairs {
        // A map key is a string on the wire; the entry's own slot is charged with it.
        *used = used.saturating_add(48);
        if *used > limit {
            return None;
        }
        let key = match key {
            redis::Value::BulkString(bytes) | redis::Value::BigNumber(bytes) => {
                charge_text(bytes, limit, used)?
            }
            redis::Value::SimpleString(text) | redis::Value::VerbatimString { text, .. } => {
                charge_text(text.as_bytes(), limit, used)?
            }
            redis::Value::Int(n) => n.to_string(),
            _ => {
                *used = used.saturating_add(16);
                if *used > limit {
                    return None;
                }
                match key {
                    redis::Value::Okay => "OK".to_string(),
                    _ => "?".to_string(),
                }
            }
        };
        object.insert(key, json_node(value, limit, used, depth + 1, deep)?);
    }
    Some(Json::Object(object))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column(name: &str, data_type: &str) -> ColumnMeta {
        ColumnMeta {
            name: name.into(),
            data_type: data_type.into(),
            nullable: true,
            is_primary_key: false,
        }
    }

    fn cell(text: &str) -> DataValue {
        DataValue::String(text.into())
    }

    fn decode(reply: &[u8], budget: &mut ByteBudget) -> DataValue {
        decode_cell(redis::parse_redis_value(reply).unwrap(), budget).0
    }

    #[test]
    fn scalars_decode_to_cells() {
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        assert_eq!(decode(b"$-1\r\n", &mut budget), DataValue::Null);
        assert_eq!(decode(b":42\r\n", &mut budget), DataValue::Int(42));
        assert_eq!(decode(b"+OK\r\n", &mut budget), cell("OK"));
        assert_eq!(decode(b"+PONG\r\n", &mut budget), cell("PONG"));
        assert_eq!(decode(b"$5\r\nhello\r\n", &mut budget), cell("hello"));
        assert_eq!(decode(b"$0\r\n\r\n", &mut budget), cell(""));
        // An integer beyond 64 bits keeps the digits the server sent.
        assert_eq!(
            decode_cell(
                redis::Value::BigNumber(b"3492890328409238509324850943850943825024385".to_vec()),
                &mut budget
            )
            .0,
            DataValue::Decimal("3492890328409238509324850943850943825024385".into())
        );
        // Binary, and text with control characters, is kept as opaque bytes rather than shown.
        assert_eq!(
            decode(b"$3\r\n\xff\x00\x01\r\n", &mut budget),
            DataValue::Bytes(vec![0xff, 0, 1])
        );
        assert_eq!(
            decode(b"$5\r\na\x1b[2b\r\n", &mut budget),
            DataValue::Bytes(b"a\x1b[2b".to_vec())
        );
        assert_eq!(decode(b"$5\r\na\nb\tc\r\n", &mut budget), cell("a\nb\tc"));
    }

    #[test]
    fn composites_become_json_within_one_cell_and_the_budget() {
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        let hash = decode(
            b"*4\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$2\r\n22\r\n",
            &mut budget,
        );
        assert_eq!(
            hash,
            DataValue::Json(serde_json::json!(["a", "1", "b", "22"]))
        );
        let nested = decode(b"*2\r\n*1\r\n:1\r\n*1\r\n:2\r\n", &mut budget);
        assert_eq!(nested, DataValue::Json(serde_json::json!([[1], [2]])));
        // RESP3 shapes decode the same way, should a connection ever be switched to RESP3.
        let map = decode(
            b"%2\r\n$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$1\r\n2\r\n",
            &mut budget,
        );
        assert_eq!(
            map,
            DataValue::Json(serde_json::json!({ "a": "1", "b": "2" }))
        );
        let set = decode(b"~2\r\n$1\r\na\r\n$1\r\nb\r\n", &mut budget);
        assert_eq!(set, DataValue::Json(serde_json::json!(["a", "b"])));
        assert_eq!(decode(b",3.5\r\n", &mut budget), DataValue::Float(3.5));
        assert_eq!(decode(b"#t\r\n", &mut budget), DataValue::Bool(true));
        assert_eq!(
            decode(b"=15\r\ntxt:Some string\r\n", &mut budget),
            cell("Some string")
        );

        // A value that would outgrow what is left of the budget is replaced by a marker naming
        // its size, and nothing is charged for the attempt.
        let mut tight = ByteBudget::new(64);
        let (marker, capped) = decode_cell(
            redis::parse_redis_value(
                b"*3\r\n$40\r\naaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n$1\r\nb\r\n$1\r\nc\r\n",
            )
            .unwrap(),
            &mut tight,
        );
        assert!(capped);
        assert_eq!(
            marker,
            DataValue::Json(serde_json::json!({
                "$qdxTruncated": true,
                "originalBytes": 40 + 2 + 4 * std::mem::size_of::<redis::Value>(),
            }))
        );
        assert_eq!(tight.remaining(), 64);
    }

    #[test]
    fn oversized_bulk_strings_are_cut_before_they_are_copied() {
        let raw = format!(
            "${}\r\n{}\r\n",
            MAX_CELL_BYTES + 100,
            "x".repeat(MAX_CELL_BYTES + 100)
        );
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        let (value, capped) = decode_cell(
            redis::parse_redis_value(raw.as_bytes()).unwrap(),
            &mut budget,
        );
        assert!(capped);
        let DataValue::String(text) = value else {
            panic!("expected a string")
        };
        assert!(text.starts_with(&"x".repeat(MAX_CELL_BYTES - 64)));
        assert!(text.ends_with(&format!("…[truncated from {} bytes]", MAX_CELL_BYTES + 100)));

        // The cut lands on a character boundary.
        let raw = format!(
            "${}\r\n{}\r\n",
            2 * MAX_CELL_BYTES,
            "é".repeat(MAX_CELL_BYTES)
        );
        let (value, capped) = decode_cell(
            redis::parse_redis_value(raw.as_bytes()).unwrap(),
            &mut budget,
        );
        assert!(capped);
        let DataValue::String(text) = value else {
            panic!("expected a string")
        };
        assert!(text.starts_with(&"é".repeat(MAX_CELL_BYTES / 2 - 64)));
    }

    #[test]
    fn rows_are_capped_by_count_and_by_the_shared_budget() {
        let budget = ByteBudget::new(1_000);
        let mut rows = Rows::new(vec![column("value", "string")], 2, budget);
        assert!(rows.keep(vec![cell("a")]));
        assert!(rows.keep(vec![cell("b")]));
        assert!(!rows.is_full());
        assert!(rows.keep(vec![cell("c")]));
        assert!(rows.is_full());
        let (result, warnings, budget) = rows.into_result(2);
        assert_eq!(result.rows.len(), 2);
        assert!(result.truncated);
        assert_eq!(result.total_rows, None);
        assert_eq!(
            warnings,
            vec!["Result truncated at 2 row limit".to_string()]
        );
        assert_eq!(
            budget.remaining(),
            1_000 - 3 * (1 + std::mem::size_of::<DataValue>())
        );

        // A row the budget cannot fit is dropped and reported, and nothing is charged for it.
        // A row costs its bytes plus the `DataValue` holding them, and that size is whatever
        // this build makes it, so the budget is sized to fit one such row but not two.
        let row_cost = 60 + std::mem::size_of::<DataValue>();
        let mut rows = Rows::new(
            vec![column("value", "string")],
            10,
            ByteBudget::new(2 * row_cost - 1),
        );
        assert!(rows.keep(vec![cell(&"x".repeat(60))]));
        assert!(!rows.keep(vec![cell(&"y".repeat(60))]));
        let (result, warnings, budget) = rows.into_result(10);
        assert_eq!(result.rows, vec![vec![cell(&"x".repeat(60))]]);
        assert!(result.truncated);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("result-size limit"), "{warnings:?}");
        // Only the row that was kept is charged; the one that did not fit cost nothing.
        assert_eq!(budget.remaining(), row_cost - 1);

        // A complete reply reports its exact count.
        let mut rows = Rows::new(vec![column("value", "string")], 10, ByteBudget::new(1_000));
        let cell = rows.cell(redis::parse_redis_value(b"$1\r\na\r\n").unwrap());
        rows.keep(vec![cell]);
        let (result, warnings, _) = rows.into_result(10);
        assert_eq!(result.total_rows, Some(1));
        assert!(!result.truncated);
        assert!(warnings.is_empty());

        // Cut cells are reported once per reply.
        let mut rows = Rows::new(
            vec![column("value", "string")],
            10,
            ByteBudget::new(MAX_RESULT_BYTES * 2),
        );
        let huge = format!(
            "${}\r\n{}\r\n",
            MAX_CELL_BYTES + 1,
            "x".repeat(MAX_CELL_BYTES + 1)
        );
        let cell = rows.cell(redis::parse_redis_value(huge.as_bytes()).unwrap());
        assert!(rows.keep(vec![cell]));
        let (_, warnings, _) = rows.into_result(10);
        assert_eq!(
            warnings,
            vec!["1 cell(s) exceeded the 1 MiB per-cell limit and were truncated".to_string()]
        );
    }

    /// A reply of `levels` nested single-element arrays around `leaf`.
    fn nested(levels: usize, leaf: redis::Value) -> redis::Value {
        (0..levels).fold(leaf, |inner, _| redis::Value::Array(vec![inner]))
    }

    /// The node `levels` of single-element arrays down from `json`.
    fn innermost<'a>(mut json: &'a Json, levels: usize) -> &'a Json {
        for _ in 0..levels {
            let Json::Array(items) = json else {
                panic!("expected a nested array, found {json}");
            };
            assert_eq!(items.len(), 1, "one element per level");
            json = &items[0];
        }
        json
    }

    #[test]
    fn deeply_nested_replies_are_cut_at_the_depth_limit() {
        // 500 levels of arrays are shown down to the limit; the array below it is a marker,
        // and nothing under that is walked.
        let deep = nested(500, redis::Value::Int(1));
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        let (cell, capped) = decode_cell(deep.clone(), &mut budget);
        assert!(capped);
        let DataValue::Json(json) = cell else {
            panic!("expected JSON")
        };
        assert_eq!(*innermost(&json, MAX_REPLY_DEPTH), depth_marker());

        // The size estimate stops at the limit as well: it counts the nodes down to it and the
        // root of what was cut, and no more.
        assert_eq!(
            reply_bytes(&deep),
            (MAX_REPLY_DEPTH + 1) * std::mem::size_of::<redis::Value>()
        );

        // The collector names the limit in its own warning, apart from the size limit.
        let mut rows = Rows::new(Vec::new(), 1, ByteBudget::new(MAX_RESULT_BYTES));
        let cell = rows.cell(deep);
        assert!(rows.keep(vec![cell]));
        let (_, warnings, _) = rows.into_result(1);
        assert_eq!(
            warnings,
            vec![format!(
                "1 cell(s) were nested deeper than {MAX_REPLY_DEPTH} levels and were truncated"
            )]
        );
    }

    #[test]
    fn nesting_to_the_limit_is_shown_whole() {
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        // Arrays to the limit around a scalar: the scalar sits at the limit, and is shown.
        let reply = nested(MAX_REPLY_DEPTH, redis::Value::Int(1));
        let (cell, capped) = decode_cell(reply, &mut budget);
        assert!(!capped);
        let DataValue::Json(json) = cell else {
            panic!("expected JSON")
        };
        assert_eq!(*innermost(&json, MAX_REPLY_DEPTH), Json::from(1));
        // One array more is past it.
        let reply = nested(MAX_REPLY_DEPTH + 1, redis::Value::Int(1));
        let (cell, capped) = decode_cell(reply, &mut budget);
        assert!(capped);
        let DataValue::Json(json) = cell else {
            panic!("expected JSON")
        };
        assert_eq!(*innermost(&json, MAX_REPLY_DEPTH), depth_marker());

        // A map's values sit one level under it, and are cut at the same depth.
        let map = redis::Value::Map(vec![(
            redis::Value::BulkString(b"k".to_vec()),
            nested(MAX_REPLY_DEPTH, redis::Value::Int(1)),
        )]);
        let (cell, capped) = decode_cell(map, &mut budget);
        assert!(capped);
        let DataValue::Json(Json::Object(object)) = cell else {
            panic!("expected a JSON object")
        };
        assert_eq!(*innermost(&object["k"], MAX_REPLY_DEPTH - 1), depth_marker());
    }

    #[test]
    fn depth_markers_answer_to_the_byte_budget() {
        // Every branch is cut once, so a wide reply would be a wide field of markers.
        const BRANCHES: usize = 1_000;
        let forest = redis::Value::Array(
            (0..BRANCHES)
                .map(|_| nested(MAX_REPLY_DEPTH, redis::Value::Int(1)))
                .collect(),
        );
        // The arrays alone fill this budget exactly, so the markers cannot.
        let arrays = (1 + BRANCHES * (MAX_REPLY_DEPTH - 1)) * std::mem::size_of::<Json>();
        assert!(to_json_within(&forest, &mut ByteBudget::new(arrays), usize::MAX).is_none());

        // With room for them every branch ends in a marker, and they are paid for.
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        let json = to_json_within(&forest, &mut budget, usize::MAX).unwrap();
        let Json::Array(branches) = &json else {
            panic!("expected a JSON array")
        };
        assert_eq!(branches.len(), BRANCHES);
        for branch in branches {
            assert_eq!(*innermost(branch, MAX_REPLY_DEPTH - 1), depth_marker());
        }
        assert!(budget.remaining() < MAX_RESULT_BYTES - arrays);
    }
}
