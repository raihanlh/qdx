//! Decoding rows: cells typed by their column, the per-cell and per-batch size caps, and the
//! shape the caps leave on a result.
//!
//! Statements run over the text protocol, so a cell arrives as the bytes the server prints
//! for it, and is typed here by the column it is in.

use mysql_async::consts::{ColumnFlags, ColumnType};
use mysql_async::{Column, Row, Value};
use qdx_core::{ColumnMeta, DataValue, TabularResult};
use serde_json::Value as Json;

use crate::client::{MAX_CELL_BYTES, MAX_RESULT_BYTES, char_boundary};

/// Marker that closes a text cell cut down to the cell limit, naming the original size.
const TRUNCATED_CELL_MARKER: &str = "…[truncated from {} bytes]";

/// The rows one statement returned, measured as they arrived and before the row cap is
/// applied. They were charged against the [`ByteBudget`] the whole batch shares.
pub(crate) struct Fetched {
    pub columns: Vec<ColumnMeta>,
    /// Rows kept before the row cap is proven to be hit: `max_rows + 1`.
    pub rows: Vec<Vec<DataValue>>,
    cap: usize,
    /// A row was dropped because the batch's byte budget could not fit it.
    exhausted: bool,
    /// Cells cut down to [`MAX_CELL_BYTES`].
    capped_cells: usize,
}

impl Fetched {
    pub(crate) fn new(columns: Vec<ColumnMeta>, max_rows: usize) -> Self {
        Self {
            columns,
            rows: Vec::with_capacity(max_rows.saturating_add(1).min(256)),
            cap: max_rows.saturating_add(1),
            exhausted: false,
            capped_cells: 0,
        }
    }

    /// Whether nothing more is kept: the row cap is reached or the byte budget ran out.
    pub(crate) fn full(&self) -> bool {
        self.rows.len() >= self.cap || self.exhausted
    }

    /// Decodes `row` and charges it against `budget`; a row that does not fit is dropped
    /// and marks the result exhausted.
    pub(crate) fn decode_and_keep(&mut self, row: &Row, budget: &mut ByteBudget) {
        let values: Vec<Option<&Value>> = (0..row.len()).map(|ix| row.as_ref(ix)).collect();
        self.keep(&values, row.columns_ref(), budget);
    }

    fn keep(&mut self, values: &[Option<&Value>], columns: &[Column], budget: &mut ByteBudget) {
        if self.full() {
            return;
        }
        let width = self.columns.len();
        let mut cells = decode_cells(values, columns, &mut self.capped_cells);
        // A later result set (of a stored program) may be shaped differently: it is fitted
        // to the columns of the first.
        cells.truncate(width);
        cells.resize(width, DataValue::Null);
        if !budget.charge(decoded_row_bytes(&cells)) {
            self.exhausted = true;
            return;
        }
        self.rows.push(cells);
    }

    /// The rows without the cap logic, for catalog reads that are small by nature.
    pub(crate) fn into_rows(self) -> Vec<Vec<DataValue>> {
        self.rows
    }

    /// The result of a call that kept one row more than `max_rows`: keeping `max_rows + 1`
    /// rows proves the cap was hit, and every reason the result is incomplete is spelled out.
    pub(crate) fn into_result(self, max_rows: usize) -> (TabularResult, Vec<String>) {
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
        let truncated = self.exhausted || row_truncated;
        let rows: Vec<_> = self.rows.into_iter().take(max_rows).collect();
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
pub(crate) struct ByteBudget {
    remaining: usize,
}

impl ByteBudget {
    pub(crate) fn new(limit: usize) -> Self {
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

/// Heap bytes one decoded row occupies: every cell's content plus its `DataValue` slot, so
/// the budget tracks real memory rather than only the large payloads.
pub(crate) fn decoded_row_bytes(cells: &[DataValue]) -> usize {
    cells.iter().fold(0usize, |total, cell| {
        let content = match cell {
            DataValue::Null | DataValue::Bool(_) | DataValue::Int(_) | DataValue::Float(_) => 0,
            DataValue::Decimal(s)
            | DataValue::String(s)
            | DataValue::Timestamp(s)
            | DataValue::Uuid(s)
            | DataValue::ObjectId(s) => s.len(),
            DataValue::Bytes(bytes) => bytes.len(),
            DataValue::Json(value) => serde_json::to_string(value).map_or(0, |s| s.len()),
        };
        total
            .saturating_add(content)
            .saturating_add(std::mem::size_of::<DataValue>())
    })
}

/// The columns of a result set as qdx describes them.
pub(crate) fn column_metas(columns: &[Column]) -> Vec<ColumnMeta> {
    columns
        .iter()
        .map(|column| {
            let flags = column.flags();
            ColumnMeta {
                name: column.name_str().into_owned(),
                data_type: type_name(column.column_type(), flags),
                nullable: !flags.contains(ColumnFlags::NOT_NULL_FLAG),
                is_primary_key: flags.contains(ColumnFlags::PRI_KEY_FLAG),
            }
        })
        .collect()
}

/// The name of what a column holds, from its wire type and flags.
#[must_use]
pub(crate) fn type_name(column_type: ColumnType, flags: ColumnFlags) -> String {
    let binary = flags.contains(ColumnFlags::BINARY_FLAG);
    let base = match column_type {
        ColumnType::MYSQL_TYPE_DECIMAL | ColumnType::MYSQL_TYPE_NEWDECIMAL => "decimal",
        ColumnType::MYSQL_TYPE_TINY => "tinyint",
        ColumnType::MYSQL_TYPE_SHORT => "smallint",
        ColumnType::MYSQL_TYPE_INT24 => "mediumint",
        ColumnType::MYSQL_TYPE_LONG => "int",
        ColumnType::MYSQL_TYPE_LONGLONG => "bigint",
        ColumnType::MYSQL_TYPE_YEAR => "year",
        ColumnType::MYSQL_TYPE_FLOAT => "float",
        ColumnType::MYSQL_TYPE_DOUBLE => "double",
        ColumnType::MYSQL_TYPE_BIT => "bit",
        ColumnType::MYSQL_TYPE_TIMESTAMP | ColumnType::MYSQL_TYPE_TIMESTAMP2 => "timestamp",
        ColumnType::MYSQL_TYPE_DATETIME | ColumnType::MYSQL_TYPE_DATETIME2 => "datetime",
        ColumnType::MYSQL_TYPE_DATE | ColumnType::MYSQL_TYPE_NEWDATE => "date",
        ColumnType::MYSQL_TYPE_TIME | ColumnType::MYSQL_TYPE_TIME2 => "time",
        ColumnType::MYSQL_TYPE_JSON => "json",
        ColumnType::MYSQL_TYPE_ENUM => "enum",
        ColumnType::MYSQL_TYPE_SET => "set",
        ColumnType::MYSQL_TYPE_VECTOR => "vector",
        ColumnType::MYSQL_TYPE_GEOMETRY => "geometry",
        ColumnType::MYSQL_TYPE_NULL => "null",
        ColumnType::MYSQL_TYPE_TINY_BLOB => return blob_or_text("tiny", binary),
        ColumnType::MYSQL_TYPE_MEDIUM_BLOB => return blob_or_text("medium", binary),
        ColumnType::MYSQL_TYPE_LONG_BLOB => return blob_or_text("long", binary),
        ColumnType::MYSQL_TYPE_BLOB => return blob_or_text("", binary),
        ColumnType::MYSQL_TYPE_VARCHAR | ColumnType::MYSQL_TYPE_VAR_STRING => "varchar",
        ColumnType::MYSQL_TYPE_STRING if binary => "binary",
        ColumnType::MYSQL_TYPE_STRING => "char",
        ColumnType::MYSQL_TYPE_TYPED_ARRAY | ColumnType::MYSQL_TYPE_UNKNOWN => "unknown",
    };
    if flags.contains(ColumnFlags::UNSIGNED_FLAG) {
        format!("{base} unsigned")
    } else {
        base.to_string()
    }
}

fn blob_or_text(size: &str, binary: bool) -> String {
    if binary {
        format!("{size}blob")
    } else {
        format!("{size}text")
    }
}

/// Decodes the values of one row, typed by the columns the server described for them.
pub(crate) fn decode_cells(
    values: &[Option<&Value>],
    columns: &[Column],
    capped_cells: &mut usize,
) -> Vec<DataValue> {
    values
        .iter()
        .enumerate()
        .map(|(ix, value)| {
            let column = columns
                .get(ix)
                .map(|column| (column.column_type(), column.flags()));
            decode_value(*value, column, capped_cells)
        })
        .collect()
}

fn decode_value(
    value: Option<&Value>,
    column: Option<(ColumnType, ColumnFlags)>,
    capped_cells: &mut usize,
) -> DataValue {
    match value {
        None | Some(Value::NULL) => DataValue::Null,
        Some(Value::Int(v)) => DataValue::Int(*v),
        Some(Value::UInt(v)) => match i64::try_from(*v) {
            Ok(v) => DataValue::Int(v),
            Err(_) => DataValue::Decimal(v.to_string()),
        },
        Some(Value::Float(v)) => DataValue::Float(f64::from(*v)),
        Some(Value::Double(v)) => DataValue::Float(*v),
        Some(Value::Date(year, month, day, hour, minute, second, micros)) => {
            DataValue::Timestamp(format!(
                "{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}{}",
                fraction(*micros)
            ))
        }
        Some(Value::Time(negative, days, hours, minutes, seconds, micros)) => {
            DataValue::String(format!(
                "{}{:02}:{minutes:02}:{seconds:02}{}",
                if *negative { "-" } else { "" },
                days * 24 + u32::from(*hours),
                fraction(*micros)
            ))
        }
        Some(Value::Bytes(bytes)) => decode_bytes(
            bytes,
            column.map(|(column_type, _)| column_type),
            capped_cells,
        ),
    }
}

fn fraction(micros: u32) -> String {
    if micros == 0 {
        String::new()
    } else {
        format!(".{micros:06}")
    }
}

/// A cell of the text protocol: the bytes the server printed, read as what the column holds.
fn decode_bytes(
    bytes: &[u8],
    column_type: Option<ColumnType>,
    capped_cells: &mut usize,
) -> DataValue {
    let text = std::str::from_utf8(bytes).ok();
    use ColumnType as T;
    match column_type {
        Some(
            T::MYSQL_TYPE_TINY
            | T::MYSQL_TYPE_SHORT
            | T::MYSQL_TYPE_INT24
            | T::MYSQL_TYPE_LONG
            | T::MYSQL_TYPE_LONGLONG
            | T::MYSQL_TYPE_YEAR,
        ) => match text.and_then(|text| text.parse::<i64>().ok()) {
            Some(number) => DataValue::Int(number),
            // An unsigned value beyond i64 is kept as the digits the server printed.
            None => DataValue::Decimal(cap_text(text.unwrap_or_default(), capped_cells)),
        },
        Some(T::MYSQL_TYPE_FLOAT | T::MYSQL_TYPE_DOUBLE) => match text {
            Some(text) => match text.trim().parse::<f64>() {
                Ok(number) => DataValue::Float(number),
                Err(_) => DataValue::String(cap_text(text, capped_cells)),
            },
            None => cap_bytes(bytes, capped_cells),
        },
        Some(T::MYSQL_TYPE_DECIMAL | T::MYSQL_TYPE_NEWDECIMAL) => {
            DataValue::Decimal(cap_text(text.unwrap_or_default(), capped_cells))
        }
        Some(
            T::MYSQL_TYPE_DATE
            | T::MYSQL_TYPE_DATETIME
            | T::MYSQL_TYPE_TIMESTAMP
            | T::MYSQL_TYPE_NEWDATE,
        ) => DataValue::Timestamp(cap_text(text.unwrap_or_default(), capped_cells)),
        Some(T::MYSQL_TYPE_JSON) => {
            let json = text.and_then(|text| serde_json::from_str::<Json>(text).ok());
            match json {
                Some(json) => cap_json(json, capped_cells),
                None => DataValue::String(cap_text(text.unwrap_or_default(), capped_cells)),
            }
        }
        Some(T::MYSQL_TYPE_BIT) => DataValue::Bytes(cap_bytes_vec(bytes, capped_cells)),
        // Text of any kind, and anything without a column to say otherwise.
        _ => match text {
            Some(text) => DataValue::String(cap_text(text, capped_cells)),
            None => DataValue::Bytes(cap_bytes_vec(bytes, capped_cells)),
        },
    }
}

fn cap_bytes(bytes: &[u8], capped_cells: &mut usize) -> DataValue {
    DataValue::Bytes(cap_bytes_vec(bytes, capped_cells))
}

fn cap_bytes_vec(bytes: &[u8], capped_cells: &mut usize) -> Vec<u8> {
    if bytes.len() <= MAX_CELL_BYTES {
        return bytes.to_vec();
    }
    *capped_cells += 1;
    bytes[..MAX_CELL_BYTES].to_vec()
}

/// A text cell, cut to [`MAX_CELL_BYTES`] when it is longer; the marker says how long the
/// original was.
fn cap_text(text: &str, capped_cells: &mut usize) -> String {
    if text.len() <= MAX_CELL_BYTES {
        return text.to_string();
    }
    *capped_cells += 1;
    let marker = TRUNCATED_CELL_MARKER.replace("{}", &text.len().to_string());
    let kept = char_boundary(text, MAX_CELL_BYTES.saturating_sub(marker.len()));
    format!("{}{}", &text[..kept], marker)
}

/// A JSON cell kept whole, unless it is too large: one that would take more than
/// [`MAX_CELL_BYTES`] is replaced by a note of its size.
fn cap_json(value: Json, capped_cells: &mut usize) -> DataValue {
    let size = serde_json::to_string(&value).map_or(usize::MAX, |text| text.len());
    if size <= MAX_CELL_BYTES {
        return DataValue::Json(value);
    }
    *capped_cells += 1;
    DataValue::String(format!("<json of {size} bytes>… [truncated]"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn column(name: &str, column_type: ColumnType, flags: ColumnFlags) -> Column {
        Column::new(column_type)
            .with_name(name.as_bytes())
            .with_flags(flags)
    }

    fn run_cells(values: &[Value], columns: &[Column]) -> (Vec<DataValue>, usize) {
        let refs: Vec<Option<&Value>> = values.iter().map(Some).collect();
        let mut capped = 0;
        let cells = decode_cells(&refs, columns, &mut capped);
        (cells, capped)
    }

    fn bytes(text: &str) -> Value {
        Value::Bytes(text.as_bytes().to_vec())
    }

    #[test]
    fn column_types_are_named_and_flagged() {
        let cases = [
            (
                ColumnType::MYSQL_TYPE_LONGLONG,
                ColumnFlags::empty(),
                "bigint",
            ),
            (
                ColumnType::MYSQL_TYPE_LONGLONG,
                ColumnFlags::UNSIGNED_FLAG,
                "bigint unsigned",
            ),
            (ColumnType::MYSQL_TYPE_LONG, ColumnFlags::empty(), "int"),
            (
                ColumnType::MYSQL_TYPE_NEWDECIMAL,
                ColumnFlags::empty(),
                "decimal",
            ),
            (
                ColumnType::MYSQL_TYPE_VARCHAR,
                ColumnFlags::empty(),
                "varchar",
            ),
            (
                ColumnType::MYSQL_TYPE_VAR_STRING,
                ColumnFlags::empty(),
                "varchar",
            ),
            (ColumnType::MYSQL_TYPE_BLOB, ColumnFlags::empty(), "text"),
            (
                ColumnType::MYSQL_TYPE_BLOB,
                ColumnFlags::BINARY_FLAG,
                "blob",
            ),
            (
                ColumnType::MYSQL_TYPE_LONG_BLOB,
                ColumnFlags::BINARY_FLAG,
                "longblob",
            ),
            (
                ColumnType::MYSQL_TYPE_STRING,
                ColumnFlags::BINARY_FLAG,
                "binary",
            ),
            (ColumnType::MYSQL_TYPE_JSON, ColumnFlags::empty(), "json"),
            (
                ColumnType::MYSQL_TYPE_DATETIME,
                ColumnFlags::empty(),
                "datetime",
            ),
        ];
        for (column_type, flags, expected) in cases {
            assert_eq!(type_name(column_type, flags), expected);
        }
        let metas = column_metas(&[
            column(
                "id",
                ColumnType::MYSQL_TYPE_LONG,
                ColumnFlags::NOT_NULL_FLAG | ColumnFlags::PRI_KEY_FLAG,
            ),
            column("name", ColumnType::MYSQL_TYPE_VARCHAR, ColumnFlags::empty()),
        ]);
        assert_eq!(metas[0].name, "id");
        assert!(metas[0].is_primary_key && !metas[0].nullable);
        assert_eq!(metas[0].data_type, "int");
        assert!(metas[1].nullable && !metas[1].is_primary_key);
    }

    #[test]
    fn text_protocol_cells_are_typed_by_their_column() {
        let columns = [
            column("i", ColumnType::MYSQL_TYPE_LONG, ColumnFlags::empty()),
            column(
                "u",
                ColumnType::MYSQL_TYPE_LONGLONG,
                ColumnFlags::UNSIGNED_FLAG,
            ),
            column("d", ColumnType::MYSQL_TYPE_DOUBLE, ColumnFlags::empty()),
            column("n", ColumnType::MYSQL_TYPE_NEWDECIMAL, ColumnFlags::empty()),
            column("t", ColumnType::MYSQL_TYPE_DATETIME, ColumnFlags::empty()),
            column("j", ColumnType::MYSQL_TYPE_JSON, ColumnFlags::empty()),
            column("s", ColumnType::MYSQL_TYPE_VARCHAR, ColumnFlags::empty()),
            column("b", ColumnType::MYSQL_TYPE_BLOB, ColumnFlags::BINARY_FLAG),
            column("z", ColumnType::MYSQL_TYPE_LONG, ColumnFlags::empty()),
        ];
        let (decoded, capped) = run_cells(
            &[
                bytes("-42"),
                bytes("18446744073709551615"),
                bytes("1.5"),
                bytes("12.30"),
                bytes("2024-01-02 03:04:05.120000"),
                bytes(r#"{"a": [1, 2]}"#),
                bytes("héllo"),
                Value::Bytes(vec![0xff, 0x00, 0xfe]),
                Value::NULL,
            ],
            &columns,
        );
        assert_eq!(capped, 0);
        assert_eq!(
            decoded,
            vec![
                DataValue::Int(-42),
                DataValue::Decimal("18446744073709551615".into()),
                DataValue::Float(1.5),
                // The scale the server printed is kept as it is.
                DataValue::Decimal("12.30".into()),
                DataValue::Timestamp("2024-01-02 03:04:05.120000".into()),
                DataValue::Json(serde_json::json!({"a": [1, 2]})),
                DataValue::String("héllo".into()),
                // Bytes that are not UTF-8 are kept as bytes.
                DataValue::Bytes(vec![0xff, 0x00, 0xfe]),
                DataValue::Null,
            ]
        );
        // The binary protocol's typed values decode the same way.
        let (typed, _) = run_cells(
            &[
                Value::Int(7),
                Value::UInt(9),
                Value::Date(2024, 1, 2, 3, 4, 5, 0),
                Value::Time(true, 1, 2, 3, 4, 500_000),
            ],
            &[
                column("i", ColumnType::MYSQL_TYPE_LONG, ColumnFlags::empty()),
                column("u", ColumnType::MYSQL_TYPE_LONGLONG, ColumnFlags::empty()),
                column("t", ColumnType::MYSQL_TYPE_DATETIME, ColumnFlags::empty()),
                column("d", ColumnType::MYSQL_TYPE_TIME, ColumnFlags::empty()),
            ],
        );
        assert_eq!(
            typed,
            vec![
                DataValue::Int(7),
                DataValue::Int(9),
                DataValue::Timestamp("2024-01-02 03:04:05".into()),
                DataValue::String("-26:03:04.500000".into()),
            ]
        );
        // A value without a column to type it is kept as its text.
        let (untyped, _) = run_cells(&[bytes("plain")], &[]);
        assert_eq!(untyped, vec![DataValue::String("plain".into())]);
    }

    #[test]
    fn oversized_cells_are_cut_to_the_cell_limit() {
        let text = column("t", ColumnType::MYSQL_TYPE_VARCHAR, ColumnFlags::empty());
        let blob = column("b", ColumnType::MYSQL_TYPE_BLOB, ColumnFlags::BINARY_FLAG);
        let json = column("j", ColumnType::MYSQL_TYPE_JSON, ColumnFlags::empty());
        let long_text = "é".repeat(MAX_CELL_BYTES / 2 + 10);
        let (cells, capped) = run_cells(&[bytes(&long_text)], std::slice::from_ref(&text));
        assert_eq!(capped, 1);
        let DataValue::String(kept) = &cells[0] else {
            panic!("{:?}", cells[0]);
        };
        assert!(kept.len() <= MAX_CELL_BYTES, "{}", kept.len());
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", long_text.len())));
        assert!(kept.starts_with("ééé"));

        let long_bytes = vec![0xff; MAX_CELL_BYTES + 1];
        let (cells, capped) = run_cells(&[Value::Bytes(long_bytes)], std::slice::from_ref(&blob));
        assert_eq!(capped, 1);
        assert_eq!(cells[0], DataValue::Bytes(vec![0xff; MAX_CELL_BYTES]));

        let big_json = Json::Array(
            (0..300_000)
                .map(|ix| Json::String(ix.to_string()))
                .collect(),
        );
        assert!(serde_json::to_string(&big_json).unwrap().len() > MAX_CELL_BYTES);
        let (cells, capped) =
            run_cells(&[bytes(&big_json.to_string())], std::slice::from_ref(&json));
        assert_eq!(capped, 1);
        assert!(matches!(&cells[0], DataValue::String(note) if note.starts_with("<json of")));

        // A cell exactly at the limit is kept whole.
        let (cells, capped) = run_cells(
            &[bytes(&"a".repeat(MAX_CELL_BYTES))],
            std::slice::from_ref(&text),
        );
        assert_eq!(capped, 0);
        assert_eq!(cells[0], DataValue::String("a".repeat(MAX_CELL_BYTES)));
    }

    #[test]
    fn rows_are_capped_by_count_and_by_the_shared_byte_budget() {
        let columns = vec![column(
            "v",
            ColumnType::MYSQL_TYPE_VARCHAR,
            ColumnFlags::empty(),
        )];
        let mut budget = ByteBudget::new(1_000);
        let metas = column_metas(&columns);
        let mut fetched = Fetched::new(metas.clone(), 2);
        for ix in 0..10 {
            fetched.keep(&[Some(&bytes(&ix.to_string()))], &columns, &mut budget);
        }
        // One row more than the cap is kept: it proves rows were left behind.
        assert!(fetched.full());
        let (result, warnings) = fetched.into_result(2);
        assert_eq!(result.rows.len(), 2);
        assert_eq!(result.total_rows, None);
        assert!(result.truncated);
        assert_eq!(warnings, ["Result truncated at 2 row limit"]);

        let mut budget =
            ByteBudget::new(decoded_row_bytes(&[DataValue::String("aaaa".into())]) * 2);
        let mut fetched = Fetched::new(metas.clone(), 100);
        for _ in 0..5 {
            fetched.keep(&[Some(&bytes("aaaa"))], &columns, &mut budget);
        }
        assert!(fetched.full());
        let (result, warnings) = fetched.into_result(100);
        assert_eq!(result.rows.len(), 2);
        assert!(result.truncated);
        assert!(
            warnings[0].contains("16 MiB result-size limit"),
            "{warnings:?}"
        );

        // Within both caps, the result is complete and says so.
        let mut budget = ByteBudget::new(MAX_RESULT_BYTES);
        let mut fetched = Fetched::new(metas, 10);
        let null = Value::NULL;
        fetched.keep(&[Some(&bytes("a")), Some(&null)], &columns, &mut budget);
        let (result, warnings) = fetched.into_result(10);
        assert_eq!(result.rows.len(), 1);
        // A row wider than the columns is fitted to them.
        assert_eq!(result.rows[0].len(), 1);
        assert_eq!(result.total_rows, Some(1));
        assert!(!result.truncated && warnings.is_empty());
    }
}
