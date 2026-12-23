use std::error::Error;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use qdx_core::DataValue;
use serde_json::Value;
use tokio_postgres::types::{FromSql, Type};
use uuid::Uuid;

use crate::query::MAX_CELL_BYTES;

/// Content bytes a decoded cell keeps: the payload of every text-bearing variant plus
/// `Bytes` and the approximate footprint of `Json`, and nothing for the fixed-size variants.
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
pub fn json_value_bytes(value: &Value) -> usize {
    const NODE_BYTES: usize = std::mem::size_of::<Value>();
    match value {
        Value::Null | Value::Bool(_) | Value::Number(_) => NODE_BYTES,
        Value::String(s) => NODE_BYTES + s.len(),
        Value::Array(items) => NODE_BYTES + items.iter().map(json_value_bytes).sum::<usize>(),
        Value::Object(map) => {
            NODE_BYTES + map.iter().map(|(k, v)| k.len() + json_value_bytes(v)).sum::<usize>()
        }
    }
}

/// Cuts `value` to at most `max_bytes`, on a character boundary, ending it with `marker`
/// whenever anything was cut. A value that already fits is returned untouched.
#[must_use]
pub fn truncate_utf8(value: String, max_bytes: usize, marker: &str) -> String {
    if value.len() <= max_bytes {
        return value;
    }
    truncate_utf8_bytes(value.as_bytes(), max_bytes, marker)
}

/// [`truncate_utf8`] for bytes that are not a `String` yet, so an oversized wire value can
/// be cut before it is copied: keeps the longest prefix of `raw` that fits next to `marker`
/// and ends on a character boundary. Bytes that are not valid UTF-8 become replacement
/// characters instead of failing the row.
#[must_use]
fn truncate_utf8_bytes(raw: &[u8], max_bytes: usize, marker: &str) -> String {
    let keep = utf8_prefix_len(raw, max_bytes.saturating_sub(marker.len()));
    let mut out = String::with_capacity(keep + marker.len());
    out.push_str(&String::from_utf8_lossy(&raw[..keep]));
    out.push_str(marker);
    out
}

/// Length of the longest prefix of `raw` that is at most `max_bytes` long and does not end
/// in the middle of a multi-byte character.
#[must_use]
fn utf8_prefix_len(raw: &[u8], max_bytes: usize) -> usize {
    // A continuation byte (0b10xxxxxx) never starts a character, so the cut backs up to the
    // lead byte in front of it.
    let mut keep = max_bytes.min(raw.len());
    while keep > 0 && keep < raw.len() && raw[keep] & 0xC0 == 0x80 {
        keep -= 1;
    }
    keep
}

/// Whether `text` can be shown as a string: no control characters other than tab and newline.
fn is_displayable_text(text: &str) -> bool {
    !text
        .bytes()
        .any(|b| b.is_ascii_control() && b != b'\n' && b != b'\t')
}

/// Caps a decoded cell so its content fits in `max_bytes`.
///
/// `String` values keep a UTF-8 safe prefix followed by a marker naming the original size,
/// `Bytes` values keep a prefix in a fresh allocation of exactly the length kept (so the
/// heap the cell holds is what [`cell_bytes`] charges for it), and a `Json` value that is
/// too large is replaced by a marker object. Returns the value to keep and whether anything
/// was cut.
#[must_use]
pub fn cap_cell_bytes(value: DataValue, max_bytes: usize) -> (DataValue, bool) {
    match value {
        DataValue::String(s) if s.len() > max_bytes => {
            let marker = format!("…[truncated from {} bytes]", s.len());
            (DataValue::String(truncate_utf8(s, max_bytes, &marker)), true)
        }
        // `Vec::truncate` would keep the whole allocation behind the shorter length.
        DataValue::Bytes(bytes) if bytes.len() > max_bytes => {
            (DataValue::Bytes(bytes[..max_bytes].to_vec()), true)
        }
        DataValue::Json(v) => {
            let bytes = json_value_bytes(&v);
            if bytes <= max_bytes {
                return (DataValue::Json(v), false);
            }
            let marker = serde_json::json!({ "$qdxTruncated": true, "originalBytes": bytes });
            (DataValue::Json(marker), true)
        }
        other => (other, false),
    }
}

/// Universal `FromSql` wrapper that safely decodes any PostgreSQL column type into
/// [`DataValue`] without panicking on custom enums, domains, or extension types.
///
/// A wire value longer than [`MAX_CELL_BYTES`] is cut before anything copies or parses it
/// whole, so an oversized cell never becomes a full `String`, `Vec<u8>` or JSON tree;
/// [`Self::truncated`] then reports the cut.
#[derive(Debug, Clone)]
pub struct RawPgValue {
    /// The decoded cell, already within [`MAX_CELL_BYTES`] when it arrived oversized.
    pub value: DataValue,
    /// The wire value was longer than [`MAX_CELL_BYTES`] and was cut before being decoded.
    pub truncated: bool,
}

impl RawPgValue {
    /// The cell kept for a wire value longer than [`MAX_CELL_BYTES`]: a prefix of at most
    /// that size, never a copy or a parse of the whole value. Text (and JSON, whose parsed
    /// tree could expand several times over) keeps a UTF-8 safe prefix closed by a marker
    /// naming the original size; anything else keeps its leading bytes.
    fn oversized(ty: &Type, raw: &[u8]) -> Self {
        let marker = format!("…[truncated from {} bytes]", raw.len());
        // jsonb prefixes its text with a version byte that is not part of the JSON.
        let body = match *ty {
            Type::JSONB if raw.first() == Some(&1) => &raw[1..],
            _ => raw,
        };
        let is_text = match *ty {
            Type::BYTEA => false,
            Type::TEXT
            | Type::VARCHAR
            | Type::BPCHAR
            | Type::NAME
            | Type::UNKNOWN
            | Type::JSON
            | Type::JSONB => true,
            // Any other type is kept the way a fitting one would be: as text when what is
            // kept of it is UTF-8 without control characters, as raw bytes otherwise.
            _ => std::str::from_utf8(&body[..utf8_prefix_len(body, MAX_CELL_BYTES)])
                .is_ok_and(is_displayable_text),
        };
        let value = if is_text {
            DataValue::String(truncate_utf8_bytes(body, MAX_CELL_BYTES, &marker))
        } else {
            DataValue::Bytes(raw.get(..MAX_CELL_BYTES).unwrap_or(raw).to_vec())
        };
        Self {
            value,
            truncated: true,
        }
    }
}

impl<'a> FromSql<'a> for RawPgValue {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn Error + Sync + Send>> {
        // Too big to keep in full: cut on the wire, before anything copies or parses it whole.
        if raw.len() > MAX_CELL_BYTES {
            return Ok(Self::oversized(ty, raw));
        }
        let value = match *ty {
            Type::BOOL => DataValue::Bool(<bool as FromSql>::from_sql(ty, raw)?),
            Type::INT2 => DataValue::Int(i64::from(<i16 as FromSql>::from_sql(ty, raw)?)),
            Type::INT4 => DataValue::Int(i64::from(<i32 as FromSql>::from_sql(ty, raw)?)),
            Type::INT8 => DataValue::Int(<i64 as FromSql>::from_sql(ty, raw)?),
            Type::OID => DataValue::Int(i64::from(<u32 as FromSql>::from_sql(ty, raw)?)),
            Type::FLOAT4 => DataValue::Float(f64::from(<f32 as FromSql>::from_sql(ty, raw)?)),
            Type::FLOAT8 => DataValue::Float(<f64 as FromSql>::from_sql(ty, raw)?),
            Type::NUMERIC => DataValue::Decimal(decode_pg_numeric(raw)?),
            Type::UUID => {
                let u = <Uuid as FromSql>::from_sql(ty, raw)?;
                DataValue::Uuid(u.to_string())
            }
            Type::JSON => {
                let v = <serde_json::Value as FromSql>::from_sql(ty, raw)?;
                DataValue::Json(v)
            }
            Type::JSONB => {
                let v = <serde_json::Value as FromSql>::from_sql(ty, raw)?;
                DataValue::Json(v)
            }
            Type::TIMESTAMPTZ => {
                let dt = <DateTime<Utc> as FromSql>::from_sql(ty, raw)?;
                DataValue::Timestamp(dt.to_rfc3339())
            }
            Type::TIMESTAMP => {
                let ndt = <NaiveDateTime as FromSql>::from_sql(ty, raw)?;
                DataValue::Timestamp(ndt.format("%Y-%m-%d %H:%M:%S%.f").to_string())
            }
            Type::DATE => {
                let d = <NaiveDate as FromSql>::from_sql(ty, raw)?;
                DataValue::Timestamp(d.format("%Y-%m-%d").to_string())
            }
            Type::TIME => {
                let t = <NaiveTime as FromSql>::from_sql(ty, raw)?;
                DataValue::Timestamp(t.format("%H:%M:%S%.f").to_string())
            }
            Type::BYTEA => {
                let bytes = <&[u8] as FromSql>::from_sql(ty, raw)?;
                DataValue::Bytes(bytes.to_vec())
            }
            Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::UNKNOWN => {
                DataValue::String(<&str as FromSql>::from_sql(ty, raw)?.to_string())
            }
            _ => match std::str::from_utf8(raw) {
                Ok(text) if is_displayable_text(text) => DataValue::String(text.to_string()),
                _ => DataValue::Bytes(raw.to_vec()),
            },
        };
        Ok(Self {
            value,
            truncated: false,
        })
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn Error + Sync + Send>> {
        Ok(Self {
            value: DataValue::Null,
            truncated: false,
        })
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

/// Decodes PostgreSQL binary `NUMERIC` wire representation (base-10000 digits) into an exact decimal string.
pub fn decode_pg_numeric(raw: &[u8]) -> Result<String, Box<dyn Error + Sync + Send>> {
    if raw.len() < 8 {
        return Err("truncated PostgreSQL numeric buffer".into());
    }
    let ndigits = u16::from_be_bytes([raw[0], raw[1]]) as usize;
    let weight = i16::from_be_bytes([raw[2], raw[3]]);
    let sign = u16::from_be_bytes([raw[4], raw[5]]);
    let dscale = u16::from_be_bytes([raw[6], raw[7]]) as usize;

    match sign {
        0xC000 => return Ok("NaN".to_string()),
        0xD000 => return Ok("Infinity".to_string()),
        0xF000 => return Ok("-Infinity".to_string()),
        0x0000 | 0x4000 => {}
        other => return Err(format!("invalid PostgreSQL numeric sign 0x{other:04x}").into()),
    }

    let expected_len = 8 + ndigits * 2;
    if raw.len() < expected_len {
        return Err("truncated PostgreSQL numeric digits".into());
    }

    if ndigits == 0 {
        return if dscale > 0 {
            Ok(format!("0.{}", "0".repeat(dscale)))
        } else {
            Ok("0".to_string())
        };
    }

    let mut digits = Vec::with_capacity(ndigits);
    for ix in 0..ndigits {
        let offset = 8 + ix * 2;
        digits.push(u16::from_be_bytes([raw[offset], raw[offset + 1]]));
    }

    let mut out = String::new();
    if sign == 0x4000 {
        out.push('-');
    }

    // Integer part
    if weight < 0 {
        out.push('0');
    } else {
        for pos in 0..=(weight as usize) {
            let group = digits.get(pos).copied().unwrap_or(0);
            if pos == 0 {
                out.push_str(&group.to_string());
            } else {
                out.push_str(&format!("{group:04}"));
            }
        }
    }

    // Fractional part
    if dscale > 0 {
        out.push('.');
        let mut frac = String::new();
        if weight < -1 {
            let leading_zero_groups = (-weight - 1) as usize;
            for _ in 0..leading_zero_groups {
                frac.push_str("0000");
            }
        }
        let frac_start = if weight < 0 { 0 } else { (weight as usize) + 1 };
        for group in digits.iter().skip(frac_start) {
            frac.push_str(&format!("{group:04}"));
        }
        while frac.len() < dscale {
            frac.push('0');
        }
        frac.truncate(dscale);
        out.push_str(&frac);
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_positive_negative_and_fractional_pg_numeric() {
        // 123.45 -> ndigits=2, weight=0, sign=0x0000, dscale=2, digits=[123, 4500]
        let pos = [
            0, 2, // ndigits = 2
            0, 0, // weight = 0
            0, 0, // sign = +
            0, 2, // dscale = 2
            0, 123, // 123
            0x11, 0x94, // 4500
        ];
        assert_eq!(decode_pg_numeric(&pos).unwrap(), "123.45");

        // -0.0050 -> ndigits=1, weight=-1, sign=0x4000, dscale=4, digits=[50]
        let neg = [
            0, 1, // ndigits = 1
            0xFF, 0xFF, // weight = -1
            0x40, 0x00, // sign = -
            0, 4, // dscale = 4
            0, 50, // 0050
        ];
        assert_eq!(decode_pg_numeric(&neg).unwrap(), "-0.0050");

        // NaN
        let nan = [0, 0, 0, 0, 0xC0, 0x00, 0, 0];
        assert_eq!(decode_pg_numeric(&nan).unwrap(), "NaN");
    }

    #[test]
    fn decodes_jsonb_version_prefix_and_uuid() {
        let mut jsonb_bytes = vec![1u8];
        jsonb_bytes.extend_from_slice(br#"{"ok":true}"#);
        let decoded = RawPgValue::from_sql(&Type::JSONB, &jsonb_bytes).unwrap();
        assert!(!decoded.truncated);
        assert_eq!(decoded.value, DataValue::Json(serde_json::json!({"ok": true})));

        let uuid = Uuid::nil();
        let decoded_uuid = RawPgValue::from_sql(&Type::UUID, uuid.as_bytes()).unwrap();
        assert_eq!(
            decoded_uuid.value,
            DataValue::Uuid("00000000-0000-0000-0000-000000000000".into())
        );
    }

    #[test]
    fn truncate_utf8_never_splits_a_character_or_exceeds_the_limit() {
        let fits = "short".to_string();
        assert_eq!(truncate_utf8(fits, 32, "…"), "short");

        // 4 two-byte characters: byte 5 lands inside the third one, so the cut backs up to 4.
        let cut = truncate_utf8("éééé".to_string(), 7, "…");
        assert_eq!(cut, "éé…");
        assert!(cut.len() <= 7);

        // A marker wider than the whole budget cannot be avoided; nothing panics and no
        // content is kept.
        let marker_only = truncate_utf8("abcdef".to_string(), 2, "…[truncated]");
        assert_eq!(marker_only, "…[truncated]");
    }

    #[test]
    fn cap_cell_bytes_cuts_oversized_strings_bytes_and_json_only() {
        let (kept, capped) = cap_cell_bytes(DataValue::String("small".into()), 16);
        assert_eq!(kept, DataValue::String("small".into()));
        assert!(!capped);

        let (kept, capped) = cap_cell_bytes(DataValue::Bytes(vec![7; 40]), 16);
        assert_eq!(kept, DataValue::Bytes(vec![7; 16]));
        assert!(capped);

        let (kept, capped) = cap_cell_bytes(DataValue::Bytes(vec![7; 4]), 16);
        assert_eq!(kept, DataValue::Bytes(vec![7; 4]));
        assert!(!capped);

        let small_json = DataValue::Json(serde_json::json!({"ok": true}));
        let (kept, capped) = cap_cell_bytes(small_json.clone(), 1024);
        assert_eq!(kept, small_json);
        assert!(!capped);

        // A JSON value over the cap is replaced by a marker carrying its original footprint.
        let huge = DataValue::Json(serde_json::Value::String("x".repeat(5000)));
        let original = cell_bytes(&huge);
        let (kept, capped) = cap_cell_bytes(huge, 1024);
        assert!(capped);
        let marker = serde_json::json!({ "$qdxTruncated": true, "originalBytes": original });
        assert_eq!(kept, DataValue::Json(marker));
        assert!(cell_bytes(&kept) <= 1024);

        // Fixed-size variants pass through untouched.
        let (kept, capped) = cap_cell_bytes(DataValue::Int(i64::MAX), 1);
        assert_eq!(kept, DataValue::Int(i64::MAX));
        assert!(!capped);
    }

    #[test]
    fn capped_bytes_cell_keeps_only_the_allocation_it_is_charged_for() {
        // A `Vec` keeps its whole capacity through `truncate`, so the kept cell has to be a
        // fresh allocation: the heap it holds must be what the budget pays for.
        let mut bytes = Vec::with_capacity(4096);
        bytes.resize(40, 7);
        let (kept, capped) = cap_cell_bytes(DataValue::Bytes(bytes), 16);
        let DataValue::Bytes(kept) = kept else {
            panic!("a bytes cell must stay bytes");
        };
        assert!(capped);
        assert_eq!(kept, vec![7; 16]);
        assert!(
            kept.capacity() <= cell_bytes(&DataValue::Bytes(kept.clone())),
            "retained {} bytes of capacity",
            kept.capacity()
        );

        // A cut string is a fresh allocation of exactly its kept length as well.
        let mut text = String::with_capacity(8192);
        text.push_str(&"é".repeat(100));
        let (kept, _) = cap_cell_bytes(DataValue::String(text), 64);
        let DataValue::String(kept) = kept else {
            panic!("a string cell must stay a string");
        };
        assert!(kept.capacity() <= 64, "retained {} bytes of capacity", kept.capacity());
    }

    #[test]
    fn oversized_wire_text_is_cut_before_it_is_copied() {
        let raw: Vec<u8> = (0..MAX_CELL_BYTES + 4096)
            .map(|i| b'a' + u8::try_from(i % 26).unwrap())
            .collect();
        let decoded = RawPgValue::from_sql(&Type::TEXT, &raw).unwrap();
        assert!(decoded.truncated);
        let DataValue::String(kept) = decoded.value else {
            panic!("a text cell must stay a string");
        };
        assert!(kept.starts_with("abcdefghijklmnopqrstuvwxyz"));
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", raw.len())));
        assert!(kept.len() <= MAX_CELL_BYTES, "{}", kept.len());
        assert!(kept.capacity() <= MAX_CELL_BYTES, "{}", kept.capacity());

        // A multi-byte character straddling the cut is dropped whole, never split.
        let raw = "é".repeat(MAX_CELL_BYTES / 2 + 100).into_bytes();
        let decoded = RawPgValue::from_sql(&Type::VARCHAR, &raw).unwrap();
        assert!(decoded.truncated);
        let DataValue::String(kept) = decoded.value else {
            panic!("a text cell must stay a string");
        };
        assert!(kept.len() <= MAX_CELL_BYTES, "{}", kept.len());
        assert!(kept.starts_with("éé"));
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", raw.len())));

        // Raw binary keeps a prefix of exactly the limit, in an allocation of that size.
        let raw = vec![9; MAX_CELL_BYTES + 1];
        let decoded = RawPgValue::from_sql(&Type::BYTEA, &raw).unwrap();
        assert!(decoded.truncated);
        let DataValue::Bytes(kept) = decoded.value else {
            panic!("a bytea cell must stay bytes");
        };
        assert_eq!(kept, vec![9; MAX_CELL_BYTES]);
        assert!(kept.capacity() <= MAX_CELL_BYTES, "{}", kept.capacity());
    }

    #[test]
    fn oversized_json_is_never_parsed() {
        let mut json = vec![b'['];
        while json.len() <= MAX_CELL_BYTES {
            json.extend_from_slice(b"\"0123456789\",");
        }
        json.push(b']');

        // `json`: a marker string instead of the tree that parsing a value this size builds.
        let decoded = RawPgValue::from_sql(&Type::JSON, &json).unwrap();
        assert!(decoded.truncated);
        let DataValue::String(kept) = decoded.value else {
            panic!("an oversized JSON cell must come back as a string marker");
        };
        assert!(kept.starts_with("[\"0123456789\""));
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", json.len())));
        assert!(kept.len() <= MAX_CELL_BYTES, "{}", kept.len());

        // `jsonb`: same, with the version byte left out of the text that is shown.
        let mut jsonb = vec![1];
        jsonb.extend_from_slice(&json);
        let decoded = RawPgValue::from_sql(&Type::JSONB, &jsonb).unwrap();
        assert!(decoded.truncated);
        let DataValue::String(kept) = decoded.value else {
            panic!("an oversized JSONB cell must come back as a string marker");
        };
        assert!(kept.starts_with("[\"0123456789\""), "no version byte in the text");
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", jsonb.len())));
    }

    #[test]
    fn oversized_values_of_unhandled_types_follow_the_fitting_value_rule() {
        let raw = vec![b'<'; MAX_CELL_BYTES + 1];
        let decoded = RawPgValue::from_sql(&Type::XML, &raw).unwrap();
        assert!(decoded.truncated);
        let DataValue::String(kept) = decoded.value else {
            panic!("readable bytes are kept as text");
        };
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", raw.len())));

        // Not valid UTF-8, like the binary layout of arrays or composite types: raw bytes.
        let raw = vec![0xFF; MAX_CELL_BYTES + 1];
        let decoded = RawPgValue::from_sql(&Type::XML, &raw).unwrap();
        assert!(decoded.truncated);
        let DataValue::Bytes(kept) = decoded.value else {
            panic!("binary bytes are kept as bytes");
        };
        assert_eq!(kept.len(), MAX_CELL_BYTES);
    }

    #[test]
    fn a_value_at_the_cell_limit_is_still_decoded_whole() {
        let raw = vec![b'x'; MAX_CELL_BYTES];
        let decoded = RawPgValue::from_sql(&Type::TEXT, &raw).unwrap();
        assert!(!decoded.truncated);
        assert_eq!(decoded.value, DataValue::String("x".repeat(MAX_CELL_BYTES)));

        let decoded = RawPgValue::from_sql(&Type::BYTEA, &raw).unwrap();
        assert!(!decoded.truncated);
        assert_eq!(decoded.value, DataValue::Bytes(raw));
    }

    #[test]
    fn oversized_string_is_capped_on_a_char_boundary_with_a_marker() {
        // "é" is two bytes, so an odd cap would otherwise land mid-character.
        let original = "é".repeat(10_000);
        let max_bytes = 4_096;
        let (kept, capped) = cap_cell_bytes(DataValue::String(original.clone()), max_bytes);
        let DataValue::String(kept) = kept else {
            panic!("a string cell must stay a string");
        };
        assert!(capped);
        assert!(kept.len() <= max_bytes, "{}", kept.len());
        assert!(kept.ends_with(&format!("…[truncated from {} bytes]", original.len())));
        assert!(kept.starts_with("éé"));
    }

    #[test]
    fn cell_bytes_measures_payloads_not_scalars() {
        assert_eq!(cell_bytes(&DataValue::Null), 0);
        assert_eq!(cell_bytes(&DataValue::Int(42)), 0);
        assert_eq!(cell_bytes(&DataValue::String("héllo".into())), 6);
        assert_eq!(cell_bytes(&DataValue::Bytes(vec![0; 9])), 9);
        assert_eq!(
            cell_bytes(&DataValue::Decimal("1.5".into())),
            3,
            "numeric text counts too"
        );

        let json = DataValue::Json(serde_json::json!({"k": "abcd"}));
        assert!(cell_bytes(&json) > 4, "keys and nodes are part of the footprint");
    }

    #[test]
    fn json_value_bytes_grows_with_content() {
        let empty = json_value_bytes(&serde_json::Value::Null);
        assert_eq!(json_value_bytes(&serde_json::Value::Bool(true)), empty);

        let text = json_value_bytes(&serde_json::Value::String("abcd".into()));
        assert_eq!(text, empty + 4);

        let nested = json_value_bytes(&serde_json::json!({"a": ["xy", 1]}));
        assert_eq!(nested, 4 * empty + 1 + 2);
    }
}
