use std::error::Error;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use qdx_core::DataValue;
use tokio_postgres::types::{FromSql, Type};
use uuid::Uuid;

/// Universal `FromSql` wrapper that safely decodes any PostgreSQL column type into
/// [`DataValue`] without panicking on custom enums, domains, or extension types.
#[derive(Debug, Clone)]
pub struct RawPgValue(pub DataValue);

impl<'a> FromSql<'a> for RawPgValue {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn Error + Sync + Send>> {
        let val = match *ty {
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
                Ok(text)
                    if !text
                        .bytes()
                        .any(|b| b.is_ascii_control() && b != b'\n' && b != b'\t') =>
                {
                    DataValue::String(text.to_string())
                }
                _ => DataValue::Bytes(raw.to_vec()),
            },
        };
        Ok(Self(val))
    }

    fn from_sql_null(_ty: &Type) -> Result<Self, Box<dyn Error + Sync + Send>> {
        Ok(Self(DataValue::Null))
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
        assert_eq!(decoded.0, DataValue::Json(serde_json::json!({"ok": true})));

        let uuid = Uuid::nil();
        let decoded_uuid = RawPgValue::from_sql(&Type::UUID, uuid.as_bytes()).unwrap();
        assert_eq!(
            decoded_uuid.0,
            DataValue::Uuid("00000000-0000-0000-0000-000000000000".into())
        );
    }
}
