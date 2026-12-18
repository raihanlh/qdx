use crate::error::{QdxError, Result};
use crate::profile::DriverKind;

/// Pure in-memory formatter for SQL (PostgreSQL) and MQL JSON (MongoDB) queries.
/// Preserves string literals, quoted identifiers, comments, and `:param` placeholders.
pub fn format_query(driver: DriverKind, query: &str) -> Result<String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Err(QdxError::Query("query must not be empty".into()));
    }

    match driver {
        DriverKind::Mongo => {
            let val: serde_json::Value = serde_json::from_str(trimmed)
                .map_err(|err| QdxError::Query(format!("invalid MongoDB JSON command: {err}")))?;
            serde_json::to_string_pretty(&val)
                .map_err(|err| QdxError::Query(format!("JSON formatting failed: {err}")))
        }
        DriverKind::Postgres => Ok(format_sql_text(trimmed)),
    }
}

fn format_sql_text(sql: &str) -> String {
    const CLAUSES: &[&str] = &[
        "LEFT OUTER JOIN",
        "RIGHT OUTER JOIN",
        "FULL OUTER JOIN",
        "INNER JOIN",
        "LEFT JOIN",
        "RIGHT JOIN",
        "CROSS JOIN",
        "ORDER BY",
        "GROUP BY",
        "RETURNING",
        "VALUES",
        "HAVING",
        "SELECT",
        "FROM",
        "WHERE",
        "JOIN",
        "UNION ALL",
        "UNION",
        "LIMIT",
        "OFFSET",
    ];

    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 32);
    let mut i = 0;

    while i < bytes.len() {
        // Single-quoted literal
        if bytes[i] == b'\'' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    i += 1;
                    if i < bytes.len() && bytes[i] == b'\'' {
                        i += 1;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Double-quoted identifier
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Line comment
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Block comment
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&sql[start..i]);
            continue;
        }

        // Collapse runs of whitespace outside literals/comments
        if bytes[i].is_ascii_whitespace() {
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if !out.is_empty() && !out.ends_with('\n') && !out.ends_with('(') {
                out.push(' ');
            }
            continue;
        }

        // Semicolon ends statement cleanly
        if bytes[i] == b';' {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push_str(";\n");
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }

        // Check SQL clause keyword boundary when preceded by start/whitespace
        let at_word_start = i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b'(';
        if at_word_start {
            let rest = &sql[i..];
            let rest_upper = rest.to_ascii_uppercase();
            if let Some(&kw) = CLAUSES.iter().find(|kw| {
                rest_upper.starts_with(*kw)
                    && rest
                        .as_bytes()
                        .get(kw.len())
                        .is_none_or(|b| b.is_ascii_whitespace() || *b == b'(')
            }) {
                if !out.is_empty() && !out.ends_with('\n') && !out.ends_with('(') {
                    if out.ends_with(' ') {
                        out.pop();
                    }
                    out.push('\n');
                }
                out.push_str(kw);
                i += kw.len();
                continue;
            }
        }

        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_mongo_json_and_sql_preserving_literals_and_params() {
        let mql = format_query(
            DriverKind::Mongo,
            r#"{"find":"orders","filter":{"status":"paid"},"limit":10}"#,
        )
        .unwrap();
        assert!(mql.contains('\n'));
        assert!(mql.contains("\"find\": \"orders\""));

        let sql = format_query(
            DriverKind::Postgres,
            "select id, ' from where ' as txt from users where tenant_id = :tenant_id order by created_at desc",
        )
        .unwrap();
        assert!(sql.contains("SELECT id, ' from where ' as txt\nFROM users\nWHERE tenant_id = :tenant_id\nORDER BY created_at desc"));
    }
}
