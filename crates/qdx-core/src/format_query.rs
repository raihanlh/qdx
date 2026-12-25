use crate::error::{QdxError, Result};
use crate::policy::{is_redis_comment_line, parse_redis_command_line, redis_quote_arg};
use crate::profile::DriverKind;

/// Pure in-memory formatter for SQL (PostgreSQL and SQLite), MQL JSON (MongoDB), and Redis
/// command batches. Preserves string literals, quoted identifiers, comments, and `:param`
/// placeholders.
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
        DriverKind::Postgres => Ok(format_sql_text(trimmed, false)),
        // SQLite also quotes names with backticks and brackets, which must stay whole.
        DriverKind::Sqlite => Ok(format_sql_text(trimmed, true)),
        // ClickHouse quotes names with backticks too; its `[` opens an array, whose contents
        // formatting leaves alone is harmless.
        DriverKind::ClickHouse => Ok(format_sql_text(trimmed, true)),
        // A DuckDB `[` opens a list the same way, which formatting leaves whole as well.
        DriverKind::DuckDb => Ok(format_sql_text(trimmed, true)),
        // MySQL and MariaDB quote names with backticks, and have no bracket-quoted names.
        DriverKind::Mysql | DriverKind::MariaDb => Ok(format_sql_text(trimmed, true)),
        // Redis arguments split on ASCII whitespace only, so the batch goes in untrimmed.
        DriverKind::Redis => format_redis_commands(query),
    }
}

/// Formats a Redis command batch: one command per line, arguments separated by a single space
/// and quoted only where the parser needs it, with line endings and blank lines normalized
/// away. Comment lines are kept as written. Every command line is parsed and rendered again by
/// the very functions the executor uses, so the formatted batch runs exactly the commands the
/// original did; a line that does not parse is reported instead of being reformatted.
fn format_redis_commands(query: &str) -> Result<String> {
    let mut out = String::with_capacity(query.len());
    for raw_line in query.lines() {
        if is_redis_comment_line(raw_line) {
            // A comment is written back as text of its own, trimmed.
            let comment = raw_line.trim();
            if !comment.is_empty() {
                if !out.is_empty() {
                    out.push('\n');
                }
                out.push_str(comment);
            }
            continue;
        }
        // Leading and trailing argument whitespace is dropped by the parser itself.
        let args = parse_redis_command_line(raw_line)?;
        if !out.is_empty() {
            out.push('\n');
        }
        for (ix, arg) in args.iter().enumerate() {
            if ix > 0 {
                out.push(' ');
            }
            out.push_str(&redis_quote_arg(arg));
        }
    }
    if out.is_empty() {
        return Err(QdxError::Query(
            "Redis command batch must not be empty".into(),
        ));
    }
    Ok(out)
}

/// Re-flows the clauses of `sql` onto their own lines. `sqlite_quotes` also keeps
/// backtick-quoted (`` `name` ``, with a doubled backtick for an escape) and bracket-quoted
/// (`[name]`) identifiers whole; they are SQLite syntax, and elsewhere `[` opens an array
/// subscript whose contents are formatted like any other text.
fn format_sql_text(sql: &str, sqlite_quotes: bool) -> String {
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
        // Backtick- or bracket-quoted identifier (SQLite)
        if sqlite_quotes && (bytes[i] == b'`' || bytes[i] == b'[') {
            let closing = if bytes[i] == b'`' { b'`' } else { b']' };
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == closing {
                    i += 1;
                    if closing == b'`' && bytes.get(i) == Some(&b'`') {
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

    #[test]
    fn formats_redis_commands_without_changing_their_arguments() {
        // Line endings, blank lines and spacing are normalized; a comment line is kept; a
        // quoted argument that needs no quotes loses them, and one that does keeps them.
        let formatted = format_query(
            DriverKind::Redis,
            "# health\r\n\r\n  PING\r\nINFO    server\nGET   \"cache:user:1\" \nSET k \"a  b\" \t 'c d'\n",
        )
        .unwrap();
        assert_eq!(
            formatted,
            concat!(
                "# health\n",
                "PING\n",
                "INFO server\n",
                "GET cache:user:1\n",
                "SET k \"a  b\" \"c d\"",
            )
        );

        // Each formatted line reads back as exactly the arguments of the original one.
        let original = "SET \"k 1\" \"line\\nbreak \\\"q\\\" \\\\ x\\x41\"";
        let args = parse_redis_command_line(original).unwrap();
        let reformatted = format_query(DriverKind::Redis, original).unwrap();
        assert_eq!(parse_redis_command_line(&reformatted).unwrap(), args);
        assert_eq!(
            args,
            ["SET", "k 1", "line\nbreak \"q\" \\ xA"].map(String::from)
        );

        // A line that does not parse is reported rather than reformatted into something else.
        let err = format_query(DriverKind::Redis, "GET \"unterminated").unwrap_err();
        assert!(err.to_string().contains("unterminated"), "{err}");

        assert!(format_query(DriverKind::Redis, "  \n\r\n").is_err());
    }

    #[test]
    fn formats_sqlite_like_sql_and_keeps_its_extra_quotes_whole() {
        // The clauses are re-flowed exactly as for PostgreSQL ...
        let sql = format_query(
            DriverKind::Sqlite,
            "select id, ' from where ' as txt from users where tenant_id = :tenant_id order by created_at desc limit 10",
        )
        .unwrap();
        assert_eq!(
            sql,
            "SELECT id, ' from where ' as txt\nFROM users\nWHERE tenant_id = :tenant_id\nORDER BY created_at desc\nLIMIT 10"
        );

        // ... and a name quoted the SQLite way stays one name: a keyword or whitespace inside
        // it never opens a clause or collapses.
        let quoted = format_query(
            DriverKind::Sqlite,
            "select `from here`, [select  me], `a``b`, \"c d\" from t where x = '`['",
        )
        .unwrap();
        assert!(
            quoted.contains(
                "SELECT `from here`, [select  me], `a``b`, \"c d\"\nFROM t\nWHERE x = '`['"
            ),
            "{quoted}"
        );

        // A string literal that merely looks like a quoted name is still a literal.
        assert!(format_query(DriverKind::Sqlite, "'['").is_ok());
        assert!(format_query(DriverKind::Sqlite, "   ").is_err());
    }

    #[test]
    fn formats_mysql_and_mariadb_sql_and_keeps_their_backtick_names_whole() {
        let sql = format_query(
            DriverKind::Mysql,
            "select `order`.`from here`, a from `order` where x = 1 limit 10",
        )
        .unwrap();
        assert_eq!(
            sql,
            "SELECT `order`.`from here`, a\nFROM `order`\nWHERE x = 1\nLIMIT 10"
        );
        let sql = format_query(DriverKind::MariaDb, "select `a b` from t").unwrap();
        assert_eq!(sql, "SELECT `a b`\nFROM t");
        assert!(format_query(DriverKind::MariaDb, "   ").is_err());
    }

    #[test]
    fn formats_clickhouse_sql_and_keeps_its_backtick_names_whole() {
        let sql = format_query(
            DriverKind::ClickHouse,
            "select `from here`, a from t where x = 1 order by ts desc limit 10",
        )
        .unwrap();
        assert_eq!(
            sql,
            "SELECT `from here`, a\nFROM t\nWHERE x = 1\nORDER BY ts desc\nLIMIT 10"
        );
        assert!(format_query(DriverKind::ClickHouse, "   ").is_err());
    }
}
