use std::collections::HashMap;

use crate::error::{QdxError, Result};

/// Extracts unique named `:param` placeholders from a SQL or MQL query while
/// ignoring PostgreSQL `::type` casts, quoted strings, quoted identifiers, and comments.
#[must_use]
pub fn extract_named_params(query: &str) -> Vec<String> {
    let bytes = query.as_bytes();
    let mut params = Vec::new();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
            }
            b':' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    // PostgreSQL type cast `::text`
                    i += 2;
                    continue;
                }
                if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                    i += 1;
                    continue;
                }
                let start = i + 1;
                if start < bytes.len()
                    && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_')
                {
                    let mut end = start + 1;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let name = &query[start..end];
                    if !params.iter().any(|existing| existing == name) {
                        params.push(name.to_string());
                    }
                    i = end;
                } else {
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }

    params
}

/// Replaces `:param` occurrences outside quotes, comments, and `::casts` with values from `values`.
#[must_use]
pub fn substitute_named_params(query: &str, values: &HashMap<String, String>) -> String {
    if values.is_empty() {
        return query.to_string();
    }

    let mut out = String::with_capacity(query.len());
    // The pusher below never refuses a chunk, so the scan always runs to completion.
    substitute_chunks(query, values, |chunk| {
        out.push_str(chunk);
        true
    });
    out
}

/// Bounded [`substitute_named_params`]: refuses, as a `Query` error, a `query` longer than
/// `max_bytes` before scanning it, and a substitution whose output would grow past `max_bytes`
/// at the first chunk that crosses the line.
///
/// Each `:param` is replaced by the whole of its value, so a short query of repeated
/// placeholders expands to placeholders × value length. The bound stops that growth at
/// `max_bytes`, and the output buffer never reserves more than the limit either.
pub fn substitute_named_params_bounded(
    query: &str,
    values: &HashMap<String, String>,
    max_bytes: usize,
) -> Result<String> {
    if query.len() > max_bytes {
        return Err(substitution_limit_error(max_bytes));
    }
    if values.is_empty() {
        return Ok(query.to_string());
    }

    let mut out = String::with_capacity(query.len());
    if !substitute_chunks(query, values, |chunk| push_bounded(&mut out, chunk, max_bytes)) {
        return Err(substitution_limit_error(max_bytes));
    }
    Ok(out)
}

fn substitution_limit_error(max_bytes: usize) -> QdxError {
    QdxError::Query(format!(
        "named parameter substitution exceeds the limit of {max_bytes} bytes"
    ))
}

/// Appends `chunk` to `out` unless the result would exceed `max_bytes`, returning whether it
/// did. Capacity doubles when needed and is never reserved past the limit, so a refused
/// substitution has not allocated beyond it either.
fn push_bounded(out: &mut String, chunk: &str, max_bytes: usize) -> bool {
    let new_len = out.len().saturating_add(chunk.len());
    if new_len > max_bytes {
        return false;
    }
    if new_len > out.capacity() {
        let target = out.capacity().saturating_mul(2).max(new_len).min(max_bytes);
        out.reserve_exact(target - out.len());
    }
    out.push_str(chunk);
    true
}

/// The scan shared by [`substitute_named_params`] and [`substitute_named_params_bounded`]:
/// hands every run of the substituted text to `push`, in order, and stops at the first run
/// `push` refuses. Returns whether the whole query was substituted.
fn substitute_chunks(
    query: &str,
    values: &HashMap<String, String>,
    mut push: impl FnMut(&str) -> bool,
) -> bool {
    let bytes = query.as_bytes();
    let mut i = 0;

    while i < bytes.len() {
        match bytes[i] {
            b'\'' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            i += 2;
                        } else {
                            i += 1;
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                if !push(&query[start..i]) {
                    return false;
                }
            }
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                if !push(&query[start..i]) {
                    return false;
                }
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                let start = i;
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                if !push(&query[start..i]) {
                    return false;
                }
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                let start = i;
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                if !push(&query[start..i]) {
                    return false;
                }
            }
            b':' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    if !push("::") {
                        return false;
                    }
                    i += 2;
                    continue;
                }
                if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                    if !push(":") {
                        return false;
                    }
                    i += 1;
                    continue;
                }
                let start = i + 1;
                if start < bytes.len()
                    && (bytes[start].is_ascii_alphabetic() || bytes[start] == b'_')
                {
                    let mut end = start + 1;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    let name = &query[start..end];
                    let pushed = match values.get(name) {
                        Some(replacement) => push(replacement),
                        None => push(&query[i..end]),
                    };
                    if !pushed {
                        return false;
                    }
                    i = end;
                } else {
                    if !push(":") {
                        return false;
                    }
                    i += 1;
                }
            }
            _ => {
                let ch = query[i..].chars().next().unwrap_or('\0');
                if !push(&query[i..i + ch.len_utf8()]) {
                    return false;
                }
                i += ch.len_utf8();
            }
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::MAX_SQL_INPUT_BYTES;

    #[test]
    fn extracts_named_params_skipping_casts_and_literals() {
        let sql = "SELECT id::text, ':ignored' FROM users WHERE org_id = :org_id AND status = :status AND note != ':also_ignored' -- :comment_param";
        let params = extract_named_params(sql);
        assert_eq!(params, vec!["org_id", "status"]);
    }

    #[test]
    fn substitutes_named_params_safely() {
        let sql = "SELECT * FROM users WHERE org_id = :org_id AND role = :role";
        let mut map = HashMap::new();
        map.insert("org_id".into(), "42".into());
        map.insert("role".into(), "'admin'".into());
        assert_eq!(
            substitute_named_params(sql, &map),
            "SELECT * FROM users WHERE org_id = 42 AND role = 'admin'"
        );
    }

    #[test]
    fn bounded_substitution_matches_the_unbounded_result() {
        let sql = "SELECT ':kept'::text, \"k:kept\", :org_id, :role -- :ignored\n, :missing /* :x */";
        let mut map = HashMap::new();
        map.insert("org_id".into(), "42".into());
        map.insert("role".into(), "'admin'".into());
        let expected = substitute_named_params(sql, &map);

        assert_eq!(
            substitute_named_params_bounded(sql, &map, usize::MAX).unwrap(),
            expected
        );
        // The limit is inclusive and also bounds the raw input before substitution.
        let min_limit = expected.len().max(sql.len());
        assert_eq!(
            substitute_named_params_bounded(sql, &map, min_limit).unwrap(),
            expected
        );
        assert!(substitute_named_params_bounded(sql, &map, min_limit - 1).is_err());

        // Without values the query comes back unchanged, within the limit only.
        let empty = HashMap::new();
        assert_eq!(substitute_named_params_bounded(sql, &empty, sql.len()).unwrap(), sql);
        assert!(substitute_named_params_bounded(sql, &empty, sql.len() - 1).is_err());
        assert_eq!(substitute_named_params_bounded("", &map, 0).unwrap(), "");

        // Limits count bytes, so a multi-byte character never splits a chunk boundary.
        let mut accent = HashMap::new();
        accent.insert("p".into(), "é".into());
        assert_eq!(substitute_named_params_bounded("é:p", &accent, 4).unwrap(), "éé");
        assert!(matches!(
            substitute_named_params_bounded("é:p", &accent, 3),
            Err(QdxError::Query(_))
        ));
    }

    #[test]
    fn bounded_substitution_refuses_input_and_output_past_the_limit() {
        let mut map = HashMap::new();
        map.insert("p".into(), "x".repeat(100));
        let limit_error = |res: Result<String>| {
            matches!(res, Err(QdxError::Query(msg)) if msg.contains("limit"))
        };

        // Input longer than the limit is refused before any substitution.
        assert!(limit_error(substitute_named_params_bounded("SELECT :p", &map, 8)));
        assert!(limit_error(substitute_named_params_bounded(&"y".repeat(101), &map, 100)));

        // The output limit is inclusive: 100 bytes of value pass at 100 and fail at 99, even
        // though the two-byte input is far below either.
        assert_eq!(substitute_named_params_bounded(":p", &map, 100).unwrap(), "x".repeat(100));
        assert!(limit_error(substitute_named_params_bounded(":p", &map, 99)));

        // Text carried over unchanged counts too, chunk by chunk.
        assert_eq!(
            substitute_named_params_bounded(":p;", &map, 101).unwrap(),
            format!("{};", "x".repeat(100))
        );
        assert!(limit_error(substitute_named_params_bounded(":p;", &map, 100)));

        // An unknown placeholder is copied as is.
        assert_eq!(substitute_named_params_bounded(":q", &map, 2).unwrap(), ":q");
        assert!(limit_error(substitute_named_params_bounded(":q", &map, 1)));
    }

    #[test]
    fn bounded_substitution_stops_quadratic_placeholder_expansion() {
        // Each two-byte `:p` (separated by a space so the scanner treats each as a distinct
        // placeholder) becomes a 4 KiB value, so n placeholders expand to ~n × 4 KiB of output.
        let mut map = HashMap::new();
        map.insert("p".into(), "x".repeat(4096));
        let max_bytes = 16 * 1024;

        let query = ":p ".repeat(200);
        assert_eq!(query.len(), 600);
        // Unbounded, the output is 200 × 4 KiB + 200 spaces; bounded, the scan stops at the limit
        // and fails cleanly with the limit error.
        assert_eq!(substitute_named_params(&query, &map).len(), 200 * (4096 + 1));
        assert!(matches!(
            substitute_named_params_bounded(&query, &map, max_bytes),
            Err(QdxError::Query(msg)) if msg.contains("limit")
        ));

        // Exactly four expansions fit, and the buffer never reserved more than the limit; a
        // fifth is refused.
        let out = substitute_named_params_bounded(&":p ".repeat(4), &map, max_bytes + 4).unwrap();
        assert_eq!(out.len(), max_bytes + 4);
        assert!(out.capacity() <= max_bytes + 4);
        assert!(substitute_named_params_bounded(&":p ".repeat(5), &map, max_bytes + 4).is_err());

        // The same holds when the limit is the SQL input cap the callers use: 31 space-separated
        // expansions fit inside 128 KiB, while a 32nd pushes past it and is refused.
        let count_fit = MAX_SQL_INPUT_BYTES / (4096 + 1);
        let at_cap = ":p ".repeat(count_fit);
        let out = substitute_named_params_bounded(&at_cap, &map, MAX_SQL_INPUT_BYTES).unwrap();
        assert_eq!(out.len(), count_fit * (4096 + 1));
        assert!(out.capacity() <= MAX_SQL_INPUT_BYTES);
        let over_cap = ":p ".repeat(count_fit + 1);
        assert!(substitute_named_params_bounded(&over_cap, &map, MAX_SQL_INPUT_BYTES).is_err());
    }
}
