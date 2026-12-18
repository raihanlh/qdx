use std::collections::HashMap;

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

    let bytes = query.as_bytes();
    let mut out = String::with_capacity(query.len());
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
                out.push_str(&query[start..i]);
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
                out.push_str(&query[start..i]);
            }
            b'-' if i + 1 < bytes.len() && bytes[i + 1] == b'-' => {
                let start = i;
                i += 2;
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                out.push_str(&query[start..i]);
            }
            b'/' if i + 1 < bytes.len() && bytes[i + 1] == b'*' => {
                let start = i;
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                out.push_str(&query[start..i]);
            }
            b':' => {
                if i + 1 < bytes.len() && bytes[i + 1] == b':' {
                    out.push_str("::");
                    i += 2;
                    continue;
                }
                if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_') {
                    out.push(':');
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
                    if let Some(replacement) = values.get(name) {
                        out.push_str(replacement);
                    } else {
                        out.push_str(&query[i..end]);
                    }
                    i = end;
                } else {
                    out.push(':');
                    i += 1;
                }
            }
            _ => {
                let ch = query[i..].chars().next().unwrap_or('\0');
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
