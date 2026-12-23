use std::fs;
use std::iter::Peekable;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::policy::{QueryRiskLevel, classify_query};
use crate::profile::{DriverKind, EnvironmentTag, default_config_dir};
use crate::secret::write_private_file;

const MAX_HISTORY_ENTRIES: usize = 200;

/// Keywords that make a statement's literals sensitive no matter how harmless its verb looks
/// (for example a read-only filter on a plaintext credential column).
const SECRET_KEYWORDS: [&str; 4] = ["PASSWORD", "SECRET", "TOKEN", "KEY"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryHistoryRecord {
    pub id: String,
    pub connection: String,
    pub driver: DriverKind,
    pub query: String,
    pub row_count: usize,
    pub elapsed_ms: u64,
    pub executed_at: DateTime<Utc>,
    /// `Some(true)` only when the statement was classified as a pure read when it was recorded;
    /// `None` for entries written before this field existed. Consumers that expose history to
    /// agents can drop entries where this is not `Some(true)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_safe_read: Option<bool>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HistoryManifest {
    #[serde(default)]
    entries: Vec<QueryHistoryRecord>,
}

/// Persistent recent query execution history shared across GUI/CLI and readable by MCP
/// (`<config_dir>/history.json`).
pub struct HistoryStore {
    path: PathBuf,
}

impl HistoryStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("history.json"),
        }
    }

    /// Appends an execution to the history.
    ///
    /// Statement text is stored verbatim only for statements classified as read-only that do not
    /// mention a secret-like keyword. Everything else (DDL/DML such as `CREATE ROLE ... PASSWORD`,
    /// or a filter on a `password`/`token`/`key` column) is stored with its literals redacted by
    /// [`redact_sql_literals`], so credentials typed by the operator never reach `history.json`
    /// and the MCP clients that read it.
    pub fn record(
        &self,
        connection: impl Into<String>,
        driver: DriverKind,
        query: impl Into<String>,
        row_count: usize,
        elapsed_ms: u64,
    ) -> Result<()> {
        let raw_query = query.into();
        // `classify_query`'s risk level does not depend on the environment tag, which only
        // adds confirmation hazards, so the profile's environment is not needed here.
        let is_safe_read = classify_query(driver, &raw_query, EnvironmentTag::Local).risk
            == QueryRiskLevel::SafeRead;
        let stored_query = if is_safe_read && !is_secret_like(&raw_query) {
            raw_query
        } else {
            redact_sql_literals(&raw_query)
        };
        let mut manifest = self.load_manifest()?;
        manifest.entries.push(QueryHistoryRecord {
            id: Uuid::new_v4().simple().to_string(),
            connection: connection.into(),
            driver,
            query: stored_query,
            row_count,
            elapsed_ms,
            executed_at: Utc::now(),
            is_safe_read: Some(is_safe_read),
        });
        if manifest.entries.len() > MAX_HISTORY_ENTRIES {
            let drain = manifest.entries.len() - MAX_HISTORY_ENTRIES;
            manifest.entries.drain(0..drain);
        }
        self.save_manifest(&manifest)
    }

    pub fn list_recent(
        &self,
        connection: Option<&str>,
        limit: usize,
    ) -> Result<Vec<QueryHistoryRecord>> {
        let cap = limit.clamp(1, MAX_HISTORY_ENTRIES);
        let manifest = self.load_manifest()?;
        Ok(manifest
            .entries
            .into_iter()
            .rev()
            .filter(|e| connection.is_none_or(|c| e.connection == c))
            .take(cap)
            .collect())
    }

    fn load_manifest(&self) -> Result<HistoryManifest> {
        if !self.path.exists() {
            return Ok(HistoryManifest::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &HistoryManifest) -> Result<()> {
        let bytes =
            serde_json::to_vec_pretty(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.path, &bytes)
    }
}

/// Replaces literal values in a SQL or MongoDB command with `'<redacted>'` placeholders so the
/// statement can be persisted without its secrets.
///
/// Every non-empty single-quoted string literal becomes `'<redacted>'` (honouring `''` escapes
/// and backslash-escaped quotes), and so does every non-empty PostgreSQL dollar-quoted string
/// (`$$…$$` or `$tag$…$tag$`). A double-quoted value that directly follows a secret-like
/// keyword (`PASSWORD "..."`, `{"api_key": "..."}`), or that sits anywhere inside an array
/// following one (`{"tokens": ["a", "b"]}`), becomes `"<redacted>"`. Double-quoted identifiers
/// elsewhere are kept so the shape of the statement stays readable.
#[must_use]
pub fn redact_sql_literals(query: &str) -> String {
    let mut out = String::with_capacity(query.len());
    let mut chars = query.chars().peekable();
    let mut state = LiteralScanner::default();

    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                state.finish_word();
                let (has_content, closed) = skip_single_quoted(&mut chars);
                if has_content {
                    out.push_str("'<redacted>'");
                } else {
                    out.push('\'');
                    if closed {
                        out.push('\'');
                    }
                }
                state.after_value();
            }
            '"' => {
                state.finish_word();
                let redact = state.expects_secret_value();
                let mut inner = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '"' if chars.peek() == Some(&'"') => {
                            chars.next();
                            if !redact {
                                inner.push('"');
                            }
                        }
                        '"' => {
                            closed = true;
                            break;
                        }
                        other => {
                            if !redact {
                                inner.push(other);
                            }
                        }
                    }
                }
                if redact {
                    out.push_str("\"<redacted>\"");
                    state.after_value();
                } else {
                    out.push('"');
                    out.push_str(&inner);
                    if closed {
                        out.push('"');
                    }
                    state.after_identifier(inner);
                }
            }
            '$' => match dollar_quote_delimiter(&mut chars) {
                Some(delimiter) => {
                    state.finish_word();
                    let (has_content, closed) = skip_dollar_quoted(&mut chars, &delimiter);
                    if has_content {
                        out.push_str("'<redacted>'");
                    } else {
                        // An empty literal (`$$$$`) carries nothing to redact and is kept as
                        // written, like `''`.
                        out.push_str(&delimiter);
                        if closed {
                            out.push_str(&delimiter);
                        }
                    }
                    state.after_value();
                }
                None => {
                    state.word.push(c);
                    out.push(c);
                }
            },
            c if is_word_char(c) => {
                state.word.push(c);
                out.push(c);
            }
            other => {
                state.finish_word();
                if is_value_separator(other) {
                    state.in_separator = true;
                } else {
                    state.after_value();
                }
                if other == '[' {
                    state.enter_array();
                } else if other == ']' {
                    state.leave_array();
                }
                out.push(other);
            }
        }
    }
    out
}

/// Scanner state for [`redact_sql_literals`]: the identifier being read, the identifier before
/// the cursor, and whether the cursor sits in the value position that follows an identifier.
#[derive(Default)]
struct LiteralScanner {
    word: String,
    last_word: String,
    /// Whether the previous complete token was an identifier rather than a literal value.
    last_token_is_identifier: bool,
    /// Whether the cursor is inside a run of value separators (`=`, `:`, whitespace, `(`, `{`, `[`).
    in_separator: bool,
    /// Nesting depth inside an array that is the value of a secret-like key. While it is
    /// positive every double-quoted string is a value of that key, whatever precedes it
    /// (for example the second element of `["a", 1, "b"]`).
    secret_array_depth: usize,
}

impl LiteralScanner {
    /// Completes the identifier being read, making it the previous identifier.
    fn finish_word(&mut self) {
        if !self.word.is_empty() {
            self.last_word = std::mem::take(&mut self.word);
            self.last_token_is_identifier = true;
            self.in_separator = false;
        }
    }

    /// Returns `true` when a double-quoted token at the cursor is the value of a secret-like key.
    fn expects_secret_value(&self) -> bool {
        self.secret_array_depth > 0
            || (self.in_separator
                && self.last_token_is_identifier
                && is_secret_like(&self.last_word))
    }

    /// Records that a complete value (literal) was consumed.
    fn after_value(&mut self) {
        self.last_token_is_identifier = false;
        self.in_separator = false;
    }

    /// Records that the quoted identifier `ident` was consumed verbatim.
    fn after_identifier(&mut self, ident: String) {
        self.last_word = ident;
        self.last_token_is_identifier = true;
        self.in_separator = false;
    }

    /// Records that `[` was consumed: an array opened in the value position of a secret-like
    /// key is entered, so all of its elements are treated as values of that key.
    fn enter_array(&mut self) {
        if self.expects_secret_value() {
            self.secret_array_depth += 1;
        }
    }

    /// Records that `]` was consumed, leaving the innermost secret-valued array.
    fn leave_array(&mut self) {
        self.secret_array_depth = self.secret_array_depth.saturating_sub(1);
    }
}

/// Returns `true` for the characters that put the cursor in the value position after an
/// identifier: `=`, `:`, whitespace and the opening brackets `(`, `{`, `[`.
fn is_value_separator(c: char) -> bool {
    matches!(c, '=' | ':' | '(' | '{' | '[') || c.is_whitespace()
}

/// When the text after a consumed `$` continues as a PostgreSQL dollar-quote opening delimiter
/// (`$$`, or `$tag$` where the tag is an unquoted identifier and so cannot start with a digit),
/// consumes it from `chars` and returns it. Otherwise `chars` is left untouched and `None` is
/// returned, so that the `$` is handled as an ordinary word character (for example `$1`).
fn dollar_quote_delimiter(chars: &mut Peekable<std::str::Chars<'_>>) -> Option<String> {
    // Look ahead on a copy of the iterator so that a `$` which opens nothing is not consumed.
    let mut lookahead = (*chars).clone();
    let mut tag = String::new();
    match lookahead.next() {
        // `$$`: the tag is empty, so the delimiter is already complete.
        Some('$') => {
            *chars = lookahead;
            return Some("$$".to_string());
        }
        Some(c) if is_tag_start(c) => tag.push(c),
        _ => return None,
    }
    while let Some(c) = lookahead.next() {
        if c == '$' {
            *chars = lookahead;
            return Some(format!("${tag}$"));
        }
        if !is_tag_char(c) {
            return None;
        }
        tag.push(c);
    }
    None
}

/// A dollar-quote tag follows unquoted-identifier rules: it starts with a letter or `_` and
/// continues with letters, digits or `_`. Any non-ASCII character is accepted as well, so a tag
/// this scanner cannot classify is still treated as a delimiter; over-redacting is harmless.
fn is_tag_start(c: char) -> bool {
    c == '_' || !c.is_ascii() || c.is_ascii_alphabetic()
}

fn is_tag_char(c: char) -> bool {
    c == '_' || !c.is_ascii() || c.is_ascii_alphanumeric()
}

/// Consumes the body of a dollar-quoted string (the opening delimiter is already consumed)
/// without copying it, returning `(has_content, closed)`. The closing delimiter is located with
/// a greedy prefix match, which is exact because `$tag$` never overlaps itself: the tag cannot
/// contain `$`, so no occurrence can start inside a partially matched one.
fn skip_dollar_quoted(chars: &mut Peekable<std::str::Chars<'_>>, delimiter: &str) -> (bool, bool) {
    let pattern: Vec<char> = delimiter.chars().collect();
    let mut matched = 0usize;
    let mut consumed = 0usize;
    while let Some(&c) = chars.peek() {
        chars.next();
        consumed += 1;
        if c == pattern[matched] {
            matched += 1;
            if matched == pattern.len() {
                return (consumed > pattern.len(), true);
            }
        } else if c == pattern[0] {
            matched = 1;
        } else {
            matched = 0;
        }
    }
    // Unterminated: everything after the opening delimiter belongs to the literal.
    (consumed > 0, false)
}

/// Consumes the body of a single-quoted literal (the opening quote is already consumed) without
/// copying it, returning `(has_content, closed)`.
fn skip_single_quoted(chars: &mut Peekable<std::str::Chars<'_>>) -> (bool, bool) {
    let mut has_content = false;
    while let Some(c) = chars.next() {
        match c {
            // Backslash escapes (E'...' / MySQL) must not end the literal early.
            '\\' => {
                has_content = true;
                chars.next();
            }
            '\'' => {
                if chars.peek() == Some(&'\'') {
                    chars.next();
                    has_content = true;
                } else {
                    return (has_content, true);
                }
            }
            _ => has_content = true,
        }
    }
    (has_content, false)
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// Returns `true` when `text` mentions a secret-like keyword (`PASSWORD`, `SECRET`, `TOKEN`, `KEY`).
fn is_secret_like(text: &str) -> bool {
    let upper = text.to_ascii_uppercase();
    SECRET_KEYWORDS.iter().any(|kw| upper.contains(*kw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn records_and_filters_recent_history() {
        let dir = TempDir::new().unwrap();
        let store = HistoryStore::with_dir(dir.path());
        store
            .record("local-pg", DriverKind::Postgres, "SELECT 1", 1, 4)
            .unwrap();
        store
            .record(
                "local-mongo",
                DriverKind::Mongo,
                r#"{"find":"orders"}"#,
                3,
                7,
            )
            .unwrap();

        let pg = store.list_recent(Some("local-pg"), 10).unwrap();
        assert_eq!(pg.len(), 1);
        assert_eq!(pg[0].query, "SELECT 1");

        let all = store.list_recent(None, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].connection, "local-mongo");
    }

    #[test]
    fn redacts_sql_literals_escapes_and_secret_clauses() {
        assert_eq!(
            redact_sql_literals("CREATE ROLE app WITH LOGIN PASSWORD 's3cret'"),
            "CREATE ROLE app WITH LOGIN PASSWORD '<redacted>'"
        );
        // `''` escapes stay inside one literal; a truly empty literal is kept.
        assert_eq!(
            redact_sql_literals("SELECT 'it''s', '' FROM t"),
            "SELECT '<redacted>', '' FROM t"
        );
        assert_eq!(redact_sql_literals("SELECT ''''"), "SELECT '<redacted>'");
        // Backslash-escaped quotes cannot end the literal early.
        assert_eq!(
            redact_sql_literals(r"E'ab\'cd' AND x = 1"),
            r"E'<redacted>' AND x = 1"
        );
        // An unterminated literal redacts the rest of the input.
        assert_eq!(
            redact_sql_literals("UPDATE t SET note = 'abc"),
            "UPDATE t SET note = '<redacted>'"
        );
        // Double-quoted values after a secret-like key are redacted ...
        assert_eq!(
            redact_sql_literals(r#"CREATE USER u PASSWORD "hunter2""#),
            r#"CREATE USER u PASSWORD "<redacted>""#
        );
        assert_eq!(
            redact_sql_literals(
                r#"{"insertOne":"users","document":{"name":"alice","password":"pw"}}"#
            ),
            r#"{"insertOne":"users","document":{"name":"alice","password":"<redacted>"}}"#
        );
        // ... while quoted identifiers elsewhere are kept.
        assert_eq!(
            redact_sql_literals(r#"SELECT "users"."name" FROM "users" WHERE "monkey" = 'x'"#),
            r#"SELECT "users"."name" FROM "users" WHERE "monkey" = '<redacted>'"#
        );
        assert_eq!(
            redact_sql_literals(r#"SELECT "password", "name""#),
            r#"SELECT "password", "name""#
        );
        assert_eq!(redact_sql_literals("SELECT 1"), "SELECT 1");
        assert_eq!(
            redact_sql_literals("SELECT 'pässwörd'"),
            "SELECT '<redacted>'"
        );
    }

    #[test]
    fn redacts_postgres_dollar_quoted_strings() {
        // The untagged form ...
        assert_eq!(
            redact_sql_literals("CREATE ROLE app WITH LOGIN PASSWORD $$s3cret$$"),
            "CREATE ROLE app WITH LOGIN PASSWORD '<redacted>'"
        );
        // ... and tagged literals, whose bodies may hold quotes and other tags.
        assert_eq!(
            redact_sql_literals(r"SELECT $tag$O'Brien$tag$, $other$'x$other$"),
            "SELECT '<redacted>', '<redacted>'"
        );
        assert_eq!(
            redact_sql_literals(
                "CREATE FUNCTION f() RETURNS int AS $body$ RETURN '$inner$' $body$ LANGUAGE sql"
            ),
            "CREATE FUNCTION f() RETURNS int AS '<redacted>' LANGUAGE sql"
        );
        // Only the matching tag closes the literal ...
        assert_eq!(redact_sql_literals("$$a $tag$ b$$ tail"), "'<redacted>' tail");
        // ... and an unterminated one redacts the rest of the input.
        assert_eq!(
            redact_sql_literals("UPDATE t SET password = $pw$abc"),
            "UPDATE t SET password = '<redacted>'"
        );
        // Empty literals are kept, and positional parameters are not openers.
        assert_eq!(redact_sql_literals("SELECT $$$$, $1, $2"), "SELECT $$$$, $1, $2");
        assert_eq!(
            redact_sql_literals("SELECT $1$body$x$body$"),
            "SELECT $1'<redacted>'"
        );
        // A tag may be any unquoted identifier, a non-ASCII one included ...
        assert_eq!(
            redact_sql_literals("PASSWORD $€$s3cret$€$"),
            "PASSWORD '<redacted>'"
        );
        // ... while a `$` that opens nothing is left alone.
        assert_eq!(
            redact_sql_literals("SELECT a$b, $, $1x, e$.col FROM t"),
            "SELECT a$b, $, $1x, e$.col FROM t"
        );
    }

    #[test]
    fn redacts_array_values_after_secret_like_keys() {
        // The audit's example: the value of the secret-like key sits in an array.
        assert_eq!(
            redact_sql_literals(r#"{"insertOne":"users","document":{"tokens":["t1"]}}"#),
            r#"{"insertOne":"users","document":{"tokens":["<redacted>"]}}"#
        );
        // Every element is a value of that key, not only the first one.
        assert_eq!(
            redact_sql_literals(r#"{"tokens": ["t1", 1, "t2", ["t3"]]}"#),
            r#"{"tokens": ["<redacted>", 1, "<redacted>", ["<redacted>"]]}"#
        );
        // Arrays after an ordinary key, and keys following the array, stay readable.
        assert_eq!(
            redact_sql_literals(
                r#"{"name": ["alice", "bob"], "tokens": ["t"], "city": "Oslo"}"#
            ),
            r#"{"name": ["alice", "bob"], "tokens": ["<redacted>"], "city": "Oslo"}"#
        );
        // SQL subscripts do not turn ordinary identifiers into secret-like keys.
        assert_eq!(
            redact_sql_literals(r#"SELECT arr[1] FROM t WHERE "monkey" = 'x'"#),
            r#"SELECT arr[1] FROM t WHERE "monkey" = '<redacted>'"#
        );
    }

    #[test]
    fn record_stores_dollar_quoted_and_array_secrets_redacted() {
        let dir = TempDir::new().unwrap();
        let store = HistoryStore::with_dir(dir.path());

        store
            .record(
                "local-pg",
                DriverKind::Postgres,
                "CREATE ROLE app WITH LOGIN PASSWORD $$s3cret$$",
                0,
                5,
            )
            .unwrap();
        store
            .record(
                "local-pg",
                DriverKind::Postgres,
                r#"DO $body$ BEGIN PERFORM set_config('app.password', 'hunter2', false); END $body$"#,
                0,
                6,
            )
            .unwrap();
        store
            .record(
                "local-mongo",
                DriverKind::Mongo,
                r#"{"insertOne":"users","document":{"tokens":["t1","t2"]}}"#,
                1,
                4,
            )
            .unwrap();

        let all = store.list_recent(None, 10).unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(
            all[0].query,
            r#"{"insertOne":"users","document":{"tokens":["<redacted>","<redacted>"]}}"#
        );
        assert_eq!(all[1].query, "DO '<redacted>'");
        assert_eq!(
            all[2].query,
            "CREATE ROLE app WITH LOGIN PASSWORD '<redacted>'"
        );

        let on_disk = fs::read_to_string(&store.path).unwrap();
        for secret in ["s3cret", "hunter2", "app.password", r#"\"t1\""#, r#"\"t2\""#] {
            assert!(!on_disk.contains(secret), "history leaked {secret}");
        }
    }

    #[test]
    fn record_redacts_non_reads_and_secret_filters_but_keeps_plain_reads() {
        let dir = TempDir::new().unwrap();
        let store = HistoryStore::with_dir(dir.path());

        // Plain read-only statements keep their text (and literals) for re-running from history.
        store
            .record(
                "local-pg",
                DriverKind::Postgres,
                "SELECT * FROM users WHERE status = 'active'",
                2,
                3,
            )
            .unwrap();
        // Non-read statements are stored with every literal redacted.
        store
            .record(
                "local-pg",
                DriverKind::Postgres,
                "CREATE ROLE app WITH LOGIN PASSWORD 's3cret'",
                0,
                5,
            )
            .unwrap();
        // Read-only filters on secret-like columns are redacted too.
        store
            .record(
                "local-pg",
                DriverKind::Postgres,
                "SELECT * FROM users WHERE password = 'hunter2'",
                1,
                2,
            )
            .unwrap();
        // MongoDB writes: only the secret-like field value is redacted.
        store
            .record(
                "local-mongo",
                DriverKind::Mongo,
                r#"{"insertOne":"users","document":{"name":"alice","password":"pw"}}"#,
                1,
                4,
            )
            .unwrap();

        let all = store.list_recent(None, 10).unwrap();
        assert_eq!(all.len(), 4);
        let by_query = |needle: &str| {
            all.iter()
                .find(move |e| e.query.contains(needle))
                .unwrap_or_else(|| panic!("no history entry contains {needle}"))
        };

        let plain = by_query("status = 'active'");
        assert_eq!(plain.query, "SELECT * FROM users WHERE status = 'active'");
        assert_eq!(plain.is_safe_read, Some(true));

        let role = by_query("CREATE ROLE");
        assert_eq!(
            role.query,
            "CREATE ROLE app WITH LOGIN PASSWORD '<redacted>'"
        );
        assert_eq!(role.is_safe_read, Some(false));

        let filter = by_query("WHERE password");
        assert_eq!(
            filter.query,
            "SELECT * FROM users WHERE password = '<redacted>'"
        );
        assert_eq!(filter.is_safe_read, Some(true));

        let mongo = by_query("insertOne");
        assert_eq!(
            mongo.query,
            r#"{"insertOne":"users","document":{"name":"alice","password":"<redacted>"}}"#
        );
        assert_eq!(mongo.is_safe_read, Some(false));

        // No secret ever reaches disk, while harmless values stay readable. `query` is stored
        // as a JSON string, so quotes inside it are backslash-escaped in the manifest file.
        let on_disk = fs::read_to_string(&store.path).unwrap();
        for secret in ["s3cret", "hunter2", r#"\"pw\""#] {
            assert!(!on_disk.contains(secret), "history leaked {secret}");
        }
        assert!(on_disk.contains(r#"\"name\":\"alice\""#));
    }

    #[test]
    fn legacy_history_without_is_safe_read_still_deserializes() {
        let dir = TempDir::new().unwrap();
        let store = HistoryStore::with_dir(dir.path());
        fs::write(
            &store.path,
            r#"{"entries":[{"id":"abc","connection":"local-pg","driver":"postgres","query":"SELECT 1","row_count":1,"elapsed_ms":2,"executed_at":"2024-01-01T00:00:00Z"}]}"#,
        )
        .unwrap();

        let legacy = store.list_recent(None, 10).unwrap();
        assert_eq!(legacy.len(), 1);
        assert_eq!(legacy[0].is_safe_read, None);
        assert_eq!(legacy[0].query, "SELECT 1");

        // Appending a new entry keeps the legacy record readable and unclassified.
        store
            .record("local-pg", DriverKind::Postgres, "SELECT 2", 1, 1)
            .unwrap();
        let all = store.list_recent(None, 10).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[1].is_safe_read, None);
        assert_eq!(all[0].is_safe_read, Some(true));
    }
}
