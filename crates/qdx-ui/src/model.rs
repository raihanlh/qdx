use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use qdx_core::{DriverKind, ExplainPlan, ObjectSchema, QueryDraft, QueryResult};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ViewMode {
    Table,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultSubTab {
    Result(usize),
    Explain,
    History,
}

#[derive(Debug, Clone)]
pub enum AsyncState<T> {
    Idle,
    Loading,
    Loaded(T),
    Failed(String),
}

impl<T> AsyncState<T> {
    #[must_use]
    pub fn is_loading(&self) -> bool {
        matches!(self, Self::Loading)
    }

    #[must_use]
    pub fn as_loaded(&self) -> Option<&T> {
        if let Self::Loaded(val) = self {
            Some(val)
        } else {
            None
        }
    }
}

/// Live runtime connection state for a configured database profile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ConnectionStatus {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Error(String),
}

impl ConnectionStatus {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Disconnected => "Not connected",
            Self::Connecting => "Connecting…",
            Self::Connected => "Connected",
            Self::Error(_) => "Connection error",
        }
    }

    #[must_use]
    pub fn tooltip_prefix(&self) -> String {
        match self {
            Self::Disconnected => "Not connected".to_string(),
            Self::Connecting => "Connecting…".to_string(),
            Self::Connected => "Connected".to_string(),
            Self::Error(msg) => format!("Error: {msg}"),
        }
    }
}

/// Returns `true` when an error indicates the connection itself failed or could not be
/// reached, as opposed to a query syntax, policy, or configuration error.
#[must_use]
pub fn is_connection_level_error(err: &qdx_core::QdxError) -> bool {
    matches!(
        err,
        qdx_core::QdxError::Connection(_)
            | qdx_core::QdxError::Io(_)
            | qdx_core::QdxError::Unauthorized(_)
    )
}

#[derive(Debug, Clone)]
pub struct QueryHistoryEntry {
    pub id: Uuid,
    pub query: String,
    pub elapsed_ms: u64,
    pub row_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TabKind {
    Browse {
        namespace: String,
        container: String,
    },
    Query,
    Draft {
        draft_id: String,
        rationale: String,
    },
}

/// Pure domain state for an open workbench tab.
#[derive(Debug, Clone)]
pub struct WorkspaceTab {
    pub id: Uuid,
    pub title: String,
    pub profile_name: String,
    pub database: Option<String>,
    pub driver: DriverKind,
    pub kind: TabKind,
    pub view_mode: ViewMode,
    pub page: usize,
    pub page_size: usize,
    pub scratchpad_open: bool,
    pub filter_text: String,
    pub query_text: String,
    pub param_values: HashMap<String, String>,
    pub active_sub_tab: ResultSubTab,
    pub results: Arc<Vec<QueryResult>>,
    pub explain_plan: Option<ExplainPlan>,
    pub object_schema: Option<Arc<ObjectSchema>>,
    pub history: Vec<QueryHistoryEntry>,
    pub last_error: Option<String>,
    pub is_loading: bool,
}

impl WorkspaceTab {
    #[must_use]
    pub fn new_browse(
        profile_name: String,
        database: Option<String>,
        driver: DriverKind,
        namespace: String,
        container: String,
        title: String,
    ) -> Self {
        // Every driver opens on the table view: keys and their values are a grid too.
        let view_mode = match driver {
            DriverKind::Postgres
            | DriverKind::Mongo
            | DriverKind::Redis
            | DriverKind::Sqlite
            | DriverKind::ClickHouse
            | DriverKind::Mysql
            | DriverKind::MariaDb
            | DriverKind::DuckDb => ViewMode::Table,
        };
        Self {
            id: Uuid::new_v4(),
            title,
            profile_name,
            database,
            driver,
            kind: TabKind::Browse {
                namespace,
                container,
            },
            view_mode,
            page: 0,
            page_size: 100,
            scratchpad_open: false,
            filter_text: String::new(),
            query_text: String::new(),
            param_values: HashMap::new(),
            active_sub_tab: ResultSubTab::Result(0),
            results: Arc::new(Vec::new()),
            explain_plan: None,
            object_schema: None,
            history: Vec::new(),
            last_error: None,
            is_loading: true,
        }
    }

    #[must_use]
    pub fn new_query(
        profile_name: String,
        database: Option<String>,
        driver: DriverKind,
        title: String,
        initial: String,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            title,
            profile_name,
            database,
            driver,
            kind: TabKind::Query,
            view_mode: ViewMode::Table,
            page: 0,
            page_size: 100,
            scratchpad_open: false,
            filter_text: String::new(),
            query_text: initial,
            param_values: HashMap::new(),
            active_sub_tab: ResultSubTab::Result(0),
            results: Arc::new(Vec::new()),
            explain_plan: None,
            object_schema: None,
            history: Vec::new(),
            last_error: None,
            is_loading: false,
        }
    }

    #[must_use]
    pub fn new_draft(driver: DriverKind, database: Option<String>, draft: &QueryDraft) -> Self {
        let mut param_values = HashMap::new();
        for (k, v) in &draft.params {
            param_values.insert(k.clone(), v.clone());
        }
        Self {
            id: Uuid::new_v4(),
            title: format!("✦ {}", draft.title),
            profile_name: draft.connection.clone(),
            database,
            driver,
            kind: TabKind::Draft {
                draft_id: draft.id.clone(),
                rationale: draft.rationale.clone(),
            },
            view_mode: ViewMode::Table,
            page: 0,
            page_size: 100,
            scratchpad_open: false,
            filter_text: String::new(),
            query_text: draft.query.clone(),
            param_values,
            active_sub_tab: ResultSubTab::Result(0),
            results: Arc::new(Vec::new()),
            explain_plan: None,
            object_schema: None,
            history: Vec::new(),
            last_error: None,
            is_loading: false,
        }
    }
}

/// Quotes a PostgreSQL identifier (schema, table, or column name) for interpolation into SQL.
///
/// Server-supplied catalog names are wrapped in double quotes with any embedded `"` doubled,
/// so a crafted name can never terminate the identifier and append statements of its own.
#[must_use]
pub fn quote_pg_ident(ident: &str) -> String {
    format!("\"{}\"", ident.replace('"', "\"\""))
}

/// Generates a clean MCP client configuration snippet for Claude / Cursor / Antigravity.
#[must_use]
pub fn build_mcp_config_snippet(profile_names: &[String]) -> String {
    let args = if profile_names.is_empty() {
        vec!["mcp".to_string()]
    } else {
        vec![
            "mcp".to_string(),
            "--connections".to_string(),
            profile_names.join(","),
        ]
    };
    let payload = serde_json::json!({
        "mcpServers": {
            "qdx": {
                "command": "qdx",
                "args": args
            }
        }
    });
    serde_json::to_string_pretty(&payload).unwrap_or_default()
}

/// Splits the comma-separated TLS SAN entry of the settings dialog into certificate names.
///
/// Entries are trimmed, blanks are dropped and duplicates (compared without regard to ASCII
/// case, the way DNS names compare) collapse to their first spelling. Every remaining entry
/// has to be a name a client can connect to (an IP address or a DNS name, optionally
/// `*.`-wildcarded), because a pasted URL or `host:port` would otherwise be signed into the
/// certificate as a name that never matches. The error names the first offending entry.
pub fn parse_tls_sans(input: &str) -> Result<Vec<String>, String> {
    let mut sans = Vec::new();
    push_tls_sans(&mut sans, input.split(','))?;
    Ok(sans)
}

/// Renders a SAN list back into the comma-separated form the settings dialog edits.
#[must_use]
pub fn format_tls_sans(sans: &[String]) -> String {
    sans.join(", ")
}

/// The entries of a stored SAN list that can go into a certificate, trimmed and
/// de-duplicated like typed input. Entries that cannot be are left out here; they are also
/// what keeps a non-loopback TLS server from starting at all
/// ([`remote_tls_start_refusal`]).
#[must_use]
pub fn usable_tls_sans(sans: &[String]) -> Vec<String> {
    let mut usable = Vec::new();
    for san in sans {
        let _ = push_tls_sans(&mut usable, [san.as_str()]);
    }
    usable
}

/// Refuses to serve TLS on an address other machines can reach unless the certificate names
/// at least one of them: a self-signed certificate without SANs is valid for loopback
/// addresses only, so every remote client would be pushed into turning verification off.
///
/// Returns the reason to show instead of starting, or `None` when the server may start. A
/// loopback bind is never refused (a loopback-only certificate is the right one there), and
/// neither is a server that does not serve TLS.
#[must_use]
pub fn remote_tls_start_refusal(
    bind: IpAddr,
    tls_enabled: bool,
    tls_sans: &[String],
) -> Option<String> {
    if !tls_enabled || bind.is_loopback() {
        return None;
    }
    let mut sans = Vec::new();
    if let Err(reason) = push_tls_sans(&mut sans, tls_sans.iter().map(String::as_str)) {
        return Some(format!(
            "the 'Remote API TLS SANs' list on the Remote Access page cannot go into the certificate: {reason}."
        ));
    }
    if !sans.is_empty() {
        return None;
    }
    Some(format!(
        "'Allow remote access (TLS)' binds {bind}, but no TLS SANs are configured: the self-signed certificate would be valid for loopback addresses only, so no remote client could verify it. Add at least one DNS name or IP under 'Remote API TLS SANs' on the Remote Access page, or turn 'Allow remote access (TLS)' off."
    ))
}

/// Adds each trimmed, non-blank entry of `entries` to `sans`, refusing the first one that is
/// not a name a client can connect to (see [`check_tls_san`]).
fn push_tls_sans<'a>(
    sans: &mut Vec<String>,
    entries: impl IntoIterator<Item = &'a str>,
) -> Result<(), String> {
    for entry in entries {
        let san = entry.trim();
        if san.is_empty() {
            continue;
        }
        check_tls_san(san)?;
        if !sans.iter().any(|known| known.eq_ignore_ascii_case(san)) {
            sans.push(san.to_string());
        }
    }
    Ok(())
}

/// Whether `san` can be a certificate SAN: an IP address, or a DNS name whose dot-separated
/// labels use letters, digits, `-` and `_`, with an optional leading `*.`. Anything carrying
/// a scheme, path, port or brackets (a pasted URL, `host:port`, `[::1]`), whitespace, or
/// non-ASCII characters (an international name has to be given in punycode) is not.
fn check_tls_san(san: &str) -> Result<(), String> {
    let not_a_san = |hint: &str| format!("'{san}' is not a DNS name or IP address: {hint}");
    if san.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    if san.contains(':') {
        return Err(not_a_san(
            "drop the port and brackets, as in 10.0.0.5 or db.internal",
        ));
    }
    let name = san.strip_prefix("*.").unwrap_or(san);
    if name.is_empty() || name.contains('*') {
        return Err(not_a_san(
            "'*' is only allowed as the whole first label, as in *.example.com",
        ));
    }
    let bad_label = name.split('.').find(|label| {
        label.is_empty()
            || !label
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    });
    match bad_label {
        Some(_) => Err(not_a_san(
            "use letters, digits, '-' and '_' in dot-separated labels, and punycode for international names",
        )),
        None => Ok(()),
    }
}

/// Quick query templates exposed in the Query Panel toolbar.
#[must_use]
pub fn query_templates(driver: DriverKind) -> Vec<(&'static str, &'static str)> {
    match driver {
        DriverKind::Postgres => vec![
            (
                "Multi-table JOIN",
                "SELECT u.id, u.email, o.id AS order_id, o.total_cents\nFROM public.users u\nJOIN public.orders o ON o.user_id = u.id\nWHERE u.active = :active\nORDER BY o.created_at DESC\nLIMIT 50;",
            ),
            (
                "CTE aggregation",
                "WITH recent_orders AS (\n  SELECT user_id, COUNT(*) AS order_count, SUM(total_cents) AS revenue\n  FROM public.orders\n  WHERE created_at >= now() - interval '30 days'\n  GROUP BY user_id\n)\nSELECT u.email, r.order_count, r.revenue\nFROM public.users u\nJOIN recent_orders r ON r.user_id = u.id\nORDER BY r.revenue DESC;",
            ),
            (
                "Multi-statement inspection",
                "SELECT COUNT(*) AS total_users FROM public.users;\nSELECT status, COUNT(*) AS count FROM public.orders GROUP BY status;",
            ),
        ],
        DriverKind::Mongo => vec![
            (
                "Find with filter & sort",
                "{\n  \"find\": \"orders\",\n  \"filter\": { \"status\": :status },\n  \"sort\": { \"created_at\": -1 },\n  \"limit\": 50\n}",
            ),
            (
                "$lookup aggregation pipeline",
                "{\n  \"aggregate\": \"orders\",\n  \"pipeline\": [\n    { \"$match\": { \"status\": \"paid\" } },\n    { \"$lookup\": {\n      \"from\": \"users\",\n      \"localField\": \"user_id\",\n      \"foreignField\": \"_id\",\n      \"as\": \"customer\"\n    } },\n    { \"$limit\": 50 }\n  ]\n}",
            ),
        ],
        // SQLite's own SQL, over what every database has (its catalog, JSON, the clock), and
        // reads only, so a template always runs on a locked connection too.
        DriverKind::Sqlite => vec![
            (
                "Tables and views",
                "SELECT type, name\nFROM sqlite_master\nWHERE type IN ('table', 'view') AND substr(name, 1, 7) <> 'sqlite_'\nORDER BY type, name;",
            ),
            (
                "How each table was created",
                "SELECT name, sql\nFROM sqlite_master\nWHERE type = 'table' AND sql IS NOT NULL\nORDER BY name;",
            ),
            (
                "Walk a JSON document",
                "SELECT key, value, type\nFROM json_each(:document);",
            ),
            (
                "The clock, in SQLite terms",
                "SELECT date('now') AS today,\n       datetime('now') AS now_utc,\n       unixepoch() AS now_epoch,\n       sqlite_version() AS sqlite_version;",
            ),
        ],
        // DuckDB's own SQL over what every database has: its catalog, the clock and the
        // session. Reads only, on functions the readonly policy allows, so a template always
        // runs on a locked connection too.
        DriverKind::DuckDb => vec![
            (
                "Server and session",
                "SELECT version() AS duckdb_version,\n       current_database() AS database,\n       current_schema() AS schema;",
            ),
            (
                "Tables and their sizes",
                "SELECT schema_name, table_name, estimated_size AS row_count\nFROM duckdb_tables()\nORDER BY schema_name, table_name;",
            ),
            (
                "Views",
                "SELECT schema_name, view_name\nFROM duckdb_views()\nORDER BY schema_name, view_name;",
            ),
            (
                "Foreign keys",
                "SELECT schema_name, table_name, constraint_column_names, referenced_table, referenced_column_names\nFROM duckdb_constraints()\nWHERE constraint_type = 'FOREIGN KEY'\nORDER BY schema_name, table_name;",
            ),
        ],
        // One command per line, and reads only, so a template always runs on a locked
        // connection too.
        DriverKind::Redis => vec![
            (
                "Server and keyspace",
                "PING\nINFO server\nINFO keyspace\nDBSIZE",
            ),
            ("Find keys by pattern", "SCAN 0 MATCH :pattern COUNT 100"),
            ("Look at one key", "TYPE :key\nTTL :key\nGET :key"),
            (
                "Hash, list, set, sorted set",
                "HGETALL users:1\nLRANGE queue 0 19\nSMEMBERS tags\nZRANGE leaderboard 0 19 WITHSCORES",
            ),
        ],
        // MySQL and MariaDB read the same `information_schema` catalog. Reads only, on
        // functions the readonly policy allows, so a template always runs on a locked
        // connection too.
        DriverKind::Mysql | DriverKind::MariaDb => vec![
            (
                "Server and session",
                "SELECT VERSION() AS version,\n       DATABASE() AS database,\n       CURRENT_USER() AS current_user;",
            ),
            (
                "Databases",
                "SELECT SCHEMA_NAME AS `database`\nFROM information_schema.SCHEMATA\nWHERE SCHEMA_NAME NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')\nORDER BY SCHEMA_NAME;",
            ),
            (
                "Tables and their sizes",
                "SELECT TABLE_SCHEMA AS `database`,\n       TABLE_NAME AS name,\n       TABLE_TYPE AS kind,\n       TABLE_ROWS AS row_count\nFROM information_schema.TABLES\nWHERE TABLE_SCHEMA NOT IN ('information_schema', 'mysql', 'performance_schema', 'sys')\nORDER BY TABLE_SCHEMA, TABLE_NAME;",
            ),
            (
                "Largest tables",
                "SELECT TABLE_SCHEMA AS `database`, TABLE_NAME AS name, TABLE_ROWS AS row_count\nFROM information_schema.TABLES\nORDER BY TABLE_ROWS DESC\nLIMIT 20;",
            ),
        ],
        // ClickHouse's own SQL over what every server has: its catalog, the clock and the
        // session. Reads only, so a template always runs on a locked connection too.
        DriverKind::ClickHouse => vec![
            (
                "Server and session",
                "SELECT version() AS version,\n       currentDatabase() AS database,\n       currentUser() AS \"user\";",
            ),
            (
                "Databases",
                "SELECT name\nFROM system.databases\nORDER BY name;",
            ),
            (
                "Tables and their sizes",
                "SELECT database, name, engine, total_rows, total_bytes\nFROM system.tables\nWHERE database NOT IN ('system', 'INFORMATION_SCHEMA', 'information_schema')\nORDER BY database, name;",
            ),
            (
                "Largest tables",
                "SELECT database, name, total_rows\nFROM system.tables\nORDER BY total_rows DESC\nLIMIT 20;",
            ),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quote_pg_ident_keeps_embedded_quotes_inside_the_identifier() {
        assert_eq!(quote_pg_ident("public"), "\"public\"");
        assert_eq!(quote_pg_ident(""), "\"\"");

        // A name carrying `"` plus `;` stays one identifier instead of ending the quoted
        // identifier and appending a second statement.
        assert_eq!(
            quote_pg_ident("users\"; DROP TABLE orders; --"),
            "\"users\"\"; DROP TABLE orders; --\""
        );
        assert_eq!(quote_pg_ident("\""), "\"\"\"\"");
    }

    #[test]
    fn tls_sans_are_trimmed_deduplicated_and_checked() {
        assert_eq!(parse_tls_sans(""), Ok(Vec::new()));
        assert_eq!(
            parse_tls_sans(" db.internal ,, 10.0.0.5, DB.internal,2001:db8::1, *.example.com"),
            Ok(vec![
                "db.internal".to_string(),
                "10.0.0.5".to_string(),
                "2001:db8::1".to_string(),
                "*.example.com".to_string(),
            ])
        );
        assert_eq!(
            format_tls_sans(&["db.internal".into(), "10.0.0.5".into()]),
            "db.internal, 10.0.0.5"
        );
        assert_eq!(format_tls_sans(&[]), "");

        // Nothing a client can connect to as written is signed into the certificate.
        for bad in [
            "db.internal:28431",
            "https://db.internal:28431/",
            "[::1]",
            "db internal",
            "*",
            "a.*.b",
            "db..internal",
            "db.",
            "ünïcode.example",
        ] {
            let err = parse_tls_sans(bad).unwrap_err();
            assert!(err.contains(bad), "{bad}: {err}");
            // One bad entry keeps the whole list from being saved, not just that entry.
            assert!(parse_tls_sans(&format!("db.internal, {bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_tls_server_on_a_reachable_address_needs_a_usable_san() {
        use std::net::Ipv4Addr;

        let any = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let none: Vec<String> = Vec::new();
        let sans = vec!["db.internal".to_string(), "10.0.0.5".to_string()];

        // Loopback never needs one, and a server that does not serve TLS has no certificate.
        assert_eq!(remote_tls_start_refusal(loopback, true, &none), None);
        assert_eq!(remote_tls_start_refusal(any, false, &none), None);
        // A reachable TLS server whose certificate names the host may start.
        assert_eq!(remote_tls_start_refusal(any, true, &sans), None);

        // Without a name the certificate is loopback-only: refused, with the reason to show.
        let refusal = remote_tls_start_refusal(any, true, &none).unwrap();
        assert!(refusal.contains("'Remote API TLS SANs'"), "{refusal}");
        assert!(refusal.contains("0.0.0.0"), "{refusal}");

        // Blank and whitespace-only entries are no names at all.
        for blanks in [&[""][..], &[" "], &["", " "], &["  \t "]] {
            let stored: Vec<String> = blanks.iter().map(|s| s.to_string()).collect();
            assert!(
                remote_tls_start_refusal(any, true, &stored).is_some(),
                "{blanks:?}"
            );
        }
        // One real name, trimmed, among the blanks is enough.
        assert_eq!(
            remote_tls_start_refusal(any, true, &[" ".to_string(), " db.internal ".to_string()]),
            None
        );

        // An entry that cannot be a SAN is refused by name rather than dropped on its way
        // into the certificate.
        let refusal =
            remote_tls_start_refusal(any, true, &["".to_string(), "db.internal:28431".into()])
                .unwrap();
        assert!(refusal.contains("db.internal:28431"), "{refusal}");
    }

    #[test]
    fn usable_tls_sans_keeps_only_entries_that_can_be_signed() {
        let stored = [
            " db.internal ".to_string(),
            String::new(),
            "10.0.0.5:443".to_string(),
            "DB.internal".to_string(),
            "10.0.0.5".to_string(),
        ];
        assert_eq!(usable_tls_sans(&stored), ["db.internal", "10.0.0.5"]);
        assert!(usable_tls_sans(&[]).is_empty());
    }

    #[test]
    fn clickhouse_templates_are_reads_that_run_on_a_locked_connection() {
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        let values = HashMap::new();
        let templates = query_templates(DriverKind::ClickHouse);
        assert!(templates.len() >= 2);
        for (title, template) in templates {
            let rendered = qdx_core::substitute_named_params(template, &values);
            assert!(
                qdx_core::extract_named_params(&rendered).is_empty(),
                "{title}: a parameter was left unbound"
            );
            qdx_core::validate_sql_statements_for_driver(
                DriverKind::ClickHouse,
                &rendered,
                &readonly,
            )
            .unwrap_or_else(|err| panic!("{title}: {err}"));
            assert_eq!(
                qdx_core::classify_query(
                    DriverKind::ClickHouse,
                    &rendered,
                    qdx_core::EnvironmentTag::Local
                )
                .risk,
                qdx_core::QueryRiskLevel::SafeRead,
                "{title}"
            );
        }
    }

    #[test]
    fn sqlite_templates_are_reads_that_run_on_a_locked_connection() {
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        let mut values = HashMap::new();
        values.insert("document".to_string(), "[\"a\", 1]".to_string());
        for (title, template) in query_templates(DriverKind::Sqlite) {
            let rendered = qdx_core::substitute_named_params(template, &values);
            assert!(
                qdx_core::extract_named_params(&rendered).is_empty(),
                "{title}: a parameter was left unbound"
            );
            qdx_core::validate_sql_statements_for_driver(DriverKind::Sqlite, &rendered, &readonly)
                .unwrap_or_else(|err| panic!("{title}: {err}"));
            assert_eq!(
                qdx_core::classify_query(
                    DriverKind::Sqlite,
                    &rendered,
                    qdx_core::EnvironmentTag::Local
                )
                .risk,
                qdx_core::QueryRiskLevel::SafeRead,
                "{title}"
            );
        }
    }

    #[test]
    fn duckdb_templates_are_reads_that_run_on_a_locked_connection() {
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        let templates = query_templates(DriverKind::DuckDb);
        assert!(templates.len() >= 3);
        for (title, template) in templates {
            assert!(
                qdx_core::extract_named_params(template).is_empty(),
                "{title}: a template takes no parameter"
            );
            qdx_core::validate_sql_statements_for_driver(DriverKind::DuckDb, template, &readonly)
                .unwrap_or_else(|err| panic!("{title}: {err}"));
            assert_eq!(
                qdx_core::classify_query(
                    DriverKind::DuckDb,
                    template,
                    qdx_core::EnvironmentTag::Local
                )
                .risk,
                qdx_core::QueryRiskLevel::SafeRead,
                "{title}"
            );
        }
    }

    #[test]
    fn mysql_and_mariadb_templates_are_reads_that_run_on_a_locked_connection() {
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        let values = HashMap::new();
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            let templates = query_templates(driver);
            assert!(templates.len() >= 3, "{driver}");
            for (title, template) in templates {
                let rendered = qdx_core::substitute_named_params(template, &values);
                assert!(
                    qdx_core::extract_named_params(&rendered).is_empty(),
                    "{title}: a parameter was left unbound"
                );
                qdx_core::validate_sql_statements_for_driver(driver, &rendered, &readonly)
                    .unwrap_or_else(|err| panic!("{driver} {title}: {err}"));
                assert_eq!(
                    qdx_core::classify_query(driver, &rendered, qdx_core::EnvironmentTag::Local)
                        .risk,
                    qdx_core::QueryRiskLevel::SafeRead,
                    "{driver} {title}"
                );
            }
        }
    }

    #[test]
    fn redis_templates_are_reads_that_run_on_a_locked_connection() {
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        let mut values = HashMap::new();
        values.insert("pattern".to_string(), "users:*".to_string());
        values.insert("key".to_string(), "users:1".to_string());
        for (title, template) in query_templates(DriverKind::Redis) {
            let rendered = qdx_core::substitute_named_params(template, &values);
            assert!(
                qdx_core::extract_named_params(&rendered).is_empty(),
                "{title}: a parameter was left unbound"
            );
            qdx_core::parse_and_validate_redis_commands(&rendered, &readonly)
                .unwrap_or_else(|err| panic!("{title}: {err}"));
            assert_eq!(
                qdx_core::classify_query(
                    DriverKind::Redis,
                    &rendered,
                    qdx_core::EnvironmentTag::Local
                )
                .risk,
                qdx_core::QueryRiskLevel::SafeRead,
                "{title}"
            );
        }
        // Every driver opens on the table view.
        for driver in [
            DriverKind::Postgres,
            DriverKind::Mongo,
            DriverKind::Redis,
            DriverKind::Sqlite,
            DriverKind::ClickHouse,
            DriverKind::DuckDb,
        ] {
            let tab = WorkspaceTab::new_browse(
                "c".into(),
                None,
                driver,
                "0".into(),
                "users".into(),
                "users".into(),
            );
            assert_eq!(tab.view_mode, ViewMode::Table);
        }
    }

    #[test]
    fn connection_status_labels_and_error_classification() {
        assert_eq!(ConnectionStatus::default(), ConnectionStatus::Disconnected);
        assert_eq!(ConnectionStatus::Disconnected.label(), "Not connected");
        assert_eq!(ConnectionStatus::Connecting.label(), "Connecting…");
        assert_eq!(ConnectionStatus::Connected.label(), "Connected");
        assert_eq!(
            ConnectionStatus::Error("refused".into()).label(),
            "Connection error"
        );
        assert_eq!(
            ConnectionStatus::Error("refused".into()).tooltip_prefix(),
            "Error: refused"
        );
        assert_eq!(
            ConnectionStatus::Disconnected.tooltip_prefix(),
            "Not connected"
        );
        assert_eq!(ConnectionStatus::Connecting.tooltip_prefix(), "Connecting…");
        assert_eq!(ConnectionStatus::Connected.tooltip_prefix(), "Connected");

        assert!(is_connection_level_error(&qdx_core::QdxError::Connection(
            "lost".into()
        )));
        assert!(is_connection_level_error(&qdx_core::QdxError::Unauthorized(
            "bad key".into()
        )));
        assert!(is_connection_level_error(&qdx_core::QdxError::Io(
            std::io::Error::new(std::io::ErrorKind::ConnectionRefused, "refused")
        )));
        assert!(!is_connection_level_error(&qdx_core::QdxError::Query(
            "syntax error".into()
        )));
        assert!(!is_connection_level_error(
            &qdx_core::QdxError::ReadOnlyViolation("blocked".into())
        ));
        assert!(!is_connection_level_error(&qdx_core::QdxError::Config(
            "bad config".into()
        )));
    }
}
