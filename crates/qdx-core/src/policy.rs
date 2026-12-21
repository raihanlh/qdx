use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlparser::ast::{AlterTableOperation, Cte, LockType, Query, SetExpr, Statement};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;

use crate::error::{QdxError, Result};
use crate::profile::{ConnectionProfile, DriverKind, EnvironmentTag};

/// Default row cap for MCP `run_query`.
pub const MCP_DEFAULT_MAX_ROWS: usize = 100;
/// Hard ceiling on row count for MCP `run_query`.
pub const MCP_HARD_MAX_ROWS: usize = 1_000;
/// Hard ceiling on row count for MCP `sample_rows`.
pub const MCP_SAMPLE_HARD_MAX_ROWS: usize = 50;
/// Default query timeout in milliseconds (10 seconds).
pub const DEFAULT_TIMEOUT_MS: u64 = 10_000;
/// Default row cap for interactive CLI / GUI queries.
pub const DEFAULT_MAX_ROWS: usize = 1_000;

/// Guardrails enforced around every query execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub readonly: bool,
    pub max_rows: usize,
    pub timeout_ms: u64,
}

impl ExecutionPolicy {
    /// Policy for CLI and desktop workbench executions.
    #[must_use]
    pub fn for_profile(
        profile: &ConnectionProfile,
        allow_write: bool,
        max_rows: Option<usize>,
        timeout_ms: Option<u64>,
    ) -> Self {
        Self {
            readonly: profile.readonly || !allow_write,
            max_rows: max_rows.unwrap_or(DEFAULT_MAX_ROWS).max(1),
            timeout_ms: timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS).max(100),
        }
    }

    /// Strict policy for MCP tool invocations:
    /// - Always readonly (MCP structurally excludes mutating/destructive operations).
    /// - Row limit clamped to `1..=1000` (default `100`).
    /// - Timeout clamped to `100..=60_000` ms (default `10_000` ms).
    #[must_use]
    pub fn for_mcp(
        _profile: &ConnectionProfile,
        requested_rows: Option<usize>,
        requested_timeout_ms: Option<u64>,
    ) -> Self {
        let rows = requested_rows
            .unwrap_or(MCP_DEFAULT_MAX_ROWS)
            .clamp(1, MCP_HARD_MAX_ROWS);
        let timeout = requested_timeout_ms
            .unwrap_or(DEFAULT_TIMEOUT_MS)
            .clamp(100, 60_000);
        Self {
            readonly: true,
            max_rows: rows,
            timeout_ms: timeout,
        }
    }
}

/// Risk level assigned to a query before execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryRiskLevel {
    SafeRead,
    Mutating,
    Destructive,
}

impl QueryRiskLevel {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::SafeRead => "Safe Read",
            Self::Mutating => "Mutating",
            Self::Destructive => "⚠ Destructive",
        }
    }
}

/// Specific hazard identified in a query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryHazard {
    pub code: String,
    pub message: String,
    pub severity: QueryRiskLevel,
}

/// Full classification of a SQL or MongoDB command for UI badges and confirmation dialogs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryClassification {
    pub risk: QueryRiskLevel,
    pub verb: String,
    pub hazards: Vec<QueryHazard>,
    pub requires_typed_confirmation: bool,
}

/// Classifies a SQL or MongoDB query into `SafeRead`, `Mutating`, or `Destructive`
/// and lists any detected hazards.
#[must_use]
pub fn classify_query(driver: DriverKind, query: &str, env: EnvironmentTag) -> QueryClassification {
    let mut hazards = Vec::new();
    let (mut risk, verb) = match driver {
        DriverKind::Postgres => classify_sql(query, &mut hazards),
        DriverKind::Mongo => classify_mongo(query, &mut hazards),
    };

    if env == EnvironmentTag::Prod && risk != QueryRiskLevel::SafeRead {
        hazards.push(QueryHazard {
            code: "prod_mutation".into(),
            message: "Targets a production (prod) connection profile".into(),
            severity: risk,
        });
        if risk == QueryRiskLevel::Mutating {
            // Prod mutations require explicit typed confirmation per DESIGN.md.
            return QueryClassification {
                risk,
                verb,
                hazards,
                requires_typed_confirmation: true,
            };
        }
    }

    let requires_typed_confirmation = risk == QueryRiskLevel::Destructive;
    if hazards
        .iter()
        .any(|h| h.severity == QueryRiskLevel::Destructive)
    {
        risk = QueryRiskLevel::Destructive;
    }

    QueryClassification {
        risk,
        verb,
        hazards,
        requires_typed_confirmation,
    }
}

fn push_hazard(
    hazards: &mut Vec<QueryHazard>,
    code: &str,
    message: impl Into<String>,
    severity: QueryRiskLevel,
) {
    hazards.push(QueryHazard {
        code: code.to_string(),
        message: message.into(),
        severity,
    });
}

fn classify_sql(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "SELECT".into());
    }

    let dialect = PostgreSqlDialect {};
    match Parser::parse_sql(&dialect, trimmed) {
        Ok(stmts) if !stmts.is_empty() => {
            let mut max_risk = QueryRiskLevel::SafeRead;
            let mut primary_verb = "SELECT".to_string();
            for stmt in &stmts {
                let (r, v) = classify_sql_stmt(stmt, hazards);
                if r >= max_risk {
                    max_risk = r;
                    primary_verb = v;
                }
            }
            (max_risk, primary_verb)
        }
        _ => classify_sql_fallback(trimmed, hazards),
    }
}

fn classify_sql_stmt(stmt: &Statement, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    match stmt {
        Statement::Query(q) => {
            if ensure_query_readonly(q).is_err() {
                push_hazard(
                    hazards,
                    "mutating_query_clause",
                    "Query contains data-modifying CTE, SELECT ... INTO, or FOR UPDATE lock",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "QUERY (WRITE)".into())
            } else {
                (QueryRiskLevel::SafeRead, "SELECT".into())
            }
        }
        Statement::Explain { statement, .. } => classify_sql_stmt(statement, hazards),
        Statement::ExplainTable { .. }
        | Statement::ShowVariable { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. } => (QueryRiskLevel::SafeRead, "SHOW".into()),
        Statement::Drop { .. }
        | Statement::DropTrigger(_)
        | Statement::DropExtension(_)
        | Statement::DropOperator(_)
        | Statement::DropOperatorFamily(_)
        | Statement::DropOperatorClass(_) => {
            push_hazard(
                hazards,
                "drop",
                "DROP permanently removes database objects and data",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "DROP".into())
        }
        Statement::Truncate(_) => {
            push_hazard(
                hazards,
                "truncate",
                "TRUNCATE removes all rows from the target table",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "TRUNCATE".into())
        }
        Statement::Delete(del) => {
            if del.selection.is_none() {
                push_hazard(
                    hazards,
                    "delete_without_where",
                    "DELETE without a WHERE clause will delete every row in the table",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "DELETE".into())
            } else {
                push_hazard(
                    hazards,
                    "delete",
                    "DELETE modifies live table rows",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "DELETE".into())
            }
        }
        Statement::Update(upd) => {
            if upd.selection.is_none() {
                push_hazard(
                    hazards,
                    "update_without_where",
                    "UPDATE without a WHERE clause will overwrite every row in the table",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "UPDATE".into())
            } else {
                push_hazard(
                    hazards,
                    "update",
                    "UPDATE modifies live table rows",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "UPDATE".into())
            }
        }
        Statement::AlterTable(alter) => {
            let has_drop = alter.operations.iter().any(|op| {
                matches!(
                    op,
                    AlterTableOperation::DropColumn { .. }
                        | AlterTableOperation::DropConstraint { .. }
                        | AlterTableOperation::DropPrimaryKey { .. }
                        | AlterTableOperation::DropPartitions { .. }
                ) || op.to_string().to_ascii_uppercase().starts_with("DROP")
            });
            if has_drop {
                push_hazard(
                    hazards,
                    "alter_drop",
                    "ALTER TABLE ... DROP removes columns, constraints, or partitions",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "ALTER DROP".into())
            } else {
                push_hazard(
                    hazards,
                    "alter",
                    "ALTER modifies table schema",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "ALTER".into())
            }
        }
        Statement::Grant { .. } | Statement::Revoke { .. } => {
            push_hazard(
                hazards,
                "privilege_change",
                "GRANT/REVOKE alters database access privileges",
                QueryRiskLevel::Destructive,
            );
            (QueryRiskLevel::Destructive, "GRANT/REVOKE".into())
        }
        Statement::Copy { target, .. } => {
            let target_str = format!("{target:?}").to_ascii_uppercase();
            if target_str.contains("PROGRAM")
                || stmt.to_string().to_ascii_uppercase().contains(" PROGRAM ")
            {
                push_hazard(
                    hazards,
                    "copy_program",
                    "COPY ... PROGRAM executes an OS shell command on the database host",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "COPY PROGRAM".into())
            } else {
                push_hazard(
                    hazards,
                    "copy",
                    "COPY reads/writes bulk table data",
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "COPY".into())
            }
        }
        Statement::Insert(_) | Statement::Merge { .. } => {
            push_hazard(
                hazards,
                "write_dml",
                "Statement inserts or merges live rows",
                QueryRiskLevel::Mutating,
            );
            (QueryRiskLevel::Mutating, statement_label(stmt).into())
        }
        other => {
            let upper = other.to_string().to_ascii_uppercase();
            if upper.starts_with("VACUUM") && upper.contains("FULL") {
                push_hazard(
                    hazards,
                    "vacuum_full",
                    "VACUUM FULL takes an exclusive table lock and rewrites the table",
                    QueryRiskLevel::Destructive,
                );
                (QueryRiskLevel::Destructive, "VACUUM FULL".into())
            } else {
                push_hazard(
                    hazards,
                    "ddl_or_write",
                    format!(
                        "Statement '{}' modifies schema or database state",
                        statement_label(other)
                    ),
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, statement_label(other).into())
            }
        }
    }
}

fn classify_sql_fallback(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    let upper = query.to_ascii_uppercase();
    for kw in ["DROP ", "TRUNCATE ", "COPY ", "GRANT ", "REVOKE "] {
        if upper.contains(kw) {
            let verb = kw.trim().to_string();
            push_hazard(
                hazards,
                "destructive_keyword",
                format!("Contains potentially destructive SQL keyword '{verb}'"),
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, verb);
        }
    }
    if upper.contains("DELETE ") && !upper.contains(" WHERE ") {
        push_hazard(
            hazards,
            "delete_without_where",
            "DELETE appears to have no WHERE clause",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "DELETE".into());
    }
    if upper.contains("UPDATE ") && !upper.contains(" WHERE ") {
        push_hazard(
            hazards,
            "update_without_where",
            "UPDATE appears to have no WHERE clause",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "UPDATE".into());
    }
    for kw in [
        "INSERT ", "UPDATE ", "DELETE ", "ALTER ", "CREATE ", "MERGE ",
    ] {
        if upper.contains(kw) {
            let verb = kw.trim().to_string();
            push_hazard(
                hazards,
                "mutating_keyword",
                format!("Contains write SQL keyword '{verb}'"),
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, verb);
        }
    }
    (QueryRiskLevel::SafeRead, "SQL".into())
}

fn classify_mongo(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "find".into());
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("drop") || lower.contains("$out") || lower.contains("$merge") {
            push_hazard(
                hazards,
                "mongo_destructive",
                "Contains potentially destructive MongoDB operation",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "mongo".into());
        }
        return (QueryRiskLevel::SafeRead, "mongo".into());
    };
    let Some(obj) = val.as_object() else {
        return (QueryRiskLevel::SafeRead, "mongo".into());
    };

    if has_mongo_js_operator(&val) {
        push_hazard(
            hazards,
            "mongo_js_execution",
            "Contains server-side JavaScript operator ($where / $function)",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "JS/$where".into());
    }

    for destructive_key in [
        "drop",
        "dropCollection",
        "dropDatabase",
        "dropIndex",
        "dropIndexes",
        "renameCollection",
        "runCommand",
    ] {
        if obj.contains_key(destructive_key) {
            push_hazard(
                hazards,
                "mongo_drop_or_admin",
                format!(
                    "MongoDB command '{destructive_key}' drops or alters collections/admin state"
                ),
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, destructive_key.into());
        }
    }

    if obj.contains_key("deleteMany") {
        let empty_filter = obj
            .get("filter")
            .and_then(Value::as_object)
            .is_none_or(|m| m.is_empty());
        if empty_filter {
            push_hazard(
                hazards,
                "mongo_delete_all",
                "deleteMany with empty filter {} deletes every document in the collection",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "deleteMany".into());
        }
        push_hazard(
            hazards,
            "mongo_delete",
            "deleteMany removes matching documents",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "deleteMany".into());
    }

    if obj.contains_key("updateMany") {
        let empty_filter = obj
            .get("filter")
            .and_then(Value::as_object)
            .is_none_or(|m| m.is_empty());
        if empty_filter {
            push_hazard(
                hazards,
                "mongo_update_all",
                "updateMany with empty filter {} updates every document in the collection",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "updateMany".into());
        }
        push_hazard(
            hazards,
            "mongo_update",
            "updateMany modifies matching documents",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "updateMany".into());
    }

    for mutating_key in [
        "insertOne",
        "insertMany",
        "updateOne",
        "deleteOne",
        "createIndex",
    ] {
        if obj.contains_key(mutating_key) {
            push_hazard(
                hazards,
                "mongo_write",
                format!("MongoDB write command '{mutating_key}' modifies collection data"),
                QueryRiskLevel::Mutating,
            );
            return (QueryRiskLevel::Mutating, mutating_key.into());
        }
    }

    if obj.contains_key("aggregate")
        && let Some(pipeline) = obj.get("pipeline").and_then(Value::as_array)
        && validate_pipeline_readonly(pipeline).is_err()
    {
        push_hazard(
            hazards,
            "mongo_pipeline_write",
            "Aggregation pipeline contains $out, $merge, $where, or $function",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "aggregate".into());
    }

    let verb = if obj.contains_key("aggregate") {
        "aggregate"
    } else if obj.contains_key("count") {
        "count"
    } else if obj.contains_key("distinct") {
        "distinct"
    } else {
        "find"
    };
    (QueryRiskLevel::SafeRead, verb.into())
}

/// Result of building a validated read-only SQL browse query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltSqlBrowseQuery {
    pub sql: String,
    pub has_user_limit: bool,
}

fn strip_trailing_semicolons(mut s: &str) -> &str {
    loop {
        let trimmed = s.trim();
        match trimmed.strip_suffix(';') {
            Some(rest) => s = rest,
            None => return trimmed,
        }
    }
}

fn is_keyword_boundary(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => c.is_ascii_whitespace() || c == '(',
    }
}

fn starts_with_keyword(s: &str, kw: &str) -> bool {
    let Some(prefix) = s.get(..kw.len()) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case(kw) {
        return false;
    }
    let next = s[kw.len()..].chars().next();
    is_keyword_boundary(next)
}

fn strip_leading_keyword<'a>(s: &'a str, kw: &str) -> Option<&'a str> {
    let prefix = s.get(..kw.len())?;
    if !prefix.eq_ignore_ascii_case(kw) {
        return None;
    }
    let rest = &s[kw.len()..];
    let next = rest.chars().next()?;
    if next.is_ascii_whitespace() || next == '(' {
        Some(rest.trim_start())
    } else {
        None
    }
}

fn starts_with_two_word_clause(s: &str, first: &str, second: &str) -> bool {
    let Some(rest) = strip_leading_keyword(s, first) else {
        return false;
    };
    starts_with_keyword(rest, second)
}

fn starts_with_clause_keyword(s: &str) -> bool {
    starts_with_keyword(s, "WHERE")
        || starts_with_two_word_clause(s, "ORDER", "BY")
        || starts_with_two_word_clause(s, "GROUP", "BY")
        || starts_with_keyword(s, "HAVING")
        || starts_with_keyword(s, "LIMIT")
        || starts_with_keyword(s, "OFFSET")
        || starts_with_keyword(s, "FETCH")
}

fn starts_with_full_query_keyword(s: &str) -> bool {
    starts_with_keyword(s, "SELECT")
        || starts_with_keyword(s, "WITH")
        || starts_with_keyword(s, "TABLE")
        || starts_with_keyword(s, "VALUES")
}

fn parse_single_readonly_query(sql: &str) -> Result<Query> {
    let dialect = PostgreSqlDialect {};
    let stmts = Parser::parse_sql(&dialect, sql)
        .map_err(|err| QdxError::Query(format!("invalid SQL filter expression: {err}")))?;
    if stmts.len() != 1 {
        return Err(QdxError::ReadOnlyViolation(
            "browse query must contain a single SQL statement".into(),
        ));
    }
    ensure_sql_statement_readonly(&stmts[0])?;
    match stmts.into_iter().next() {
        Some(Statement::Query(query)) => Ok(*query),
        Some(other) => Err(QdxError::ReadOnlyViolation(format!(
            "statement '{}' is not permitted in browse mode",
            statement_label(&other)
        ))),
        None => Err(QdxError::Query("SQL query contains no statements".into())),
    }
}

/// Strips trailing semicolons and optional leading `WHERE` / `AND` / `OR` keywords
/// from a SQL filter predicate.
pub fn normalize_sql_where_clause(filter: &str) -> &str {
    let mut s = strip_trailing_semicolons(filter);
    if let Some(rest) = strip_leading_keyword(s, "WHERE") {
        s = rest;
    }
    if let Some(rest) = strip_leading_keyword(s, "AND") {
        s = rest;
    } else if let Some(rest) = strip_leading_keyword(s, "OR") {
        s = rest;
    }
    s.trim()
}

/// Validates a SQL WHERE predicate (with or without a leading `WHERE` keyword)
/// so `count_rows` cannot execute stacked statements or data-modifying expressions.
pub fn validate_sql_where_clause(filter: &str) -> Result<()> {
    let trimmed = normalize_sql_where_clause(filter);
    if trimmed.is_empty() {
        return Ok(());
    }
    let synthetic = format!("SELECT 1 FROM _qdx_filter_probe WHERE {trimmed}");
    let dialect = PostgreSqlDialect {};
    let stmts = Parser::parse_sql(&dialect, &synthetic)
        .map_err(|err| QdxError::Query(format!("invalid SQL filter expression: {err}")))?;
    if stmts.len() != 1 {
        return Err(QdxError::ReadOnlyViolation(
            "filter expression must contain a single SQL predicate".into(),
        ));
    }
    ensure_sql_statement_readonly(&stmts[0])
}

/// Builds a validated, single-statement, read-only SQL query for the browse bar.
///
/// Accepts bare predicates (`status = 'active'`), leading `WHERE`/`AND`/`OR`,
/// standalone clauses (`ORDER BY id DESC`, `LIMIT 10`, `OFFSET 5`, `GROUP BY ...`),
/// combined clauses, trailing semicolons, and full read-only `SELECT`/`WITH`/`TABLE`/`VALUES` queries.
pub fn build_sql_browse_query(
    target_sql: &str,
    filter: Option<&str>,
    order_by: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<BuiltSqlBrowseQuery> {
    let fetch_limit = limit.saturating_add(1);
    let cleaned = filter.map(strip_trailing_semicolons).unwrap_or("");
    let cleaned_order = order_by
        .map(strip_trailing_semicolons)
        .map(|s| {
            if let Some(rest) = strip_leading_keyword(s, "ORDER")
                && let Some(after_by) = strip_leading_keyword(rest, "BY")
            {
                after_by
            } else {
                s
            }
        })
        .filter(|s| !s.is_empty());

    if cleaned.is_empty() {
        let mut sql = format!("SELECT * FROM {target_sql}");
        if let Some(ord) = cleaned_order {
            sql.push_str(" ORDER BY ");
            sql.push_str(ord);
        }
        sql.push_str(&format!(" LIMIT {fetch_limit} OFFSET {offset}"));
        let _ = parse_single_readonly_query(&sql)?;
        return Ok(BuiltSqlBrowseQuery {
            sql,
            has_user_limit: false,
        });
    }

    let (base_sql, parsed_query) = if starts_with_full_query_keyword(cleaned) {
        let q = parse_single_readonly_query(cleaned)?;
        (cleaned.to_string(), q)
    } else if starts_with_clause_keyword(cleaned) {
        let clause_candidate = format!("SELECT * FROM {target_sql} {cleaned}");
        match parse_single_readonly_query(&clause_candidate) {
            Ok(q) => (clause_candidate, q),
            Err(QdxError::ReadOnlyViolation(msg)) => {
                return Err(QdxError::ReadOnlyViolation(msg));
            }
            Err(_) => {
                let pred = normalize_sql_where_clause(cleaned);
                if pred.is_empty() {
                    let sql = format!("SELECT * FROM {target_sql}");
                    let q = parse_single_readonly_query(&sql)?;
                    (sql, q)
                } else {
                    let pred_candidate = format!("SELECT * FROM {target_sql} WHERE {pred}");
                    let q = parse_single_readonly_query(&pred_candidate)?;
                    (pred_candidate, q)
                }
            }
        }
    } else {
        let pred = normalize_sql_where_clause(cleaned);
        let pred_candidate = format!("SELECT * FROM {target_sql} WHERE {pred}");
        let q = parse_single_readonly_query(&pred_candidate)?;
        (pred_candidate, q)
    };

    let has_order_by = parsed_query.order_by.is_some();
    let has_user_limit = parsed_query.limit_clause.is_some() || parsed_query.fetch.is_some();

    let mut sql = base_sql;
    let mut appended = false;
    if !has_order_by
        && let Some(ord) = cleaned_order
    {
        sql.push_str(" ORDER BY ");
        sql.push_str(ord);
        appended = true;
    }
    if !has_user_limit {
        sql.push_str(&format!(" LIMIT {fetch_limit} OFFSET {offset}"));
        appended = true;
    }
    if appended {
        let _ = parse_single_readonly_query(&sql)?;
    }

    Ok(BuiltSqlBrowseQuery {
        sql,
        has_user_limit,
    })
}

fn find_top_level_char(s: &str, target: char) -> Vec<usize> {
    let mut positions = Vec::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut escape = false;
    let mut depth = 0usize;

    for (idx, ch) in s.char_indices() {
        if escape {
            escape = false;
            continue;
        }
        if in_single {
            if ch == '\\' {
                escape = true;
            } else if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        if in_double {
            if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        match ch {
            '\'' => in_single = true,
            '"' => in_double = true,
            '{' | '[' | '(' => depth += 1,
            '}' | ']' | ')' => depth = depth.saturating_sub(1),
            c if c == target && depth == 0 => positions.push(idx),
            _ => {}
        }
    }
    positions
}

fn normalize_relaxed_json_object(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(input.len() + 16);
    let mut i = 0;
    let mut expect_key = false;
    let mut stack: Vec<char> = Vec::new();

    while i < len {
        let ch = chars[i];
        match ch {
            '"' => {
                expect_key = false;
                out.push('"');
                i += 1;
                let mut esc = false;
                while i < len {
                    let c = chars[i];
                    out.push(c);
                    i += 1;
                    if esc {
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '"' {
                        break;
                    }
                }
            }
            '\'' => {
                expect_key = false;
                out.push('"');
                i += 1;
                let mut esc = false;
                while i < len {
                    let c = chars[i];
                    i += 1;
                    if esc {
                        esc = false;
                        match c {
                            '\'' => out.push('\''),
                            '"' => out.push_str("\\\""),
                            other => {
                                out.push('\\');
                                out.push(other);
                            }
                        }
                    } else if c == '\\' {
                        esc = true;
                    } else if c == '\'' {
                        break;
                    } else if c == '"' {
                        out.push_str("\\\"");
                    } else {
                        out.push(c);
                    }
                }
                out.push('"');
            }
            '{' => {
                out.push('{');
                stack.push('{');
                expect_key = true;
                i += 1;
            }
            '[' => {
                out.push('[');
                stack.push('[');
                expect_key = false;
                i += 1;
            }
            '}' | ']' => {
                out.push(ch);
                stack.pop();
                expect_key = false;
                i += 1;
            }
            ',' => {
                let mut j = i + 1;
                while j < len && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && (chars[j] == '}' || chars[j] == ']') {
                    // Drop trailing comma before closing brace/bracket.
                    i += 1;
                } else {
                    out.push(',');
                    expect_key = stack.last() == Some(&'{');
                    i += 1;
                }
            }
            c if c.is_ascii_whitespace() => {
                out.push(c);
                i += 1;
            }
            c if expect_key
                && (c.is_ascii_alphanumeric() || c == '_' || c == '$' || c == '.' || c == '-') =>
            {
                let start = i;
                while i < len
                    && (chars[i].is_ascii_alphanumeric()
                        || chars[i] == '_'
                        || chars[i] == '$'
                        || chars[i] == '.'
                        || chars[i] == '-')
                {
                    i += 1;
                }
                let mut j = i;
                while j < len && chars[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < len && chars[j] == ':' {
                    out.push('"');
                    for &kc in &chars[start..i] {
                        out.push(kc);
                    }
                    out.push('"');
                    expect_key = false;
                } else {
                    for &kc in &chars[start..i] {
                        out.push(kc);
                    }
                }
            }
            _ => {
                if ch == ':' {
                    expect_key = false;
                }
                out.push(ch);
                i += 1;
            }
        }
    }
    out
}

/// Parses a MongoDB browse filter/sort document from strict JSON or relaxed syntax
/// such as `{ status: 'active' }`, `status: 'active'`, or `status = 'active'`.
pub fn parse_mongo_browse_filter(
    raw: &str,
    readonly: bool,
) -> Result<serde_json::Map<String, Value>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(serde_json::Map::new());
    }

    let value: Value = if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        v
    } else {
        let wrapped = if trimmed.starts_with('{') {
            trimmed.to_string()
        } else if !find_top_level_char(trimmed, ':').is_empty() {
            format!("{{{trimmed}}}")
        } else {
            let eq_positions = find_top_level_char(trimmed, '=');
            if eq_positions.len() == 1 {
                let eq_ix = eq_positions[0];
                let lhs = trimmed[..eq_ix]
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'');
                let rhs = trimmed[eq_ix + 1..].trim();
                format!("{{\"{lhs}\": {rhs}}}")
            } else {
                trimmed.to_string()
            }
        };
        let normalized = normalize_relaxed_json_object(&wrapped);
        serde_json::from_str::<Value>(&normalized)
            .map_err(|err| QdxError::Query(format!("invalid MongoDB filter JSON: {err}")))?
    };

    let map = match value {
        Value::Object(map) => map,
        _ => {
            return Err(QdxError::Query(
                "MongoDB filter must be a JSON object (e.g. { \"status\": \"active\" })".into(),
            ));
        }
    };

    if readonly && has_mongo_js_map(&map) {
        return Err(QdxError::ReadOnlyViolation(
            "MongoDB '$where'/'$function' operators are not permitted in readonly mode".into(),
        ));
    }

    Ok(map)
}

/// Parses SQL into statements and enforces [`ExecutionPolicy::readonly`].
///
/// Returns individual SQL statement strings ready for execution.
pub fn validate_sql_statements(sql: &str, policy: &ExecutionPolicy) -> Result<Vec<String>> {
    let trimmed = sql.trim();
    if trimmed.is_empty() {
        return Err(QdxError::Query("SQL query must not be empty".into()));
    }

    let dialect = PostgreSqlDialect {};
    let statements =
        Parser::parse_sql(&dialect, trimmed).map_err(|err| QdxError::Query(err.to_string()))?;

    if statements.is_empty() {
        return Err(QdxError::Query("SQL query contains no statements".into()));
    }

    if policy.readonly {
        for stmt in &statements {
            ensure_sql_statement_readonly(stmt)?;
        }
    }

    Ok(statements.into_iter().map(|s| s.to_string()).collect())
}

fn ensure_sql_statement_readonly(stmt: &Statement) -> Result<()> {
    match stmt {
        Statement::Query(query) => ensure_query_readonly(query),
        Statement::Explain { statement, .. } => {
            ensure_sql_statement_readonly(statement)?;
            Ok(())
        }
        Statement::ExplainTable { .. }
        | Statement::ShowVariable { .. }
        | Statement::ShowVariables { .. }
        | Statement::ShowTables { .. }
        | Statement::ShowColumns { .. } => Ok(()),
        other => Err(QdxError::ReadOnlyViolation(format!(
            "statement '{}' is not permitted in readonly mode",
            statement_label(other)
        ))),
    }
}

fn statement_label(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Insert(_) => "INSERT",
        Statement::Update { .. } => "UPDATE",
        Statement::Delete(_) => "DELETE",
        Statement::Merge { .. } => "MERGE",
        Statement::CreateTable(_)
        | Statement::CreateView { .. }
        | Statement::CreateIndex(_)
        | Statement::CreateSchema { .. } => "CREATE",
        Statement::AlterTable { .. } | Statement::AlterIndex { .. } => "ALTER",
        Statement::Drop { .. } => "DROP",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::Grant { .. } | Statement::Revoke { .. } => "PERMISSION",
        Statement::Copy { .. } => "COPY",
        Statement::Call(_) => "CALL",
        _ => "WRITE/ADMIN",
    }
}

fn ensure_query_readonly(query: &Query) -> Result<()> {
    for lock in &query.locks {
        if matches!(lock.lock_type, LockType::Update) {
            return Err(QdxError::ReadOnlyViolation(
                "SELECT ... FOR UPDATE is not permitted in readonly mode".into(),
            ));
        }
    }

    if let Some(with) = &query.with {
        for Cte { query: cte_q, .. } in &with.cte_tables {
            ensure_query_readonly(cte_q)?;
        }
    }

    ensure_set_expr_readonly(&query.body)
}

fn ensure_set_expr_readonly(expr: &SetExpr) -> Result<()> {
    match expr {
        SetExpr::Select(select) => {
            if select.into.is_some() {
                return Err(QdxError::ReadOnlyViolation(
                    "SELECT ... INTO creates a table and is not permitted in readonly mode".into(),
                ));
            }
            Ok(())
        }
        SetExpr::Query(inner) => ensure_query_readonly(inner),
        SetExpr::SetOperation { left, right, .. } => {
            ensure_set_expr_readonly(left)?;
            ensure_set_expr_readonly(right)
        }
        SetExpr::Values(_) | SetExpr::Table(_) => Ok(()),
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
            Err(QdxError::ReadOnlyViolation(
                "data-modifying CTEs (INSERT/UPDATE/DELETE/MERGE) are not permitted in readonly mode"
                    .into(),
            ))
        }
    }
}

/// Parsed and policy-validated MongoDB command.
#[derive(Debug, Clone, PartialEq)]
pub enum MongoCommand {
    Find {
        collection: String,
        filter: serde_json::Map<String, Value>,
        projection: Option<serde_json::Map<String, Value>>,
        sort: Option<serde_json::Map<String, Value>>,
        limit: Option<u64>,
        skip: Option<u64>,
    },
    Aggregate {
        collection: String,
        pipeline: Vec<Value>,
    },
    Count {
        collection: String,
        filter: serde_json::Map<String, Value>,
    },
    Distinct {
        collection: String,
        field: String,
        filter: serde_json::Map<String, Value>,
    },
    InsertOne {
        collection: String,
        document: serde_json::Map<String, Value>,
    },
    UpdateOne {
        collection: String,
        filter: serde_json::Map<String, Value>,
        update: serde_json::Map<String, Value>,
    },
    UpdateMany {
        collection: String,
        filter: serde_json::Map<String, Value>,
        update: serde_json::Map<String, Value>,
    },
    DeleteOne {
        collection: String,
        filter: serde_json::Map<String, Value>,
    },
    DeleteMany {
        collection: String,
        filter: serde_json::Map<String, Value>,
    },
}

impl MongoCommand {
    #[must_use]
    pub fn collection(&self) -> &str {
        match self {
            Self::Find { collection, .. }
            | Self::Aggregate { collection, .. }
            | Self::Count { collection, .. }
            | Self::Distinct { collection, .. }
            | Self::InsertOne { collection, .. }
            | Self::UpdateOne { collection, .. }
            | Self::UpdateMany { collection, .. }
            | Self::DeleteOne { collection, .. }
            | Self::DeleteMany { collection, .. } => collection,
        }
    }

    #[must_use]
    pub fn is_readonly(&self) -> bool {
        matches!(
            self,
            Self::Find { .. } | Self::Aggregate { .. } | Self::Count { .. } | Self::Distinct { .. }
        )
    }
}

/// Parses a JSON-encoded MongoDB command (`{"find": "...", "filter": {...}}`,
/// `{"aggregate": "...", "pipeline": [...]}`, etc.) and enforces [`ExecutionPolicy::readonly`].
pub fn parse_and_validate_mongo_command(
    input: &str,
    policy: &ExecutionPolicy,
) -> Result<MongoCommand> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(QdxError::Query("MongoDB command must not be empty".into()));
    }

    let root: Value = serde_json::from_str(trimmed)
        .map_err(|err| QdxError::Query(format!("invalid MongoDB JSON command: {err}")))?;
    let obj = root
        .as_object()
        .ok_or_else(|| QdxError::Query("MongoDB command must be a JSON object".into()))?;

    let cmd = if let Some(coll) = obj.get("find").and_then(Value::as_str) {
        let filter = optional_object(obj.get("filter"), "filter")?;
        if policy.readonly && has_mongo_js_map(&filter) {
            return Err(QdxError::ReadOnlyViolation(
                "MongoDB '$where'/'$function' operators are not permitted in readonly mode".into(),
            ));
        }
        MongoCommand::Find {
            collection: require_collection_name(coll)?,
            filter,
            projection: optional_object_opt(obj.get("projection"), "projection")?,
            sort: optional_object_opt(obj.get("sort"), "sort")?,
            limit: obj.get("limit").and_then(Value::as_u64),
            skip: obj.get("skip").and_then(Value::as_u64),
        }
    } else if let Some(coll) = obj.get("aggregate").and_then(Value::as_str) {
        let pipeline = obj
            .get("pipeline")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if policy.readonly {
            validate_pipeline_readonly(&pipeline)?;
        }
        MongoCommand::Aggregate {
            collection: require_collection_name(coll)?,
            pipeline,
        }
    } else if let Some(coll) = obj.get("count").and_then(Value::as_str) {
        let filter = optional_object(obj.get("filter"), "filter")?;
        if policy.readonly && has_mongo_js_map(&filter) {
            return Err(QdxError::ReadOnlyViolation(
                "MongoDB '$where'/'$function' operators are not permitted in readonly mode".into(),
            ));
        }
        MongoCommand::Count {
            collection: require_collection_name(coll)?,
            filter,
        }
    } else if let Some(coll) = obj.get("distinct").and_then(Value::as_str) {
        let field = obj
            .get("field")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .ok_or_else(|| QdxError::Query("'distinct' requires a non-empty 'field'".into()))?
            .to_string();
        let filter = optional_object(obj.get("filter"), "filter")?;
        if policy.readonly && has_mongo_js_map(&filter) {
            return Err(QdxError::ReadOnlyViolation(
                "MongoDB '$where'/'$function' operators are not permitted in readonly mode".into(),
            ));
        }
        MongoCommand::Distinct {
            collection: require_collection_name(coll)?,
            field,
            filter,
        }
    } else if let Some(coll) = obj.get("insertOne").and_then(Value::as_str) {
        MongoCommand::InsertOne {
            collection: require_collection_name(coll)?,
            document: required_object(obj.get("document"), "document")?,
        }
    } else if let Some(coll) = obj.get("updateOne").and_then(Value::as_str) {
        MongoCommand::UpdateOne {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
            update: required_object(obj.get("update"), "update")?,
        }
    } else if let Some(coll) = obj.get("updateMany").and_then(Value::as_str) {
        MongoCommand::UpdateMany {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
            update: required_object(obj.get("update"), "update")?,
        }
    } else if let Some(coll) = obj.get("deleteOne").and_then(Value::as_str) {
        MongoCommand::DeleteOne {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
        }
    } else if let Some(coll) = obj.get("deleteMany").and_then(Value::as_str) {
        MongoCommand::DeleteMany {
            collection: require_collection_name(coll)?,
            filter: optional_object(obj.get("filter"), "filter")?,
        }
    } else {
        return Err(QdxError::Query(
            "unsupported MongoDB command; expected one of: find, aggregate, count, distinct, insertOne, updateOne, updateMany, deleteOne, deleteMany"
                .into(),
        ));
    };

    if policy.readonly && !cmd.is_readonly() {
        return Err(QdxError::ReadOnlyViolation(
            "MongoDB write operations are not permitted in readonly mode".into(),
        ));
    }

    Ok(cmd)
}

fn require_collection_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        Err(QdxError::Query("collection name must not be empty".into()))
    } else {
        Ok(trimmed.to_string())
    }
}

fn optional_object(value: Option<&Value>, field: &str) -> Result<serde_json::Map<String, Value>> {
    match value {
        None | Some(Value::Null) => Ok(serde_json::Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(QdxError::Query(format!("'{field}' must be a JSON object"))),
    }
}

fn optional_object_opt(
    value: Option<&Value>,
    field: &str,
) -> Result<Option<serde_json::Map<String, Value>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Object(map)) => Ok(Some(map.clone())),
        Some(_) => Err(QdxError::Query(format!("'{field}' must be a JSON object"))),
    }
}

fn required_object(value: Option<&Value>, field: &str) -> Result<serde_json::Map<String, Value>> {
    match value {
        Some(Value::Object(map)) => Ok(map.clone()),
        _ => Err(QdxError::Query(format!(
            "'{field}' is required and must be a JSON object"
        ))),
    }
}

/// Validates a MongoDB filter object so `count_rows` and `find` reject JS execution in readonly mode.
pub fn validate_mongo_filter_readonly(
    filter: &serde_json::Map<String, Value>,
    policy: &ExecutionPolicy,
) -> Result<()> {
    if policy.readonly && has_mongo_js_map(filter) {
        return Err(QdxError::ReadOnlyViolation(
            "MongoDB '$where'/'$function' operators are not permitted in readonly mode".into(),
        ));
    }
    Ok(())
}

fn has_mongo_js_map(map: &serde_json::Map<String, Value>) -> bool {
    map.iter()
        .any(|(k, v)| k == "$where" || k == "$function" || has_mongo_js_operator(v))
}

fn has_mongo_js_operator(value: &Value) -> bool {
    match value {
        Value::Object(map) => has_mongo_js_map(map),
        Value::Array(arr) => arr.iter().any(has_mongo_js_operator),
        _ => false,
    }
}

fn validate_pipeline_readonly(stages: &[Value]) -> Result<()> {
    for stage in stages {
        let Some(map) = stage.as_object() else {
            return Err(QdxError::Query(
                "each aggregation pipeline stage must be a JSON object".into(),
            ));
        };
        if has_mongo_js_map(map) {
            return Err(QdxError::ReadOnlyViolation(
                "MongoDB '$where'/'$function' operators are not permitted in readonly mode".into(),
            ));
        }
        for (op, body) in map {
            if op == "$out" || op == "$merge" {
                return Err(QdxError::ReadOnlyViolation(format!(
                    "aggregation stage '{op}' writes data and is not permitted in readonly mode"
                )));
            }
            if op == "$lookup" || op == "$unionWith" {
                if let Some(sub) = body.get("pipeline").and_then(Value::as_array) {
                    validate_pipeline_readonly(sub)?;
                }
            } else if op == "$facet"
                && let Some(facets) = body.as_object()
            {
                for facet_pipeline in facets.values() {
                    if let Some(arr) = facet_pipeline.as_array() {
                        validate_pipeline_readonly(arr)?;
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{DriverKind, EnvironmentTag, TlsMode};
    use chrono::Utc;

    fn test_profile(readonly: bool) -> ConnectionProfile {
        let now = Utc::now();
        ConnectionProfile {
            name: "test".into(),
            driver: DriverKind::Postgres,
            env: EnvironmentTag::Local,
            readonly,
            show_all_databases: false,
            host: "localhost".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("app".into()),
            tls_mode: TlsMode::Prefer,
            secret_key: "key".into(),
            remote: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn sql_readonly_allows_select_and_cte_and_blocks_mutations() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert!(
            validate_sql_statements(
                "SELECT 1; WITH c AS (SELECT * FROM users) SELECT * FROM c;",
                &policy
            )
            .is_ok()
        );
        assert!(matches!(
            validate_sql_statements("DELETE FROM users", &policy),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            validate_sql_statements(
                "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted",
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            validate_sql_statements("SELECT * INTO backup_users FROM users", &policy),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn mongo_readonly_allows_find_and_blocks_out_merge_even_nested() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert!(
            parse_and_validate_mongo_command(
                r#"{"find": "orders", "filter": {"status": "paid"}, "limit": 20}"#,
                &policy
            )
            .is_ok()
        );
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$out": "archive"}]}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$merge": "target"}], "as": "items"}}]}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"deleteOne": "orders", "filter": {"_id": 1}}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn mcp_policy_always_readonly_and_enforces_clamps() {
        let ro = test_profile(true);
        let p1 = ExecutionPolicy::for_mcp(&ro, Some(50_000), Some(1_000));
        assert!(p1.readonly);
        assert_eq!(p1.max_rows, MCP_HARD_MAX_ROWS);

        let rw = test_profile(false);
        let p2 = ExecutionPolicy::for_mcp(&rw, None, None);
        assert!(p2.readonly);
        assert_eq!(p2.max_rows, MCP_DEFAULT_MAX_ROWS);

        let p3 = ExecutionPolicy::for_mcp(&rw, Some(25), None);
        assert!(p3.readonly);
        assert_eq!(p3.max_rows, 25);
    }

    #[test]
    fn mongo_blocks_where_and_function_in_readonly() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"find": "users", "filter": {"$where": "sleep(100)"}}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        assert!(matches!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "users", "pipeline": [{"$match": {"$expr": {"$function": {"body": "function(){}", "args": [], "lang": "js"}}}}]}"#,
                &policy
            ),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn classify_query_detects_safe_mutating_and_destructive_queries() {
        let safe = classify_query(
            DriverKind::Postgres,
            "SELECT id FROM users",
            EnvironmentTag::Prod,
        );
        assert_eq!(safe.risk, QueryRiskLevel::SafeRead);
        assert!(!safe.requires_typed_confirmation);

        let local_upd = classify_query(
            DriverKind::Postgres,
            "UPDATE users SET active = false WHERE id = 1",
            EnvironmentTag::Local,
        );
        assert_eq!(local_upd.risk, QueryRiskLevel::Mutating);
        assert!(!local_upd.requires_typed_confirmation);

        let prod_upd = classify_query(
            DriverKind::Postgres,
            "UPDATE users SET active = false WHERE id = 1",
            EnvironmentTag::Prod,
        );
        assert_eq!(prod_upd.risk, QueryRiskLevel::Mutating);
        assert!(prod_upd.requires_typed_confirmation);

        let del_all = classify_query(
            DriverKind::Postgres,
            "DELETE FROM users",
            EnvironmentTag::Local,
        );
        assert_eq!(del_all.risk, QueryRiskLevel::Destructive);
        assert!(del_all.requires_typed_confirmation);

        let mongo_del = classify_query(
            DriverKind::Mongo,
            r#"{"deleteMany": "orders", "filter": {}}"#,
            EnvironmentTag::Local,
        );
        assert_eq!(mongo_del.risk, QueryRiskLevel::Destructive);
        assert!(mongo_del.requires_typed_confirmation);
    }

    #[test]
    fn validate_sql_where_clause_accepts_predicates_and_rejects_injection() {
        assert!(validate_sql_where_clause("active = true AND age > 18").is_ok());
        assert!(validate_sql_where_clause("WHERE active = true;").is_ok());
        assert!(validate_sql_where_clause("AND status = 'active'").is_ok());
        assert!(validate_sql_where_clause("1 = 1; DROP TABLE users").is_err());
    }

    #[test]
    fn build_sql_browse_query_handles_flexible_inputs_and_safety() {
        let target = "\"public\".\"account_activations\"";

        // Empty filter
        let q = build_sql_browse_query(target, None, None, 100, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" LIMIT 101 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Bare predicate (no WHERE)
        let q = build_sql_browse_query(target, Some("status = 'active'"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE status = 'active' LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Explicit WHERE + trailing semicolon
        let q = build_sql_browse_query(target, Some("WHERE status = 'active';"), None, 50, 0)
            .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE status = 'active' LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Leading AND / OR
        let q = build_sql_browse_query(target, Some("AND id > 10"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id > 10 LIMIT 51 OFFSET 0"
        );
        let q = build_sql_browse_query(target, Some("OR id = 1"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id = 1 LIMIT 51 OFFSET 0"
        );

        // ORDER BY only
        let q = build_sql_browse_query(target, Some("ORDER BY id DESC"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" ORDER BY id DESC LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Predicate + ORDER BY (merges without duplicating order_by arg)
        let q = build_sql_browse_query(
            target,
            Some("id > 5 ORDER BY id DESC"),
            Some("created_at ASC"),
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id > 5 ORDER BY id DESC LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // LIMIT only (sets has_user_limit)
        let q = build_sql_browse_query(target, Some("LIMIT 10"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" LIMIT 10"
        );
        assert!(q.has_user_limit);

        // Combined WHERE + ORDER BY + LIMIT + OFFSET
        let q = build_sql_browse_query(
            target,
            Some("WHERE id > 1 ORDER BY id DESC LIMIT 10 OFFSET 5;"),
            None,
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE id > 1 ORDER BY id DESC LIMIT 10 OFFSET 5"
        );
        assert!(q.has_user_limit);

        // Column names starting with clause keywords must be treated as predicates
        let q = build_sql_browse_query(target, Some("limit = 5"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE limit = 5 LIMIT 51 OFFSET 0"
        );
        let q = build_sql_browse_query(target, Some("order_id = 1"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE order_id = 1 LIMIT 51 OFFSET 0"
        );
        let q = build_sql_browse_query(target, Some("where_clause = 'x'"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE where_clause = 'x' LIMIT 51 OFFSET 0"
        );

        // order_by merging when filter has no ORDER BY
        let q = build_sql_browse_query(
            target,
            Some("status = 'active'"),
            Some("ORDER BY created_at DESC;"),
            50,
            10,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"account_activations\" WHERE status = 'active' ORDER BY created_at DESC LIMIT 51 OFFSET 10"
        );

        // Full SELECT query
        let q = build_sql_browse_query(
            target,
            Some("SELECT id, email FROM users WHERE active = true;"),
            None,
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT id, email FROM users WHERE active = true LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        // Rejections: injection, writes, FOR UPDATE
        assert!(build_sql_browse_query(target, Some("1 = 1; DROP TABLE users"), None, 50, 0).is_err());
        assert!(build_sql_browse_query(target, Some("DELETE FROM users"), None, 50, 0).is_err());
        assert!(build_sql_browse_query(target, Some("id = 1 FOR UPDATE"), None, 50, 0).is_err());
    }

    #[test]
    fn parse_mongo_browse_filter_supports_strict_and_relaxed_syntax() {
        let strict = parse_mongo_browse_filter(r#"{"status": "active"}"#, true).unwrap();
        assert_eq!(strict["status"], Value::String("active".into()));

        let relaxed = parse_mongo_browse_filter("{ status: 'active', }", true).unwrap();
        assert_eq!(relaxed["status"], Value::String("active".into()));

        let unwrapped = parse_mongo_browse_filter("status: 'active'", true).unwrap();
        assert_eq!(unwrapped["status"], Value::String("active".into()));

        let eq = parse_mongo_browse_filter("status = 'active'", true).unwrap();
        assert_eq!(eq["status"], Value::String("active".into()));

        let eq_num = parse_mongo_browse_filter("count = 5", true).unwrap();
        assert_eq!(eq_num["count"], serde_json::json!(5));

        let op = parse_mongo_browse_filter("{ age: { $gt: 21 } }", true).unwrap();
        assert_eq!(op["age"]["$gt"], serde_json::json!(21));

        let sort = parse_mongo_browse_filter("created_at: -1", false).unwrap();
        assert_eq!(sort["created_at"], serde_json::json!(-1));

        assert!(parse_mongo_browse_filter(r#"{ $where: "this.a > 1" }"#, true).is_err());
    }
}
