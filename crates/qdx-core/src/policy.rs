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

/// Validates a SQL WHERE predicate (without `WHERE` keyword) so `count_rows` cannot
/// execute stacked statements or data-modifying expressions.
pub fn validate_sql_where_clause(filter: &str) -> Result<()> {
    let trimmed = filter.trim();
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
        assert!(validate_sql_where_clause("1 = 1; DROP TABLE users").is_err());
    }
}
