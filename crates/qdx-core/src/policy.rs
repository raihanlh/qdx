use std::cell::Cell;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlparser::ast::{
    AccessExpr, AlterTableOperation, ArrayElemTypeDef, ConnectByKind, Cte, DataType, Distinct,
    DollarQuotedString, EnumMember, Expr, ExprWithAlias, Function, FunctionArg, FunctionArgExpr,
    FunctionArguments, FunctionArgumentClause, GroupByExpr, Ident, InTarget, Join,
    JoinConstraint, JoinOperator, JsonPath, JsonPathElem, LimitClause, NamedWindowExpr, ObjectName,
    ObjectNamePart, OrderBy, OrderByExpr, OrderByKind, PipeOperator, PivotValueSource, Query,
    Select, SelectItem, SelectItemQualifiedWildcardKind, SetExpr, SqlOption, Statement, StructField,
    Subscript, TableFactor, TableSample, TableSampleKind, TableVersion, TableWithJoins, TopQuantity,
    Value as SqlValue, WildcardAdditionalOptions, WindowFrameBound, WindowSpec, WindowType,
    XmlTableColumnOption,
};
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
/// Hard ceiling on statements per query under a readonly policy. `timeout_ms` bounds each
/// statement individually, so an unbounded batch would outlive the policy timeout.
pub const MAX_READONLY_STATEMENTS: usize = 10;
/// Hard ceiling on the size of SQL text handed to the recursive descent parser. Bounds the
/// parsing work (and the AST drop) before any policy check runs.
pub const MAX_SQL_INPUT_BYTES: usize = 128 * 1024;
/// Hard ceiling on `(`/`[` nesting accepted before parsing, counted outside string literals
/// and comments. The readonly walker's own depth limit only applies after the parse.
pub const MAX_SQL_PAREN_DEPTH: usize = 64;
/// Hard ceiling on operator tokens outside string literals and comments: every symbol operator
/// (`+ - * / % ^ = < > | & # ~ ? @ !` and the two-character `|| <> != <= >= ::`) and every
/// operator keyword (`AND OR NOT LIKE ILIKE IN IS BETWEEN SIMILAR ISNULL NOTNULL OVERLAPS
/// COLLATE AT TIME ZONE UNION INTERSECT EXCEPT CASE CAST RLIKE REGEXP XOR DIV MOD`). A flat
/// chain (`1+1+1+...`, `'a' COLLATE "C" COLLATE "C"...`, `SELECT 1 UNION SELECT 1 ...`,
/// `'a' RLIKE 'b' RLIKE 'b' ...`) opens no bracket, yet the parser builds a left-leaning tree
/// one level per operator, so the chain is bounded before parsing.
pub const MAX_SQL_OPERATOR_TOKENS: usize = 128;
/// Hard ceiling on the size of a MongoDB command handed to the JSON parser, matching the SQL
/// cap: the parse, the policy walk, and the cloned pipeline all scale with the document.
pub const MAX_MONGO_INPUT_BYTES: usize = MAX_SQL_INPUT_BYTES;

/// Hard ceiling on nesting depth accepted by the readonly SQL walker. Every descent into a
/// subquery, set operation, table factor, or expression increments the depth, so adversarially
/// nested SQL is rejected outright instead of overflowing the stack. Read-write policies
/// enforce the same bound (without the readonly rules) before rendering a parsed statement.
const MAX_READONLY_WALK_DEPTH: u32 = 64;

/// The only functions a readonly statement may call. Matched against the final, lowercased,
/// unquoted name segment, so `pg_catalog.pg_sleep` and `"PG_Sleep"` resolve to `pg_sleep`.
/// The call itself must be unqualified or qualified through `pg_catalog` only (see
/// [`ensure_function_allowed`]): any other qualifier names a user-defined function.
///
/// Every other function is refused: builtins that mutate server/session state, cancel or signal
/// backends, promote a standby, reset statistics, write server files, or make outbound requests
/// (`pg_promote`, `pg_checkpoint`, `pg_signal_backend`, `pg_stat_reset*`, `*_to_xmlschema`,
/// `pg_advisory_*`, `lo_*`, ...), every extension function (`http_get`, `pg_prewarm`, ...),
/// and every user-defined function. The READ ONLY transaction that wraps execution blocks
/// table writes, not the non-transactional side effects of a call, so an allow-list is the only
/// safe default. Kept strictly sorted and free of duplicates so the table stays reviewable.
///
/// The SQL-standard niladic keywords (`current_date`, `current_time`, `current_timestamp`,
/// `localtime`, `localtimestamp`) are listed because the parser models them as zero-argument
/// functions, exactly like `current_user` or `session_user`.
const ALLOWED_READONLY_FUNCTIONS: &[&str] = &[
    "abs",
    "age",
    "array_agg",
    "array_length",
    "array_position",
    "array_remove",
    "array_to_string",
    "ascii",
    "avg",
    "bit_and",
    "bit_length",
    "bit_or",
    "bool_and",
    "bool_or",
    "btrim",
    "cardinality",
    "ceil",
    "ceiling",
    "char_length",
    "character_length",
    "chr",
    "coalesce",
    "concat",
    "concat_ws",
    "corr",
    "count",
    "covar_pop",
    "covar_samp",
    "current_catalog",
    "current_database",
    "current_date",
    "current_schema",
    "current_schemas",
    "current_time",
    "current_timestamp",
    "current_user",
    "date_bin",
    "date_part",
    "date_trunc",
    "decode",
    "dense_rank",
    "div",
    "encode",
    "every",
    "exp",
    "extract",
    "first_value",
    "floor",
    "format",
    "generate_series",
    "generate_subscripts",
    "greatest",
    "initcap",
    "isfinite",
    "json_agg",
    "json_array_elements",
    "json_array_elements_text",
    "json_array_length",
    "json_build_array",
    "json_build_object",
    "json_each",
    "json_each_text",
    "json_extract_path",
    "json_extract_path_text",
    "json_object_agg",
    "json_object_keys",
    "json_typeof",
    "jsonb_agg",
    "jsonb_array_elements",
    "jsonb_array_elements_text",
    "jsonb_array_length",
    "jsonb_build_array",
    "jsonb_build_object",
    "jsonb_each",
    "jsonb_each_text",
    "jsonb_extract_path",
    "jsonb_extract_path_text",
    "jsonb_object_agg",
    "jsonb_object_keys",
    "jsonb_path_exists",
    "jsonb_path_match",
    "jsonb_path_query",
    "jsonb_path_query_array",
    "jsonb_path_query_first",
    "jsonb_pretty",
    "jsonb_strip_nulls",
    "jsonb_typeof",
    "lag",
    "last_value",
    "lead",
    "least",
    "left",
    "length",
    "ln",
    "localtime",
    "localtimestamp",
    "log",
    "log10",
    "lower",
    "lpad",
    "ltrim",
    "make_date",
    "make_interval",
    "make_time",
    "make_timestamp",
    "make_timestamptz",
    "max",
    "md5",
    "min",
    "mod",
    "now",
    "nth_value",
    "ntile",
    "nullif",
    "num_nonnulls",
    "num_nulls",
    "octet_length",
    "overlay",
    "percent_rank",
    "percentile_cont",
    "percentile_disc",
    "pg_column_size",
    "pg_database_size",
    "pg_encoding_to_char",
    "pg_get_constraintdef",
    "pg_get_expr",
    "pg_get_indexdef",
    "pg_get_viewdef",
    "pg_indexes_size",
    "pg_is_in_recovery",
    "pg_relation_size",
    "pg_size_pretty",
    "pg_table_is_visible",
    "pg_table_size",
    "pg_total_relation_size",
    "pg_typeof",
    "pi",
    "position",
    "power",
    "quote_ident",
    "quote_literal",
    "quote_nullable",
    "radians",
    "rank",
    "regexp_count",
    "regexp_instr",
    "regexp_like",
    "regexp_match",
    "regexp_matches",
    "regexp_replace",
    "regexp_split_to_array",
    "regexp_split_to_table",
    "regexp_substr",
    "repeat",
    "replace",
    "reverse",
    "right",
    "round",
    "row_number",
    "row_to_json",
    "rpad",
    "rtrim",
    "session_user",
    "sha256",
    "sign",
    "split_part",
    "sqrt",
    "starts_with",
    "stddev",
    "stddev_pop",
    "stddev_samp",
    "string_agg",
    "string_to_array",
    "string_to_table",
    "strpos",
    "substr",
    "substring",
    "sum",
    "timezone",
    "to_char",
    "to_date",
    "to_hex",
    "to_json",
    "to_jsonb",
    "to_number",
    "to_timestamp",
    "translate",
    "trim",
    "trunc",
    "unnest",
    "upper",
    "user",
    "var_pop",
    "var_samp",
    "variance",
    "version",
    "width_bucket",
];

/// MongoDB query/aggregation operators that execute server-side JavaScript.
const MONGO_JS_OPERATORS: &[&str] = &["$where", "$function", "$accumulator"];

/// Aggregation stages refused under every policy: `$changeStream` yields a tailable cursor that
/// never ends (the per-command `maxTimeMS` cannot stop the `getMore` loop, so the request and
/// its pooled connection hang), while `$currentOp` / `$listLocalSessions` expose server-wide
/// administrative state.
const MONGO_FORBIDDEN_STAGES: &[&str] = &["$changeStream", "$currentOp", "$listLocalSessions"];

/// `find` options that turn the cursor into a never-ending tailable one.
const MONGO_FIND_FORBIDDEN_OPTIONS: &[&str] = &["tailable", "awaitData"];

/// MongoDB commands that only read, in the order the executor resolves them. The classifier
/// labels no other command a safe read.
const MONGO_READ_COMMANDS: &[&str] = &["aggregate", "count", "distinct", "find"];

/// Key that selects the JavaScript engine for `$function` / `$accumulator` style payloads.
const MONGO_JS_LANG_KEY: &str = "lang";

/// Hard ceiling on nesting depth accepted while scanning a MongoDB document for JavaScript.
const MAX_MONGO_WALK_DEPTH: u32 = 64;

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
///
/// Fails closed for both drivers: SQL that does not parse or whose `SELECT` calls a function
/// outside [`ALLOWED_READONLY_FUNCTIONS`], and a MongoDB command that is not a recognised read
/// (`find` / `aggregate` / `count` / `distinct`), are never `SafeRead`, so history redacts
/// them and MCP excludes them.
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

/// The message of a walker error that carries one (`ReadOnlyViolation` / `Query`), prefixed
/// so it can be appended to the hazard that reports it.
fn readonly_error_detail(err: &QdxError) -> String {
    match err {
        QdxError::ReadOnlyViolation(message) | QdxError::Query(message) => format!(": {message}"),
        _ => String::new(),
    }
}

fn classify_sql(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "SELECT".into());
    }

    let dialect = PostgreSqlDialect {};
    // A literal the two backslash readings lex differently, or a dollar-quote tag two lexers
    // could split differently, cannot be trusted whichever way the parser reads it, so it is
    // never classified from the parse: the fallback below fails closed.
    let parsed = check_sql_input_limits(trimmed)
        .and_then(|()| ensure_no_backslash_quote_differential(trimmed))
        .and_then(|()| ensure_no_dollar_quote_tag_differential(trimmed))
        .and_then(|()| {
            Parser::parse_sql(&dialect, trimmed).map_err(|err| QdxError::Query(err.to_string()))
        });
    match parsed {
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
            // The structural walk reaches every nested query, so a `SELECT ... INTO` or a
            // data-modifying CTE below the top level is caught here as well.
            if let Err(err) = ensure_query_readonly(q) {
                push_hazard(
                    hazards,
                    "mutating_query_clause",
                    format!(
                        "Query contains data-modifying CTE, SELECT ... INTO, or a row-locking \
                         clause (FOR UPDATE / FOR SHARE){}",
                        readonly_error_detail(&err)
                    ),
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "QUERY (WRITE)".into())
            } else if let Err(err) = ensure_query_functions_safe(q) {
                // The walker's own message names the refused function or the nesting limit.
                push_hazard(
                    hazards,
                    "unverified_read",
                    format!(
                        "Query cannot be verified as a safe read{}",
                        readonly_error_detail(&err)
                    ),
                    QueryRiskLevel::Mutating,
                );
                (QueryRiskLevel::Mutating, "SELECT (UNVERIFIED)".into())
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

/// Keyword-level classification for text the parser rejected or never saw (oversized, too
/// deeply nested, or no statement at all). Anything without keyword evidence of a specific
/// write is `Mutating`, never `SafeRead`.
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
    // Unparsable, oversized, or empty text can never be verified as a read: fail closed.
    push_hazard(
        hazards,
        "unparsable_sql",
        "Statement is not valid SQL (or is empty), so it cannot be verified as a safe read",
        QueryRiskLevel::Mutating,
    );
    (QueryRiskLevel::Mutating, "SQL".into())
}

/// Classifies a JSON-encoded MongoDB command. Fails closed: only a recognised read command
/// ([`MONGO_READ_COMMANDS`]) naming a collection is a `SafeRead`. Text that is not JSON, JSON
/// that is not an object, and every other command name are `Mutating` at least, because none
/// of them can be verified as a read.
fn classify_mongo(query: &str, hazards: &mut Vec<QueryHazard>) -> (QueryRiskLevel, String) {
    let trimmed = query.trim();
    // An empty editor is no command at all (the executor refuses it), as in `classify_sql`.
    if trimmed.is_empty() {
        return (QueryRiskLevel::SafeRead, "find".into());
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        // Not JSON: shell syntax such as `db.orders.drop()`, truncated input, stray text.
        // Keyword evidence of a destructive operation still raises the risk; everything else
        // fails closed as a command that cannot be verified.
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("drop")
            || lower.contains("$out")
            || lower.contains("$merge")
            || lower.contains("$bulkwrite")
        {
            push_hazard(
                hazards,
                "mongo_destructive",
                "Contains potentially destructive MongoDB operation",
                QueryRiskLevel::Destructive,
            );
            return (QueryRiskLevel::Destructive, "mongo".into());
        }
        push_hazard(
            hazards,
            "unparsable_mongo",
            "Text is not a valid MongoDB JSON command, so it cannot be verified as a safe read",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "mongo".into());
    };
    let Some(obj) = val.as_object() else {
        // Valid JSON that is not a command object: an array, a string, a number, or `null`.
        push_hazard(
            hazards,
            "unparsable_mongo",
            "MongoDB command must be a JSON object, so it cannot be verified as a safe read",
            QueryRiskLevel::Mutating,
        );
        return (QueryRiskLevel::Mutating, "mongo".into());
    };

    if has_mongo_js_map(obj) {
        push_hazard(
            hazards,
            "mongo_js_execution",
            "Contains server-side JavaScript operator ($where / $function / $accumulator)",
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
            "Aggregation pipeline contains $out, $merge, $bulkWrite, $where, $function, or $accumulator",
            QueryRiskLevel::Destructive,
        );
        return (QueryRiskLevel::Destructive, "aggregate".into());
    }

    // Only a recognised read command naming a collection is a verified read, whichever other
    // keys ride along: the executor dispatches on the same keys. Anything else is an
    // unrecognised or malformed command and fails closed.
    if let Some(verb) = MONGO_READ_COMMANDS
        .iter()
        .copied()
        .find(|verb| names_collection(obj, verb))
    {
        return (QueryRiskLevel::SafeRead, verb.into());
    }
    push_hazard(
        hazards,
        "mongo_unknown_command",
        "Unrecognised or malformed MongoDB command: it cannot be verified as a safe read",
        QueryRiskLevel::Mutating,
    );
    (QueryRiskLevel::Mutating, "mongo".into())
}

/// True when `obj` runs the read command `verb` against a named collection, which is what
/// [`parse_and_validate_mongo_command`] dispatches on.
fn names_collection(obj: &serde_json::Map<String, Value>, verb: &str) -> bool {
    obj.get(verb)
        .and_then(Value::as_str)
        .is_some_and(|collection| !collection.trim().is_empty())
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

/// Parses `sql` (text assembled by [`build_sql_browse_query`]) and enforces the readonly
/// rules on it. Returns the validated query together with its `Display` rendering, re-verified
/// by [`ensure_rendered_statement_matches`]: the rendering, never the assembled text, is what
/// the caller may execute, because the policy checks ran on the parse and only the rendering is
/// guaranteed to mean the same thing to PostgreSQL.
fn parse_single_readonly_query(sql: &str) -> Result<(Query, String)> {
    check_sql_input_limits(sql)?;
    ensure_no_backslash_quote_differential(sql)?;
    ensure_no_dollar_quote_tag_differential(sql)?;
    let dialect = PostgreSqlDialect {};
    let stmts = Parser::parse_sql(&dialect, sql)
        .map_err(|err| QdxError::Query(format!("invalid SQL filter expression: {err}")))?;
    if stmts.len() != 1 {
        return Err(QdxError::ReadOnlyViolation(
            "browse query must contain a single SQL statement".into(),
        ));
    }
    ensure_sql_statement_readonly(&stmts[0])?;
    let rendered = stmts[0].to_string();
    ensure_rendered_statement_matches(&stmts[0], &rendered, true)?;
    match stmts.into_iter().next() {
        Some(Statement::Query(query)) => Ok((*query, rendered)),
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

/// Rejects oversized, deeply nested, or comment-bearing `filter` / `order_by` text. Comments
/// are refused because the browse builder appends `LIMIT` / `OFFSET` as raw text: a trailing
/// `--` or `/*` would otherwise comment the appended clause out and run the query unbounded.
/// A literal the two backslash readings lex differently is refused here too, on the raw caller
/// text, before any clause is normalised or spliced into a statement, and so is a dollar-quote
/// tag that two lexers could split differently.
fn ensure_clause_safe(label: &str, clause: &str) -> Result<()> {
    check_sql_input_limits(clause)?;
    ensure_no_backslash_quote_differential(clause)?;
    ensure_no_dollar_quote_tag_differential(clause)?;
    if let Some(token) = find_sql_comment(clause) {
        return Err(QdxError::ReadOnlyViolation(format!(
            "SQL comments are not permitted in the {label} clause (found '{token}')"
        )));
    }
    Ok(())
}

/// Validates a SQL WHERE predicate (with or without a leading `WHERE` keyword)
/// so `count_rows` cannot execute stacked statements or data-modifying expressions.
pub fn validate_sql_where_clause(filter: &str) -> Result<()> {
    ensure_clause_safe("filter", filter)?;
    let trimmed = normalize_sql_where_clause(filter);
    if trimmed.is_empty() {
        return Ok(());
    }
    let synthetic = format!("SELECT 1 FROM _qdx_filter_probe WHERE {trimmed}");
    // Checked on the exact text handed to the parser, not only on the caller's clause.
    check_sql_input_limits(&synthetic)?;
    ensure_no_backslash_quote_differential(&synthetic)?;
    ensure_no_dollar_quote_tag_differential(&synthetic)?;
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
///
/// The returned `sql` is always the rendering of the statement that passed validation, never
/// the assembled text: caller text is parsed, and the `Display` form of the validated AST
/// (re-verified by [`ensure_rendered_statement_matches`]) is what is returned. Clauses appended
/// after a first validation are themselves re-validated the same way, so the caller executes
/// exactly the string whose AST was checked.
pub fn build_sql_browse_query(
    target_sql: &str,
    filter: Option<&str>,
    order_by: Option<&str>,
    limit: usize,
    offset: usize,
) -> Result<BuiltSqlBrowseQuery> {
    for (label, clause) in [("filter", filter), ("order-by", order_by)] {
        if let Some(clause) = clause {
            ensure_clause_safe(label, clause)?;
        }
    }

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
        let (_, rendered) = parse_single_readonly_query(&sql)?;
        return Ok(BuiltSqlBrowseQuery {
            sql: rendered,
            has_user_limit: false,
        });
    }

    // `sql` starts as the verified rendering of the statement parsed so far.
    let (parsed_query, mut sql) = if starts_with_full_query_keyword(cleaned) {
        parse_single_readonly_query(cleaned)?
    } else if starts_with_clause_keyword(cleaned) {
        let clause_candidate = format!("SELECT * FROM {target_sql} {cleaned}");
        match parse_single_readonly_query(&clause_candidate) {
            Ok(parsed) => parsed,
            Err(QdxError::ReadOnlyViolation(msg)) => {
                return Err(QdxError::ReadOnlyViolation(msg));
            }
            Err(_) => {
                let pred = normalize_sql_where_clause(cleaned);
                if pred.is_empty() {
                    let candidate = format!("SELECT * FROM {target_sql}");
                    parse_single_readonly_query(&candidate)?
                } else {
                    let candidate = format!("SELECT * FROM {target_sql} WHERE {pred}");
                    parse_single_readonly_query(&candidate)?
                }
            }
        }
    } else {
        let pred = normalize_sql_where_clause(cleaned);
        let candidate = format!("SELECT * FROM {target_sql} WHERE {pred}");
        parse_single_readonly_query(&candidate)?
    };

    let has_order_by = parsed_query.order_by.is_some();
    let has_user_limit = parsed_query.limit_clause.is_some() || parsed_query.fetch.is_some();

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
    // Appended clauses are raw caller text, so the assembled statement is validated again and
    // its rendering replaces it. Without an append, `sql` is already a verified rendering.
    if appended {
        sql = parse_single_readonly_query(&sql)?.1;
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

    if readonly {
        ensure_mongo_js_free_map(&map)?;
    }

    Ok(map)
}

/// One lexical item reported by [`scan_sql_code`] for text outside string literals.
#[derive(Debug, Clone, Copy)]
enum SqlCodeItem {
    /// A single byte of statement text.
    Byte(u8),
    /// A comment introducer: `--`, `/*`, or a stray `*/`.
    Comment(&'static str),
}

/// Byte that may continue an unquoted identifier (letters, digits, `_`, `$`, and non-ASCII).
fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || !byte.is_ascii()
}

/// First occurrence of `needle` in `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// How [`scan_sql_code`] reads the tag of a dollar-quoted string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DollarTagReading {
    /// PostgreSQL: the tag ends at the first `$`, so it never contains one. `$a$b$` opens the
    /// string `$a$b$ ... $a$`, whose content begins with `b$`.
    Postgres,
    /// A permissive lexer: the tag runs on through `$`, so `$a$b$` opens with the tag `a$b`
    /// and the string ends only at a later `$a$b$`.
    Permissive,
}

/// Byte that may make up a dollar-quote tag, or continue it through `$` under a permissive
/// reading: letters, digits, `_`, and `$` itself.
fn is_dollar_tag_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$'
}

/// Walks `sql` and reports every byte outside string literals and comments as
/// [`SqlCodeItem::Byte`], and every comment introducer as [`SqlCodeItem::Comment`].
///
/// Skipped as non-code: single- and double-quoted text (`''` / `""` escape a quote),
/// dollar-quoted strings (`$$...$$`, `$tag$...$tag$`), line comments (`-- ... EOL`), and
/// block comments (`/* ... */`). `backslash_escapes` makes a backslash escape the closing
/// quote as well; see [`sql_paren_depth`] for why both settings are scanned and
/// [`ensure_no_backslash_quote_differential`] for what happens when they disagree.
/// `dollar_tag` decides which `$` closes the tag of a dollar-quoted string; every caller but
/// [`ensure_no_dollar_quote_tag_differential`] reads tags the way PostgreSQL does.
fn scan_sql_code(
    sql: &str,
    backslash_escapes: bool,
    dollar_tag: DollarTagReading,
    mut visit: impl FnMut(SqlCodeItem),
) {
    let bytes = sql.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i];
        match byte {
            b'\'' | b'"' => {
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' if backslash_escapes => i += 2,
                        b'\'' | b'"' if bytes.get(i + 1) == Some(&bytes[i]) => i += 2,
                        current if current == byte => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
            }
            // A `$` that opens a token starts `$$...$$` / `$tag$...$tag$`; one that continues
            // an identifier (`a$b`) is an ordinary byte. Nothing inside a dollar-quoted string
            // is escaped. The tag is the run of tag bytes after the `$`, closed by a `$` within
            // that run: the first one for PostgreSQL, the last one for a permissive lexer.
            b'$'
                if !bytes
                    .get(i.wrapping_sub(1))
                    .is_some_and(|previous| is_identifier_byte(*previous)) =>
            {
                let run_end = bytes[i + 1..]
                    .iter()
                    .position(|candidate| !is_dollar_tag_byte(*candidate))
                    .map_or(bytes.len(), |offset| i + 1 + offset);
                let run = &bytes[i + 1..run_end];
                let tag_end = if run.first() == Some(&b'$') {
                    // `$$`: the tag is empty, and never starts with `$`, under either reading.
                    Some(i + 1)
                } else {
                    match dollar_tag {
                        DollarTagReading::Postgres => {
                            run.iter().position(|candidate| *candidate == b'$')
                        }
                        DollarTagReading::Permissive => {
                            run.iter().rposition(|candidate| *candidate == b'$')
                        }
                    }
                    .map(|offset| i + 1 + offset)
                };
                if let Some(tag_end) = tag_end {
                    let delimiter_len = tag_end - i + 1;
                    i = find_bytes(&bytes[tag_end + 1..], &bytes[i..=tag_end])
                        .map_or(bytes.len(), |offset| tag_end + 1 + offset + delimiter_len);
                } else {
                    visit(SqlCodeItem::Byte(byte));
                    i += 1;
                }
            }
            b'-' if bytes.get(i + 1) == Some(&b'-') => {
                visit(SqlCodeItem::Comment("--"));
                i = bytes[i + 2..]
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(bytes.len(), |offset| i + 2 + offset + 1);
            }
            // Block comments end at the first `*/`: nesting them is not relied upon, so a
            // parser that ends the comment earlier can only ever surface more code, never less.
            b'/' if bytes.get(i + 1) == Some(&b'*') => {
                visit(SqlCodeItem::Comment("/*"));
                i = find_bytes(&bytes[i + 2..], b"*/")
                    .map_or(bytes.len(), |offset| i + 2 + offset + 2);
            }
            b'*' if bytes.get(i + 1) == Some(&b'/') => {
                visit(SqlCodeItem::Comment("*/"));
                i += 2;
            }
            _ => {
                visit(SqlCodeItem::Byte(byte));
                i += 1;
            }
        }
    }
}

/// Code bytes [`scan_sql_code`] reports for `sql` under one backslash reading and one
/// dollar-quote tag reading: everything outside string literals and comments, whitespace
/// included.
fn sql_code_bytes(
    sql: &str,
    backslash_escapes: bool,
    dollar_tag: DollarTagReading,
) -> Vec<u8> {
    let mut code = Vec::with_capacity(sql.len());
    scan_sql_code(sql, backslash_escapes, dollar_tag, |item| {
        if let SqlCodeItem::Byte(byte) = item {
            code.push(byte);
        }
    });
    code
}

/// Fails closed on a quoted literal that the two backslash readings lex differently.
///
/// In a plain `'...'` literal PostgreSQL treats a backslash as an ordinary character while
/// `standard_conforming_strings = on` (the default since 9.1), so `'a\'` is the two-character
/// string `a\` and whatever follows is code. A lexer that honours backslash escapes reads that
/// quote as escaped and the same text as one long literal. The policy checks run on one reading
/// while PostgreSQL executes the other, so `'a\' OR pg_sleep(1) --'` could keep a call away from
/// the readonly allow-list and, wherever raw text reaches the server, run it. Rather than guess
/// which reading the parser applies, both are scanned: whenever they disagree on which bytes
/// are code, the text is refused under every policy, on input and on rendered SQL alike.
///
/// Equal code bytes mean neither reading hides code from the other, so what remains are string
/// *values*, comment markers in spans that hold no code, and a literal the escape reading leaves
/// unterminated; those are left to the parser. The scanner does not model the explicit escape
/// string prefix, so `E'a\'b'`, unambiguous to PostgreSQL, is refused here too: doubling the
/// quote (`E'a''b'`) is accepted.
fn ensure_no_backslash_quote_differential(sql: &str) -> Result<()> {
    if sql_code_bytes(sql, true, DollarTagReading::Postgres)
        == sql_code_bytes(sql, false, DollarTagReading::Postgres)
    {
        return Ok(());
    }
    Err(QdxError::ReadOnlyViolation(
        "SQL contains a backslash-quote sequence (\\') inside a quoted literal that the SQL \
         parser and PostgreSQL (standard_conforming_strings = on) could lex differently; escape \
         the quote by doubling it ('') instead"
            .into(),
    ))
}

/// Fails closed on a dollar-quoted string whose opening tag two lexers could read differently.
///
/// PostgreSQL ends a dollar-quote tag at the first `$`, so `$a$b$` opens the string
/// `$a$b$ ... $a$` and its content begins with `b$`. A more permissive lexer may read the tag
/// `a$b` instead and end the string only at a later `$a$b$`. For
/// `SELECT $a$b$ $a$ , pg_sleep(1), $a$ $a$b$` the permissive reading is one harmless string
/// literal, while PostgreSQL evaluates `pg_sleep(1)` as code. Whichever way the parser reads
/// it, the policy checks and the server would not agree on which bytes are code, so, as with
/// the backslash-quote differential, both readings are scanned and the text is refused under
/// every policy, on input and on rendered SQL alike, whenever they disagree on the code bytes.
///
/// `$$...$$` is read the same way by both (a tag never starts with `$`), and so is a tagged
/// string whose content does not open with tag bytes followed by `$`. A tagged string that
/// does (`$tag$hello$tag$, 1`) is refused as well, since the readings disagree on where the
/// string ends: leading its content with any other character, or using `$$`, is unambiguous.
fn ensure_no_dollar_quote_tag_differential(sql: &str) -> Result<()> {
    for backslash_escapes in [true, false] {
        let postgres = sql_code_bytes(sql, backslash_escapes, DollarTagReading::Postgres);
        if postgres != sql_code_bytes(sql, backslash_escapes, DollarTagReading::Permissive) {
            return Err(QdxError::ReadOnlyViolation(
                "SQL contains a dollar-quoted string whose tag the SQL parser and PostgreSQL \
                 could lex differently: a `$` right after the opening `$tag$` may read as part \
                 of the tag; write the string as `$$...$$` or start its content with a \
                 non-identifier character such as a space"
                    .into(),
            ));
        }
    }
    Ok(())
}

/// Deepest `(`/`[` nesting in `sql`, ignoring brackets inside strings and comments.
///
/// sqlparser applies backslash escapes to quoted text in a dialect-specific way, and guessing
/// wrong would let a crafted literal hide nesting from the scan. Both readings are therefore
/// scanned and the deeper result wins: whichever way the parser lexes, the matching scan is
/// exact and the other one can only count more nesting, never less.
fn sql_paren_depth(sql: &str) -> usize {
    let mut deepest = 0;
    for backslash_escapes in [true, false] {
        let mut depth = 0usize;
        scan_sql_code(sql, backslash_escapes, DollarTagReading::Postgres, |item| match item {
            SqlCodeItem::Byte(b'(' | b'[') => {
                depth += 1;
                deepest = deepest.max(depth);
            }
            SqlCodeItem::Byte(b')' | b']') => depth = depth.saturating_sub(1),
            _ => {}
        });
    }
    deepest
}

/// Keyword operators counted by [`count_sql_operator_tokens`]: matched ASCII-case-insensitively
/// as whole words, so `android`, `is_active`, and the quoted column `"and"` are not operators.
///
/// Every keyword that is an operator is listed, not only the boolean ones: the postfix
/// `COLLATE`, the set operators, and the `CASE` / `CAST` expression forms each nest one AST
/// level per keyword without opening a bracket. Those are reserved words in PostgreSQL, so
/// counting them never misreads a column name. `RLIKE`, `REGEXP`, `XOR`, `DIV`, and `MOD` are
/// not PostgreSQL operators at all, but the parser accepts them as binary operators and nests
/// one level per occurrence, so a flat chain of them must be bounded before parsing just the
/// same; counting them can only over-count an unquoted column that happens to carry such a
/// name, which is the safe direction.
const SQL_KEYWORD_OPERATORS: &[&str] = &[
    "AND", "OR", "NOT", "LIKE", "ILIKE", "IN", "IS", "BETWEEN", "SIMILAR", "ISNULL", "NOTNULL",
    "OVERLAPS", "COLLATE", "UNION", "INTERSECT", "EXCEPT", "CASE", "CAST", "RLIKE", "REGEXP",
    "XOR", "DIV", "MOD",
];

/// Operator tokens in `sql` outside string literals and comments, scanned under both backslash
/// readings like [`sql_paren_depth`]; the higher count wins, so the limit holds whichever way
/// the parser lexes.
fn count_sql_operator_tokens(sql: &str) -> usize {
    let mut most = 0;
    for backslash_escapes in [true, false] {
        most = most.max(count_operator_tokens(&sql_code_bytes(
            sql,
            backslash_escapes,
            DollarTagReading::Postgres,
        )));
    }
    most
}

/// The two-character operator (`||`, `<>`, `!=`, `<=`, `>=`, `::`) that starts `code`, if any.
fn two_character_operator(code: &[u8]) -> Option<&'static [u8]> {
    const OPERATORS: [&[u8]; 6] = [b"||", b"<>", b"!=", b"<=", b">=", b"::"];
    OPERATORS
        .iter()
        .copied()
        .find(|operator| code.starts_with(*operator))
}

/// Length of the identifier-like word at the start of `code`.
fn word_len(code: &[u8]) -> usize {
    code.iter()
        .position(|byte| !is_identifier_byte(*byte))
        .unwrap_or(code.len())
}

/// True when `word` (one identifier-like word) is one of [`SQL_KEYWORD_OPERATORS`].
fn is_keyword_operator(word: &[u8]) -> bool {
    SQL_KEYWORD_OPERATORS
        .iter()
        .any(|keyword| word.eq_ignore_ascii_case(keyword.as_bytes()))
}

/// Length of the postfix operator `AT TIME ZONE` at the start of `code`, which must already
/// begin with the word `AT`. `None` unless the words `TIME` and then `ZONE` follow, each after
/// whitespace: on their own, `at`, `time`, and `zone` are ordinary column names.
fn at_time_zone_len(code: &[u8]) -> Option<usize> {
    let mut offset = word_len(code);
    for expected in ["TIME", "ZONE"] {
        offset += code[offset..]
            .iter()
            .position(|byte| !byte.is_ascii_whitespace())?;
        let len = word_len(&code[offset..]);
        if !code[offset..offset + len].eq_ignore_ascii_case(expected.as_bytes()) {
            return None;
        }
        offset += len;
    }
    Some(offset)
}

/// Operator tokens among the code bytes [`scan_sql_code`] reports: symbol operators matched
/// longest-first (`<>` and `||` are one token each) and keyword operators matched as whole
/// identifier-like words. Every symbol PostgreSQL uses as an operator is counted, including the
/// bitwise, regex, and JSON ones (`|`, `&`, `#`, `~`, `?`, `@`, `!`), so no operator chain
/// reaches the parser unbounded; multi-symbol operators such as `->>` count once per symbol.
fn count_operator_tokens(code: &[u8]) -> usize {
    const ONE_CHARACTER: &[u8] = b"+-*/%^=<>|&~?@!#";

    let mut count = 0;
    let mut i = 0;
    while i < code.len() {
        let rest = &code[i..];
        if let Some(operator) = two_character_operator(rest) {
            count += 1;
            i += operator.len();
        } else if ONE_CHARACTER.contains(&rest[0]) {
            count += 1;
            i += 1;
        } else if is_identifier_byte(rest[0]) {
            let len = word_len(rest);
            if is_keyword_operator(&rest[..len]) {
                count += 1;
                i += len;
            } else if rest[..len].eq_ignore_ascii_case(b"AT")
                && let Some(len) = at_time_zone_len(rest)
            {
                count += 1;
                i += len;
            } else {
                i += len;
            }
        } else {
            i += 1;
        }
    }
    count
}

/// First comment introducer (`--`, `/*`, or a stray `*/`) in `sql` outside string literals,
/// scanned under both backslash readings like [`sql_paren_depth`] so a comment can never hide
/// behind a lexing difference.
fn find_sql_comment(sql: &str) -> Option<&'static str> {
    let mut comment = None;
    for backslash_escapes in [true, false] {
        scan_sql_code(sql, backslash_escapes, DollarTagReading::Postgres, |item| {
            if let SqlCodeItem::Comment(token) = item {
                comment = comment.or(Some(token));
            }
        });
    }
    comment
}

/// Rejects SQL text that is too large, too deeply nested, or too dense with operators for the
/// recursive descent parser and for dropping the AST it builds. Runs before every
/// `Parser::parse_sql` call: the readonly walker's depth limit only applies once the parse has
/// already happened.
pub fn check_sql_input_limits(sql: &str) -> Result<()> {
    if sql.len() > MAX_SQL_INPUT_BYTES {
        return Err(QdxError::Query(format!(
            "SQL query exceeds the input limit of {MAX_SQL_INPUT_BYTES} bytes (found {})",
            sql.len()
        )));
    }
    let depth = sql_paren_depth(sql);
    if depth > MAX_SQL_PAREN_DEPTH {
        return Err(QdxError::Query(format!(
            "SQL query nesting exceeds the limit of {MAX_SQL_PAREN_DEPTH} levels (found {depth})"
        )));
    }
    let operators = count_sql_operator_tokens(sql);
    if operators > MAX_SQL_OPERATOR_TOKENS {
        return Err(QdxError::Query(format!(
            "SQL query exceeds the operator limit of {MAX_SQL_OPERATOR_TOKENS} tokens (found \
             {operators})"
        )));
    }
    Ok(())
}

/// Parses SQL into statements and enforces [`ExecutionPolicy::readonly`].
///
/// Returns individual SQL statement strings ready for execution. Each one is the `Display`
/// rendering of the validated AST, re-verified by parsing it back: the rendered text, not the
/// input, is what runs, so it must re-parse to exactly the validated statement. Both the input
/// and every rendering are additionally refused when the two backslash readings of a string
/// literal disagree (see [`ensure_no_backslash_quote_differential`]) and when a dollar-quote
/// tag could be read two ways (see [`ensure_no_dollar_quote_tag_differential`]).
pub fn validate_sql_statements(sql: &str, policy: &ExecutionPolicy) -> Result<Vec<String>> {
    // Checked on the raw input: whitespace is trimmed only afterwards, so padding cannot keep an
    // oversized query under the byte cap.
    check_sql_input_limits(sql)?;
    ensure_no_backslash_quote_differential(sql)?;
    ensure_no_dollar_quote_tag_differential(sql)?;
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
        if statements.len() > MAX_READONLY_STATEMENTS {
            return Err(QdxError::ReadOnlyViolation(format!(
                "readonly mode permits at most {MAX_READONLY_STATEMENTS} statements per query (found {})",
                statements.len()
            )));
        }
        for stmt in &statements {
            ensure_sql_statement_readonly(stmt)?;
        }
    } else {
        // No readonly rules apply, but the AST must still be depth-bounded before each
        // statement is re-rendered with `Display` below: that is a recursive walk too.
        for stmt in &statements {
            ensure_statement_depth_bounded(stmt)?;
        }
    }

    let mut rendered = Vec::with_capacity(statements.len());
    for stmt in &statements {
        let text = stmt.to_string();
        // The re-verification also runs the backslash-quote differential check on `text`.
        ensure_rendered_statement_matches(stmt, &text, policy.readonly)?;
        rendered.push(text);
    }
    Ok(rendered)
}

fn rendered_statement_error(detail: impl std::fmt::Display) -> QdxError {
    QdxError::ReadOnlyViolation(format!(
        "rendered SQL cannot be re-verified as the validated statement: {detail}"
    ))
}

/// Fails closed unless `rendered` (the `Display` form of `stmt`) parses back into exactly one
/// statement that re-validates under the readonly rules (when `readonly`) and is the very same
/// AST. The policy checks ran on the parsed tree, so they cover the executed text only if the
/// rendering cannot change its meaning: a form that re-parses differently, into a batch, or not
/// at all is refused under every policy, and so are a rendering whose string literals the two
/// backslash readings lex differently and one whose dollar-quote tags admit two readings.
fn ensure_rendered_statement_matches(
    stmt: &Statement,
    rendered: &str,
    readonly: bool,
) -> Result<()> {
    ensure_no_backslash_quote_differential(rendered)?;
    ensure_no_dollar_quote_tag_differential(rendered)?;
    let dialect = PostgreSqlDialect {};
    let mut reparsed = Parser::parse_sql(&dialect, rendered)
        .map_err(|err| rendered_statement_error(format!("re-parsing failed: {err}")))?;
    if reparsed.len() != 1 {
        return Err(rendered_statement_error(format!(
            "re-parses into {} statements, expected exactly 1",
            reparsed.len()
        )));
    }
    let Some(reparsed) = reparsed.pop() else {
        return Err(rendered_statement_error("re-parses into no statements"));
    };
    if readonly {
        ensure_sql_statement_readonly(&reparsed)?;
    }
    if reparsed != *stmt {
        return Err(rendered_statement_error(
            "re-parses into a different statement",
        ));
    }
    Ok(())
}

/// Depth bound for a statement under a read-write policy: the statement's own query, or the
/// query an `EXPLAIN` wraps.
fn ensure_statement_depth_bounded(stmt: &Statement) -> Result<()> {
    match stmt {
        Statement::Query(query) => ensure_query_depth_bounded(query),
        Statement::Explain { statement, .. } => ensure_statement_depth_bounded(statement),
        _ => Ok(()),
    }
}

fn ensure_sql_statement_readonly(stmt: &Statement) -> Result<()> {
    match stmt {
        Statement::Query(query) => {
            ensure_query_readonly(query)?;
            ensure_query_functions_safe(query)
        }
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

/// Enforces the readonly rules on the structure of `query` at every nesting depth: no
/// row-locking clause, no `SELECT ... INTO`, and no data-modifying statement, whether in the
/// top-level query, in a CTE, in a set operation, or in any subquery, derived table, or other
/// nested `Query`. Functions are not judged here: [`ensure_query_functions_safe`] runs the
/// same walk with the function allow-list added, so every caller runs both.
fn ensure_query_readonly(query: &Query) -> Result<()> {
    let _previous = WalkRulesGuard::enter(WalkRules::ReadOnlyStructure);
    walk_query_functions(query, 0)
}

/// Rejects every row-locking clause (`FOR UPDATE`, `FOR SHARE`, `FOR NO KEY UPDATE`,
/// `FOR KEY SHARE`, ...): a readonly statement must not hold row locks, and PostgreSQL grants
/// them inside a READ ONLY transaction, so the database-side backstop does not apply.
fn ensure_no_locks(query: &Query) -> Result<()> {
    if !query.locks.is_empty() {
        return Err(QdxError::ReadOnlyViolation(
            "row-locking clauses (FOR UPDATE / FOR SHARE / FOR NO KEY UPDATE / FOR KEY SHARE) are not permitted in readonly mode".into(),
        ));
    }
    Ok(())
}

/// Readonly rules for one set expression, applied to every `SetExpr` the walk reaches, so a
/// write cannot hide below the top level: `SELECT ... INTO` creates a table, and an
/// `INSERT` / `UPDATE` / `DELETE` / `MERGE` in place of a query body is a data-modifying
/// CTE. Skipped entirely by depth-only walks (see [`WalkRules`]).
fn ensure_set_expr_readonly(expr: &SetExpr) -> Result<()> {
    match expr {
        SetExpr::Select(select) if select.into.is_some() => Err(QdxError::ReadOnlyViolation(
            "SELECT ... INTO creates a table and is not permitted in readonly mode".into(),
        )),
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => {
            Err(QdxError::ReadOnlyViolation(
                "data-modifying CTEs (INSERT/UPDATE/DELETE/MERGE) are not permitted in readonly mode"
                    .into(),
            ))
        }
        _ => Ok(()),
    }
}

/// Final segment of a (possibly schema-qualified) function name. The tokenizer already
/// strips quoting, so `pg_catalog."PG_Sleep"` resolves to the ident `PG_Sleep`.
fn function_leaf_ident(name: &ObjectName) -> Option<&Ident> {
    match name.0.last()? {
        ObjectNamePart::Identifier(ident) => Some(ident),
        ObjectNamePart::Function(part) => Some(&part.name),
    }
}

/// True when `leaf` (compared ASCII-case-insensitively) names a function on
/// [`ALLOWED_READONLY_FUNCTIONS`].
fn is_allowed_function_leaf(leaf: &str) -> bool {
    ALLOWED_READONLY_FUNCTIONS
        .iter()
        .any(|allowed| leaf.eq_ignore_ascii_case(allowed))
}

fn denied_function_error(name: impl std::fmt::Display) -> QdxError {
    QdxError::ReadOnlyViolation(format!(
        "function '{name}' is not on the readonly allow-list and is not permitted in readonly mode"
    ))
}

fn schema_qualified_function_error(name: &ObjectName) -> QdxError {
    QdxError::ReadOnlyViolation(format!(
        "function '{name}' is schema-qualified; readonly mode permits only unqualified calls \
         or calls qualified through pg_catalog"
    ))
}

/// True when `part` names the `pg_catalog` schema. An unquoted identifier folds to lower
/// case, so `PG_CATALOG` is `pg_catalog`; a quoted one is matched exactly, because
/// `"PG_CATALOG"` is a different schema that anyone with CREATE may define functions in.
fn is_pg_catalog_qualifier(part: &ObjectNamePart) -> bool {
    match part {
        ObjectNamePart::Identifier(ident) => match ident.quote_style {
            None => ident.value.eq_ignore_ascii_case("pg_catalog"),
            Some(_) => ident.value == "pg_catalog",
        },
        ObjectNamePart::Function(_) => false,
    }
}

/// True when `name` is an unqualified call (`count`) or qualified through `pg_catalog` only
/// (`pg_catalog.count`). PostgreSQL resolves every builtin in `pg_catalog`, so both spellings
/// are the same function; any other qualifier (`public.lower`, `evil.count`) is a
/// user-defined function, whatever allow-listed leaf it shadows.
fn is_unqualified_or_pg_catalog_qualified(name: &ObjectName) -> bool {
    match name.0.as_slice() {
        [_] => true,
        [qualifier, _] => is_pg_catalog_qualifier(qualifier),
        _ => false,
    }
}

/// Fails closed: a function is permitted only when its leaf name is explicitly allow-listed
/// and the call is unqualified or qualified through `pg_catalog`. Skipped entirely by walks
/// that do not carry the function rules (see [`WalkRules`]).
fn ensure_function_allowed(name: &ObjectName) -> Result<()> {
    if !walk_enforces_function_rules() {
        return Ok(());
    }
    let Some(leaf) = function_leaf_ident(name) else {
        return Err(denied_function_error("<unnamed function>"));
    };
    if !is_allowed_function_leaf(&leaf.value) {
        return Err(denied_function_error(name));
    }
    if !is_unqualified_or_pg_catalog_qualified(name) {
        return Err(schema_qualified_function_error(name));
    }
    Ok(())
}

/// What a walk of a parsed query refuses besides excess depth.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WalkRules {
    /// The readonly rules on the structure of a statement: row-locking clauses,
    /// `SELECT ... INTO`, and data-modifying CTEs. Functions are left to [`Self::ReadOnly`].
    ReadOnlyStructure,
    /// Everything in [`Self::ReadOnlyStructure`] plus functions outside
    /// [`ALLOWED_READONLY_FUNCTIONS`].
    ReadOnly,
    /// Nothing but excess depth. Read-write policies may call any function and take row locks,
    /// yet their statements are still re-rendered with `Display`, a recursive traversal that
    /// needs the same bound the walker enforces for itself.
    Unrestricted,
}

thread_local! {
    static WALK_RULES: Cell<WalkRules> = const { Cell::new(WalkRules::ReadOnly) };
}

/// The rules are fixed for a whole walk and consulted deep inside it, so they are carried
/// thread-locally for the walk's duration instead of widening every walker signature.
///
/// The structural readonly rules apply to every walk but the depth-only one, so a nested
/// `Query` meets them wherever the walk reaches it.
fn walk_enforces_structure_rules() -> bool {
    WALK_RULES.with(|rules| rules.get() != WalkRules::Unrestricted)
}

/// The function allow-list applies only to the full readonly walk.
fn walk_enforces_function_rules() -> bool {
    WALK_RULES.with(|rules| rules.get() == WalkRules::ReadOnly)
}

/// Restores the previous `WALK_RULES` when dropped, so a depth-only walk cannot leave the
/// thread permissive for the readonly walk that follows it.
struct WalkRulesGuard(WalkRules);

impl WalkRulesGuard {
    fn enter(rules: WalkRules) -> Self {
        Self(WALK_RULES.with(|cell| cell.replace(rules)))
    }
}

impl Drop for WalkRulesGuard {
    fn drop(&mut self) {
        WALK_RULES.with(|cell| cell.set(self.0));
    }
}

/// Advances the walk depth, refusing trees nested deeper than [`MAX_READONLY_WALK_DEPTH`].
fn enter_walk_depth(depth: u32) -> Result<u32> {
    let next = depth + 1;
    if next > MAX_READONLY_WALK_DEPTH {
        return Err(QdxError::ReadOnlyViolation(format!(
            "query nesting exceeds the readonly limit of {MAX_READONLY_WALK_DEPTH} levels"
        )));
    }
    Ok(next)
}

/// Recursively enforces the readonly rules everywhere a query can nest: CTEs, set operations,
/// projection items, FROM table factors (table function calls, JOIN/LATERAL subqueries),
/// WHERE, GROUP BY, HAVING, QUALIFY, ORDER BY, LIMIT/OFFSET, CASE, casts, nested expressions,
/// subqueries (`Expr::Subquery`, `Expr::Exists`, `IN (SELECT ...)`, function arguments),
/// window specifications, and pipe operators.
///
/// Every nested `Query` (a CTE body, a parenthesised set operand, a derived table, a scalar or
/// `EXISTS` subquery, an `IN (SELECT ...)`, a subquery argument, ...) passes through
/// `walk_query_functions` and `walk_set_expr_functions` again, so at every depth the walk
/// rejects all four things: dangerous or unknown PostgreSQL functions, row-locking clauses
/// (`FOR UPDATE`, `FOR SHARE`, ...), `SELECT ... INTO`, and data-modifying CTEs. None of them
/// can hide below the top level. [`ensure_query_readonly`] is this walk without the function
/// rules.
fn ensure_query_functions_safe(query: &Query) -> Result<()> {
    let _previous = WalkRulesGuard::enter(WalkRules::ReadOnly);
    walk_query_functions(query, 0)
}

/// The walker's own depth error starts with this, by which [`ensure_query_depth_bounded`] tells
/// it apart from the dollar-quote tag refusal, which passes through unchanged.
const WALK_DEPTH_ERROR_PREFIX: &str = "query nesting exceeds";

/// Bounds the nesting of `query` to [`MAX_READONLY_WALK_DEPTH`] without applying the readonly
/// rules. The depth error is reported as a `Query` error because no readonly policy is in
/// play; a dollar-quote tag refusal holds under every policy and keeps its own form.
fn ensure_query_depth_bounded(query: &Query) -> Result<()> {
    let _previous = WalkRulesGuard::enter(WalkRules::Unrestricted);
    walk_query_functions(query, 0).map_err(|err| match err {
        QdxError::ReadOnlyViolation(message) if message.starts_with(WALK_DEPTH_ERROR_PREFIX) => {
            QdxError::Query(format!(
                "SQL query nesting exceeds the limit of {MAX_READONLY_WALK_DEPTH} levels"
            ))
        }
        other => other,
    })
}

fn walk_query_functions(query: &Query, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    if walk_enforces_structure_rules() {
        ensure_no_locks(query)?;
    }
    if let Some(with) = &query.with {
        for Cte { query: cte_query, .. } in &with.cte_tables {
            walk_query_functions(cte_query, depth)?;
        }
    }
    walk_set_expr_functions(&query.body, depth)?;
    if let Some(order_by) = &query.order_by {
        walk_order_by_functions(order_by, depth)?;
    }
    if let Some(limit) = &query.limit_clause {
        walk_limit_clause_functions(limit, depth)?;
    }
    if let Some(quantity) = query.fetch.as_ref().and_then(|fetch| fetch.quantity.as_ref()) {
        walk_expr_functions(quantity, depth)?;
    }
    for setting in query.settings.iter().flatten() {
        walk_expr_functions(&setting.value, depth)?;
    }
    for pipe in &query.pipe_operators {
        walk_pipe_operator_functions(pipe, depth)?;
    }
    Ok(())
}

fn walk_order_by_functions(order_by: &OrderBy, depth: u32) -> Result<()> {
    if let OrderByKind::Expressions(exprs) = &order_by.kind {
        for expr in exprs {
            walk_order_by_expr_functions(expr, depth)?;
        }
    }
    if let Some(interpolate) = &order_by.interpolate
        && let Some(exprs) = &interpolate.exprs
    {
        for item in exprs {
            if let Some(expr) = &item.expr {
                walk_expr_functions(expr, depth)?;
            }
        }
    }
    Ok(())
}

fn walk_order_by_expr_functions(order_by: &OrderByExpr, depth: u32) -> Result<()> {
    walk_expr_functions(&order_by.expr, depth)?;
    if let Some(fill) = &order_by.with_fill {
        for expr in [&fill.from, &fill.to, &fill.step].into_iter().flatten() {
            walk_expr_functions(expr, depth)?;
        }
    }
    Ok(())
}

fn walk_limit_clause_functions(limit: &LimitClause, depth: u32) -> Result<()> {
    match limit {
        LimitClause::LimitOffset {
            limit,
            offset,
            limit_by,
        } => {
            if let Some(expr) = limit {
                walk_expr_functions(expr, depth)?;
            }
            if let Some(offset) = offset {
                walk_expr_functions(&offset.value, depth)?;
            }
            for expr in limit_by {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        LimitClause::OffsetCommaLimit { offset, limit } => {
            walk_expr_functions(offset, depth)?;
            walk_expr_functions(limit, depth)
        }
    }
}

/// Pipe operators are not PostgreSQL syntax, but the walker stays exhaustive so no AST node
/// holding an expression is ever skipped.
fn walk_pipe_operator_functions(pipe: &PipeOperator, depth: u32) -> Result<()> {
    match pipe {
        PipeOperator::Limit { expr, offset } => {
            walk_expr_functions(expr, depth)?;
            if let Some(offset) = offset {
                walk_expr_functions(offset, depth)?;
            }
        }
        PipeOperator::Where { expr } => walk_expr_functions(expr, depth)?,
        PipeOperator::OrderBy { exprs } => {
            for expr in exprs {
                walk_order_by_expr_functions(expr, depth)?;
            }
        }
        PipeOperator::Select { exprs } | PipeOperator::Extend { exprs } => {
            for item in exprs {
                walk_select_item_functions(item, depth)?;
            }
        }
        PipeOperator::Set { assignments } => {
            for assignment in assignments {
                walk_expr_functions(&assignment.value, depth)?;
            }
        }
        PipeOperator::Aggregate {
            full_table_exprs,
            group_by_expr,
        } => {
            for item in full_table_exprs.iter().chain(group_by_expr) {
                walk_expr_with_alias_functions(&item.expr, depth)?;
            }
        }
        PipeOperator::TableSample { sample } => walk_table_sample_functions(sample, depth)?,
        PipeOperator::Union { queries, .. }
        | PipeOperator::Intersect { queries, .. }
        | PipeOperator::Except { queries, .. } => {
            for query in queries {
                walk_query_functions(query, depth)?;
            }
        }
        PipeOperator::Call { function, .. } => walk_function_functions(function, depth)?,
        PipeOperator::Pivot {
            aggregate_functions,
            value_source,
            ..
        } => {
            for item in aggregate_functions {
                walk_expr_with_alias_functions(item, depth)?;
            }
            walk_pivot_value_source_functions(value_source, depth)?;
        }
        PipeOperator::Join(join) => walk_join_functions(join, depth)?,
        PipeOperator::Drop { .. }
        | PipeOperator::As { .. }
        | PipeOperator::Rename { .. }
        | PipeOperator::Unpivot { .. } => {}
    }
    Ok(())
}

fn walk_set_expr_functions(set_expr: &SetExpr, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    if walk_enforces_structure_rules() {
        ensure_set_expr_readonly(set_expr)?;
    }
    match set_expr {
        SetExpr::Select(select) => walk_select_functions(select, depth),
        SetExpr::Query(inner) => walk_query_functions(inner, depth),
        SetExpr::SetOperation { left, right, .. } => {
            walk_set_expr_functions(left, depth)?;
            walk_set_expr_functions(right, depth)
        }
        SetExpr::Values(values) => {
            for row in &values.rows {
                for expr in &row.content {
                    walk_expr_functions(expr, depth)?;
                }
            }
            Ok(())
        }
        // `TABLE name` carries no callable expressions. The data-modifying forms are a whole
        // `INSERT` / `UPDATE` / `DELETE` / `MERGE` in place of a query body (a data-modifying
        // CTE): the readonly rules above refuse it, and a depth-only walk leaves it alone.
        SetExpr::Table(_)
        | SetExpr::Insert(_)
        | SetExpr::Update(_)
        | SetExpr::Delete(_)
        | SetExpr::Merge(_) => Ok(()),
    }
}

fn walk_select_functions(select: &Select, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    if let Some(Distinct::On(exprs)) = &select.distinct {
        for expr in exprs {
            walk_expr_functions(expr, depth)?;
        }
    }
    if let Some(TopQuantity::Expr(expr)) = select.top.as_ref().and_then(|top| top.quantity.as_ref())
    {
        walk_expr_functions(expr, depth)?;
    }
    for item in &select.projection {
        walk_select_item_functions(item, depth)?;
    }
    for table in &select.from {
        walk_table_with_joins_functions(table, depth)?;
    }
    for view in &select.lateral_views {
        walk_expr_functions(&view.lateral_view, depth)?;
    }
    for expr in [&select.prewhere, &select.selection, &select.having, &select.qualify]
        .into_iter()
        .flatten()
    {
        walk_expr_functions(expr, depth)?;
    }
    for connect_by in &select.connect_by {
        match connect_by {
            ConnectByKind::ConnectBy { relationships, .. } => {
                for expr in relationships {
                    walk_expr_functions(expr, depth)?;
                }
            }
            ConnectByKind::StartWith { condition, .. } => {
                walk_expr_functions(condition, depth)?;
            }
        }
    }
    match &select.group_by {
        GroupByExpr::All(_) => {}
        GroupByExpr::Expressions(exprs, _) => {
            for expr in exprs {
                walk_expr_functions(expr, depth)?;
            }
        }
    }
    for expr in &select.cluster_by {
        walk_expr_functions(expr, depth)?;
    }
    for expr in &select.distribute_by {
        walk_expr_functions(expr, depth)?;
    }
    for order_by in &select.sort_by {
        walk_order_by_expr_functions(order_by, depth)?;
    }
    for definition in &select.named_window {
        if let NamedWindowExpr::WindowSpec(spec) = &definition.1 {
            walk_window_spec_functions(spec, depth)?;
        }
    }
    Ok(())
}

fn walk_select_item_functions(item: &SelectItem, depth: u32) -> Result<()> {
    match item {
        SelectItem::UnnamedExpr(expr)
        | SelectItem::ExprWithAlias { expr, .. }
        | SelectItem::ExprWithAliases { expr, .. } => walk_expr_functions(expr, depth),
        SelectItem::QualifiedWildcard(kind, options) => {
            if let SelectItemQualifiedWildcardKind::Expr(expr) = kind {
                walk_expr_functions(expr, depth)?;
            }
            walk_wildcard_options_functions(options, depth)
        }
        SelectItem::Wildcard(options) => walk_wildcard_options_functions(options, depth),
    }
}

fn walk_wildcard_options_functions(options: &WildcardAdditionalOptions, depth: u32) -> Result<()> {
    if let Some(replace) = &options.opt_replace {
        for item in &replace.items {
            walk_expr_functions(&item.expr, depth)?;
        }
    }
    Ok(())
}

fn walk_table_with_joins_functions(table: &TableWithJoins, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    walk_table_factor_functions(&table.relation, depth)?;
    for join in &table.joins {
        walk_join_functions(join, depth)?;
    }
    Ok(())
}

fn walk_join_functions(join: &Join, depth: u32) -> Result<()> {
    walk_table_factor_functions(&join.relation, depth)?;
    let constraint = match &join.join_operator {
        JoinOperator::Join(constraint)
        | JoinOperator::Inner(constraint)
        | JoinOperator::Left(constraint)
        | JoinOperator::LeftOuter(constraint)
        | JoinOperator::Right(constraint)
        | JoinOperator::RightOuter(constraint)
        | JoinOperator::FullOuter(constraint)
        | JoinOperator::CrossJoin(constraint)
        | JoinOperator::Semi(constraint)
        | JoinOperator::LeftSemi(constraint)
        | JoinOperator::RightSemi(constraint)
        | JoinOperator::Anti(constraint)
        | JoinOperator::LeftAnti(constraint)
        | JoinOperator::RightAnti(constraint)
        | JoinOperator::StraightJoin(constraint) => constraint,
        JoinOperator::AsOf {
            match_condition,
            constraint,
            ..
        } => {
            walk_expr_functions(match_condition, depth)?;
            constraint
        }
        JoinOperator::CrossApply
        | JoinOperator::OuterApply
        | JoinOperator::ArrayJoin
        | JoinOperator::LeftArrayJoin
        | JoinOperator::InnerArrayJoin => return Ok(()),
    };
    walk_join_constraint_functions(constraint, depth)
}

fn walk_join_constraint_functions(constraint: &JoinConstraint, depth: u32) -> Result<()> {
    match constraint {
        JoinConstraint::On(expr) => walk_expr_functions(expr, depth),
        JoinConstraint::Using(_)
        | JoinConstraint::UsingAlias(_, _)
        | JoinConstraint::Natural
        | JoinConstraint::None => Ok(()),
    }
}

fn walk_table_factor_functions(table: &TableFactor, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    match table {
        TableFactor::Table {
            name,
            args,
            with_hints,
            version,
            json_path,
            sample,
            ..
        } => {
            // `FROM pg_ls_dir('.')` parses as a table name followed by call arguments.
            if args.is_some() {
                ensure_function_allowed(name)?;
            }
            if let Some(args) = args {
                walk_function_args_functions(&args.args, depth)?;
                for setting in args.settings.iter().flatten() {
                    walk_expr_functions(&setting.value, depth)?;
                }
            }
            for hint in with_hints {
                walk_expr_functions(hint, depth)?;
            }
            if let Some(version) = version {
                walk_table_version_functions(version, depth)?;
            }
            if let Some(path) = json_path {
                walk_json_path_functions(path, depth)?;
            }
            if let Some(sample) = sample {
                walk_table_sample_kind_functions(sample, depth)?;
            }
            Ok(())
        }
        TableFactor::Derived {
            subquery, sample, ..
        } => {
            walk_query_functions(subquery, depth)?;
            if let Some(sample) = sample {
                walk_table_sample_kind_functions(sample, depth)?;
            }
            Ok(())
        }
        TableFactor::TableFunction { expr, .. } => walk_expr_functions(expr, depth),
        TableFactor::Function { name, args, .. } => {
            ensure_function_allowed(name)?;
            walk_function_args_functions(args, depth)
        }
        TableFactor::UNNEST { array_exprs, .. } => {
            for expr in array_exprs {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        // JSON_TABLE / OPENJSON column definitions only hold data types and literal paths.
        TableFactor::JsonTable { json_expr, .. }
        | TableFactor::OpenJsonTable { json_expr, .. } => walk_expr_functions(json_expr, depth),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => walk_table_with_joins_functions(table_with_joins, depth),
        TableFactor::Pivot {
            table,
            aggregate_functions,
            value_column,
            value_source,
            default_on_null,
            ..
        } => {
            walk_table_factor_functions(table, depth)?;
            for item in aggregate_functions {
                walk_expr_with_alias_functions(item, depth)?;
            }
            for expr in value_column {
                walk_expr_functions(expr, depth)?;
            }
            walk_pivot_value_source_functions(value_source, depth)?;
            if let Some(expr) = default_on_null {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        TableFactor::Unpivot {
            table,
            value,
            columns,
            ..
        } => {
            walk_table_factor_functions(table, depth)?;
            walk_expr_functions(value, depth)?;
            for item in columns {
                walk_expr_with_alias_functions(item, depth)?;
            }
            Ok(())
        }
        TableFactor::UnpivotExpr { expression, .. } => walk_expr_functions(expression, depth),
        TableFactor::MatchRecognize {
            table,
            partition_by,
            order_by,
            measures,
            symbols,
            ..
        } => {
            walk_table_factor_functions(table, depth)?;
            for expr in partition_by {
                walk_expr_functions(expr, depth)?;
            }
            for item in order_by {
                walk_order_by_expr_functions(item, depth)?;
            }
            for measure in measures {
                walk_expr_functions(&measure.expr, depth)?;
            }
            for symbol in symbols {
                walk_expr_functions(&symbol.definition, depth)?;
            }
            Ok(())
        }
        TableFactor::XmlTable {
            namespaces,
            row_expression,
            passing,
            columns,
            ..
        } => {
            for namespace in namespaces {
                walk_expr_functions(&namespace.uri, depth)?;
            }
            walk_expr_functions(row_expression, depth)?;
            for argument in &passing.arguments {
                walk_expr_functions(&argument.expr, depth)?;
            }
            for column in columns {
                if let XmlTableColumnOption::NamedInfo {
                    path,
                    default,
                    ..
                } = &column.option
                {
                    for expr in [path, default].into_iter().flatten() {
                        walk_expr_functions(expr, depth)?;
                    }
                }
            }
            Ok(())
        }
        TableFactor::SemanticView {
            dimensions,
            metrics,
            facts,
            where_clause,
            ..
        } => {
            for expr in dimensions.iter().chain(metrics).chain(facts) {
                walk_expr_functions(expr, depth)?;
            }
            if let Some(expr) = where_clause {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_table_version_functions(version: &TableVersion, depth: u32) -> Result<()> {
    match version {
        TableVersion::ForSystemTimeAsOf(expr)
        | TableVersion::TimestampAsOf(expr)
        | TableVersion::VersionAsOf(expr)
        | TableVersion::Function(expr) => walk_expr_functions(expr, depth),
        TableVersion::Changes { changes, at, end } => {
            walk_expr_functions(changes, depth)?;
            walk_expr_functions(at, depth)?;
            if let Some(end) = end {
                walk_expr_functions(end, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_table_sample_kind_functions(sample: &TableSampleKind, depth: u32) -> Result<()> {
    match sample {
        TableSampleKind::BeforeTableAlias(sample)
        | TableSampleKind::AfterTableAlias(sample) => walk_table_sample_functions(sample, depth),
    }
}

fn walk_table_sample_functions(sample: &TableSample, depth: u32) -> Result<()> {
    if let Some(quantity) = &sample.quantity {
        walk_expr_functions(&quantity.value, depth)?;
    }
    if let Some(bucket) = &sample.bucket
        && let Some(on) = &bucket.on
    {
        walk_expr_functions(on, depth)?;
    }
    if let Some(offset) = &sample.offset {
        walk_expr_functions(offset, depth)?;
    }
    Ok(())
}

fn walk_pivot_value_source_functions(source: &PivotValueSource, depth: u32) -> Result<()> {
    match source {
        PivotValueSource::List(items) => {
            for item in items {
                walk_expr_with_alias_functions(item, depth)?;
            }
            Ok(())
        }
        PivotValueSource::Any(order_by) => {
            for item in order_by {
                walk_order_by_expr_functions(item, depth)?;
            }
            Ok(())
        }
        PivotValueSource::Subquery(query) => walk_query_functions(query, depth),
    }
}

fn walk_expr_with_alias_functions(item: &ExprWithAlias, depth: u32) -> Result<()> {
    walk_expr_functions(&item.expr, depth)
}

fn walk_function_functions(function: &Function, depth: u32) -> Result<()> {
    ensure_function_allowed(&function.name)?;
    walk_object_name_functions(&function.name, depth)?;
    walk_function_arguments_functions(&function.parameters, depth)?;
    walk_function_arguments_functions(&function.args, depth)?;
    for order_by in &function.within_group {
        walk_order_by_expr_functions(order_by, depth)?;
    }
    if let Some(filter) = &function.filter {
        walk_expr_functions(filter, depth)?;
    }
    if let Some(over) = &function.over {
        walk_window_type_functions(over, depth)?;
    }
    Ok(())
}

/// Walks the segments of an object name; identifier-generating name parts embed a call.
fn walk_object_name_functions(name: &ObjectName, depth: u32) -> Result<()> {
    for part in &name.0 {
        if let ObjectNamePart::Function(part) = part {
            if walk_enforces_function_rules() && !is_allowed_function_leaf(&part.name.value) {
                return Err(denied_function_error(&part.name.value));
            }
            walk_function_args_functions(&part.args, depth)?;
        }
    }
    Ok(())
}

fn walk_function_arguments_functions(args: &FunctionArguments, depth: u32) -> Result<()> {
    match args {
        FunctionArguments::None => Ok(()),
        FunctionArguments::Subquery(query) => walk_query_functions(query, depth),
        FunctionArguments::List(list) => {
            for arg in &list.args {
                walk_function_arg_functions(arg, depth)?;
            }
            for clause in &list.clauses {
                walk_function_argument_clause_functions(clause, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_function_args_functions(args: &[FunctionArg], depth: u32) -> Result<()> {
    for arg in args {
        walk_function_arg_functions(arg, depth)?;
    }
    Ok(())
}

fn walk_function_arg_functions(arg: &FunctionArg, depth: u32) -> Result<()> {
    match arg {
        FunctionArg::Named { arg, .. } => walk_function_arg_expr_functions(arg, depth),
        FunctionArg::ExprNamed { name, arg, .. } => {
            walk_expr_functions(name, depth)?;
            walk_function_arg_expr_functions(arg, depth)
        }
        FunctionArg::Unnamed(arg) => walk_function_arg_expr_functions(arg, depth),
    }
}

fn walk_function_arg_expr_functions(arg: &FunctionArgExpr, depth: u32) -> Result<()> {
    match arg {
        FunctionArgExpr::Expr(expr) => walk_expr_functions(expr, depth),
        FunctionArgExpr::QualifiedWildcard(_) | FunctionArgExpr::Wildcard => Ok(()),
        FunctionArgExpr::WildcardWithOptions(options) => {
            walk_wildcard_options_functions(options, depth)
        }
    }
}

fn walk_function_argument_clause_functions(
    clause: &FunctionArgumentClause,
    depth: u32,
) -> Result<()> {
    match clause {
        FunctionArgumentClause::Where(expr) | FunctionArgumentClause::Limit(expr) => {
            walk_expr_functions(expr, depth)
        }
        FunctionArgumentClause::Having(bound) => walk_expr_functions(&bound.1, depth),
        FunctionArgumentClause::OrderBy(order_by) => {
            for item in order_by {
                walk_order_by_expr_functions(item, depth)?;
            }
            Ok(())
        }
        FunctionArgumentClause::JsonReturningClause(returning) => {
            walk_data_type_functions(&returning.data_type, depth)
        }
        // Null treatment, overflow, separator, and JSON null clauses hold no expressions.
        FunctionArgumentClause::IgnoreOrRespectNulls(_)
        | FunctionArgumentClause::OnOverflow(_)
        | FunctionArgumentClause::Separator(_)
        | FunctionArgumentClause::JsonNullClause(_) => Ok(()),
    }
}

fn walk_window_type_functions(window: &WindowType, depth: u32) -> Result<()> {
    match window {
        WindowType::WindowSpec(spec) => walk_window_spec_functions(spec, depth),
        // A named window reference; its specification is visited via `Select::named_window`.
        WindowType::NamedWindow(_) => Ok(()),
    }
}

fn walk_window_spec_functions(spec: &WindowSpec, depth: u32) -> Result<()> {
    for expr in &spec.partition_by {
        walk_expr_functions(expr, depth)?;
    }
    for order_by in &spec.order_by {
        walk_order_by_expr_functions(order_by, depth)?;
    }
    if let Some(frame) = &spec.window_frame {
        for bound in [Some(&frame.start_bound), frame.end_bound.as_ref()]
            .into_iter()
            .flatten()
        {
            walk_window_frame_bound_functions(bound, depth)?;
        }
    }
    Ok(())
}

fn walk_window_frame_bound_functions(bound: &WindowFrameBound, depth: u32) -> Result<()> {
    match bound {
        WindowFrameBound::CurrentRow => Ok(()),
        WindowFrameBound::Preceding(expr) | WindowFrameBound::Following(expr) => {
            if let Some(expr) = expr {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_in_target_functions(target: &InTarget, depth: u32) -> Result<()> {
    match target {
        InTarget::List(exprs) => {
            for expr in exprs {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        InTarget::Subquery(query) => walk_query_functions(query, depth),
        InTarget::Unnest(expr) => walk_expr_functions(expr, depth),
        InTarget::Table { name, args } => {
            if args.is_some() {
                ensure_function_allowed(name)?;
            }
            if let Some(args) = args {
                walk_function_args_functions(args, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_access_expr_functions(access: &AccessExpr, depth: u32) -> Result<()> {
    match access {
        AccessExpr::Dot(expr) => walk_expr_functions(expr, depth),
        AccessExpr::Subscript(subscript) => walk_subscript_functions(subscript, depth),
    }
}

fn walk_subscript_functions(subscript: &Subscript, depth: u32) -> Result<()> {
    match subscript {
        Subscript::Index { index } => walk_expr_functions(index, depth),
        Subscript::Slice {
            lower_bound,
            upper_bound,
            stride,
        } => {
            for expr in [lower_bound, upper_bound, stride].into_iter().flatten() {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
    }
}

fn walk_json_path_functions(path: &JsonPath, depth: u32) -> Result<()> {
    for elem in &path.path {
        match elem {
            JsonPathElem::Dot { .. } => {}
            JsonPathElem::Bracket { key } | JsonPathElem::ColonBracket { key } => {
                walk_expr_functions(key, depth)?;
            }
        }
    }
    Ok(())
}

/// Data types only embed expressions in a handful of composite forms; the remaining
/// variants are primitives or column-definition bearing types that PostgreSQL rejects
/// as cast targets before anything is planned.
fn walk_data_type_functions(data_type: &DataType, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    match data_type {
        DataType::Enum(members, _) => {
            for member in members {
                if let EnumMember::NamedValue(_, expr) = member {
                    walk_expr_functions(expr, depth)?;
                }
            }
        }
        DataType::Zerofill(inner)
        | DataType::Collate(inner, _)
        | DataType::Nullable(inner)
        | DataType::LowCardinality(inner) => walk_data_type_functions(inner, depth)?,
        DataType::Array(elem) => walk_array_elem_type_functions(elem, depth)?,
        DataType::Map(key, value, _) => {
            walk_data_type_functions(key, depth)?;
            walk_data_type_functions(value, depth)?;
        }
        DataType::Tuple(fields) | DataType::Struct(fields, _) => {
            for field in fields {
                walk_struct_field_functions(field, depth)?;
            }
        }
        DataType::Union(fields) => {
            for field in fields {
                walk_data_type_functions(&field.field_type, depth)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn walk_array_elem_type_functions(elem: &ArrayElemTypeDef, depth: u32) -> Result<()> {
    match elem {
        ArrayElemTypeDef::None => Ok(()),
        ArrayElemTypeDef::AngleBracket(inner)
        | ArrayElemTypeDef::SquareBracket(inner, _)
        | ArrayElemTypeDef::Parenthesis(inner)
        | ArrayElemTypeDef::ParenthesisNotNull(inner)
        | ArrayElemTypeDef::Qualified(inner, _) => walk_data_type_functions(inner, depth),
    }
}

fn walk_struct_field_functions(field: &StructField, depth: u32) -> Result<()> {
    walk_data_type_functions(&field.field_type, depth)?;
    for option in field.options.iter().flatten() {
        walk_sql_option_functions(option, depth)?;
    }
    Ok(())
}

fn walk_sql_option_functions(option: &SqlOption, depth: u32) -> Result<()> {
    match option {
        SqlOption::KeyValue { value, .. } => walk_expr_functions(value, depth),
        SqlOption::Partition { for_values, .. } => {
            for expr in for_values {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        SqlOption::Clustered(_)
        | SqlOption::Ident(_)
        | SqlOption::Comment(_)
        | SqlOption::TableSpace(_)
        | SqlOption::NamedParenthesizedList(_) => Ok(()),
    }
}

/// True for a tag PostgreSQL accepts on a dollar-quoted string: empty, or a letter or
/// underscore followed by letters, digits, and underscores.
fn is_valid_dollar_quote_tag(tag: &str) -> bool {
    let Some((first, rest)) = tag.as_bytes().split_first() else {
        return true;
    };
    (first.is_ascii_alphabetic() || *first == b'_')
        && rest
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
}

/// Fails closed on a parsed dollar-quoted literal whose tag is not one PostgreSQL can read
/// back the same way. PostgreSQL ends the tag at the first `$`, so a tag containing `$` (or
/// any other character outside [`is_valid_dollar_quote_tag`]) was produced by a more
/// permissive lexer and describes a different string than the server will see. Judged in every
/// walk, so it holds under read-write policies too; the pre-parse guard
/// [`ensure_no_dollar_quote_tag_differential`] refuses such text before it is ever parsed,
/// which makes this the second line behind it.
fn ensure_dollar_quoted_tags_valid(value: &SqlValue) -> Result<()> {
    if let SqlValue::DollarQuotedString(DollarQuotedString { tag: Some(tag), .. }) = value
        && !is_valid_dollar_quote_tag(tag)
    {
        return Err(QdxError::ReadOnlyViolation(format!(
            "dollar-quoted string has a tag PostgreSQL could lex differently ({tag:?}); the \
             tag must be empty or contain only letters, digits, and underscores"
        )));
    }
    Ok(())
}

fn walk_expr_functions(expr: &Expr, depth: u32) -> Result<()> {
    let depth = enter_walk_depth(depth)?;
    match expr {
        // Leaves without nested expressions.
        Expr::Identifier(_)
        | Expr::CompoundIdentifier(_)
        | Expr::TypedString(_)
        | Expr::Wildcard(_)
        | Expr::QualifiedWildcard(_, _)
        | Expr::MatchAgainst { .. } => Ok(()),
        // A literal holds no nested expression, but its dollar-quote tag is judged here, in
        // every walk: see [`ensure_dollar_quoted_tags_valid`].
        Expr::Value(value) => ensure_dollar_quoted_tags_valid(value),

        Expr::IsFalse(inner)
        | Expr::IsNotFalse(inner)
        | Expr::IsTrue(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsUnknown(inner)
        | Expr::IsNotUnknown(inner)
        | Expr::Nested(inner)
        | Expr::OuterJoin(inner)
        | Expr::Prior(inner) => walk_expr_functions(inner, depth),

        Expr::IsJson { expr, .. }
        | Expr::IsNormalized { expr, .. }
        | Expr::UnaryOp { expr, .. }
        | Expr::Extract { expr, .. }
        | Expr::Ceil { expr, .. }
        | Expr::Floor { expr, .. }
        | Expr::Collate { expr, .. }
        | Expr::Prefixed { value: expr, .. }
        | Expr::Named { expr, .. } => walk_expr_functions(expr, depth),

        Expr::IsDistinctFrom(left, right)
        | Expr::IsNotDistinctFrom(left, right)
        | Expr::BinaryOp { left, right, .. }
        | Expr::AnyOp { left, right, .. }
        | Expr::AllOp { left, right, .. }
        | Expr::AtTimeZone {
            timestamp: left,
            time_zone: right,
        } => {
            walk_expr_functions(left, depth)?;
            walk_expr_functions(right, depth)
        }

        Expr::CompoundFieldAccess {
            root,
            access_chain,
        } => {
            walk_expr_functions(root, depth)?;
            for access in access_chain {
                walk_access_expr_functions(access, depth)?;
            }
            Ok(())
        }
        Expr::JsonAccess { value, path } => {
            walk_expr_functions(value, depth)?;
            walk_json_path_functions(path, depth)
        }
        Expr::In { expr, target, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_in_target_functions(target, depth)
        }
        Expr::Between { expr, low, high, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(low, depth)?;
            walk_expr_functions(high, depth)
        }
        Expr::Like {
            expr,
            pattern,
            escape_char,
            ..
        }
        | Expr::ILike {
            expr,
            pattern,
            escape_char,
            ..
        }
        | Expr::SimilarTo {
            expr,
            pattern,
            escape_char,
            ..
        } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(pattern, depth)?;
            if let Some(escape) = escape_char {
                walk_expr_functions(escape, depth)?;
            }
            Ok(())
        }
        Expr::RLike { expr, pattern, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(pattern, depth)
        }
        Expr::Convert { expr, styles, .. } => {
            walk_expr_functions(expr, depth)?;
            for style in styles {
                walk_expr_functions(style, depth)?;
            }
            Ok(())
        }
        Expr::Cast { expr, data_type, .. } => {
            walk_expr_functions(expr, depth)?;
            walk_data_type_functions(data_type, depth)
        }
        Expr::Position { expr, r#in } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(r#in, depth)
        }
        Expr::Substring {
            expr,
            substring_from,
            substring_for,
            ..
        } => {
            walk_expr_functions(expr, depth)?;
            for part in [substring_from, substring_for].into_iter().flatten() {
                walk_expr_functions(part, depth)?;
            }
            Ok(())
        }
        Expr::Trim {
            trim_what,
            expr,
            trim_characters,
            ..
        } => {
            if let Some(what) = trim_what {
                walk_expr_functions(what, depth)?;
            }
            walk_expr_functions(expr, depth)?;
            if let Some(characters) = trim_characters {
                for character in characters {
                    walk_expr_functions(character, depth)?;
                }
            }
            Ok(())
        }
        Expr::Overlay {
            expr,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            walk_expr_functions(expr, depth)?;
            walk_expr_functions(overlay_what, depth)?;
            walk_expr_functions(overlay_from, depth)?;
            if let Some(overlay_for) = overlay_for {
                walk_expr_functions(overlay_for, depth)?;
            }
            Ok(())
        }
        Expr::Function(function) => walk_function_functions(function, depth),
        Expr::Case {
            operand,
            conditions,
            else_result,
            ..
        } => {
            if let Some(operand) = operand {
                walk_expr_functions(operand, depth)?;
            }
            for case_when in conditions {
                walk_expr_functions(&case_when.condition, depth)?;
                walk_expr_functions(&case_when.result, depth)?;
            }
            if let Some(else_result) = else_result {
                walk_expr_functions(else_result, depth)?;
            }
            Ok(())
        }
        Expr::Exists { subquery, .. } => walk_query_functions(subquery, depth),
        Expr::Subquery(subquery) => walk_query_functions(subquery, depth),
        Expr::GroupingSets(groups) | Expr::Cube(groups) | Expr::Rollup(groups) => {
            for group in groups {
                for expr in group {
                    walk_expr_functions(expr, depth)?;
                }
            }
            Ok(())
        }
        Expr::Tuple(items) => {
            for expr in items {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        Expr::Struct { values, fields } => {
            for expr in values {
                walk_expr_functions(expr, depth)?;
            }
            for field in fields {
                walk_struct_field_functions(field, depth)?;
            }
            Ok(())
        }
        Expr::Dictionary(fields) => {
            for field in fields {
                walk_expr_functions(&field.value, depth)?;
            }
            Ok(())
        }
        Expr::Map(map) => {
            for entry in &map.entries {
                walk_expr_functions(&entry.key, depth)?;
                walk_expr_functions(&entry.value, depth)?;
            }
            Ok(())
        }
        Expr::Array(array) => {
            for expr in &array.elem {
                walk_expr_functions(expr, depth)?;
            }
            Ok(())
        }
        Expr::Interval(interval) => walk_expr_functions(&interval.value, depth),
        Expr::Lambda(lambda) => walk_expr_functions(&lambda.body, depth),
        Expr::MemberOf(member_of) => {
            walk_expr_functions(&member_of.value, depth)?;
            walk_expr_functions(&member_of.array, depth)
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
/// Text longer than [`MAX_MONGO_INPUT_BYTES`] is refused before the JSON parser sees it.
pub fn parse_and_validate_mongo_command(
    input: &str,
    policy: &ExecutionPolicy,
) -> Result<MongoCommand> {
    let trimmed = input.trim();
    if trimmed.len() > MAX_MONGO_INPUT_BYTES {
        return Err(QdxError::Query(format!(
            "MongoDB command exceeds the input limit of {MAX_MONGO_INPUT_BYTES} bytes (found {})",
            trimmed.len()
        )));
    }
    if trimmed.is_empty() {
        return Err(QdxError::Query("MongoDB command must not be empty".into()));
    }

    let root: Value = serde_json::from_str(trimmed)
        .map_err(|err| QdxError::Query(format!("invalid MongoDB JSON command: {err}")))?;
    let obj = root
        .as_object()
        .ok_or_else(|| QdxError::Query("MongoDB command must be a JSON object".into()))?;

    let cmd = if let Some(coll) = obj.get("find").and_then(Value::as_str) {
        for option in MONGO_FIND_FORBIDDEN_OPTIONS {
            if obj
                .get(*option)
                .is_some_and(|value| !matches!(value, Value::Bool(false) | Value::Null))
            {
                return Err(QdxError::Query(format!(
                    "find option '{option}' is not supported: tailable cursors never terminate"
                )));
            }
        }
        let filter = optional_object(obj.get("filter"), "filter")?;
        let projection = optional_object_opt(obj.get("projection"), "projection")?;
        let sort = optional_object_opt(obj.get("sort"), "sort")?;
        if policy.readonly {
            ensure_mongo_js_free_map(&filter)?;
            for document in [&projection, &sort].into_iter().flatten() {
                ensure_mongo_js_free_map(document)?;
            }
        }
        MongoCommand::Find {
            collection: require_collection_name(coll)?,
            filter,
            projection,
            sort,
            limit: obj.get("limit").and_then(Value::as_u64),
            skip: obj.get("skip").and_then(Value::as_u64),
        }
    } else if let Some(coll) = obj.get("aggregate").and_then(Value::as_str) {
        let pipeline = obj
            .get("pipeline")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        // Never-terminating and administrative stages hang the request under any policy.
        ensure_pipeline_supported(&pipeline)?;
        if policy.readonly {
            validate_pipeline_readonly(&pipeline)?;
        }
        MongoCommand::Aggregate {
            collection: require_collection_name(coll)?,
            pipeline,
        }
    } else if let Some(coll) = obj.get("count").and_then(Value::as_str) {
        let filter = optional_object(obj.get("filter"), "filter")?;
        if policy.readonly {
            ensure_mongo_js_free_map(&filter)?;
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
        if policy.readonly {
            ensure_mongo_js_free_map(&filter)?;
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
    if policy.readonly {
        ensure_mongo_js_free_map(filter)?;
    }
    Ok(())
}

fn has_mongo_js_map(map: &serde_json::Map<String, Value>) -> bool {
    find_mongo_js_in_map(map, 0).is_some()
}

/// Rejects a MongoDB document that carries server-side JavaScript at any depth.
fn ensure_mongo_js_free_map(map: &serde_json::Map<String, Value>) -> Result<()> {
    match find_mongo_js_in_map(map, 0) {
        None => Ok(()),
        Some(hazard) => Err(QdxError::ReadOnlyViolation(hazard.message())),
    }
}

/// Same check for any MongoDB value, including pipeline stages that are not objects.
fn ensure_mongo_js_free(value: &Value) -> Result<()> {
    match find_mongo_js(value, 0) {
        None => Ok(()),
        Some(hazard) => Err(QdxError::ReadOnlyViolation(hazard.message())),
    }
}

/// Server-side JavaScript construct found inside a MongoDB document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MongoJsHazard<'a> {
    /// A `$where` / `$function` / `$accumulator` operator key.
    Operator(&'a str),
    /// A `"lang": "js"` payload: the language switch used by `$function` / `$accumulator`.
    JavaScript,
    /// Nesting exceeded [`MAX_MONGO_WALK_DEPTH`]; rejected rather than risk the stack.
    TooDeep,
}

impl MongoJsHazard<'_> {
    fn message(self) -> String {
        match self {
            Self::Operator(op) => format!(
                "MongoDB '{op}' executes server-side JavaScript and is not permitted in readonly mode"
            ),
            Self::JavaScript => {
                "MongoDB JavaScript payloads (\"lang\": \"js\") are not permitted in readonly mode"
                    .to_string()
            }
            Self::TooDeep => {
                "MongoDB document nesting exceeds the readonly validation depth limit".to_string()
            }
        }
    }
}

/// Scans every object key and array element below `value` for JavaScript operators or a
/// `"lang": "js"` switch.
fn find_mongo_js(value: &Value, depth: u32) -> Option<MongoJsHazard<'_>> {
    if depth > MAX_MONGO_WALK_DEPTH {
        return Some(MongoJsHazard::TooDeep);
    }
    match value {
        Value::Object(map) => find_mongo_js_in_map(map, depth),
        Value::Array(items) => items
            .iter()
            .find_map(|item| find_mongo_js(item, depth + 1)),
        _ => None,
    }
}

fn find_mongo_js_in_map<'a>(
    map: &'a serde_json::Map<String, Value>,
    depth: u32,
) -> Option<MongoJsHazard<'a>> {
    if depth > MAX_MONGO_WALK_DEPTH {
        return Some(MongoJsHazard::TooDeep);
    }
    map.iter().find_map(|(key, value)| {
        if MONGO_JS_OPERATORS.contains(&key.as_str()) {
            return Some(MongoJsHazard::Operator(key));
        }
        if key == MONGO_JS_LANG_KEY
            && matches!(value, Value::String(lang) if lang.eq_ignore_ascii_case("js"))
        {
            return Some(MongoJsHazard::JavaScript);
        }
        find_mongo_js(value, depth + 1)
    })
}

/// Invokes `check` for every stage operator in `stages` together with its body, including the
/// sub-pipelines nested inside `$lookup` / `$unionWith` / `$facet`, so no stage can hide behind
/// an operator the callers do not model.
fn walk_pipeline_stages(
    stages: &[Value],
    check: &mut impl FnMut(&str, &Value) -> Result<()>,
) -> Result<()> {
    for stage in stages {
        let Some(map) = stage.as_object() else {
            return Err(QdxError::Query(
                "each aggregation pipeline stage must be a JSON object".into(),
            ));
        };
        for (op, body) in map {
            check(op, body)?;
            if op == "$lookup" || op == "$unionWith" {
                if let Some(sub) = body.get("pipeline").and_then(Value::as_array) {
                    walk_pipeline_stages(sub, check)?;
                }
            } else if op == "$facet"
                && let Some(facets) = body.as_object()
            {
                for facet_pipeline in facets.values() {
                    if let Some(arr) = facet_pipeline.as_array() {
                        walk_pipeline_stages(arr, check)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_pipeline_readonly(stages: &[Value]) -> Result<()> {
    for stage in stages {
        // Covers every nested object/array of the stage, including `$lookup` / `$facet`
        // sub-pipelines, so JS cannot hide behind an operator the walk below ignores.
        ensure_mongo_js_free(stage)?;
    }
    walk_pipeline_stages(stages, &mut |op, _body| {
        if op == "$out" || op == "$merge" || op == "$bulkWrite" {
            Err(QdxError::ReadOnlyViolation(format!(
                "aggregation stage '{op}' writes data and is not permitted in readonly mode"
            )))
        } else {
            Ok(())
        }
    })
}

/// True when `body` makes `op` reach outside the database the connection is bound to. Only
/// the document forms can carry a database: a `$out` document with a `"db"` key, a `$merge`
/// whose `"into"` document has one, and a `$lookup` / `$unionWith` / `$graphLookup` whose
/// `"from"` / `"coll"` document has one. The three reading stages know no `"db"` option of
/// their own, so a top-level `"db"` in their body counts as well. A bare collection name
/// (`{"$out": "x"}`, `{"$merge": {"into": "x"}}`, `{"$lookup": {"from": "x"}}`) and a
/// document without `"db"` target the database the aggregate runs against.
fn targets_another_database(op: &str, body: &Value) -> bool {
    let Some(document) = body.as_object() else {
        // A bare collection name (`{"$unionWith": "items"}`) stays in the connection's database.
        return false;
    };
    // The target of `op` when spelled as a document, `{ "db": ..., "coll": ... }`.
    let target_names_database = |key: &str| {
        document
            .get(key)
            .and_then(Value::as_object)
            .is_some_and(|target| target.contains_key("db"))
    };
    match op {
        "$out" => document.contains_key("db"),
        "$merge" => target_names_database("into"),
        "$lookup" | "$graphLookup" => {
            target_names_database("from") || document.contains_key("db")
        }
        "$unionWith" => target_names_database("coll") || document.contains_key("db"),
        "$bulkWrite" => {
            document.contains_key("db")
                || document.contains_key("ns")
                || document.contains_key("nsInfo")
        }
        _ => false,
    }
}

/// Rejects, whatever the policy, the stages no profile may run: the stages in
/// [`MONGO_FORBIDDEN_STAGES`] (a `$changeStream` cursor is tailable, so draining it never
/// returns and the pooled connection stays pinned), and any stage that targets another
/// database: a `$out` / `$merge` writing there or a `$lookup` / `$unionWith` /
/// `$graphLookup` reading there. Cross-database stages are refused even where writes are
/// allowed, because the policy only ever governs the connection's own database.
fn ensure_pipeline_supported(stages: &[Value]) -> Result<()> {
    walk_pipeline_stages(stages, &mut |op, body| {
        if MONGO_FORBIDDEN_STAGES.contains(&op) {
            return Err(QdxError::Query(format!(
                "aggregation stage '{op}' is not supported: it never terminates or exposes server-wide state"
            )));
        }
        if targets_another_database(op, body) {
            return Err(QdxError::Query(format!(
                "aggregation stage '{op}' may not target another database: remove the 'db' \
                 field from its target"
            )));
        }
        Ok(())
    })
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

    #[test]
    fn sql_input_limits_reject_oversized_and_deeply_nested_text_before_parsing() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // The byte cap and the nesting cap are inclusive.
        let at_cap = format!("SELECT '{}'", "a".repeat(MAX_SQL_INPUT_BYTES - "SELECT ''".len()));
        assert_eq!(at_cap.len(), MAX_SQL_INPUT_BYTES);
        assert!(check_sql_input_limits(&at_cap).is_ok());
        let at_depth = format!(
            "SELECT {}1{}",
            "(".repeat(MAX_SQL_PAREN_DEPTH),
            ")".repeat(MAX_SQL_PAREN_DEPTH)
        );
        assert!(check_sql_input_limits(&at_depth).is_ok());

        // Oversized text is refused by every entry point, before the parser ever sees it. It is
        // one byte past the cap in a non-whitespace character, so the raw and the trimmed text
        // both exceed it.
        let over_cap = format!(
            "SELECT '{}'",
            "a".repeat(MAX_SQL_INPUT_BYTES - "SELECT ''".len() + 1)
        );
        assert_eq!(over_cap.len(), MAX_SQL_INPUT_BYTES + 1);
        assert!(matches!(
            validate_sql_statements(&over_cap, &policy),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));
        assert!(matches!(
            validate_sql_where_clause(&over_cap),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));
        assert!(matches!(
            build_sql_browse_query("\"public\".\"users\"", Some(&over_cap), None, 50, 0),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));

        // One level past the cap is refused by the pre-parse guard (`Query`, not the readonly
        // walker's `ReadOnlyViolation`), so the recursive descent parser never runs on it.
        let too_deep = format!(
            "SELECT {}1{}",
            "(".repeat(MAX_SQL_PAREN_DEPTH + 1),
            ")".repeat(MAX_SQL_PAREN_DEPTH + 1)
        );
        assert!(matches!(
            validate_sql_statements(&too_deep, &policy),
            Err(QdxError::Query(msg)) if msg.contains("nesting exceeds the limit")
        ));
        assert!(matches!(
            check_sql_input_limits(&format!("SELECT {}", "[".repeat(MAX_SQL_PAREN_DEPTH + 1))),
            Err(QdxError::Query(_))
        ));
        let deep_filter = format!(
            "{}id = 1{}",
            "(".repeat(MAX_SQL_PAREN_DEPTH + 1),
            ")".repeat(MAX_SQL_PAREN_DEPTH + 1)
        );
        assert!(matches!(
            validate_sql_where_clause(&deep_filter),
            Err(QdxError::Query(_))
        ));
        assert!(matches!(
            build_sql_browse_query("\"public\".\"users\"", Some(&deep_filter), None, 50, 0),
            Err(QdxError::Query(_))
        ));

        // Classification parses arbitrary text; it must fall back instead of overflowing, and
        // text the pre-parse guard refuses can never be classified as a safe read.
        let classified = classify_query(DriverKind::Postgres, &too_deep, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert_eq!(
            classify_query(DriverKind::Postgres, &over_cap, EnvironmentTag::Local).risk,
            QueryRiskLevel::Mutating
        );

        // Parentheses inside strings, dollar-quoted strings, and comments are not nesting.
        let padding = "(".repeat(MAX_SQL_PAREN_DEPTH + 1);
        for sql in [
            format!("SELECT '{padding}'"),
            format!("SELECT \"{padding}\""),
            format!("SELECT $tag${padding}$tag$"),
            format!("SELECT $${padding}$$"),
            format!("SELECT 1 -- {padding}"),
            format!("SELECT 1 /* {padding} */"),
            "SELECT a$b$c WHERE id = $1".to_string(),
        ] {
            assert!(check_sql_input_limits(&sql).is_ok(), "{sql:.48}");
        }
    }

    #[test]
    fn readonly_function_allow_list_rejects_server_state_and_unknown_functions() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // Server-state builtins, extension functions, and user-defined functions are refused.
        for sql in [
            "SELECT pg_promote()",
            "SELECT pg_checkpoint()",
            "SELECT pg_signal_backend(1, 'x')",
            "SELECT query_to_xmlschema('select 1', true, false, '')",
            "SELECT http_get('http://169.254.169.254/')",
            "SELECT pg_sleep(1)",
            "SELECT pg_catalog.pg_terminate_backend(1)",
            "SELECT \"PG_Sleep\"(1)",
            "SELECT set_config('x', 'y', false)",
            "SELECT nextval('s')",
            "SELECT lo_import('/etc/passwd')",
            "SELECT pg_advisory_lock(1)",
            "SELECT public.my_function(1)",
            "SELECT 1 FROM users WHERE name = my_udf(name)",
            "SELECT * FROM pg_ls_dir('.')",
            "SELECT * FROM dblink('dbname=x', 'select 1') AS t(c int)",
            "SELECT EXISTS (SELECT 1 FROM pg_read_file('/etc/passwd'))",
            "EXPLAIN SELECT pg_promote()",
        ] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &policy),
                    Err(QdxError::ReadOnlyViolation(_))
                ),
                "{sql}"
            );
        }

        // Allow-listed leaves pass unqualified or pg_catalog-qualified, quoted, and nested.
        for sql in [
            "SELECT count(*) FROM users",
            "SELECT lower(name) FROM users",
            "SELECT coalesce(name, '') FROM users",
            "SELECT * FROM generate_series(1, 10)",
            "SELECT pg_catalog.count(*) FROM users",
            "SELECT \"COUNT\"(*) FROM users",
            "SELECT now(), CURRENT_TIMESTAMP, current_date FROM users",
            "SELECT jsonb_build_object('a', count(*)) FROM users GROUP BY id",
            "SELECT row_number() OVER (ORDER BY id) FROM users",
            "WITH c AS (SELECT max(id) AS m FROM users) SELECT * FROM c",
            "SELECT 1 FROM users WHERE id IN (SELECT unnest(array[1, 2]))",
            "SELECT id, rank() OVER w FROM users WINDOW w AS (ORDER BY id)",
        ] {
            assert!(validate_sql_statements(sql, &policy).is_ok(), "{sql}");
        }

        // The allow-list only governs readonly policies.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(validate_sql_statements("SELECT pg_sleep(1), my_udf(1)", &rw).is_ok());

        // The table must stay sorted and free of duplicates so additions remain reviewable.
        assert!(
            ALLOWED_READONLY_FUNCTIONS
                .windows(2)
                .all(|pair| pair[0] < pair[1])
        );
    }

    #[test]
    fn readonly_rejects_every_lock_clause_at_every_depth() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        for sql in [
            "SELECT 1 FROM t FOR UPDATE",
            "SELECT 1 FROM t FOR SHARE",
            "SELECT 1 FROM t FOR NO KEY UPDATE",
            "SELECT 1 FROM t FOR KEY SHARE",
            "SELECT 1 FROM t FOR UPDATE OF t NOWAIT",
            "SELECT 1 FROM t FOR SHARE OF t SKIP LOCKED",
            "SELECT EXISTS (SELECT 1 FROM t FOR UPDATE)",
            "SELECT * FROM (SELECT * FROM t FOR UPDATE) x",
            "SELECT (SELECT 1 FROM t FOR UPDATE) AS locked",
            "SELECT 1 FROM t WHERE id IN (SELECT id FROM t2 FOR SHARE)",
            "WITH c AS (SELECT 1 FROM t FOR KEY SHARE) SELECT * FROM c",
            "SELECT 1 UNION SELECT 1 FROM t FOR NO KEY UPDATE",
            "EXPLAIN SELECT 1 FROM t FOR UPDATE",
        ] {
            // `sqlparser` 0.64.0 rejects `FOR NO KEY UPDATE` and `FOR KEY SHARE` as parse errors
            // (`Query`) instead of handing them to the readonly walker; either way they never run
            // under a readonly policy. `FOR UPDATE`/`FOR SHARE` parse and must hit the walker.
            let res = validate_sql_statements(sql, &policy);
            let unparsed_lock_variant = (sql.contains("FOR NO KEY UPDATE")
                || sql.contains("FOR KEY SHARE"))
                && matches!(res, Err(QdxError::Query(_)));
            assert!(
                unparsed_lock_variant || matches!(res, Err(QdxError::ReadOnlyViolation(_))),
                "{sql}: {res:?}"
            );
        }

        // Read-write profiles keep row locks, and classification flags every lock variant.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(validate_sql_statements("SELECT 1 FROM t FOR SHARE", &rw).is_ok());
        let share = classify_query(
            DriverKind::Postgres,
            "SELECT 1 FROM t FOR SHARE",
            EnvironmentTag::Local,
        );
        assert_eq!(share.risk, QueryRiskLevel::Mutating);
    }

    #[test]
    fn browse_filter_and_order_by_reject_sql_comments() {
        let target = "\"public\".\"users\"";

        // A trailing comment would neutralise the appended LIMIT.
        for filter in [
            "status = 1 --",
            "status = 1 /*",
            "status = 1 /* LIMIT 1 */",
            "status = 1 */",
            "-- status = 1",
            "status = 1; --",
        ] {
            assert!(build_sql_browse_query(target, Some(filter), None, 50, 0).is_err(), "{filter}");
            assert!(validate_sql_where_clause(filter).is_err(), "{filter}");
        }
        for order_by in ["id --", "id /*", "id DESC /* x */", "id; --"] {
            assert!(
                build_sql_browse_query(target, None, Some(order_by), 50, 0).is_err(),
                "{order_by}"
            );
            assert!(
                build_sql_browse_query(target, Some("status = 1"), Some(order_by), 50, 0).is_err(),
                "{order_by}"
            );
        }
        assert!(matches!(
            build_sql_browse_query(target, Some("status = 1 --"), None, 50, 0),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("comments")
        ));

        // Comment markers inside string literals are data, not comments.
        let q = build_sql_browse_query(
            target,
            Some("note = '-- not a comment'"),
            Some("id"),
            50,
            0,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" WHERE note = '-- not a comment' ORDER BY id LIMIT 51 OFFSET 0"
        );
        assert!(validate_sql_where_clause("note = '/* x */'").is_ok());
        assert!(validate_sql_where_clause("note = $$--$$").is_ok());
        assert!(
            build_sql_browse_query(target, Some("note = $tag$/*x*/$tag$"), None, 50, 0).is_ok()
        );
    }

    #[test]
    fn mongo_rejects_change_streams_admin_stages_and_tailable_cursors() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$changeStream": {}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$currentOp": {}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$listLocalSessions": {}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$changeStream": {}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"f": [{"$currentOp": {}}]}}]}"#,
            r#"{"find": "orders", "tailable": true}"#,
            r#"{"find": "orders", "tailable": true, "awaitData": true}"#,
            r#"{"find": "orders", "awaitData": true}"#,
        ] {
            assert!(parse_and_validate_mongo_command(cmd, &policy).is_err(), "{cmd}");
        }

        // Never-ending cursors are refused even where writes are allowed.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$changeStream": {}}]}"#,
                &rw
            )
            .is_err()
        );
        assert!(parse_and_validate_mongo_command(r#"{"find": "orders", "tailable": true}"#, &rw).is_err());

        // Explicitly disabled options and ordinary pipelines stay usable.
        assert!(
            parse_and_validate_mongo_command(
                r#"{"find": "orders", "tailable": false, "filter": {"status": "paid"}}"#,
                &policy
            )
            .is_ok()
        );
        assert!(
            parse_and_validate_mongo_command(
                r#"{"aggregate": "orders", "pipeline": [{"$match": {"status": "paid"}}, {"$lookup": {"from": "items", "pipeline": [{"$match": {"qty": {"$gt": 0}}}], "as": "items"}}]}"#,
                &policy
            )
            .is_ok()
        );
    }

    #[test]
    fn sql_operator_token_limit_rejects_long_operator_chains_before_parsing() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // The cap is inclusive: `SELECT 1+1+...` carries one `+` per repetition.
        let at_cap = format!("SELECT 1{}", "+1".repeat(MAX_SQL_OPERATOR_TOKENS));
        assert!(check_sql_input_limits(&at_cap).is_ok());
        let over_cap = format!("SELECT 1{}", "+1".repeat(MAX_SQL_OPERATOR_TOKENS + 1));
        assert!(matches!(
            check_sql_input_limits(&over_cap),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));

        // Every entry point refuses it with the pre-parse guard's message, so the parser never
        // sees the chain.
        assert!(matches!(
            validate_sql_statements(&over_cap, &rw),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));
        let over_cap_filter = format!("1{}", "+1".repeat(MAX_SQL_OPERATOR_TOKENS + 1));
        assert!(matches!(
            validate_sql_where_clause(&over_cap_filter),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));
        assert!(matches!(
            build_sql_browse_query("\"public\".\"users\"", Some(&over_cap_filter), None, 50, 0),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));

        // Operators inside strings and comments are data, not code.
        let padding = "+".repeat(MAX_SQL_OPERATOR_TOKENS + 1);
        for sql in [
            format!("SELECT '{padding}'"),
            format!("SELECT \"{padding}\""),
            format!("SELECT $tag${padding}$tag$"),
            format!("SELECT $${padding}$$"),
            format!("SELECT 1 -- {padding}\n"),
            format!("SELECT 1 /* {padding} */"),
        ] {
            assert!(check_sql_input_limits(&sql).is_ok(), "{sql:.40}");
        }

        // Multi-character symbols are one token and keyword operators are whole words.
        assert_eq!(count_sql_operator_tokens("a::int::text || b <> c AND d <= e"), 6);
        assert_eq!(count_sql_operator_tokens("x NOT LIKE y OR z IS NOT NULL"), 5);
        assert_eq!(
            count_sql_operator_tokens("SELECT \"and\", android, is_active, andy FROM t"),
            0
        );
        let keyword_chain =
            |repetitions| format!("SELECT 1 WHERE 1{}", " AND 1".repeat(repetitions));
        assert!(check_sql_input_limits(&keyword_chain(MAX_SQL_OPERATOR_TOKENS)).is_ok());
        assert!(matches!(
            check_sql_input_limits(&keyword_chain(MAX_SQL_OPERATOR_TOKENS + 1)),
            Err(QdxError::Query(msg)) if msg.contains("operator limit")
        ));
    }

    #[test]
    fn sql_operator_limit_counts_every_operator_token() {
        // Bitwise, regex, and JSON symbols count one token per symbol, longest-first.
        assert_eq!(count_sql_operator_tokens("a | b & c # d ~ e ? f @ g ! h ^ i"), 8);
        assert_eq!(count_sql_operator_tokens("a || b | c"), 2);
        assert_eq!(count_sql_operator_tokens("a != b ! c"), 2);

        // Postfix, set, and expression-form operator keywords.
        assert_eq!(count_sql_operator_tokens("SELECT 'a' COLLATE \"C\""), 1);
        assert_eq!(
            count_sql_operator_tokens(
                "SELECT 1 UNION SELECT 2 INTERSECT SELECT 3 EXCEPT SELECT 4"
            ),
            3
        );
        assert_eq!(count_sql_operator_tokens("CASE WHEN a THEN CAST(b AS int) END"), 2);

        // `AT TIME ZONE` is one operator whatever its case or spacing; `at`, `time`, and
        // `zone` on their own are ordinary identifiers.
        assert_eq!(
            count_sql_operator_tokens("now() AT TIME ZONE 'UTC' at\ntime  zone 'UTC'"),
            2
        );
        assert_eq!(
            count_sql_operator_tokens("SELECT at, time, zone FROM t AT TIME"),
            0
        );
        assert_eq!(
            count_sql_operator_tokens("SELECT AT TIMEZONE, AT TIME ZONK FROM t"),
            0
        );

        // Operators inside string literals are data, not code.
        assert_eq!(count_sql_operator_tokens("SELECT '|&~?@!# COLLATE UNION'"), 0);
    }

    #[test]
    fn deep_operator_chains_without_brackets_are_rejected_cleanly() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // One token past the cap: the pre-parse guard refuses every bracket-free chain before
        // the recursive descent parser (or the AST drop) sees it, under either policy.
        for chain in [
            format!("SELECT 1{}", " | 1".repeat(MAX_SQL_OPERATOR_TOKENS + 1)),
            format!(
                "SELECT 'a'{}",
                " COLLATE \"C\"".repeat(MAX_SQL_OPERATOR_TOKENS + 1)
            ),
            format!(
                "SELECT 1{}",
                " UNION SELECT 1".repeat(MAX_SQL_OPERATOR_TOKENS + 1)
            ),
            format!(
                "SELECT now(){}",
                " AT TIME ZONE 'UTC'".repeat(MAX_SQL_OPERATOR_TOKENS + 1)
            ),
        ] {
            assert!(
                matches!(
                    check_sql_input_limits(&chain),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{chain:.32}"
            );
            for policy in [&ro, &rw] {
                assert!(
                    matches!(
                        validate_sql_statements(&chain, policy),
                        Err(QdxError::Query(msg)) if msg.contains("operator limit")
                    ),
                    "{chain:.32}"
                );
            }
        }

        // Within the token cap but twice the walk depth, the parsed chain is refused before
        // anything renders it: the readonly walk reports a readonly violation and the
        // depth-only walk of a read-write policy a query error.
        for chain in [
            format!("SELECT 1{}", " | 1".repeat(MAX_SQL_OPERATOR_TOKENS)),
            format!(
                "SELECT 'a'{}",
                " COLLATE \"C\"".repeat(MAX_SQL_OPERATOR_TOKENS)
            ),
            format!("SELECT 1{}", " UNION SELECT 1".repeat(MAX_SQL_OPERATOR_TOKENS)),
        ] {
            assert!(check_sql_input_limits(&chain).is_ok(), "{chain:.32}");
            assert!(
                matches!(
                    validate_sql_statements(&chain, &ro),
                    Err(QdxError::ReadOnlyViolation(msg))
                        if msg.contains("nesting exceeds the readonly limit")
                ),
                "{chain:.32}"
            );
            assert!(
                matches!(
                    validate_sql_statements(&chain, &rw),
                    Err(QdxError::Query(msg)) if msg.contains("nesting exceeds the limit")
                ),
                "{chain:.32}"
            );
        }
    }

    #[test]
    fn readonly_bounds_set_operation_depth_before_the_function_walk() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let dialect = PostgreSqlDialect {};

        // A modest chain is a plain readonly query.
        let modest = format!("SELECT 1{}", " UNION SELECT 1".repeat(8));
        assert!(validate_sql_statements(&modest, &ro).is_ok());

        // Twice the walk depth, still within the token cap: `ensure_query_readonly` refuses it
        // on its own, so the set-operation recursion is bounded before the function walk runs.
        let deep = format!(
            "SELECT 1{}",
            " UNION SELECT 1".repeat(MAX_READONLY_WALK_DEPTH as usize * 2)
        );
        assert!(check_sql_input_limits(&deep).is_ok());
        let statements = Parser::parse_sql(&dialect, &deep).unwrap();
        let Statement::Query(query) = &statements[0] else {
            unreachable!("a UNION chain parses as a single query");
        };
        assert!(matches!(
            ensure_query_readonly(query),
            Err(QdxError::ReadOnlyViolation(msg))
                if msg.contains("nesting exceeds the readonly limit")
        ));
        assert!(matches!(
            validate_sql_statements(&deep, &ro),
            Err(QdxError::ReadOnlyViolation(msg))
                if msg.contains("nesting exceeds the readonly limit")
        ));
    }

    #[test]
    fn validate_sql_statements_reverifies_the_rendered_statement() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let dialect = PostgreSqlDialect {};

        // Rendering may normalise keywords; the re-parsed AST must still be the validated one.
        assert_eq!(
            validate_sql_statements("select lower('a') as x; SELECT 1", &ro).unwrap(),
            vec!["SELECT lower('a') AS x".to_string(), "SELECT 1".to_string()]
        );
        assert_eq!(
            validate_sql_statements("select 1 from t for share", &rw).unwrap(),
            vec!["SELECT 1 FROM t FOR SHARE".to_string()]
        );

        let stmt = |sql: &str| Parser::parse_sql(&dialect, sql).unwrap().remove(0);
        let select_one = stmt("SELECT 1");
        assert!(ensure_rendered_statement_matches(&select_one, "SELECT 1", true).is_ok());
        assert!(ensure_rendered_statement_matches(&select_one, "SELECT 1", false).is_ok());

        // A rendering that re-parses into another statement, a batch, or nothing at all is
        // refused under both policies: the text that executes is not the text validated.
        for rendered in ["SELECT 2", "SELECT 1; DROP TABLE t", "SELECT", ""] {
            for readonly in [true, false] {
                assert!(
                    matches!(
                        ensure_rendered_statement_matches(&select_one, rendered, readonly),
                        Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("re-verified")
                    ),
                    "{rendered:?} (readonly={readonly})"
                );
            }
        }

        // Under readonly the rendering must also re-validate on its own.
        let locked = stmt("SELECT 1 FROM t FOR UPDATE");
        let rendered = "SELECT 1 FROM t FOR UPDATE";
        assert!(matches!(
            ensure_rendered_statement_matches(&locked, rendered, true),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("row-locking")
        ));
        assert!(ensure_rendered_statement_matches(&locked, rendered, false).is_ok());
    }

    #[test]
    fn readonly_function_allow_list_refuses_schema_qualified_calls() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // Unqualified and pg_catalog-qualified calls name the same builtin to PostgreSQL.
        for sql in [
            "SELECT lower('a')",
            "SELECT pg_catalog.lower('a')",
            "SELECT PG_CATALOG.lower('a')",
            "SELECT \"pg_catalog\".lower('a')",
            "SELECT * FROM pg_catalog.generate_series(1, 2)",
            "SELECT count(*) FROM users",
        ] {
            assert!(validate_sql_statements(sql, &policy).is_ok(), "{sql}");
        }

        // Any other qualifier names a user-defined function, whatever allow-listed leaf it
        // shadows; a three-part name and a case-different quoted schema are refused too.
        for sql in [
            "SELECT public.lower('a')",
            "SELECT evil.count(*)",
            "SELECT public.pg_catalog.count(*)",
            "SELECT \"PG_CATALOG\".count(*)",
            "SELECT * FROM public.generate_series(1, 2)",
        ] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("schema-qualified")
                ),
                "{sql}"
            );
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
        }

        // The rule only governs readonly policies.
        let rw = ExecutionPolicy {
            readonly: false,
            ..policy
        };
        assert!(validate_sql_statements("SELECT public.lower('a')", &rw).is_ok());
    }

    #[test]
    fn readwrite_policy_bounds_query_depth_before_rendering() {
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };

        // A flat `UNION` chain opens no bracket and, this short, stays within the operator
        // token cap, so only the AST walk sees its depth. It must be refused before
        // `to_string()` recurses over it.
        let chain = format!(
            "SELECT 1{}",
            " UNION SELECT 1".repeat(MAX_READONLY_WALK_DEPTH as usize + 1)
        );
        assert!(check_sql_input_limits(&chain).is_ok());
        for sql in [&chain, &format!("EXPLAIN {chain}")] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &rw),
                    Err(QdxError::Query(msg)) if msg.contains("nesting exceeds the limit")
                ),
                "{sql:.40}"
            );
        }

        // The readonly rules stay off for read-write policies, and a depth-only walk does not
        // leak that into the readonly walk that follows.
        assert!(validate_sql_statements("SELECT pg_sleep(1) FROM t FOR SHARE", &rw).is_ok());
        let ro = ExecutionPolicy {
            readonly: true,
            ..rw
        };
        assert!(matches!(
            validate_sql_statements("SELECT pg_sleep(1)", &ro),
            Err(QdxError::ReadOnlyViolation(_))
        ));
    }

    #[test]
    fn classify_query_never_marks_select_with_non_allowlisted_function_as_safe_read() {
        for sql in [
            "SELECT pg_sleep(1)",
            "SELECT pg_catalog.pg_terminate_backend(1)",
            "SELECT \"PG_Sleep\"(1)",
            "SELECT * FROM dblink('dbname=x', 'select 1') AS t(c int)",
            "SELECT 1 FROM users WHERE name = my_udf(name)",
            "SELECT * FROM (SELECT http_get('http://169.254.169.254/')) AS t",
            "EXPLAIN SELECT pg_promote()",
        ] {
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unverified_read"),
                "{sql}"
            );
        }

        // Allow-listed functions keep a SELECT a safe read.
        for sql in [
            "SELECT count(*) FROM users",
            "SELECT lower(name) FROM users",
            "SELECT now(), CURRENT_TIMESTAMP",
        ] {
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::SafeRead, "{sql}");
        }
    }

    #[test]
    fn classify_query_never_marks_unparsable_sql_as_safe_read() {
        for sql in ["SELEC 1", "SELECT 1 +", "SELECT * FROM", ";", "this is not sql"] {
            let classified = classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{sql}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unparsable_sql"),
                "{sql}"
            );
        }

        // Keyword evidence of a drop or a write still raises the risk of unparsable text.
        assert_eq!(
            classify_query(DriverKind::Postgres, "DROP TABLE users (", EnvironmentTag::Local).risk,
            QueryRiskLevel::Destructive
        );
        assert_eq!(
            classify_query(DriverKind::Postgres, "INSERT INTO users (", EnvironmentTag::Local).risk,
            QueryRiskLevel::Mutating
        );
    }

    #[test]
    fn backslash_quote_differentials_are_refused_on_input_and_rendering() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let target = "\"public\".\"users\"";

        // `SELECT 'a\' OR pg_sleep(1) --'`: read with backslash escapes it is one literal, so the
        // call never reaches the allow-list; PostgreSQL (`standard_conforming_strings = on`) ends
        // the literal at `\'` and evaluates `pg_sleep(1)`. The escape reading emits no code after
        // `SELECT `, the standard reading emits the call, and the guard refuses the text.
        let injected = "SELECT 'a\\' OR pg_sleep(1) --'";
        assert_eq!(
            sql_code_bytes(injected, true, DollarTagReading::Postgres),
            b"SELECT "
        );
        assert_eq!(
            sql_code_bytes(injected, false, DollarTagReading::Postgres),
            b"SELECT  OR pg_sleep(1) "
        );
        assert!(matches!(
            ensure_no_backslash_quote_differential(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
        ));
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements(injected, policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                ),
                "readonly = {}",
                policy.readonly
            );
        }

        // The comment-free shape is what reaches the browse bar and `count_rows`.
        let injected = "name = 'a\\' OR pg_sleep(1) OR name = ''";
        assert!(matches!(
            validate_sql_where_clause(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
        ));
        for (filter, order_by) in [
            (Some(injected), None),
            (Some("WHERE id = 1"), Some(injected)),
            (Some(injected), Some("id")),
        ] {
            assert!(
                matches!(
                    build_sql_browse_query(target, filter, order_by, 50, 0),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                ),
                "filter = {filter:?}, order_by = {order_by:?}"
            );
        }

        // Classification parses arbitrary text; a differential is never labelled a safe read.
        let classified = classify_query(DriverKind::Postgres, injected, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert!(
            classified
                .hazards
                .iter()
                .any(|hazard| hazard.code == "unparsable_sql")
        );
        assert_eq!(
            classify_query(
                DriverKind::Postgres,
                "SELECT 'a\\'; DROP TABLE users; --'",
                EnvironmentTag::Local
            )
            .risk,
            QueryRiskLevel::Destructive
        );

        // A trailing backslash on its own is only the first half of the trick. Both readings emit
        // the same code bytes (the escape reading merely leaves the literal unterminated, and
        // its two-byte skip running past the end of the text must not panic), so the guard stays
        // out of the way.
        for sql in ["SELECT '\\'", "SELECT '\\\\'", "SELECT 'C:\\\\Users'"] {
            assert_eq!(
                sql_code_bytes(sql, true, DollarTagReading::Postgres),
                sql_code_bytes(sql, false, DollarTagReading::Postgres),
                "{sql:?}"
            );
            assert!(ensure_no_backslash_quote_differential(sql).is_ok(), "{sql:?}");
        }
        // For `SELECT '\'` the outcome is therefore the parser's alone: it either accepts the
        // literal or reports it unterminated, never a readonly verdict.
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements("SELECT '\\'", policy),
                    Ok(_) | Err(QdxError::Query(_))
                ),
                "readonly = {}",
                policy.readonly
            );
        }

        // Followed by anything, the same trailing backslash hides code from the escape reading.
        for sql in [
            "SELECT '\\' OR pg_sleep(1) --'",
            "SELECT * FROM users WHERE path = '\\' OR 1 = 1 --'",
            "SELECT 1 WHERE name = '\\' OR pg_sleep(1) OR name = ''",
            // Quoted identifiers are read the same two ways.
            "SELECT \"a\\\"b\" FROM t",
        ] {
            assert!(
                matches!(
                    ensure_no_backslash_quote_differential(sql),
                    Err(QdxError::ReadOnlyViolation(_))
                ),
                "{sql:?}"
            );
            for policy in [&ro, &rw] {
                assert!(
                    matches!(
                        validate_sql_statements(sql, policy),
                        Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                    ),
                    "{sql:?}, readonly = {}",
                    policy.readonly
                );
            }
        }
        assert!(matches!(
            validate_sql_where_clause("path = '\\' OR 1 = 1 --'"),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
        ));

        // `E'a\'b'` is an explicit escape string: PostgreSQL resolves the backslash escape in it
        // whatever `standard_conforming_strings` is set to, so the server is never in doubt. The
        // scanner does not model the `E` prefix, though, and its two readings disagree: under
        // the escape reading the literal is consumed whole, under the standard reading it ends at
        // the backslash. The guard does not bet on which reading the parser applies, so the text
        // is refused under both.
        let escaped = "SELECT E'a\\'b'";
        assert_eq!(
            sql_code_bytes(escaped, true, DollarTagReading::Postgres),
            b"SELECT E"
        );
        assert_eq!(
            sql_code_bytes(escaped, false, DollarTagReading::Postgres),
            b"SELECT Eb"
        );
        assert!(matches!(
            ensure_no_backslash_quote_differential(escaped),
            Err(QdxError::ReadOnlyViolation(_))
        ));
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements(escaped, policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("backslash")
                ),
                "readonly = {}",
                policy.readonly
            );
        }
        // Without a backslash-quote sequence an escape string is not a differential, and neither
        // are a doubled quote, a backslash before an ordinary character, or a dollar-quoted
        // string (which PostgreSQL never reads for escapes).
        for sql in [
            "SELECT E'a''b'",
            "SELECT E'a\\nb'",
            "SELECT E'it''s', E'C:\\\\temp'",
            "SELECT 'it''s', 'a\\nb'",
            "SELECT $tag$a\\'b$tag$, $$\\'$$",
        ] {
            assert!(ensure_no_backslash_quote_differential(sql).is_ok(), "{sql:?}");
        }
    }

    #[test]
    fn build_sql_browse_query_returns_the_reverified_rendering() {
        let target = "\"public\".\"users\"";

        // The validated rendering comes back, not the caller's text: spacing, keyword case, and
        // every other detail are the parser's canonical form of the statement that was checked.
        let q = build_sql_browse_query(target, Some("id>5 order  by id desc"), None, 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" WHERE id > 5 ORDER BY id DESC LIMIT 51 OFFSET 0"
        );
        assert!(!q.has_user_limit);

        let q = build_sql_browse_query(target, Some("select id from users where id>5;"), None, 50, 0)
            .unwrap();
        assert_eq!(q.sql, "SELECT id FROM users WHERE id > 5 LIMIT 51 OFFSET 0");

        // An appended clause is caller text, so the assembled statement is validated again and
        // its rendering replaces it: the returned string is exactly what was last verified.
        let q = build_sql_browse_query(
            target,
            Some("status='active'"),
            Some("created_at  desc"),
            50,
            10,
        )
        .unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" WHERE status = 'active' ORDER BY created_at DESC LIMIT 51 OFFSET 10"
        );
        let q = build_sql_browse_query(target, None, Some("id  desc"), 50, 0).unwrap();
        assert_eq!(
            q.sql,
            "SELECT * FROM \"public\".\"users\" ORDER BY id DESC LIMIT 51 OFFSET 0"
        );

        // A user-supplied LIMIT is kept and nothing is appended after it.
        let q = build_sql_browse_query(target, Some("id>5 limit 3"), None, 50, 0).unwrap();
        assert_eq!(q.sql, "SELECT * FROM \"public\".\"users\" WHERE id > 5 LIMIT 3");
        assert!(q.has_user_limit);
    }

    #[test]
    fn sql_operator_limit_counts_rlike_regexp_xor_div_mod() {
        // Each keyword is one token, matched as a whole word in any case.
        assert_eq!(
            count_sql_operator_tokens("a RLIKE b REGEXP c XOR d DIV e MOD f"),
            5
        );
        assert_eq!(
            count_sql_operator_tokens("a rlike B Regexp c XoR d div E mOd f"),
            5
        );
        assert_eq!(count_sql_operator_tokens("SELECT 'a' NOT RLIKE 'b'"), 2);

        // Longer identifiers that merely begin with a keyword, and quoted names, are not
        // operators; inside string literals the words are data.
        assert_eq!(
            count_sql_operator_tokens("SELECT rlikes, regexp_like, xoring, dividends, modulo FROM t"),
            0
        );
        assert_eq!(count_sql_operator_tokens("SELECT \"xor\", \"div\" FROM t"), 0);
        assert_eq!(count_sql_operator_tokens("SELECT 'RLIKE REGEXP XOR DIV MOD'"), 0);
    }

    #[test]
    fn deep_rlike_regexp_xor_chains_are_rejected_before_ast_construction() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let target = "\"public\".\"users\"";

        // PostgreSQL has no `RLIKE` / `REGEXP` / `XOR` / `DIV` / `MOD` operators, but the parser
        // accepts them as binary operators and nests one level per link, exactly like `AND` or
        // `|`, so a flat chain must be bounded before the recursive descent parser sees it.
        for link in [" RLIKE 'b'", " REGEXP 'b'", " XOR false", " DIV 1", " MOD 1"] {
            // The cap is inclusive.
            let at_cap = format!("SELECT true{}", link.repeat(MAX_SQL_OPERATOR_TOKENS));
            assert!(check_sql_input_limits(&at_cap).is_ok(), "{link}");

            // One link more is refused with the pre-parse guard's own message, which only
            // `check_sql_input_limits` produces and which runs ahead of every parse: no AST is
            // ever built from the chain, under either policy.
            let over_cap = format!("SELECT true{}", link.repeat(MAX_SQL_OPERATOR_TOKENS + 1));
            assert!(
                matches!(
                    check_sql_input_limits(&over_cap),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{link}"
            );
            for policy in [&ro, &rw] {
                assert!(
                    matches!(
                        validate_sql_statements(&over_cap, policy),
                        Err(QdxError::Query(msg)) if msg.contains("operator limit")
                    ),
                    "{link}, readonly = {}",
                    policy.readonly
                );
            }

            // The clause entry points refuse it the same way, before any statement is assembled.
            let filter = format!("true{}", link.repeat(MAX_SQL_OPERATOR_TOKENS + 1));
            assert!(
                matches!(
                    validate_sql_where_clause(&filter),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{link}"
            );
            assert!(
                matches!(
                    build_sql_browse_query(target, Some(&filter), None, 50, 0),
                    Err(QdxError::Query(msg)) if msg.contains("operator limit")
                ),
                "{link}"
            );
        }
    }

    #[test]
    fn mongo_rejects_cross_database_out_and_merge_under_every_policy() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // A `$out` / `$merge` that names a database writes outside the one the policy governs,
        // so it is refused whether or not writes are allowed, at the top level and at any depth.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$out": {"db": "other", "coll": "x"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$out": {"coll": "x", "db": "other"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": {"db": "other", "coll": "x"}}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": {"db": "other", "coll": "x"}, "on": "_id", "whenMatched": "merge", "whenNotMatched": "insert"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$match": {"status": "paid"}}, {"$merge": {"into": {"db": "other", "coll": "x"}}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$out": {"db": "other", "coll": "x"}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$merge": {"into": {"db": "other", "coll": "x"}}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"copied": [{"$merge": {"into": {"db": "other", "coll": "x"}}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$unionWith": {"coll": "more", "pipeline": [{"$facet": {"f": [{"$out": {"db": "other", "coll": "x"}}]}}]}}], "as": "items"}}]}"#,
        ] {
            for policy in [&ro, &rw] {
                let res = parse_and_validate_mongo_command(cmd, policy);
                assert!(
                    matches!(&res, Err(QdxError::Query(msg)) if msg.contains("another database")),
                    "{cmd} (readonly = {}): {res:?}",
                    policy.readonly
                );
            }
        }

        // Without a database the target is the connection's own, so only the policy decides:
        // readonly refuses every `$out` / `$merge`, a write policy allows them.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$out": "local_coll"}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$out": {"coll": "local_coll"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": "local_coll"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$merge": {"into": {"coll": "local_coll"}, "whenMatched": "replace"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$merge": {"into": "local_coll"}}], "as": "items"}}]}"#,
        ] {
            assert!(
                matches!(
                    parse_and_validate_mongo_command(cmd, &ro),
                    Err(QdxError::ReadOnlyViolation(_))
                ),
                "{cmd}"
            );
            assert!(
                parse_and_validate_mongo_command(cmd, &rw).is_ok(),
                "{cmd}"
            );
        }

        // A field merely named `db` is data, not a write target.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$match": {"db": "other"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$addFields": {"db": "other"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$match": {"db": "other"}}], "as": "items"}}]}"#,
        ] {
            assert!(
                parse_and_validate_mongo_command(cmd, &ro).is_ok(),
                "{cmd}"
            );
        }
    }

    #[test]
    fn mongo_rejects_cross_database_lookup_unionwith_and_graphlookup_under_every_policy() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // A `$lookup` / `$unionWith` / `$graphLookup` whose target names a database reaches
        // outside the database the policy governs, so it is refused whether or not writes are
        // allowed: at the top level, inside a `$lookup` / `$unionWith` sub-pipeline, and
        // inside a `$facet`.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": {"db": "other", "coll": "items"}, "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"db": "other", "from": "items", "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": {"db": "other", "coll": "items"}}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"db": "other", "coll": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$graphLookup": {"from": {"db": "other", "coll": "items"}, "startWith": "$_id", "connectFromField": "_id", "connectToField": "parent", "as": "chain"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$lookup": {"from": {"db": "other", "coll": "more"}, "as": "more"}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$unionWith": {"coll": {"db": "other", "coll": "more"}}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$lookup": {"from": "items2", "pipeline": [{"$graphLookup": {"from": {"db": "other", "coll": "more"}, "startWith": "$_id", "connectFromField": "_id", "connectToField": "parent", "as": "chain"}}], "as": "nested"}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"linked": [{"$unionWith": {"coll": {"db": "other", "coll": "items"}}}]}}]}"#,
        ] {
            for policy in [&ro, &rw] {
                let res = parse_and_validate_mongo_command(cmd, policy);
                assert!(
                    matches!(&res, Err(QdxError::Query(msg)) if msg.contains("another database")),
                    "{cmd} (readonly = {}): {res:?}",
                    policy.readonly
                );
            }
        }

        // A target in the connection's own database (a bare collection name, or a document
        // without `"db"`) stays allowed under both policies, and a field merely named `db`
        // deeper inside the stage is data, not a target.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "localField": "item_id", "foreignField": "_id", "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "let": {"db": "$db"}, "pipeline": [{"$match": {"db": "$$db"}}], "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": {"coll": "items"}, "as": "items"}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": "items"}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$addFields": {"db": "other"}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$graphLookup": {"from": "items", "startWith": "$_id", "connectFromField": "_id", "connectToField": "parent", "as": "chain"}}]}"#,
        ] {
            assert!(parse_and_validate_mongo_command(cmd, &ro).is_ok(), "{cmd}");
            assert!(parse_and_validate_mongo_command(cmd, &rw).is_ok(), "{cmd}");
        }
    }

    #[test]
    fn classify_mongo_never_marks_unknown_or_malformed_commands_as_safe_read() {
        // The recognised read commands keep their verb and stay safe reads.
        for (query, verb) in [
            (r#"{"find": "orders", "filter": {"status": "paid"}, "limit": 20}"#, "find"),
            (
                r#"{"aggregate": "orders", "pipeline": [{"$match": {"status": "paid"}}]}"#,
                "aggregate",
            ),
            (r#"{"count": "orders", "filter": {"status": "paid"}}"#, "count"),
            (r#"{"distinct": "orders", "field": "status"}"#, "distinct"),
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::SafeRead, "{query}");
            assert_eq!(classified.verb, verb, "{query}");
            assert!(classified.hazards.is_empty(), "{query}");
        }

        // Text that is not JSON fails closed; keyword evidence of a drop still escalates.
        for query in [
            "db.orders.find({})",
            "db.orders.updateMany({}, {$set: {paid: true}})",
            "this is not a command",
            "{",
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unparsable_mongo"),
                "{query}"
            );
        }
        for query in [
            "db.orders.drop()",
            "db.orders.aggregate([{$out: {db: 'other'}}])",
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{query}");
        }

        // JSON that is not a command object fails closed as well.
        for query in [
            r#""find""#,
            "42",
            "null",
            "true",
            r#"["find"]"#,
            r#"[{"find": "orders"}]"#,
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "unparsable_mongo"),
                "{query}"
            );
        }

        // A well-formed object running anything but a read command is never a safe read:
        // wire-level writes and admin commands the executor does not model, an empty object,
        // and a read command whose collection is missing or malformed.
        for query in [
            r#"{"insert": "orders", "documents": [{"a": 1}]}"#,
            r#"{"update": "orders", "updates": [{"q": {}, "u": {"$set": {"a": 1}}}]}"#,
            r#"{"delete": "orders", "deletes": [{"q": {}, "limit": 0}]}"#,
            r#"{"findAndModify": "orders", "update": {"$set": {"a": 1}}}"#,
            r#"{"create": "orders"}"#,
            r#"{"killCursors": "orders", "cursors": [0]}"#,
            r#"{}"#,
            r#"{"frobnicate": "orders"}"#,
            r#"{"find": 42}"#,
            r#"{"find": "   "}"#,
        ] {
            let classified = classify_query(DriverKind::Mongo, query, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Mutating, "{query}");
            assert_eq!(classified.verb, "mongo", "{query}");
            assert!(
                classified
                    .hazards
                    .iter()
                    .any(|hazard| hazard.code == "mongo_unknown_command"),
                "{query}"
            );
        }

        // A write command outranks an unrecognised key riding along with it, and on a prod
        // profile anything that is not a safe read asks for typed confirmation.
        let mixed = classify_query(
            DriverKind::Mongo,
            r#"{"find": "orders", "insertOne": "orders"}"#,
            EnvironmentTag::Local,
        );
        assert_eq!(mixed.risk, QueryRiskLevel::Mutating);
        assert_eq!(mixed.verb, "insertOne");
        let prod_unknown = classify_query(
            DriverKind::Mongo,
            r#"{"frobnicate": "orders"}"#,
            EnvironmentTag::Prod,
        );
        assert_eq!(prod_unknown.risk, QueryRiskLevel::Mutating);
        assert!(prod_unknown.requires_typed_confirmation);
    }

    #[test]
    fn readonly_blocks_select_into_and_data_modifying_ctes_in_every_nested_query() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };

        // A nested `Query` is a whole query: it can create a table or modify data from inside
        // a derived table, a scalar or `EXISTS` subquery, an `IN (SELECT ...)`, or a CTE, at
        // any depth. Each is refused under readonly and never classified as a safe read.
        for sql in [
            "SELECT * INTO backup_users FROM users",
            "WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted",
            "SELECT * FROM (SELECT * INTO backup_users FROM users) AS b",
            "SELECT * FROM (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted) AS d",
            "SELECT * FROM users JOIN (SELECT * INTO backup_users FROM users) AS b ON true",
            "SELECT (SELECT * INTO backup_users FROM users) AS b",
            "SELECT EXISTS (SELECT * INTO backup_users FROM users)",
            "SELECT EXISTS (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted)",
            "SELECT 1 FROM users WHERE id IN (SELECT id INTO backup_ids FROM users)",
            "WITH c AS (SELECT * FROM (SELECT * INTO backup_users FROM users) AS b) SELECT * FROM c",
            "WITH c AS (SELECT EXISTS (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted)) SELECT * FROM c",
            "SELECT * FROM (SELECT * FROM (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted) AS d) AS deep_q",
            "EXPLAIN SELECT * FROM (SELECT * INTO backup_users FROM users) AS b",
        ] {
            let res = validate_sql_statements(sql, &ro);
            assert!(
                matches!(res, Err(QdxError::ReadOnlyViolation(_))),
                "{sql}: {res:?}"
            );
            assert_eq!(
                classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::Mutating,
                "{sql}"
            );
        }

        // The nested query is judged on its own: the structural readonly walk refuses it, the
        // full readonly walk refuses it as well, and the depth-only walk of a read-write policy
        // leaves it alone, so a write profile can still run it.
        for sql in [
            "SELECT * FROM (SELECT * INTO backup_users FROM users) AS b",
            "SELECT * FROM (WITH deleted AS (DELETE FROM users RETURNING *) SELECT * FROM deleted) AS d",
        ] {
            let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql).unwrap();
            let Statement::Query(query) = &statements[0] else {
                unreachable!("{sql} parses as a single query");
            };
            assert!(ensure_query_readonly(query).is_err(), "{sql}");
            assert!(ensure_query_functions_safe(query).is_err(), "{sql}");
            assert!(ensure_query_depth_bounded(query).is_ok(), "{sql}");
            assert!(validate_sql_statements(sql, &rw).is_ok(), "{sql}");
        }

        // Plain nested reads stay readonly-safe.
        for sql in [
            "SELECT * FROM (SELECT * FROM users) AS b",
            "SELECT * FROM (WITH c AS (SELECT * FROM users) SELECT * FROM c) AS d",
            "SELECT (SELECT max(id) FROM users) AS top_id",
            "SELECT EXISTS (SELECT 1 FROM users WHERE id = 1)",
            "SELECT 1 FROM users WHERE id IN (SELECT id FROM users)",
            "WITH c AS (SELECT * FROM (SELECT * FROM users) AS b) SELECT * FROM c",
        ] {
            assert!(validate_sql_statements(sql, &ro).is_ok(), "{sql}");
            assert_eq!(
                classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
    }

    /// A `SELECT 1` query whose single projection item is `value`.
    fn query_with_literal(value: SqlValue) -> Query {
        let statements = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT 1").unwrap();
        let Some(Statement::Query(mut query)) = statements.into_iter().next() else {
            unreachable!("SELECT 1 parses as a single query");
        };
        let SetExpr::Select(select) = query.body.as_mut() else {
            unreachable!("SELECT 1 has a SELECT body");
        };
        select.projection[0] = SelectItem::UnnamedExpr(Expr::Value(value.with_empty_span()));
        *query
    }

    #[test]
    fn dollar_quote_tag_differentials_are_refused_on_input_and_rendering() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            ..ro
        };
        let target = "\"public\".\"users\"";

        // `SELECT $a$b$ $a$ , pg_sleep(1), $a$ $a$b$`: PostgreSQL ends the tag at the first
        // `$`, so the tag is `a`, the first string is `$a$b$ $a$`, and `pg_sleep(1)` is code.
        // A permissive lexer reads the tag `a$b` and takes everything after `SELECT ` as one
        // string literal. Whatever the parser makes of it, the two readings disagree on which
        // bytes are code, so the text is refused before it is parsed.
        let injected = "SELECT $a$b$ $a$ , pg_sleep(1), $a$ $a$b$";
        assert_eq!(
            sql_code_bytes(injected, false, DollarTagReading::Postgres),
            b"SELECT  , pg_sleep(1), b$"
        );
        assert_eq!(
            sql_code_bytes(injected, false, DollarTagReading::Permissive),
            b"SELECT "
        );
        assert!(matches!(
            ensure_no_dollar_quote_tag_differential(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
        ));
        for policy in [&ro, &rw] {
            assert!(
                matches!(
                    validate_sql_statements(injected, policy),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "readonly = {}",
                policy.readonly
            );
        }
        assert!(matches!(
            parse_single_readonly_query(injected),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
        ));

        // The clause entry points refuse it on the raw caller text, before a statement is
        // assembled around it.
        let clause = "note = $a$b$ $a$ OR note = $a$ $a$b$";
        assert!(matches!(
            validate_sql_where_clause(clause),
            Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
        ));
        for (filter, order_by) in [
            (Some(clause), None),
            (None, Some(clause)),
            (Some("id = 1"), Some(clause)),
        ] {
            assert!(
                matches!(
                    build_sql_browse_query(target, filter, order_by, 50, 0),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "filter = {filter:?}, order_by = {order_by:?}"
            );
        }

        // Classification parses arbitrary text; it is never labelled a safe read.
        let classified = classify_query(DriverKind::Postgres, injected, EnvironmentTag::Local);
        assert_eq!(classified.risk, QueryRiskLevel::Mutating);
        assert!(
            classified
                .hazards
                .iter()
                .any(|hazard| hazard.code == "unparsable_sql")
        );

        // Rendered SQL is held to the same rule, under both policies.
        let select_one = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT 1")
            .unwrap()
            .remove(0);
        for readonly in [true, false] {
            assert!(
                matches!(
                    ensure_rendered_statement_matches(&select_one, injected, readonly),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "readonly = {readonly}"
            );
        }

        // Valid PostgreSQL dollar-quoted strings pass: `$$` is read the same way by both
        // lexers (a tag never starts with `$`), and so is a tagged string whose content does
        // not open with tag bytes followed by `$`.
        for sql in [
            "SELECT $$hello$$",
            "SELECT $tag$hello$tag$",
            "SELECT $tag$ $b$ $tag$, $$, 1$$",
            "SELECT $tag$/*x*/$tag$::text",
            "SELECT $tag$$1$tag$",
        ] {
            assert!(ensure_no_dollar_quote_tag_differential(sql).is_ok(), "{sql}");
            for policy in [&ro, &rw] {
                assert!(
                    validate_sql_statements(sql, policy).is_ok(),
                    "{sql}, readonly = {}",
                    policy.readonly
                );
            }
        }
        for sql in [
            "SELECT a$b$c FROM t WHERE id = $1",
            "SELECT $tag$a\\'b$tag$",
            "note = $$--$$",
        ] {
            assert!(ensure_no_dollar_quote_tag_differential(sql).is_ok(), "{sql}");
        }
        assert_eq!(
            validate_sql_statements("SELECT $tag$hello$tag$", &ro).unwrap(),
            vec!["SELECT $tag$hello$tag$".to_string()]
        );
        for sql in ["SELECT $$hello$$", "SELECT $tag$hello$tag$"] {
            assert_eq!(
                classify_query(DriverKind::Postgres, sql, EnvironmentTag::Local).risk,
                QueryRiskLevel::SafeRead,
                "{sql}"
            );
        }
        assert!(
            build_sql_browse_query(target, Some("note = $tag$/*x*/$tag$"), None, 50, 0).is_ok()
        );

        // A tagged string whose content opens with tag bytes and then a `$` is ambiguous even
        // when PostgreSQL alone would read it as intended: as soon as anything follows the
        // string, the readings disagree on where it ends, so it is refused rather than betting
        // on the parser. Leading the content with any other character, or using `$$`, is
        // unambiguous.
        for sql in [
            "SELECT $tag$hello$tag$, 1",
            "SELECT $tag$$tag$::text",
            "SELECT COALESCE(name, $tag$abc$def$tag$) FROM users",
        ] {
            assert!(
                matches!(
                    validate_sql_statements(sql, &rw),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "{sql}"
            );
        }
        for sql in [
            "SELECT $tag$ hello$tag$, 1",
            "SELECT $$hello$tag$$, 1",
            "SELECT $tag$'hello'$tag$::text",
        ] {
            assert!(validate_sql_statements(sql, &rw).is_ok(), "{sql}");
        }
    }

    #[test]
    fn dollar_quoted_tags_are_judged_again_in_the_parsed_tree() {
        // A tag is valid when empty, or a letter or underscore followed by letters, digits,
        // and underscores; `$` or anything else in it means a more permissive lexer read it.
        for tag in [
            None,
            Some(String::new()),
            Some("_".to_string()),
            Some("a1_B".to_string()),
        ] {
            let literal = SqlValue::DollarQuotedString(DollarQuotedString {
                value: "x".to_string(),
                tag,
            });
            assert!(ensure_dollar_quoted_tags_valid(&literal).is_ok());
        }
        for tag in ["a$b", "$", "$a", "1abc", "a-b", "tag ", "é"] {
            let literal = SqlValue::DollarQuotedString(DollarQuotedString {
                value: "x".to_string(),
                tag: Some(tag.to_string()),
            });
            assert!(
                matches!(
                    ensure_dollar_quoted_tags_valid(&literal),
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "{tag:?}"
            );
        }

        // Every walk of a query reaches its literals, so a parsed tag containing `$` is refused
        // under a readonly policy and, with its own message rather than the nesting error,
        // under a read-write one. In practice neither walk sees one: the pre-parse guard
        // refuses the text first.
        let injected = query_with_literal(SqlValue::DollarQuotedString(DollarQuotedString {
            value: " $a$ , pg_sleep(1), $a$ ".to_string(),
            tag: Some("a$b".to_string()),
        }));
        for result in [
            ensure_query_readonly(&injected),
            ensure_query_functions_safe(&injected),
            ensure_query_depth_bounded(&injected),
        ] {
            assert!(
                matches!(
                    &result,
                    Err(QdxError::ReadOnlyViolation(msg)) if msg.contains("dollar")
                ),
                "{result:?}"
            );
        }

        // Parsed from text, a valid tag passes the same walks.
        let statements = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT $tag$hello$tag$").unwrap();
        let Statement::Query(parsed) = &statements[0] else {
            unreachable!("parses as a single query");
        };
        assert!(ensure_query_readonly(parsed).is_ok());
        assert!(ensure_query_depth_bounded(parsed).is_ok());
    }

    #[test]
    fn mongo_input_limit_rejects_oversized_commands_before_json_parsing() {
        let policy = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        assert_eq!(MAX_MONGO_INPUT_BYTES, MAX_SQL_INPUT_BYTES);
        let command = |padding: usize| {
            format!(
                r#"{{"find": "orders", "filter": {{"pad": "{}"}}}}"#,
                "x".repeat(padding)
            )
        };
        let fixed = command(0).len();

        // The cap is inclusive: a command exactly at it is parsed and validated as usual.
        let at_cap = command(MAX_MONGO_INPUT_BYTES - fixed);
        assert_eq!(at_cap.len(), MAX_MONGO_INPUT_BYTES);
        assert!(parse_and_validate_mongo_command(&at_cap, &policy).is_ok());

        // One byte past it is refused with the size message, whether or not it is valid JSON:
        // the check runs before the JSON parser, which would otherwise report a syntax error.
        let over_cap = command(MAX_MONGO_INPUT_BYTES - fixed + 1);
        assert_eq!(over_cap.len(), MAX_MONGO_INPUT_BYTES + 1);
        assert!(matches!(
            parse_and_validate_mongo_command(&over_cap, &policy),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));
        let not_json = "x".repeat(MAX_MONGO_INPUT_BYTES + 1);
        assert!(matches!(
            parse_and_validate_mongo_command(&not_json, &policy),
            Err(QdxError::Query(msg)) if msg.contains("input limit")
        ));

        // Surrounding whitespace is trimmed first, so only the command itself counts.
        let padded = format!(" \n{at_cap}\n ");
        assert!(parse_and_validate_mongo_command(&padded, &policy).is_ok());
    }

    #[test]
    fn mongo_blocks_bulk_write_stage_in_readonly_and_cross_db_writes() {
        let ro = ExecutionPolicy {
            readonly: true,
            max_rows: 100,
            timeout_ms: 5000,
        };
        let rw = ExecutionPolicy {
            readonly: false,
            max_rows: 100,
            timeout_ms: 5000,
        };

        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"ops": []}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$lookup": {"from": "items", "pipeline": [{"$bulkWrite": {"ops": []}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$unionWith": {"coll": "items", "pipeline": [{"$bulkWrite": {"ops": []}}]}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$facet": {"a": [{"$bulkWrite": {"ops": []}}]}}]}"#,
        ] {
            let err = parse_and_validate_mongo_command(cmd, &ro).unwrap_err();
            assert!(
                matches!(err, QdxError::ReadOnlyViolation(ref msg) if msg.contains("$bulkWrite")),
                "expected ReadOnlyViolation for {cmd}, got {err:?}"
            );
            let classified = classify_query(DriverKind::Mongo, cmd, EnvironmentTag::Local);
            assert_eq!(classified.risk, QueryRiskLevel::Destructive, "{cmd}");
        }

        // Non-JSON mentioning `$bulkWrite` fails closed as Destructive.
        assert_eq!(
            classify_query(
                DriverKind::Mongo,
                "db.orders.aggregate([{$bulkWrite: {}}])",
                EnvironmentTag::Local
            )
            .risk,
            QueryRiskLevel::Destructive
        );

        // Cross-database `$bulkWrite` (`db`, `ns`, `nsInfo`) is refused under both policies.
        for cmd in [
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"db": "other", "ops": []}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"ns": "other.users", "ops": []}}]}"#,
            r#"{"aggregate": "orders", "pipeline": [{"$bulkWrite": {"nsInfo": [{"ns": "other.users"}], "ops": []}}]}"#,
        ] {
            for policy in [&ro, &rw] {
                let err = parse_and_validate_mongo_command(cmd, policy).unwrap_err();
                assert!(
                    matches!(err, QdxError::Query(ref msg) if msg.contains("$bulkWrite")),
                    "expected Query error for {cmd} (readonly={}), got {err:?}",
                    policy.readonly
                );
            }
        }
    }
}
