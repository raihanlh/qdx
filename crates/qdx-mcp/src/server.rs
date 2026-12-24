use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use qdx_core::export::neutralize_spreadsheet_cell;
use qdx_core::history::redact_sql_literals;
use qdx_core::{
    ActivityLogStore, BrowseRequest, ConnectionManager, ConnectionProfile, CreateDraftRequest,
    DataValue, DraftStore, DriverKind, EnvironmentTag, ExecutionPolicy, HistoryStore,
    MAX_SQL_INPUT_BYTES, MCP_DEFAULT_MAX_ROWS, MCP_HARD_MAX_ROWS, MCP_SAMPLE_HARD_MAX_ROWS,
    ProfileStore, QdxError, QueryHistoryRecord, QueryResult, QueryRiskLevel, SanitizedProfile,
    SavedQueryStore, classify_query, format_query as core_format_query,
    substitute_named_params_bounded,
};
use rmcp::{
    ErrorData as McpError, RoleServer, ServerHandler,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{
        ListResourceTemplatesResult, ListResourcesResult, PaginatedRequestParams,
        ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, Resource,
        ResourceContents, ResourceTemplate, ServerCapabilities, ServerConfig,
    },
    schemars,
    service::RequestContext,
    tool, tool_handler, tool_router,
};
use serde::Deserialize;

use crate::McpServerConfig;

/// MCP server exposing safe, read-only database introspection, query planning,
/// in-memory exports, and human-reviewed `draft_query` creation over `rmcp`.
#[derive(Clone)]
pub struct QdxMcpServer {
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
    drafts: Arc<DraftStore>,
    saved_queries: Arc<SavedQueryStore>,
    history: Arc<HistoryStore>,
    activity: Arc<ActivityLogStore>,
    config: McpServerConfig,
    allowed: Option<HashSet<String>>,
    pub(crate) tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ConnectionParam {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DescribeObjectParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(
        description = "Target table, view, or collection (e.g. 'users', 'public.users', or 'analytics.events')"
    )]
    pub object: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SuggestJoinsParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(description = "Optional namespace/schema filter")]
    pub namespace: Option<String>,
    #[schemars(description = "Optional table/collection name filter")]
    pub object: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct RunQueryParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(
        description = "Read-only SQL query (PostgreSQL) or JSON command (MongoDB find/aggregate/count/distinct)"
    )]
    pub query: String,
    #[schemars(description = "Optional named `:param` bindings")]
    pub params: Option<BTreeMap<String, String>>,
    #[schemars(description = "Optional row cap (default 100, maximum 1000)")]
    pub max_rows: Option<usize>,
    #[schemars(description = "Optional timeout in milliseconds (default 10000, maximum 60000)")]
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ExplainQueryParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(
        description = "SQL query or MongoDB JSON command to inspect (never executes ANALYZE)"
    )]
    pub query: String,
    #[schemars(description = "Optional named `:param` bindings")]
    pub params: Option<BTreeMap<String, String>>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct SampleRowsParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(description = "Target table, view, or collection (e.g. 'users' or 'public.users')")]
    pub object: String,
    #[schemars(description = "Number of rows/documents to sample (default 10, hard cap 50)")]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct CountRowsParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(description = "Target table, view, or collection")]
    pub object: String,
    #[schemars(description = "Optional SQL WHERE expression or MongoDB JSON filter object")]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FormatQueryParams {
    #[schemars(description = "Target driver (`postgres` or `mongo`)")]
    pub driver: String,
    #[schemars(description = "SQL or MongoDB JSON query text to format")]
    pub query: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct ExportQueryResultParams {
    #[schemars(description = "Name of a configured qdx connection profile")]
    pub connection: String,
    #[schemars(description = "Read-only SQL or MongoDB query to run and format in-memory")]
    pub query: String,
    #[schemars(description = "Output format: `json`, `jsonl`, `csv`, or `markdown`")]
    pub format: String,
    #[schemars(description = "Optional named `:param` bindings")]
    pub params: Option<BTreeMap<String, String>>,
    #[schemars(description = "Optional row cap (default 100, maximum 1000)")]
    pub max_rows: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct OptionalConnectionFilterParams {
    #[schemars(description = "Optional connection profile name filter")]
    pub connection: Option<String>,
    #[schemars(description = "Optional maximum entries to return (default 25, max 200)")]
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DraftQueryParams {
    #[schemars(description = "Target connection profile name")]
    pub connection: String,
    #[schemars(description = "Short human-readable title for the draft tab")]
    pub title: String,
    #[schemars(description = "Proposed SQL or MongoDB command for human inspection")]
    pub query: String,
    #[schemars(description = "Agent rationale explaining what this query does and why")]
    pub rationale: String,
    #[schemars(description = "Optional named `:param` bindings")]
    pub params: Option<BTreeMap<String, String>>,
}

#[tool_router]
impl QdxMcpServer {
    #[must_use]
    pub fn new(
        store: Arc<ProfileStore>,
        manager: Arc<ConnectionManager>,
        config: McpServerConfig,
    ) -> Self {
        let dir = store.config_dir();
        let drafts = Arc::new(DraftStore::with_dir(dir));
        let saved_queries = Arc::new(SavedQueryStore::with_dir(dir));
        let history = Arc::new(HistoryStore::with_dir(dir));
        let activity = Arc::new(ActivityLogStore::with_dir(dir));
        Self::with_stores(
            store,
            manager,
            drafts,
            saved_queries,
            history,
            activity,
            config,
        )
    }

    #[must_use]
    pub fn with_stores(
        store: Arc<ProfileStore>,
        manager: Arc<ConnectionManager>,
        drafts: Arc<DraftStore>,
        saved_queries: Arc<SavedQueryStore>,
        history: Arc<HistoryStore>,
        activity: Arc<ActivityLogStore>,
        config: McpServerConfig,
    ) -> Self {
        let allowed = if config.connections.is_empty() {
            None
        } else {
            Some(config.connections.iter().cloned().collect())
        };
        Self {
            store,
            manager,
            drafts,
            saved_queries,
            history,
            activity,
            config,
            allowed,
            tool_router: Self::tool_router(),
        }
    }

    #[must_use]
    pub fn activity_store(&self) -> &Arc<ActivityLogStore> {
        &self.activity
    }

    async fn tracked<F, Fut>(
        &self,
        tool_name: &str,
        target: Option<String>,
        fut: F,
    ) -> Result<String, McpError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<String, McpError>>,
    {
        let start = Instant::now();
        let res = fut().await;
        let latency = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let note = res.as_ref().err().map(|e| e.message.to_string());
        let _ = self
            .activity
            .record(tool_name, target, res.is_ok(), latency, note);
        res
    }

    fn ensure_allowed(&self, connection: &str) -> Result<ConnectionProfile, McpError> {
        if let Some(allowset) = &self.allowed
            && !allowset.contains(connection)
        {
            return Err(McpError::invalid_params(
                format!("connection '{connection}' is not enabled for this MCP session"),
                None,
            ));
        }
        self.store.get_profile(connection).map_err(map_qdx_error)
    }

    fn list_allowed_profiles(&self) -> Result<Vec<SanitizedProfile>, McpError> {
        let profiles = self.store.list_profiles().map_err(map_qdx_error)?;
        Ok(profiles
            .into_iter()
            .filter(|p| {
                self.allowed
                    .as_ref()
                    .is_none_or(|set| set.contains(&p.name))
            })
            .map(|p| SanitizedProfile::from(&p))
            .collect())
    }

    #[tool(
        name = "list_connections",
        description = "List configured qdx database connection profiles (sanitized metadata only; never returns passwords, tokens, or raw URIs).",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn list_connections(&self) -> Result<String, McpError> {
        self.tracked("list_connections", None, || async {
            let sanitized = self.list_allowed_profiles()?;
            serde_json::to_string_pretty(&sanitized)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "test_connection",
        description = "Ping a configured connection profile and return database server version and latency in milliseconds.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn test_connection(
        &self,
        Parameters(params): Parameters<ConnectionParam>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("test_connection", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let secret = self
                .store
                .resolve_secret(&params.connection)
                .map_err(map_qdx_error)?;
            let health = self
                .manager
                .test_profile(&profile, &secret)
                .await
                .map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&health)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "list_schemas",
        description = "List schemas/databases and their tables, views, or collections for a connection.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn list_schemas(
        &self,
        Parameters(params): Parameters<ConnectionParam>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("list_schemas", Some(target), || async {
            let _ = self.ensure_allowed(&params.connection)?;
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let tree = driver.introspect_schema().await.map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&tree)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "describe_object",
        description = "Describe columns, types, primary/foreign keys, and indexes (PostgreSQL) or sampled fields and indexes (MongoDB) for a table or collection.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn describe_object(
        &self,
        Parameters(params): Parameters<DescribeObjectParams>,
    ) -> Result<String, McpError> {
        let target = format!("{}:{}", params.connection, params.object);
        self.tracked("describe_object", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let (ns, name) = split_object_name(&params.object, &profile)?;
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let schema = driver
                .describe_object(&ns, &name)
                .await
                .map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&schema)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "suggest_joins",
        description = "Discover foreign-key relationships (PostgreSQL) or reference fields (MongoDB) to assist multi-table JOIN / $lookup queries.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn suggest_joins(
        &self,
        Parameters(params): Parameters<SuggestJoinsParams>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("suggest_joins", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            // A MongoDB `namespace` filter selects a database: keep it inside the profile's.
            if let Some(namespace) = params.namespace.as_deref().filter(|ns| !ns.is_empty()) {
                ensure_namespace_allowed(&profile, namespace)?;
            }
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let suggestions = driver
                .suggest_joins(params.namespace.as_deref(), params.object.as_deref())
                .await
                .map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&suggestions)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "get_object_stats",
        description = "Return estimated row/document counts and table/collection/index storage sizes without scanning rows.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn get_object_stats(
        &self,
        Parameters(params): Parameters<DescribeObjectParams>,
    ) -> Result<String, McpError> {
        let target = format!("{}:{}", params.connection, params.object);
        self.tracked("get_object_stats", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let (ns, name) = split_object_name(&params.object, &profile)?;
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let stats = driver
                .object_stats(&ns, &name)
                .await
                .map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&stats)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "run_query",
        description = "Execute a read-only SQL (SELECT / WITH ... SELECT) or MongoDB (find/aggregate/count/distinct) query with optional `:params` and bounded row cap (max 1000).",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn run_query(
        &self,
        Parameters(params): Parameters<RunQueryParams>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("run_query", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let requested_rows = params
                .max_rows
                .unwrap_or(self.config.default_max_rows.unwrap_or(MCP_DEFAULT_MAX_ROWS))
                .clamp(1, MCP_HARD_MAX_ROWS);
            let requested_timeout = params.timeout_ms.or(self.config.default_timeout_ms);
            let policy =
                ExecutionPolicy::for_mcp(&profile, Some(requested_rows), requested_timeout);

            let rendered_query = apply_params(&params.query, params.params.as_ref())?;

            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let results = driver
                .execute_query(&rendered_query, &policy)
                .await
                .map_err(map_qdx_error)?;

            let payload: Vec<serde_json::Value> = results
                .into_iter()
                .map(|res| {
                    let records = res.to_json_records();
                    serde_json::json!({
                        "statement_index": res.statement_index,
                        "elapsed_ms": res.elapsed_ms,
                        "row_count": records.len(),
                        "rows": records,
                        "warnings": res.warnings,
                    })
                })
                .collect();

            serde_json::to_string_pretty(&payload)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "explain_query",
        description = "Inspect the execution plan (EXPLAIN FORMAT JSON / MongoDB .explain()) without ANALYZE or data side-effects.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn explain_query(
        &self,
        Parameters(params): Parameters<ExplainQueryParams>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("explain_query", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let policy = ExecutionPolicy::for_mcp(&profile, None, self.config.default_timeout_ms);
            let rendered_query = apply_params(&params.query, params.params.as_ref())?;
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            // ANALYZE is permanently disabled on MCP to prevent any side-effect execution.
            let plan = driver
                .explain_query(&rendered_query, false, &policy)
                .await
                .map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&plan)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "sample_rows",
        description = "Fetch a small sample of rows or documents from a table or collection (hard-capped at 50 rows).",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn sample_rows(
        &self,
        Parameters(params): Parameters<SampleRowsParams>,
    ) -> Result<String, McpError> {
        let target = format!("{}:{}", params.connection, params.object);
        self.tracked("sample_rows", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let (ns, name) = split_object_name(&params.object, &profile)?;
            let limit = params
                .limit
                .unwrap_or(10)
                .clamp(1, MCP_SAMPLE_HARD_MAX_ROWS);
            let policy =
                ExecutionPolicy::for_mcp(&profile, Some(limit), self.config.default_timeout_ms);

            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let res = driver
                .browse_object(
                    &BrowseRequest {
                        namespace: ns,
                        container: name,
                        filter: None,
                        order_by: None,
                        limit,
                        offset: 0,
                    },
                    &policy,
                )
                .await
                .map_err(map_qdx_error)?;

            let records = res.to_json_records();
            let payload = serde_json::json!({
                "elapsed_ms": res.elapsed_ms,
                "row_count": records.len(),
                "rows": records,
            });
            serde_json::to_string_pretty(&payload)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "count_rows",
        description = "Return a filtered row or document count for a table or collection under read-only timeout guardrails.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn count_rows(
        &self,
        Parameters(params): Parameters<CountRowsParams>,
    ) -> Result<String, McpError> {
        let target = format!("{}:{}", params.connection, params.object);
        self.tracked("count_rows", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let (ns, name) = split_object_name(&params.object, &profile)?;
            let policy = ExecutionPolicy::for_mcp(&profile, None, self.config.default_timeout_ms);
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let count = driver
                .count_rows(&ns, &name, params.filter.as_deref(), &policy)
                .await
                .map_err(map_qdx_error)?;
            serde_json::to_string_pretty(&serde_json::json!({
                "object": format!("{ns}.{name}"),
                "count": count,
            }))
            .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "format_query",
        description = "Format SQL or MongoDB JSON query text cleanly in-memory without touching any database or filesystem.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn format_query(
        &self,
        Parameters(params): Parameters<FormatQueryParams>,
    ) -> Result<String, McpError> {
        self.tracked("format_query", Some(params.driver.clone()), || async {
            let driver: DriverKind = params.driver.parse().map_err(map_qdx_error)?;
            let formatted = core_format_query(driver, &params.query).map_err(map_qdx_error)?;
            Ok(formatted)
        })
        .await
    }

    #[tool(
        name = "export_query_result",
        description = "Execute a read-only query and return bounded results formatted in-memory as json, jsonl, csv, or markdown (never writes to disk).",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn export_query_result(
        &self,
        Parameters(params): Parameters<ExportQueryResultParams>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("export_query_result", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let requested_rows = params
                .max_rows
                .unwrap_or(self.config.default_max_rows.unwrap_or(MCP_DEFAULT_MAX_ROWS))
                .clamp(1, MCP_HARD_MAX_ROWS);
            let policy = ExecutionPolicy::for_mcp(
                &profile,
                Some(requested_rows),
                self.config.default_timeout_ms,
            );
            let rendered_query = apply_params(&params.query, params.params.as_ref())?;

            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let results = driver
                .execute_query(&rendered_query, &policy)
                .await
                .map_err(map_qdx_error)?;
            let first = results
                .first()
                .ok_or_else(|| McpError::invalid_params("query produced no result set", None))?;
            format_result_in_memory(first, &params.format)
        })
        .await
    }

    #[tool(
        name = "list_saved_queries",
        description = "List user-saved query snippets and named parameter templates (private notes are stripped).",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn list_saved_queries(
        &self,
        Parameters(params): Parameters<OptionalConnectionFilterParams>,
    ) -> Result<String, McpError> {
        self.tracked("list_saved_queries", params.connection.clone(), || async {
            if let Some(conn) = &params.connection {
                let _ = self.ensure_allowed(conn)?;
            }
            let items = self
                .saved_queries
                .list_for_mcp(params.connection.as_deref())
                .map_err(map_qdx_error)?;
            let filtered: Vec<_> = items
                .into_iter()
                .filter(|q| match self.allowed.as_ref() {
                    None => true,
                    // Under an allowlist only queries bound to an allowed connection are
                    // exposed; one saved without a connection belongs to none of them.
                    Some(set) => q.connection.as_deref().is_some_and(|c| set.contains(c)),
                })
                .collect();
            serde_json::to_string_pretty(&filtered)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "list_query_history",
        description = "List recent query history entries across permitted connections.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn list_query_history(
        &self,
        Parameters(params): Parameters<OptionalConnectionFilterParams>,
    ) -> Result<String, McpError> {
        self.tracked("list_query_history", params.connection.clone(), || async {
            if let Some(conn) = &params.connection {
                let _ = self.ensure_allowed(conn)?;
            }
            let limit = params.limit.unwrap_or(25).clamp(1, 200);
            let entries = self
                .history
                .list_recent(params.connection.as_deref(), limit)
                .map_err(map_qdx_error)?;
            let filtered: Vec<_> = entries
                .into_iter()
                .filter(|e| {
                    // Only statements confirmed to be reads reach MCP clients, never DDL/DML,
                    // even redacted. Legacy entries without the flag are classified again
                    // from their stored text instead of being trusted.
                    is_confirmed_read(e)
                        && self
                            .allowed
                            .as_ref()
                            .is_none_or(|set| set.contains(&e.connection))
                })
                .map(|mut entry| {
                    // A legacy entry predates the flag and may predate the recorder's literal
                    // redaction as well, so it is redacted here once its text has been
                    // verified above to be a read. Flagged entries are served as recorded.
                    if entry.is_safe_read.is_none() {
                        entry.query = redact_sql_literals(&entry.query);
                    }
                    entry
                })
                .collect();
            serde_json::to_string_pretty(&filtered)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "draft_query",
        description = "Create a local, user-reviewable query draft (with risk classification and detected hazards) that opens in the qdx UI/CLI. Never executes the query.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn draft_query(
        &self,
        Parameters(params): Parameters<DraftQueryParams>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("draft_query", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let draft = self
                .drafts
                .create(
                    &profile,
                    CreateDraftRequest {
                        title: params.title,
                        query: params.query,
                        params: params.params.unwrap_or_default(),
                        rationale: params.rationale,
                    },
                )
                .map_err(map_draft_error)?;
            serde_json::to_string_pretty(&draft)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }
    pub(crate) async fn read_resource_text(&self, uri: &str) -> Result<String, McpError> {
        if uri == "qdx://connections" {
            let profiles = self.list_allowed_profiles()?;
            return serde_json::to_string_pretty(&profiles)
                .map_err(|err| McpError::internal_error(err.to_string(), None));
        }

        if uri == "qdx://drafts" {
            let pending = self.drafts.list(true).map_err(map_qdx_error)?;
            let filtered: Vec<_> = pending
                .into_iter()
                .filter(|d| {
                    self.allowed
                        .as_ref()
                        .is_none_or(|set| set.contains(&d.connection))
                })
                .collect();
            return serde_json::to_string_pretty(&filtered)
                .map_err(|err| McpError::internal_error(err.to_string(), None));
        }

        if let Some(rest) = uri.strip_prefix("qdx://schema/")
            && let Some((conn, obj)) = rest.split_once('/')
            && !conn.is_empty()
            && !obj.is_empty()
        {
            let profile = self.ensure_allowed(conn)?;
            let (ns, name) = split_object_name(obj, &profile)?;
            let driver = self
                .manager
                .get_or_connect(conn)
                .await
                .map_err(map_qdx_error)?;
            let schema = driver
                .describe_object(&ns, &name)
                .await
                .map_err(map_qdx_error)?;
            return serde_json::to_string_pretty(&schema)
                .map_err(|err| McpError::internal_error(err.to_string(), None));
        }

        Err(McpError::resource_not_found(
            format!("unknown qdx resource URI: {uri}"),
            None,
        ))
    }

    /// `read_resource` body, recorded in the activity log like every tool call: a resource
    /// read introspects the same databases and returns the same local data as the tools.
    pub(crate) async fn read_resource_tracked(&self, uri: &str) -> Result<String, McpError> {
        let target = Some(uri.to_string());
        self.tracked("read_resource", target, || self.read_resource_text(uri)).await
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for QdxMcpServer {
    fn get_info(&self) -> ServerConfig {
        let capabilities = ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .build();
        ServerConfig::new(capabilities).with_instructions(
            "qdx MCP server (safe-tools-only): safely inspect schemas, foreign keys, stats, sample rows, explain plans, read-only queries, and draft human-reviewed queries against configured PostgreSQL and MongoDB profiles.",
        )
    }

    async fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        let connections = Resource::new("qdx://connections", "Configured Connections")
            .with_description("Sanitized JSON summary of configured qdx connection profiles")
            .with_mime_type("application/json");
        let drafts = Resource::new("qdx://drafts", "Pending Query Drafts")
            .with_description("Pending MCP-created query drafts awaiting human review in UI/CLI")
            .with_mime_type("application/json");
        Ok(ListResourcesResult::with_all_items(vec![
            connections,
            drafts,
        ]))
    }

    async fn list_resource_templates(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        let template = ResourceTemplate::new("qdx://schema/{connection}/{object}", "Object Schema")
            .with_description("Live schema/DDL summary for a table, view, or collection")
            .with_mime_type("application/json");
        Ok(ListResourceTemplatesResult::with_all_items(vec![template]))
    }

    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        let body = self.read_resource_tracked(request.uri.as_str()).await?;
        let contents = ResourceContents::text(body, request.uri).with_mime_type("application/json");
        Ok(ReadResourceResult::new(vec![contents]).into())
    }
}

/// Most named `:param` bindings one MCP query may carry.
const MAX_MCP_QUERY_PARAMS: usize = 64;

/// Longest a single parameter name or value may be, in bytes.
const MAX_MCP_PARAM_VALUE_BYTES: usize = 16 * 1024;

/// Renders a client's query with its named `:param` bindings for `run_query`, `explain_query`
/// and `export_query_result`. Every input is bounded before anything is rendered (the query by
/// [`MAX_SQL_INPUT_BYTES`], the bindings by [`MAX_MCP_QUERY_PARAMS`] and
/// [`MAX_MCP_PARAM_VALUE_BYTES`]) and the rendering is itself capped at [`MAX_SQL_INPUT_BYTES`]:
/// a value is written once per placeholder that names it, so a short query repeating one
/// placeholder could otherwise expand into a statement far beyond what a client may send.
fn apply_params(query: &str, params: Option<&BTreeMap<String, String>>) -> Result<String, McpError> {
    if query.len() > MAX_SQL_INPUT_BYTES {
        return Err(McpError::invalid_params(
            format!(
                "query is {} bytes; the maximum is {MAX_SQL_INPUT_BYTES}",
                query.len()
            ),
            None,
        ));
    }
    let Some(bindings) = params.filter(|bindings| !bindings.is_empty()) else {
        return Ok(query.to_string());
    };
    if bindings.len() > MAX_MCP_QUERY_PARAMS {
        return Err(McpError::invalid_params(
            format!(
                "query has {} parameters; the maximum is {MAX_MCP_QUERY_PARAMS}",
                bindings.len()
            ),
            None,
        ));
    }
    if let Some(name) = bindings
        .keys()
        .find(|name| name.len() > MAX_MCP_PARAM_VALUE_BYTES)
    {
        return Err(McpError::invalid_params(
            format!(
                "parameter name is {} bytes; the maximum is {MAX_MCP_PARAM_VALUE_BYTES}",
                name.len()
            ),
            None,
        ));
    }
    if let Some((name, value)) = bindings
        .iter()
        .find(|(_, value)| value.len() > MAX_MCP_PARAM_VALUE_BYTES)
    {
        return Err(McpError::invalid_params(
            format!(
                "value of parameter '{name}' is {} bytes; the maximum is {MAX_MCP_PARAM_VALUE_BYTES}",
                value.len()
            ),
            None,
        ));
    }

    let map: HashMap<String, String> = bindings
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    substitute_named_params_bounded(query, &map, MAX_SQL_INPUT_BYTES).map_err(map_qdx_error)
}

fn format_result_in_memory(result: &QueryResult, format: &str) -> Result<String, McpError> {
    let records = result.to_json_records();
    match format.trim().to_ascii_lowercase().as_str() {
        "json" => serde_json::to_string_pretty(&records)
            .map_err(|err| McpError::internal_error(err.to_string(), None)),
        "jsonl" | "ndjson" => {
            let mut out = String::new();
            for rec in &records {
                let line = serde_json::to_string(rec)
                    .map_err(|err| McpError::internal_error(err.to_string(), None))?;
                out.push_str(&line);
                out.push('\n');
            }
            Ok(out)
        }
        "csv" => {
            let Some(tab) = result.as_tabular() else {
                return serde_json::to_string_pretty(&records)
                    .map_err(|err| McpError::internal_error(err.to_string(), None));
            };
            let mut wtr = csv::Writer::from_writer(Vec::new());
            // Neutralise every text cell (and header) so a value such as `=HYPERLINK(...)`
            // cannot execute as a formula when the CSV is opened in a spreadsheet.
            let headers: Vec<String> = tab
                .columns
                .iter()
                .map(|c| neutralize_spreadsheet_cell(&c.name).into_owned())
                .collect();
            wtr.write_record(&headers)
                .map_err(|err| McpError::internal_error(err.to_string(), None))?;
            for row in &tab.rows {
                let cells: Vec<String> = row.iter().map(csv_cell).collect();
                wtr.write_record(&cells)
                    .map_err(|err| McpError::internal_error(err.to_string(), None))?;
            }
            let bytes = wtr
                .into_inner()
                .map_err(|err| McpError::internal_error(err.to_string(), None))?;
            String::from_utf8(bytes).map_err(|err| McpError::internal_error(err.to_string(), None))
        }
        "markdown" | "md" => {
            let Some(tab) = result.as_tabular() else {
                return serde_json::to_string_pretty(&records)
                    .map_err(|err| McpError::internal_error(err.to_string(), None));
            };
            if tab.columns.is_empty() {
                return Ok("(0 columns)".into());
            }
            let mut out = String::from("| ");
            for c in &tab.columns {
                out.push_str(&escape_markdown_cell(&c.name));
                out.push_str(" | ");
            }
            out.push('\n');
            out.push_str("| ");
            for _ in &tab.columns {
                out.push_str("--- | ");
            }
            out.push('\n');
            for row in &tab.rows {
                out.push_str("| ");
                for cell in row {
                    out.push_str(&escape_markdown_cell(&cell.to_display_string()));
                    out.push_str(" | ");
                }
                out.push('\n');
            }
            Ok(out)
        }
        other => Err(McpError::invalid_params(
            format!("unsupported export format '{other}'; expected json, jsonl, csv, or markdown"),
            None,
        )),
    }
}

/// Escapes a Markdown table cell so database text renders as literal content instead of
/// markup, with the same rules as the on-disk export (`qdx_core::export`'s private
/// `escape_markdown_cell`). `&` is escaped first so the entities introduced for `<` and `>`
/// are not double-escaped; backslashes are escaped before any backslash escape is introduced;
/// a bare carriage return or line feed becomes `<br>` once `\r\n` pairs are handled. The link
/// and image characters (`!`, `[`, `]`, `(`, `)`) are escaped so database text can never form
/// a `[text](url)` link or an `![alt](url)` image that a client's renderer would follow or
/// fetch.
fn escape_markdown_cell(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('!', "\\!")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('(', "\\(")
        .replace(')', "\\)")
        .replace("\r\n", "<br>")
        .replace('\r', "<br>")
        .replace('\n', "<br>")
}

/// Renders one CSV cell. Text-like values (strings, timestamps, UUIDs, ObjectIds) are
/// neutralised against spreadsheet formula injection; NULLs, booleans, numbers, binary blobs
/// and JSON are written verbatim because their display form is fixed (so negative numbers
/// and the `-` NULL marker stay numeric).
fn csv_cell(value: &DataValue) -> String {
    match value {
        DataValue::String(s)
        | DataValue::Timestamp(s)
        | DataValue::Uuid(s)
        | DataValue::ObjectId(s) => neutralize_spreadsheet_cell(s).into_owned(),
        other => other.to_display_string(),
    }
}

/// Splits an MCP object reference (`name` or `namespace.name`) into the namespace and object
/// the driver should target, keeping the namespace inside the profile's allowed databases.
fn split_object_name(
    object: &str,
    profile: &ConnectionProfile,
) -> Result<(String, String), McpError> {
    let (namespace, name) = if let Some((ns, name)) = object.split_once('.') {
        (ns.to_string(), name.to_string())
    } else {
        let default_ns = match profile.driver {
            DriverKind::Postgres => "public".to_string(),
            DriverKind::Mongo => profile
                .database
                .clone()
                .unwrap_or_else(|| MONGO_DEFAULT_DATABASE.to_string()),
        };
        (default_ns, object.to_string())
    };
    ensure_namespace_allowed(profile, &namespace)?;
    Ok((namespace, name))
}

/// Database a MongoDB profile connects to when neither the profile nor its URI names one: the
/// driver's default, which `run_query` targets.
const MONGO_DEFAULT_DATABASE: &str = "test";

/// For MongoDB profiles the namespace is a database name: a profile must not be used to reach
/// any other database on the same server, which would run with the profile's credentials.
/// A profile saved without a database still connects to the driver's default one
/// ([`MONGO_DEFAULT_DATABASE`]), exactly as `run_query` does, so that is its boundary.
/// `show_all_databases` opts out of the boundary.
fn ensure_namespace_allowed(profile: &ConnectionProfile, namespace: &str) -> Result<(), McpError> {
    if profile.driver != DriverKind::Mongo || profile.show_all_databases {
        return Ok(());
    }
    let database = profile.database.as_deref().unwrap_or(MONGO_DEFAULT_DATABASE);
    if namespace == database {
        return Ok(());
    }
    Err(McpError::invalid_params(
        format!(
            "namespace '{namespace}' is outside the database '{database}' allowed for connection '{}'",
            profile.name
        ),
        None,
    ))
}

/// `true` only for a history entry known to be a read-only statement: by the flag written
/// when it was recorded, or for a legacy entry without one by classifying the text again.
fn is_confirmed_read(entry: &QueryHistoryRecord) -> bool {
    entry.is_safe_read.unwrap_or_else(|| {
        // The risk level does not depend on the environment tag, as in `HistoryStore::record`.
        let risk = classify_query(entry.driver, &entry.query, EnvironmentTag::Local).risk;
        risk == QueryRiskLevel::SafeRead
    })
}

/// Draft validation errors (empty fields, oversized values, too many parameters or the
/// pending draft cap) are caused by the request, so they surface as invalid params.
fn map_draft_error(err: QdxError) -> McpError {
    match err {
        QdxError::Query(message) => McpError::invalid_params(message, None),
        other => map_qdx_error(other),
    }
}

fn map_qdx_error(err: QdxError) -> McpError {
    match err {
        QdxError::ProfileNotFound(_)
        | QdxError::InvalidProfileName(_)
        | QdxError::InvalidUri(_)
        | QdxError::ReadOnlyViolation(_)
        | QdxError::UnsupportedDriver(_)
        | QdxError::Config(_) => McpError::invalid_params(err.to_string(), None),
        other => McpError::internal_error(other.to_string(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{
        AddProfileRequest, ColumnMeta, DriverRegistry, EnvironmentTag, HistoryStore,
        MemorySecretStore, QueryResultKind, SaveQueryRequest, SavedQueryStore, SecretString,
        TabularResult,
    };
    use rmcp::model::ErrorCode;
    use tempfile::TempDir;

    fn add_profile(
        store: &ProfileStore,
        name: &str,
        driver: DriverKind,
        uri: &str,
        show_all_databases: bool,
    ) -> ConnectionProfile {
        store
            .add_profile(AddProfileRequest {
                name: name.into(),
                driver,
                uri: SecretString::new(uri),
                env: EnvironmentTag::Local,
                readonly: None,
                show_all_databases,
                tls_mode: None,
                replace: false,
            })
            .expect("profile is added")
    }

    fn temp_store(dir: &TempDir) -> Arc<ProfileStore> {
        Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        ))
    }

    /// Server over a temporary config dir. No driver factory is registered, so any tool call
    /// that gets past its own validation fails on the missing driver.
    fn server(store: Arc<ProfileStore>) -> QdxMcpServer {
        server_with(store, McpServerConfig::default())
    }

    fn server_with(store: Arc<ProfileStore>, config: McpServerConfig) -> QdxMcpServer {
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        QdxMcpServer::new(store, manager, config)
    }

    fn text_column(name: &str) -> ColumnMeta {
        ColumnMeta {
            name: name.into(),
            data_type: "text".into(),
            nullable: true,
            is_primary_key: false,
        }
    }

    #[test]
    fn csv_export_neutralises_formula_like_headers_and_text_cells() {
        let result = QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    text_column("=SUM(A1:A9)"),
                    text_column("n"),
                    text_column("amount"),
                ],
                rows: vec![
                    vec![
                        DataValue::String("@cmd|' /C calc'!A0".into()),
                        DataValue::Int(-5),
                        DataValue::Decimal("-12.50".into()),
                    ],
                    vec![
                        DataValue::String("+1|cmd".into()),
                        DataValue::Null,
                        DataValue::Float(-1.5),
                    ],
                    vec![
                        DataValue::String("-5".into()),
                        DataValue::Bool(true),
                        DataValue::Json(serde_json::json!({ "a": -1 })),
                    ],
                    vec![
                        DataValue::String("plain".into()),
                        DataValue::Int(7),
                        DataValue::Timestamp("2024-01-01T00:00:00Z".into()),
                    ],
                ],
                total_rows: Some(4),
                truncated: false,
            }),
            warnings: Vec::new(),
        };

        let csv = format_result_in_memory(&result, "csv").unwrap();
        let mut reader = csv::Reader::from_reader(csv.as_bytes());
        let headers: Vec<String> = reader
            .headers()
            .unwrap()
            .iter()
            .map(str::to_string)
            .collect();
        let rows: Vec<Vec<String>> = reader
            .records()
            .map(|record| record.unwrap().iter().map(str::to_string).collect())
            .collect();

        assert_eq!(headers, ["'=SUM(A1:A9)", "n", "amount"]);
        assert_eq!(rows[0], ["'@cmd|' /C calc'!A0", "-5", "-12.50"]);
        assert_eq!(rows[1], ["'+1|cmd", "NULL", "-1.5"]);
        // Text that merely looks negative is neutralised too; real numbers stay numeric.
        assert_eq!(rows[2], ["'-5", "true", "{\"a\":-1}"]);
        assert_eq!(rows[3], ["plain", "7", "2024-01-01T00:00:00Z"]);
    }

    #[test]
    fn unsupported_export_formats_are_rejected() {
        let result = QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![text_column("id")],
                rows: vec![vec![DataValue::Int(1)]],
                total_rows: Some(1),
                truncated: false,
            }),
            warnings: Vec::new(),
        };
        let err = format_result_in_memory(&result, "xlsx").unwrap_err();
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS);
        assert!(
            err.message
                .to_string()
                .contains("unsupported export format")
        );
    }

    #[test]
    fn markdown_export_escapes_links_images_and_markup_in_headers_and_cells() {
        let result = QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    text_column("![logo](https://evil.example/pixel)"),
                    text_column("n"),
                ],
                rows: vec![vec![
                    DataValue::String(
                        "![track](https://evil.example/p) & [docs](javascript:alert(1)) <b>|</b>\r\nline2"
                            .into(),
                    ),
                    DataValue::Int(1),
                ]],
                total_rows: Some(1),
                truncated: false,
            }),
            warnings: Vec::new(),
        };

        let md = format_result_in_memory(&result, "markdown").unwrap();

        // Nothing in the output can form a link or an image, and a cell never spills onto a
        // table row of its own.
        assert!(!md.contains("!["), "{md}");
        assert!(!md.contains("]("), "{md}");
        assert_eq!(md.lines().count(), 3, "header, separator, one row: {md}");
        assert_eq!(
            md,
            concat!(
                "| \\!\\[logo\\]\\(https://evil.example/pixel\\) | n | \n",
                "| --- | --- | \n",
                "| \\!\\[track\\]\\(https://evil.example/p\\) &amp; \\[docs\\]\\(javascript:alert\\(1\\)\\) &lt;b&gt;\\|&lt;/b&gt;<br>line2 | 1 | \n",
            )
        );
    }

    #[test]
    fn markdown_cell_escaping_follows_the_core_export_rules() {
        // Links and images can never be formed from database text.
        assert_eq!(
            escape_markdown_cell("![alt](https://x.example/i.png)"),
            r"\!\[alt\]\(https://x.example/i.png\)"
        );
        assert_eq!(escape_markdown_cell("[text](url)"), r"\[text\]\(url\)");
        // `&` goes first, so the entities introduced for `<` and `>` are not escaped again.
        assert_eq!(
            escape_markdown_cell("a & b < c > d"),
            "a &amp; b &lt; c &gt; d"
        );
        assert_eq!(escape_markdown_cell("&lt;"), "&amp;lt;");
        // Backslashes go before any backslash escape, so none can be escaped out from under us.
        assert_eq!(escape_markdown_cell(r"\[x](y)"), r"\\\[x\]\(y\)");
        assert_eq!(escape_markdown_cell("a|b"), r"a\|b");
        // Line breaks stay inside the cell.
        assert_eq!(
            escape_markdown_cell("a\r\nb\rc\nd"),
            "a<br>b<br>c<br>d"
        );
        assert_eq!(escape_markdown_cell("plain"), "plain");
    }

    /// Rewrites `history.json` so every entry whose query contains `needle` predates the
    /// `is_safe_read` flag (and therefore carries none).
    fn make_entries_legacy(dir: &std::path::Path, needle: &str) {
        let path = dir.join("history.json");
        let mut root: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for entry in root["entries"].as_array_mut().unwrap() {
            if entry["query"].as_str().is_some_and(|q| q.contains(needle)) {
                entry.as_object_mut().unwrap().remove("is_safe_read");
            }
        }
        std::fs::write(path, serde_json::to_vec(&root).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn query_history_hides_non_read_statements() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        let history = HistoryStore::with_dir(dir.path());
        history
            .record("local-pg", DriverKind::Postgres, "SELECT 1", 1, 3)
            .unwrap();
        history
            .record(
                "local-pg",
                DriverKind::Postgres,
                "DELETE FROM users WHERE id = 1",
                0,
                3,
            )
            .unwrap();
        history
            .record(
                "local-pg",
                DriverKind::Postgres,
                "CREATE ROLE analyst PASSWORD 'sup3r-s3cret'",
                0,
                3,
            )
            .unwrap();
        history
            .record(
                "local-pg",
                DriverKind::Postgres,
                "SELECT id FROM users",
                3,
                3,
            )
            .unwrap();
        // Three entries predate the flag, as a history written by an older qdx would: a read
        // that is still a read, and two DDL/DML statements that the flag no longer vouches for.
        for needle in ["SELECT 1", "DELETE", "CREATE ROLE"] {
            make_entries_legacy(dir.path(), needle);
        }

        let server = server(Arc::clone(&store));
        let out = server
            .list_query_history(Parameters(OptionalConnectionFilterParams {
                connection: None,
                limit: Some(10),
            }))
            .await
            .unwrap();

        // Newest first: the flagged read, then the legacy one that classifies as a read again.
        let queries: Vec<String> = serde_json::from_str::<Vec<QueryHistoryRecord>>(&out)
            .unwrap()
            .into_iter()
            .map(|e| e.query)
            .collect();
        assert_eq!(queries, ["SELECT id FROM users", "SELECT 1"], "{out}");
        assert!(
            !out.contains("DELETE"),
            "DDL/DML never reaches MCP clients, flag or no flag: {out}"
        );
        assert!(!out.contains("CREATE ROLE"), "{out}");
        assert!(!out.contains("sup3r-s3cret"));
    }

    #[tokio::test]
    async fn legacy_query_history_entries_are_redacted_before_they_reach_clients() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        // Read-only statements that mention no secret-like keyword are stored verbatim.
        let legacy_query = "SELECT * FROM users WHERE email = 'alice@example.com'";
        let flagged_query = "SELECT * FROM users WHERE email = 'bob@example.com'";
        let history = HistoryStore::with_dir(dir.path());
        history
            .record("local-pg", DriverKind::Postgres, legacy_query, 1, 3)
            .unwrap();
        history
            .record("local-pg", DriverKind::Postgres, flagged_query, 1, 3)
            .unwrap();
        // The first predates the flag, as a history written by an older qdx would; that
        // version may not have redacted literals either.
        make_entries_legacy(dir.path(), "alice@example.com");

        let server = server(Arc::clone(&store));
        let out = server
            .list_query_history(Parameters(OptionalConnectionFilterParams {
                connection: None,
                limit: Some(10),
            }))
            .await
            .unwrap();

        // Newest first: the flagged entry is served exactly as recorded ...
        let entries: Vec<QueryHistoryRecord> = serde_json::from_str(&out).unwrap();
        assert_eq!(entries.len(), 2, "{out}");
        assert_eq!(entries[0].is_safe_read, Some(true));
        assert_eq!(entries[0].query, flagged_query, "{out}");
        // ... while the legacy one is verified as a read and handed over redacted.
        assert_eq!(entries[1].is_safe_read, None, "{out}");
        assert_eq!(
            entries[1].query,
            "SELECT * FROM users WHERE email = '<redacted>'",
            "{out}"
        );
        assert!(!out.contains("alice@example.com"), "{out}");
    }

    #[test]
    fn mongodb_namespaces_stay_inside_the_profile_database() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        let shop = add_profile(
            &store,
            "shop-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/shop",
            false,
        );
        let wide = add_profile(
            &store,
            "wide-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/shop",
            true,
        );
        let postgres = add_profile(
            &store,
            "app-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        // A profile saved without a database connects to the driver's default (`test`), which
        // is where `run_query` lands: that database, and no other, is what the tools reach.
        let unbound = add_profile(
            &store,
            "unbound-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/",
            false,
        );
        let wide_unbound = add_profile(
            &store,
            "wide-unbound-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/",
            true,
        );
        assert_eq!(unbound.database, None);

        assert_eq!(
            split_object_name("orders", &shop).unwrap(),
            ("shop".into(), "orders".into())
        );
        assert_eq!(
            split_object_name("shop.orders", &shop).unwrap(),
            ("shop".into(), "orders".into())
        );
        for object in ["other.orders", "admin.users", "Shop.orders"] {
            let err = split_object_name(object, &shop).unwrap_err();
            assert!(
                err.message
                    .to_string()
                    .contains("outside the database 'shop'"),
                "{object}: {err:?}"
            );
        }

        assert_eq!(
            split_object_name("orders", &unbound).unwrap(),
            ("test".into(), "orders".into())
        );
        assert_eq!(
            split_object_name("test.orders", &unbound).unwrap(),
            ("test".into(), "orders".into())
        );
        for object in ["shop.orders", "admin.system.users"] {
            let err = split_object_name(object, &unbound).unwrap_err();
            assert!(
                err.message
                    .to_string()
                    .contains("outside the database 'test'"),
                "{object}: {err:?}"
            );
        }

        // `show_all_databases` is the explicit opt-out, and SQL namespaces are schemas.
        assert_eq!(
            split_object_name("other.orders", &wide).unwrap(),
            ("other".into(), "orders".into())
        );
        assert_eq!(
            split_object_name("admin.system", &wide_unbound).unwrap(),
            ("admin".into(), "system".into())
        );
        assert_eq!(
            split_object_name("analytics.events", &postgres).unwrap(),
            ("analytics".into(), "events".into())
        );
        assert_eq!(
            split_object_name("users", &postgres).unwrap(),
            ("public".into(), "users".into())
        );
    }

    #[tokio::test]
    async fn mongodb_tools_refuse_another_database_before_touching_a_driver() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "shop-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/shop",
            false,
        );
        let server = server(Arc::clone(&store));
        let outside = "outside the database 'shop'";

        let err = server
            .describe_object(Parameters(DescribeObjectParams {
                connection: "shop-mongo".into(),
                object: "other.orders".into(),
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .get_object_stats(Parameters(DescribeObjectParams {
                connection: "shop-mongo".into(),
                object: "other.orders".into(),
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .count_rows(Parameters(CountRowsParams {
                connection: "shop-mongo".into(),
                object: "other.orders".into(),
                filter: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .sample_rows(Parameters(SampleRowsParams {
                connection: "shop-mongo".into(),
                object: "admin.users".into(),
                limit: Some(5),
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        // The `namespace` filter of `suggest_joins` selects a database as well.
        let err = server
            .suggest_joins(Parameters(SuggestJoinsParams {
                connection: "shop-mongo".into(),
                namespace: Some("admin".into()),
                object: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        // So does the schema resource.
        let err = server
            .read_resource_text("qdx://schema/shop-mongo/other.orders")
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");
    }

    #[tokio::test]
    async fn mongodb_tools_stay_on_the_default_database_of_a_profile_without_one() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "unbound-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/",
            false,
        );
        let server = server(Arc::clone(&store));
        let outside = "outside the database 'test'";

        let err = server
            .describe_object(Parameters(DescribeObjectParams {
                connection: "unbound-mongo".into(),
                object: "admin.system.users".into(),
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .sample_rows(Parameters(SampleRowsParams {
                connection: "unbound-mongo".into(),
                object: "admin.system.users".into(),
                limit: Some(5),
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .count_rows(Parameters(CountRowsParams {
                connection: "unbound-mongo".into(),
                object: "admin.system.users".into(),
                filter: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .suggest_joins(Parameters(SuggestJoinsParams {
                connection: "unbound-mongo".into(),
                namespace: Some("admin".into()),
                object: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");

        let err = server
            .read_resource_text("qdx://schema/unbound-mongo/admin.system.users")
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");
    }

    #[tokio::test]
    async fn saved_queries_without_a_connection_are_hidden_under_an_allowlist() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        add_profile(
            &store,
            "prod-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        let saved = SavedQueryStore::with_dir(dir.path());
        for (title, connection) in [
            ("LocalSnippet", Some("local-pg")),
            ("LooseSnippet", None),
            ("ProdSnippet", Some("prod-pg")),
        ] {
            saved
                .save_new(SaveQueryRequest {
                    title: title.into(),
                    connection: connection.map(str::to_string),
                    driver: DriverKind::Postgres,
                    query: "SELECT 1".into(),
                    default_params: BTreeMap::new(),
                    notes: None,
                    private_notes: false,
                })
                .unwrap();
        }

        let restricted = server_with(
            Arc::clone(&store),
            McpServerConfig {
                connections: vec!["local-pg".into()],
                ..McpServerConfig::default()
            },
        );
        let list = |connection: Option<&str>| {
            Parameters(OptionalConnectionFilterParams {
                connection: connection.map(str::to_string),
                limit: None,
            })
        };

        let out = restricted.list_saved_queries(list(None)).await.unwrap();
        assert!(out.contains("LocalSnippet"), "{out}");
        assert!(!out.contains("ProdSnippet"), "{out}");
        assert!(
            !out.contains("LooseSnippet"),
            "a query bound to no allowed connection stays hidden: {out}"
        );

        // Filtering by an allowed connection must not bring the loose one back.
        let out = restricted
            .list_saved_queries(list(Some("local-pg")))
            .await
            .unwrap();
        assert!(out.contains("LocalSnippet"), "{out}");
        assert!(!out.contains("LooseSnippet"), "{out}");

        // Without an allowlist every saved query is listed.
        let open = server(Arc::clone(&store));
        let out = open.list_saved_queries(list(None)).await.unwrap();
        for title in ["LocalSnippet", "LooseSnippet", "ProdSnippet"] {
            assert!(out.contains(title), "{out}");
        }
    }

    #[tokio::test]
    async fn resource_reads_are_recorded_in_the_activity_log() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        let server = server(Arc::clone(&store));

        let body = server
            .read_resource_tracked("qdx://connections")
            .await
            .unwrap();
        assert!(body.contains("local-pg"));
        let reason = server
            .read_resource_tracked("qdx://nope")
            .await
            .unwrap_err()
            .message
            .to_string();

        // Newest first, like tool calls: the URI is the target and a failure carries its reason.
        let activity = server.activity_store().list_recent(10).unwrap();
        let recorded: Vec<(&str, Option<&str>, bool)> = activity
            .iter()
            .map(|e| (e.tool.as_str(), e.target.as_deref(), e.ok))
            .collect();
        assert_eq!(
            recorded,
            [
                ("read_resource", Some("qdx://nope"), false),
                ("read_resource", Some("qdx://connections"), true),
            ]
        );
        assert_eq!(activity[0].note.as_deref(), Some(reason.as_str()));
    }

    #[tokio::test]
    async fn invalid_drafts_are_reported_as_invalid_params_and_not_stored() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        let server = server(Arc::clone(&store));

        let err = server
            .draft_query(Parameters(DraftQueryParams {
                connection: "local-pg".into(),
                title: "   ".into(),
                query: "SELECT 1".into(),
                rationale: "why".into(),
                params: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
        assert!(
            err.message.to_string().contains("title must not be empty"),
            "{err:?}"
        );

        let err = server
            .draft_query(Parameters(DraftQueryParams {
                connection: "local-pg".into(),
                title: "Looks fine".into(),
                query: "   ".into(),
                rationale: "why".into(),
                params: None,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");

        assert!(
            DraftStore::with_dir(dir.path())
                .list(true)
                .unwrap()
                .is_empty()
        );
    }

    /// `count` bindings named `p0`, `p1`, ... that all carry `value`.
    fn numbered_params(count: usize, value: &str) -> BTreeMap<String, String> {
        (0..count)
            .map(|i| (format!("p{i}"), value.to_string()))
            .collect()
    }

    /// Asserts `err` is an invalid-params rejection whose message names the broken bound, so a
    /// failure caused by a missing driver cannot be mistaken for the bound being enforced.
    fn assert_invalid_params(err: McpError, expected_fragment: &str) {
        assert_eq!(err.code, ErrorCode::INVALID_PARAMS, "{err:?}");
        let message = err.message.to_string();
        assert!(message.contains(expected_fragment), "{message}");
    }

    #[test]
    fn apply_params_renders_bounded_bindings() {
        // With no bindings to apply the query passes through unchanged.
        assert_eq!(apply_params("SELECT 1", None).unwrap(), "SELECT 1");
        assert_eq!(
            apply_params("SELECT 1", Some(&BTreeMap::new())).unwrap(),
            "SELECT 1"
        );

        // Every `:param` outside quotes, comments and `::` casts takes its value.
        let params = BTreeMap::from([
            ("org_id".to_string(), "42".to_string()),
            ("role".to_string(), "'admin'".to_string()),
        ]);
        assert_eq!(
            apply_params(
                "SELECT id::text, ':role' FROM users WHERE org_id = :org_id AND role = :role -- :role",
                Some(&params),
            )
            .unwrap(),
            "SELECT id::text, ':role' FROM users WHERE org_id = 42 AND role = 'admin' -- :role"
        );

        // A binding may be referenced more than once while the rendering stays under the cap.
        let org_id = numbered_params(1, "42");
        assert_eq!(
            apply_params(
                "SELECT * FROM users WHERE org_id = :p0 OR parent_id = :p0",
                Some(&org_id),
            )
            .unwrap(),
            "SELECT * FROM users WHERE org_id = 42 OR parent_id = 42"
        );
    }

    #[test]
    fn apply_params_rejects_quadratic_placeholder_expansion() {
        // Each input is small on its own: a 1500-byte query and one 10 KiB value, both within
        // their bounds. Rendered, the value is written once per placeholder, to about 5 MiB.
        let query = ":p0 ".repeat(500);
        let params = numbered_params(1, &"x".repeat(10 * 1024));
        let value_bytes = params["p0"].len();
        assert!(query.len() <= MAX_SQL_INPUT_BYTES);
        assert!(value_bytes <= MAX_MCP_PARAM_VALUE_BYTES);
        assert!(
            500 * value_bytes > MAX_SQL_INPUT_BYTES,
            "the case must expand past the rendering cap"
        );

        assert!(
            apply_params(&query, Some(&params)).is_err(),
            "a 5 MiB rendering must be refused"
        );

        // The placeholders themselves are fine: with a small value the same query renders.
        let small = numbered_params(1, "1");
        assert_eq!(
            apply_params(&query, Some(&small)).unwrap(),
            "1 ".repeat(500)
        );
    }

    #[test]
    fn apply_params_rejects_oversized_queries_and_parameter_maps() {
        // A query past the SQL input cap is refused before anything is rendered, with or
        // without bindings; one exactly at the cap passes through.
        let oversized = "x".repeat(MAX_SQL_INPUT_BYTES + 1);
        let one = numbered_params(1, "1");
        for params in [None, Some(&one)] {
            let err = apply_params(&oversized, params).unwrap_err();
            assert_invalid_params(err, "query is");
        }
        assert_eq!(
            apply_params(&"x".repeat(MAX_SQL_INPUT_BYTES), None)
                .unwrap()
                .len(),
            MAX_SQL_INPUT_BYTES
        );

        // One binding more than the cap is refused ...
        let err = apply_params(
            "SELECT 1",
            Some(&numbered_params(MAX_MCP_QUERY_PARAMS + 1, "1")),
        )
        .unwrap_err();
        assert_invalid_params(err, "parameters; the maximum is");

        // ... while the cap itself renders in full.
        let placeholders: Vec<String> = (0..MAX_MCP_QUERY_PARAMS)
            .map(|i| format!(":p{i}"))
            .collect();
        let rendered = apply_params(
            &format!("SELECT {}", placeholders.join(", ")),
            Some(&numbered_params(MAX_MCP_QUERY_PARAMS, "1")),
        )
        .unwrap();
        assert_eq!(
            rendered,
            format!("SELECT {}", vec!["1"; MAX_MCP_QUERY_PARAMS].join(", "))
        );

        // A name past 16 KiB is refused whether or not the query refers to it.
        let oversized_name = "n".repeat(MAX_MCP_PARAM_VALUE_BYTES + 1);
        let long_name = BTreeMap::from([(oversized_name, "1".to_string())]);
        let err = apply_params("SELECT 1", Some(&long_name)).unwrap_err();
        assert_invalid_params(err, "parameter name is");

        // So is a value past 16 KiB, while one exactly at 16 KiB renders.
        let oversized_value = numbered_params(1, &"v".repeat(MAX_MCP_PARAM_VALUE_BYTES + 1));
        let err = apply_params("SELECT :p0", Some(&oversized_value)).unwrap_err();
        assert_invalid_params(err, "value of parameter 'p0'");

        let at_cap = "v".repeat(MAX_MCP_PARAM_VALUE_BYTES);
        let rendered = apply_params("SELECT :p0", Some(&numbered_params(1, &at_cap))).unwrap();
        assert_eq!(rendered, format!("SELECT {at_cap}"));
    }

    #[tokio::test]
    async fn query_tools_refuse_oversized_input_before_touching_a_driver() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432/app",
            false,
        );
        let server = server(Arc::clone(&store));

        assert_invalid_params(
            server
                .run_query(Parameters(RunQueryParams {
                    connection: "local-pg".into(),
                    query: "SELECT 1".into(),
                    params: Some(numbered_params(MAX_MCP_QUERY_PARAMS + 1, "1")),
                    max_rows: None,
                    timeout_ms: None,
                }))
                .await
                .unwrap_err(),
            "parameters; the maximum is",
        );

        let oversized_value = numbered_params(1, &"v".repeat(MAX_MCP_PARAM_VALUE_BYTES + 1));
        assert_invalid_params(
            server
                .explain_query(Parameters(ExplainQueryParams {
                    connection: "local-pg".into(),
                    query: "SELECT :p0".into(),
                    params: Some(oversized_value),
                }))
                .await
                .unwrap_err(),
            "value of parameter 'p0'",
        );

        assert_invalid_params(
            server
                .export_query_result(Parameters(ExportQueryResultParams {
                    connection: "local-pg".into(),
                    query: "x".repeat(MAX_SQL_INPUT_BYTES + 1),
                    format: "json".into(),
                    params: None,
                    max_rows: None,
                }))
                .await
                .unwrap_err(),
            "query is",
        );
    }
}
