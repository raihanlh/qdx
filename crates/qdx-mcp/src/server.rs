use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::Instant;

use qdx_core::{
    ActivityLogStore, BrowseRequest, ConnectionManager, ConnectionProfile, CreateDraftRequest,
    DraftStore, DriverKind, ExecutionPolicy, HistoryStore, MCP_DEFAULT_MAX_ROWS, MCP_HARD_MAX_ROWS,
    MCP_SAMPLE_HARD_MAX_ROWS, ProfileStore, QdxError, QueryResult, SanitizedProfile,
    SavedQueryStore, format_query as core_format_query, substitute_named_params,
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
            let (ns, name) =
                split_object_name(&params.object, profile.driver, profile.database.as_deref());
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
            let _ = self.ensure_allowed(&params.connection)?;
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
            let (ns, name) =
                split_object_name(&params.object, profile.driver, profile.database.as_deref());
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

            let rendered_query = apply_params(&params.query, params.params.as_ref());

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
            let rendered_query = apply_params(&params.query, params.params.as_ref());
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
            let (ns, name) =
                split_object_name(&params.object, profile.driver, profile.database.as_deref());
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
            let (ns, name) =
                split_object_name(&params.object, profile.driver, profile.database.as_deref());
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
            let rendered_query = apply_params(&params.query, params.params.as_ref());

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
                .filter(|q| {
                    self.allowed
                        .as_ref()
                        .is_none_or(|set| q.connection.as_deref().is_none_or(|c| set.contains(c)))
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
                    self.allowed
                        .as_ref()
                        .is_none_or(|set| set.contains(&e.connection))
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
                .map_err(map_qdx_error)?;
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
            let (ns, name) = split_object_name(obj, profile.driver, profile.database.as_deref());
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
        let body = self.read_resource_text(request.uri.as_str()).await?;
        let contents = ResourceContents::text(body, request.uri).with_mime_type("application/json");
        Ok(ReadResourceResult::new(vec![contents]).into())
    }
}

fn apply_params(query: &str, params: Option<&BTreeMap<String, String>>) -> String {
    match params {
        Some(bindings) if !bindings.is_empty() => {
            let map: HashMap<String, String> = bindings
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            substitute_named_params(query, &map)
        }
        _ => query.to_string(),
    }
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
            let headers: Vec<&str> = tab.columns.iter().map(|c| c.name.as_str()).collect();
            wtr.write_record(&headers)
                .map_err(|err| McpError::internal_error(err.to_string(), None))?;
            for row in &tab.rows {
                let cells: Vec<String> = row.iter().map(|v| v.to_display_string()).collect();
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
                out.push_str(&c.name.replace('|', "\\|"));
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
                    out.push_str(&cell.to_display_string().replace('|', "\\|"));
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

fn split_object_name(
    object: &str,
    driver: DriverKind,
    default_db: Option<&str>,
) -> (String, String) {
    if let Some((ns, name)) = object.split_once('.') {
        (ns.to_string(), name.to_string())
    } else {
        let default_ns = match driver {
            DriverKind::Postgres => "public".to_string(),
            DriverKind::Mongo => default_db.unwrap_or("test").to_string(),
        };
        (default_ns, object.to_string())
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
