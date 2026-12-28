use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use qdx_core::export::neutralize_spreadsheet_cell;
use qdx_core::history::redact_sql_literals;
use qdx_core::{
    ActivityLogStore, BrowseRequest, ConnectionManager, ConnectionProfile, CreateDraftRequest,
    DataValue, DEFAULT_WORKSPACE_ID, DraftStore, DriverKind, EnvironmentTag, ExecutionPolicy,
    HistoryStore, MAX_SQL_INPUT_BYTES, MCP_DEFAULT_MAX_ROWS, MCP_HARD_MAX_ROWS,
    MCP_SAMPLE_HARD_MAX_ROWS, McpActivityEntry, ProfileStore, QdxError, QueryHistoryRecord,
    QueryResult, QueryRiskLevel, SanitizedProfile, SavedQueryStore, SqlDialect, WorkspaceKind,
    WorkspacePaths, WorkspaceRegistry, classify_query, ensure_sql_confined_to_database,
    format_query as core_format_query, substitute_named_params_bounded,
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
use serde::{Deserialize, Serialize};

use crate::McpServerConfig;

/// The workspace this server instance is confined to, resolved once at
/// construction from where the profile store's manifest lives on disk. No MCP
/// caller can influence it: no tool accepts a workspace parameter, and every
/// api tool opens exactly this workspace's store.
#[derive(Clone, Debug)]
struct WorkspaceScope {
    paths: WorkspacePaths,
}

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
    workspace: WorkspaceScope,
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
        description = "Read-only SQL query (PostgreSQL, SQLite, ClickHouse, MySQL, MariaDB, DuckDB), JSON command (MongoDB find/aggregate/count/distinct), or Redis/Valkey commands one per line (GET, HGETALL, SCAN, ...)"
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
    #[schemars(
        description = "Optional SQL WHERE expression, MongoDB JSON filter object, or Redis key pattern"
    )]
    pub filter: Option<String>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct FormatQueryParams {
    #[schemars(description = "Target driver (`postgres`, `mongo`, or `redis`)")]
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
pub struct ListActivityLogParams {
    #[schemars(description = "Optional exact tool name filter (e.g. 'run_query', 'read_resource')")]
    pub tool: Option<String>,
    #[schemars(description = "Optional connection profile name filter")]
    pub connection: Option<String>,
    #[schemars(description = "When true, return only failed invocations")]
    pub errors_only: Option<bool>,
    #[schemars(description = "Optional maximum entries to return (default 25, max 200)")]
    pub limit: Option<usize>,
}

#[derive(Debug, Serialize)]
struct DiagnosticHealth {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    driver_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    latency_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Serialize)]
struct ConnectionDiagnostics {
    profile: SanitizedProfile,
    health: DiagnosticHealth,
    recent_errors: Vec<McpActivityEntry>,
    recent_queries: Vec<QueryHistoryRecord>,
    issues: Vec<String>,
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
        let paths = resolve_workspace_paths(dir, store.manifest_path());
        // Private operational files stay in the workspace's state dir (never in
        // a folder workspace's Git-tracked `.qdx/` directory), and the activity
        // audit log lives in the root config dir.
        let state_dir = paths.state_dir.as_deref().unwrap_or(dir);
        let drafts = Arc::new(DraftStore::with_dir(state_dir));
        let saved_queries = Arc::new(SavedQueryStore::with_dir(state_dir));
        let history = Arc::new(HistoryStore::with_dir(state_dir));
        let activity = Arc::new(ActivityLogStore::with_dir(&paths.root_config_dir));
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
        let workspace = WorkspaceScope {
            paths: resolve_workspace_paths(store.config_dir(), store.manifest_path()),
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
            workspace,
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

    /// Opens THIS server's workspace api store: its own SQLite database and its
    /// own vault view, resolved from the workspace fixed at construction. No
    /// caller input reaches this, so an MCP client can never point the api
    /// tools at another workspace's state.
    fn open_workspace_api_store(&self) -> Result<qdx_api::store::ApiStore, McpError> {
        // `self.store.secret_store()` is already scoped to this workspace when
        // running against a non-default workspace, so open directly without
        // wrapping it in a second `ScopedSecretStore`.
        qdx_api::store::ApiStore::open_for_workspace_with_scoped_secrets(
            &self.workspace.paths,
            self.store.secret_store().clone(),
        )
        .map_err(|err| McpError::internal_error(err.to_string(), None))
    }

    /// Lists every registered workspace with non-secret metadata only: id,
    /// name, kind and the active flag. Filesystem paths of folder workspaces,
    /// remote host names, URLs and credentials are never included.
    fn list_workspace_summaries(&self) -> Result<serde_json::Value, McpError> {
        let registry = WorkspaceRegistry::with_dir(&self.workspace.paths.root_config_dir);
        let active_id = registry.active_workspace().ok().map(|ws| ws.id);
        let workspaces = registry.list().map_err(map_qdx_error)?;
        let entries = workspaces
            .iter()
            .map(|ws| {
                serde_json::json!({
                    "id": ws.id,
                    "name": ws.name,
                    "kind": ws.kind.label(),
                    "is_active": active_id.as_deref() == Some(ws.id.as_str()),
                })
            })
            .collect::<Vec<_>>();
        Ok(serde_json::json!({
            "current_workspace": self.workspace.paths.workspace_id,
            "workspaces": entries,
        }))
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
        name = "list_workspaces",
        description = "List qdx workspaces with non-secret metadata only (id, name, kind, active flag). Never returns filesystem paths, remote host names or URLs, or credentials. Tool calls stay confined to the workspace this server was started for.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn list_workspaces(&self) -> Result<String, McpError> {
        self.tracked("list_workspaces", None, || async {
            let payload = self.list_workspace_summaries()?;
            serde_json::to_string_pretty(&payload)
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
            let profile = self.ensure_allowed(&params.connection)?;
            let driver = self
                .manager
                .get_or_connect(&params.connection)
                .await
                .map_err(map_qdx_error)?;
            let mut tree = driver.introspect_schema().await.map_err(map_qdx_error)?;
            if !profile.show_all_databases
                && matches!(
                    profile.driver,
                    DriverKind::Mysql
                        | DriverKind::MariaDb
                        | DriverKind::ClickHouse
                        | DriverKind::Mongo
                )
            {
                let allowed = profile
                    .database
                    .as_deref()
                    .map(str::trim)
                    .filter(|d| !d.is_empty())
                    .or(matches!(profile.driver, DriverKind::ClickHouse).then_some("default"));
                if let Some(allowed) = allowed {
                    tree.namespaces.retain(|ns| {
                        ns.kind != qdx_core::NamespaceKind::Database || ns.name == allowed
                    });
                }
            }
            serde_json::to_string_pretty(&tree)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "describe_object",
        description = "Describe columns, types, primary/foreign keys, and indexes (PostgreSQL, SQLite, ClickHouse, MySQL, MariaDB, DuckDB) or sampled fields and indexes (MongoDB) for a table or collection. For Redis/Valkey, the keys of a prefix ('*' or e.g. 'users') with their types.",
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
        description = "Discover foreign-key relationships (PostgreSQL, SQLite, MySQL, MariaDB, DuckDB) or reference fields (MongoDB) to assist multi-table JOIN / $lookup queries. Redis/Valkey keyspaces and ClickHouse tables have none.",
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
            ensure_sql_confined(&profile, &rendered_query)?;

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
            ensure_sql_confined(&profile, &rendered_query)?;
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
            if let Some(filter) = params
                .filter
                .as_deref()
                .map(qdx_core::normalize_sql_where_clause)
                .filter(|f| !f.is_empty())
            {
                let probe = format!("SELECT 1 FROM _qdx_probe WHERE {filter}");
                ensure_sql_confined(&profile, &probe)?;
            }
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
            if params.query.len() > MAX_SQL_INPUT_BYTES {
                return Err(McpError::invalid_params(
                    format!(
                        "query is {} bytes; the maximum is {MAX_SQL_INPUT_BYTES}",
                        params.query.len()
                    ),
                    None,
                ));
            }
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
            ensure_sql_confined(&profile, &rendered_query)?;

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
        name = "list_activity_log",
        description = "List recent sanitized MCP tool and resource activity entries (optionally filtered by tool, connection, or errors only) for troubleshooting.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn list_activity_log(
        &self,
        Parameters(params): Parameters<ListActivityLogParams>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("list_activity_log", target, || async {
            if let Some(conn) = &params.connection {
                let _ = self.ensure_allowed(conn)?;
            }
            let tool_filter = params
                .tool
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let errors_only = params.errors_only.unwrap_or(false);
            let limit = params.limit.unwrap_or(25).clamp(1, MAX_ACTIVITY_SCAN_LIMIT);
            let entries = self
                .activity
                .list_recent(MAX_ACTIVITY_SCAN_LIMIT)
                .map_err(map_qdx_error)?;
            let filtered: Vec<_> = entries
                .into_iter()
                .filter(|e| activity_entry_allowed(e, self.allowed.as_ref()))
                .filter(|e| !errors_only || !e.ok)
                .filter(|e| tool_filter.is_none_or(|t| e.tool == t))
                .filter(|e| {
                    params
                        .connection
                        .as_deref()
                        .is_none_or(|conn| activity_entry_matches_connection(e, conn))
                })
                .take(limit)
                .collect();
            serde_json::to_string_pretty(&filtered)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "diagnose_connection",
        description = "Run a read-only troubleshooting report for a connection: sanitized profile metadata, live health check (capturing failures), recent MCP error entries, recent redacted read-only queries, and detected issues.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    pub(crate) async fn diagnose_connection(
        &self,
        Parameters(params): Parameters<ConnectionParam>,
    ) -> Result<String, McpError> {
        let target = params.connection.clone();
        self.tracked("diagnose_connection", Some(target), || async {
            let profile = self.ensure_allowed(&params.connection)?;
            let sanitized = SanitizedProfile::from(&profile);
            let health = match self.store.resolve_secret(&params.connection) {
                Err(err) => DiagnosticHealth {
                    ok: false,
                    driver_version: None,
                    latency_ms: None,
                    error: Some(err.to_string()),
                },
                Ok(secret) => match self.manager.test_profile(&profile, &secret).await {
                    Ok(h) => DiagnosticHealth {
                        ok: true,
                        driver_version: Some(h.driver_version),
                        latency_ms: Some(h.latency_ms),
                        error: None,
                    },
                    Err(err) => DiagnosticHealth {
                        ok: false,
                        driver_version: None,
                        latency_ms: None,
                        error: Some(err.to_string()),
                    },
                },
            };

            let recent_errors: Vec<_> = self
                .activity
                .list_recent(MAX_ACTIVITY_SCAN_LIMIT)
                .map_err(map_qdx_error)?
                .into_iter()
                .filter(|e| {
                    !e.ok
                        && activity_entry_allowed(e, self.allowed.as_ref())
                        && activity_entry_matches_connection(e, &params.connection)
                })
                .take(MAX_DIAGNOSTIC_ITEMS)
                .collect();

            let recent_queries: Vec<_> = self
                .history
                .list_recent(Some(&params.connection), MAX_ACTIVITY_SCAN_LIMIT)
                .map_err(map_qdx_error)?
                .into_iter()
                .filter(is_confirmed_read)
                .take(MAX_DIAGNOSTIC_ITEMS)
                .map(|mut entry| {
                    if entry.is_safe_read.is_none() {
                        entry.query = redact_sql_literals(&entry.query);
                    }
                    entry
                })
                .collect();

            let issues = build_diagnostic_issues(&health, &recent_errors);
            let report = ConnectionDiagnostics {
                profile: sanitized,
                health,
                recent_errors,
                recent_queries,
                issues,
            };
            serde_json::to_string_pretty(&report)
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

    #[tool(
        name = "list_api_collections",
        description = "List HTTP/API collections, nested folders, and requests with redacted URLs. Never executes requests or returns secrets.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn list_api_collections(&self) -> Result<String, McpError> {
        self.tracked("list_api_collections", None, || async {
            let api = self.open_workspace_api_store()?;
            let value = crate::api_tools::list_api_collections_json(&api)
                .map_err(|err| McpError::internal_error(err, None))?;
            serde_json::to_string_pretty(&value)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "describe_api_request",
        description = "Describe an HTTP/API request with all auth secrets, sensitive headers, and sensitive query params redacted. Scripts are returned read-only.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn describe_api_request(
        &self,
        Parameters(params): Parameters<crate::api_tools::DescribeApiRequestParams>,
    ) -> Result<String, McpError> {
        let target = params.request.clone();
        self.tracked("describe_api_request", Some(target), || async {
            let api = self.open_workspace_api_store()?;
            let value = crate::api_tools::describe_api_request_json(&api, &params.request)
                .map_err(|err| McpError::invalid_params(err, None))?;
            serde_json::to_string_pretty(&value)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "list_api_environments",
        description = "List HTTP/API environments and variable keys. All secret variable values are strictly redacted.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn list_api_environments(&self) -> Result<String, McpError> {
        self.tracked("list_api_environments", None, || async {
            let api = self.open_workspace_api_store()?;
            let value = crate::api_tools::list_api_environments_json(&api)
                .map_err(|err| McpError::internal_error(err, None))?;
            serde_json::to_string_pretty(&value)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    #[tool(
        name = "draft_api_request",
        description = "Create a local, user-reviewable HTTP/API request draft in qdx. Never executes the request or any scripts.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    pub(crate) async fn draft_api_request(
        &self,
        Parameters(params): Parameters<crate::api_tools::DraftApiRequestParams>,
    ) -> Result<String, McpError> {
        let target = params.title.clone();
        self.tracked("draft_api_request", Some(target), || async {
            let api = self.open_workspace_api_store()?;
            let value = crate::api_tools::draft_api_request_json(&api, params)
                .map_err(|err| McpError::invalid_params(err, None))?;
            serde_json::to_string_pretty(&value)
                .map_err(|err| McpError::internal_error(err.to_string(), None))
        })
        .await
    }

    pub(crate) async fn read_resource_text(&self, uri: &str) -> Result<String, McpError> {
        if uri == "qdx://api/collections" {
            let api = self.open_workspace_api_store()?;
            let value = crate::api_tools::list_api_collections_json(&api)
                .map_err(|err| McpError::internal_error(err, None))?;
            return serde_json::to_string_pretty(&value)
                .map_err(|err| McpError::internal_error(err.to_string(), None));
        }

        if uri == "qdx://api/drafts" {
            let api = self.open_workspace_api_store()?;
            let value = crate::api_tools::list_api_drafts_json(&api)
                .map_err(|err| McpError::internal_error(err, None))?;
            return serde_json::to_string_pretty(&value)
                .map_err(|err| McpError::internal_error(err.to_string(), None));
        }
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

/// Resolves which workspace `store` belongs to, from where its manifest lives
/// on disk (Unit 1 layouts):
///
/// - registered: `<root>/workspaces/<id>/connections.toml`
/// - folder:     `<folder>/.qdx/connections.toml` (the registry lives in the root config dir)
/// - default:    `<root>/connections.toml`
///
/// Every candidate layout is validated against the manifest path actually in
/// use; anything unrecognized falls back to the default-workspace layout rooted
/// at the store's own config directory, which is exactly the pre-workspace
/// behavior (`api.db` next to `connections.toml`).
pub(crate) fn resolve_workspace_paths(config_dir: &Path, manifest_path: &Path) -> WorkspacePaths {
    if manifest_path.file_name().is_some_and(|name| name == "connections.toml") {
        // Registered workspace: the store lives under `<root>/workspaces/<id>`.
        if let (Some(id), Some(workspaces_dir)) = (config_dir.file_name(), config_dir.parent())
            && workspaces_dir.file_name().is_some_and(|name| name == "workspaces")
            && let Some(root) = workspaces_dir.parent()
        {
            let registry = WorkspaceRegistry::with_dir(root);
            if let Ok(ws) = registry.get(&id.to_string_lossy())
                && let Ok(paths) = registry.paths_for(&ws)
                && paths.connections_path().as_deref() == Some(manifest_path)
            {
                return paths;
            }
        }
        // Folder workspace: `.qdx` cannot name the registry root, so resolve
        // through the default registry and match on the folder it belongs to.
        if config_dir.file_name().is_some_and(|name| name == ".qdx")
            && let Ok(registry) = WorkspaceRegistry::default_store()
            && let Ok(workspaces) = registry.list()
        {
            for ws in workspaces.iter().filter(|ws| ws.kind == WorkspaceKind::Folder) {
                let Some(folder) = ws.folder_path.as_ref() else {
                    continue;
                };
                let same_folder = config_dir.parent() == Some(folder.as_path())
                    || matches!(
                        (
                            folder.canonicalize().ok(),
                            config_dir.parent().and_then(|parent| parent.canonicalize().ok()),
                        ),
                        (Some(a), Some(b)) if a == b
                    );
                if same_folder
                    && let Ok(paths) = registry.paths_for(ws)
                    && paths.connections_path().as_deref() == Some(manifest_path)
                {
                    return paths;
                }
            }
        }
    }
    // Default workspace rooted at the store's config dir — also the fallback.
    let registry = WorkspaceRegistry::with_dir(config_dir);
    if let Ok(ws) = registry.get(DEFAULT_WORKSPACE_ID)
        && let Ok(paths) = registry.paths_for(&ws)
        && paths.connections_path().as_deref() == Some(manifest_path)
    {
        return paths;
    }
    WorkspacePaths {
        workspace_id: DEFAULT_WORKSPACE_ID.to_string(),
        kind: WorkspaceKind::Default,
        root_config_dir: config_dir.to_path_buf(),
        state_dir: Some(config_dir.to_path_buf()),
        definitions_dir: Some(config_dir.to_path_buf()),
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
            "qdx MCP server (safe-tools-only): safely inspect schemas, foreign keys, stats, sample rows, explain plans, read-only queries, and draft human-reviewed queries against configured PostgreSQL, MongoDB, Redis/Valkey, SQLite, ClickHouse, MySQL, MariaDB, and DuckDB profiles.",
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
        let api_collections = Resource::new("qdx://api/collections", "API Collections")
            .with_description("Redacted JSON summary of HTTP/API collections and requests")
            .with_mime_type("application/json");
        let api_drafts = Resource::new("qdx://api/drafts", "Pending API Drafts")
            .with_description("Pending MCP-created HTTP/API request drafts awaiting human review")
            .with_mime_type("application/json");
        Ok(ListResourcesResult::with_all_items(vec![
            connections,
            drafts,
            api_collections,
            api_drafts,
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

/// Maximum number of activity entries scanned before filtering (matches `ActivityLogStore`).
const MAX_ACTIVITY_SCAN_LIMIT: usize = 200;

/// Maximum recent error or query entries included in a `diagnose_connection` report.
const MAX_DIAGNOSTIC_ITEMS: usize = 10;

/// Health-check round-trip latency threshold (ms) flagged as an issue by `diagnose_connection`.
const HIGH_LATENCY_MS: u64 = 1_000;

enum ActivityTargetOwner<'a> {
    Connection(&'a str),
    Shared,
    Unknown,
}

fn activity_entry_target_owner(entry: &McpActivityEntry) -> ActivityTargetOwner<'_> {
    if entry.tool == "read_resource" {
        return match entry.target.as_deref() {
            Some("qdx://connections" | "qdx://drafts") => ActivityTargetOwner::Shared,
            Some(uri) => uri
                .strip_prefix("qdx://schema/")
                .and_then(|rest| rest.split_once('/'))
                .filter(|(conn, obj)| !conn.is_empty() && !obj.is_empty())
                .map_or(ActivityTargetOwner::Unknown, |(conn, _)| {
                    ActivityTargetOwner::Connection(conn)
                }),
            None => ActivityTargetOwner::Unknown,
        };
    }

    if let Some(target) = entry.target.as_deref() {
        if matches!(
            entry.tool.as_str(),
            "describe_object" | "get_object_stats" | "sample_rows" | "count_rows"
        ) {
            return target
                .split_once(':')
                .filter(|(conn, _)| !conn.is_empty())
                .map_or(ActivityTargetOwner::Unknown, |(conn, _)| {
                    ActivityTargetOwner::Connection(conn)
                });
        }
        return ActivityTargetOwner::Connection(target);
    }

    if matches!(
        entry.tool.as_str(),
        "list_connections"
            | "list_workspaces"
            | "format_query"
            | "list_saved_queries"
            | "list_query_history"
            | "list_activity_log"
    ) {
        ActivityTargetOwner::Shared
    } else {
        ActivityTargetOwner::Unknown
    }
}

/// Fails closed under a connection allowlist so entries targeting disallowed or unknown targets
/// are never leaked to restricted MCP clients.
fn activity_entry_allowed(entry: &McpActivityEntry, allowed: Option<&HashSet<String>>) -> bool {
    let Some(set) = allowed else {
        return true;
    };
    match activity_entry_target_owner(entry) {
        ActivityTargetOwner::Connection(conn) => set.contains(conn),
        ActivityTargetOwner::Shared => true,
        ActivityTargetOwner::Unknown => false,
    }
}

fn activity_entry_matches_connection(entry: &McpActivityEntry, connection: &str) -> bool {
    matches!(
        activity_entry_target_owner(entry),
        ActivityTargetOwner::Connection(conn) if conn == connection
    )
}

fn build_diagnostic_issues(
    health: &DiagnosticHealth,
    recent_errors: &[McpActivityEntry],
) -> Vec<String> {
    let mut issues = Vec::new();
    if !health.ok {
        let detail = health.error.as_deref().unwrap_or("unknown error");
        issues.push(format!("health check failed: {detail}"));
    } else if let Some(latency) = health.latency_ms
        && latency >= HIGH_LATENCY_MS
    {
        issues.push(format!("high health-check latency: {latency}ms"));
    }
    if !recent_errors.is_empty() {
        issues.push(format!(
            "{} recent MCP error(s) recorded for this connection",
            recent_errors.len()
        ));
    }
    issues
}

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

/// Database a Redis profile connects to when its URI names no index: database `0`.
const REDIS_DEFAULT_DATABASE: &str = "0";

/// Splits an MCP object reference (`name` or `namespace.name`) into the namespace and object
/// the driver should target, keeping the namespace inside the profile's allowed databases.
fn split_object_name(
    object: &str,
    profile: &ConnectionProfile,
) -> Result<(String, String), McpError> {
    let default_ns = match profile.driver {
        DriverKind::Postgres => "public".to_string(),
        DriverKind::Mongo => profile
            .database
            .clone()
            .unwrap_or_else(|| MONGO_DEFAULT_DATABASE.to_string()),
        DriverKind::Redis => profile
            .database
            .clone()
            .unwrap_or_else(|| REDIS_DEFAULT_DATABASE.to_string()),
        // A SQLite file has one schema, `main`, and that is its only namespace. A DuckDB
        // database has that schema too, and may hold more: `main` is the one used when
        // none is named.
        DriverKind::Sqlite | DriverKind::DuckDb => "main".to_string(),
        // A ClickHouse namespace is a database, and the connection's own is the default.
        DriverKind::ClickHouse => profile
            .database
            .clone()
            .unwrap_or_else(|| CLICKHOUSE_DEFAULT_DATABASE.to_string()),
        // A MySQL or MariaDB namespace is a database, and the connection's own is the
        // default; a profile that connects to none has no default namespace.
        DriverKind::Mysql | DriverKind::MariaDb => profile.database.clone().unwrap_or_default(),
    };
    // A Redis namespace is always a database index, so for Redis the object is only split when
    // a number precedes the dot: a key prefix may itself contain one (`cache.user`). A SQLite
    // schema is only ever `main`: a dot after any other word belongs to the object's name.
    let is_database_index =
        |head: &str| !head.is_empty() && head.bytes().all(|byte| byte.is_ascii_digit());
    let (namespace, name) = match object.split_once('.') {
        Some((ns, name))
            if match profile.driver {
                DriverKind::Redis => is_database_index(ns),
                DriverKind::Sqlite => ns.eq_ignore_ascii_case("main"),
                // A DuckDB namespace is a schema the database may have more of than `main`,
                // and the driver refuses one it does not have.
                DriverKind::Postgres
                | DriverKind::Mongo
                | DriverKind::ClickHouse
                | DriverKind::DuckDb => true,
                // A MySQL or MariaDB namespace is a database, whatever it is called.
                DriverKind::Mysql | DriverKind::MariaDb => true,
            } =>
        {
            (ns.to_string(), name.to_string())
        }
        _ => (default_ns, object.to_string()),
    };
    ensure_namespace_allowed(profile, &namespace)?;
    Ok((namespace, name))
}

/// Database a MongoDB profile connects to when neither the profile nor its URI names one: the
/// driver's default, which `run_query` targets.
const MONGO_DEFAULT_DATABASE: &str = "test";

/// Database a ClickHouse profile connects to when neither the profile nor its URI names one.
const CLICKHOUSE_DEFAULT_DATABASE: &str = "default";

/// Database a MySQL or MariaDB profile connects to when neither the profile nor its URI
/// names one: there is none, so only an empty namespace (the connection's own) is allowed.
const MYSQL_DEFAULT_DATABASE: &str = "";

/// For MongoDB, Redis and ClickHouse profiles the namespace is a database, by name or by
/// index: a profile must not be used to reach any other database on the same server, which
/// would run with the profile's credentials. A profile saved without a database still
/// connects to the driver's default one ([`MONGO_DEFAULT_DATABASE`],
/// [`REDIS_DEFAULT_DATABASE`], [`CLICKHOUSE_DEFAULT_DATABASE`]), exactly as `run_query` does,
/// so that is its boundary. `show_all_databases` opts out of the boundary.
fn ensure_namespace_allowed(profile: &ConnectionProfile, namespace: &str) -> Result<(), McpError> {
    let default_database = match profile.driver {
        // SQL namespaces are schemas inside the profile database and are never restricted.
        DriverKind::Postgres | DriverKind::Sqlite | DriverKind::DuckDb => return Ok(()),
        DriverKind::Mongo => MONGO_DEFAULT_DATABASE,
        DriverKind::Redis => REDIS_DEFAULT_DATABASE,
        DriverKind::ClickHouse => CLICKHOUSE_DEFAULT_DATABASE,
        DriverKind::Mysql | DriverKind::MariaDb => MYSQL_DEFAULT_DATABASE,
    };
    if profile.show_all_databases {
        return Ok(());
    }

    let database = profile.database.as_deref().unwrap_or(default_database);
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

/// SQL dialect a driver reads its queries with, or `None` for the drivers whose queries are not
/// SQL (MongoDB JSON commands, Redis commands). Every `DriverKind` is listed, so one cannot be
/// added without deciding whether its queries are confined.
fn sql_dialect(driver: DriverKind) -> Option<SqlDialect> {
    match driver {
        DriverKind::Postgres => Some(SqlDialect::Postgres),
        DriverKind::Mysql => Some(SqlDialect::Mysql),
        DriverKind::MariaDb => Some(SqlDialect::Mysql),
        DriverKind::ClickHouse => Some(SqlDialect::ClickHouse),
        DriverKind::DuckDb => Some(SqlDialect::DuckDb),
        DriverKind::Sqlite => Some(SqlDialect::Sqlite),
        DriverKind::Mongo | DriverKind::Redis => None,
    }
}

/// The database a profile is bound to, as its driver names it: the database a server connects
/// to, or the file a file-based driver opens. `None` when it is bound to none.
fn profile_database(profile: &ConnectionProfile) -> Option<&str> {
    profile.database.as_deref().map(str::trim).filter(|database| !database.is_empty())
}

/// Refuses SQL that is not confined to the database of a profile which does not allow browsing
/// other ones.
///
/// [`ensure_namespace_allowed`] confines the namespace of the object a tool names, but the
/// text of a query could still name another database of the same server itself
/// (`otherdb.table`, `ATTACH DATABASE`, a foreign-data wrapper, ...), which then ran with the
/// credentials of the profile. So, unless `show_all_databases` is set, the SQL handed to a
/// driver is confined to the database the profile is bound to, checked once its `:param`
/// bindings are rendered. A profile bound to no database has no boundary to check against (the
/// one its driver defaults to is not known here), and the commands of the drivers that are not
/// SQL are checked by their own policy instead.
fn ensure_sql_confined(profile: &ConnectionProfile, rendered_query: &str) -> Result<(), McpError> {
    if profile.show_all_databases {
        return Ok(());
    }
    let Some(dialect) = sql_dialect(profile.driver) else {
        return Ok(());
    };
    let allowed_database = profile_database(profile).or(match profile.driver {
        DriverKind::ClickHouse => Some(CLICKHOUSE_DEFAULT_DATABASE),
        DriverKind::Sqlite | DriverKind::DuckDb => Some("main"),
        _ => None,
    });
    let Some(allowed_database) = allowed_database else {
        return Ok(());
    };
    ensure_sql_confined_to_database(rendered_query, dialect, allowed_database).map_err(map_qdx_error)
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
    fn redis_namespaces_stay_inside_the_profile_database() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        let cache = add_profile(
            &store,
            "cache",
            DriverKind::Redis,
            "redis://:pw@localhost:6379/2",
            false,
        );
        // A Redis connection is bound to one numbered database: that index is the namespace,
        // and only a number before the dot is read as one.
        assert_eq!(
            split_object_name("users", &cache).unwrap(),
            ("2".into(), "users".into())
        );
        assert_eq!(
            split_object_name("*", &cache).unwrap(),
            ("2".into(), "*".into())
        );
        assert_eq!(
            split_object_name("2.users:1", &cache).unwrap(),
            ("2".into(), "users:1".into())
        );
        // A key prefix that contains a dot is not a database reference.
        assert_eq!(
            split_object_name("cache.user", &cache).unwrap(),
            ("2".into(), "cache.user".into())
        );
        assert_eq!(
            split_object_name("users.other", &cache).unwrap(),
            ("2".into(), "users.other".into())
        );
        for object in ["0.users", "1.*"] {
            let err = split_object_name(object, &cache).unwrap_err();
            assert!(
                err.message.to_string().contains("outside the database '2'"),
                "{object}: {err:?}"
            );
        }

        // A profile saved without a database connects to database 0, which is its boundary.
        let unbound = add_profile(
            &store,
            "cache-unbound",
            DriverKind::Redis,
            "redis://localhost:6379/",
            false,
        );
        assert_eq!(unbound.database, None);
        assert_eq!(
            split_object_name("orders", &unbound).unwrap(),
            ("0".into(), "orders".into())
        );
        assert_eq!(
            split_object_name("0.orders", &unbound).unwrap(),
            ("0".into(), "orders".into())
        );
        let err = split_object_name("1.orders", &unbound).unwrap_err();
        assert!(
            err.message.to_string().contains("outside the database '0'"),
            "{err:?}"
        );

        // `show_all_databases` is the explicit opt-out.
        let wide = add_profile(
            &store,
            "wide-cache",
            DriverKind::Redis,
            "redis://localhost:6379/2",
            true,
        );
        assert_eq!(
            split_object_name("1.orders", &wide).unwrap(),
            ("1".into(), "orders".into())
        );
    }

    #[test]
    fn sqlite_objects_live_in_the_one_schema_of_the_file() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        let app = add_profile(
            &store,
            "app",
            DriverKind::Sqlite,
            "sqlite:///data/app.db",
            false,
        );
        assert_eq!(app.database.as_deref(), Some("/data/app.db"));
        // The namespace is the file's one schema, in whichever case it is written.
        assert_eq!(
            split_object_name("users", &app).unwrap(),
            ("main".into(), "users".into())
        );
        assert_eq!(
            split_object_name("MAIN.users", &app).unwrap(),
            ("MAIN".into(), "users".into())
        );
        // There is no other schema: a dot after any other word belongs to the object's name.
        assert_eq!(
            split_object_name("archive.2024", &app).unwrap(),
            ("main".into(), "archive.2024".into())
        );
    }

    #[test]
    fn duckdb_objects_live_in_the_schemas_of_the_file() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        let app = add_profile(
            &store,
            "warehouse",
            DriverKind::DuckDb,
            "duckdb:///data/warehouse.duckdb",
            false,
        );
        assert_eq!(app.database.as_deref(), Some("/data/warehouse.duckdb"));
        // `main` is the schema used when none is named; a word before the dot names one of
        // the schemas the database may hold, which the driver then checks.
        assert_eq!(
            split_object_name("orders", &app).unwrap(),
            ("main".into(), "orders".into())
        );
        assert_eq!(
            split_object_name("analytics.events", &app).unwrap(),
            ("analytics".into(), "events".into())
        );
        // Schemas are never restricted: they are all inside the profile's own file.
        assert!(split_object_name("anything.at_all", &app).is_ok());
    }

    #[test]
    fn sql_is_confined_to_the_profile_database_unless_show_all_is_set() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        let shop = add_profile(
            &store,
            "shop-mysql",
            DriverKind::Mysql,
            "mysql://dev:pw@localhost:3306/shop",
            false,
        );
        assert_eq!(shop.database.as_deref(), Some("shop"));
        // For MySQL a two-part name is a database and a table: another database, named by the
        // text of the query itself, is refused like another namespace is.
        assert!(ensure_sql_confined(&shop, "SELECT * FROM otherdb.users").is_err());
        // Unqualified SQL resolves inside the database of the connection, and SQL naming that
        // database itself stays inside the boundary.
        assert!(ensure_sql_confined(&shop, "SELECT * FROM users").is_ok());
        assert!(ensure_sql_confined(&shop, "SELECT * FROM shop.users").is_ok());

        // `show_all_databases` is the explicit opt-out.
        let wide = add_profile(
            &store,
            "wide-mysql",
            DriverKind::Mysql,
            "mysql://dev:pw@localhost:3306/shop",
            true,
        );
        assert!(ensure_sql_confined(&wide, "SELECT * FROM otherdb.users").is_ok());

        // A profile bound to no database, or to a blank name, has no boundary to check against.
        for database in [None, Some("  ".to_string())] {
            let mut unbound = shop.clone();
            unbound.database = database;
            assert!(ensure_sql_confined(&unbound, "SELECT * FROM otherdb.users").is_ok());
        }

        // The commands of the drivers that are not SQL are never read as SQL: another MongoDB
        // database is refused by `ensure_namespace_allowed`, not here.
        let mongo = add_profile(
            &store,
            "shop-mongo",
            DriverKind::Mongo,
            "mongodb://dev:pw@localhost:27017/shop",
            false,
        );
        assert_eq!(mongo.database.as_deref(), Some("shop"));
        assert!(ensure_sql_confined(&mongo, "SELECT * FROM otherdb.users").is_ok());
        assert!(ensure_namespace_allowed(&mongo, "other").is_err());
    }

    #[tokio::test]
    async fn redis_tools_refuse_another_database_before_touching_a_driver() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "cache",
            DriverKind::Redis,
            "redis://:pw@localhost:6379/2",
            false,
        );
        // No driver is registered: a call that got past its own check would fail differently.
        let server = server(Arc::clone(&store));
        let outside = "outside the database '2'";

        let err = server
            .describe_object(Parameters(DescribeObjectParams {
                connection: "cache".into(),
                object: "0.users".into(),
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");
        let err = server
            .count_rows(Parameters(CountRowsParams {
                connection: "cache".into(),
                object: "0.*".into(),
                filter: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");
        let err = server
            .sample_rows(Parameters(SampleRowsParams {
                connection: "cache".into(),
                object: "0.users".into(),
                limit: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.to_string().contains(outside), "{err:?}");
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

    use async_trait::async_trait;

    /// Stands in for the Redis driver at the MCP boundary. It validates commands with the real
    /// policy, answers where the MCP layer can observe it, and records what the layer hands down.
    #[derive(Default)]
    struct RedisStandIn {
        seen: std::sync::Mutex<Vec<String>>,
    }

    const STAND_IN_VERSION: &str = "Redis 7.2.6";
    /// The database the profile of these tests is bound to.
    const STAND_IN_DB: &str = "2";

    impl RedisStandIn {
        fn note(&self, call: String) {
            self.seen.lock().unwrap().push(call);
        }

        fn saw(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }

        fn forget(&self) {
            self.seen.lock().unwrap().clear();
        }
    }

    /// The connection is bound to one database: any other namespace is refused.
    fn stand_in_bound(namespace: &str) -> qdx_core::Result<()> {
        if namespace == STAND_IN_DB {
            Ok(())
        } else {
            Err(QdxError::Forbidden(format!(
                "namespace '{namespace}' is not the database this connection is bound to"
            )))
        }
    }

    fn stand_in_schema(name: &str) -> qdx_core::ObjectSchema {
        qdx_core::ObjectSchema {
            namespace: STAND_IN_DB.into(),
            name: name.into(),
            kind: qdx_core::ContainerKind::KeyPrefix,
            fields: Vec::new(),
            primary_key: vec!["key".into()],
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            estimated_rows: Some(2),
            sampled_docs: Some(2),
        }
    }

    fn stand_in_rows() -> TabularResult {
        TabularResult {
            columns: vec![text_column("key"), text_column("value")],
            rows: vec![
                vec![
                    DataValue::String("users:1".into()),
                    DataValue::String("ann".into()),
                ],
                vec![
                    DataValue::String("users:2".into()),
                    DataValue::String("bob".into()),
                ],
            ],
            total_rows: Some(2),
            truncated: false,
        }
    }

    #[async_trait]
    impl qdx_core::DatabaseDriver for RedisStandIn {
        fn kind(&self) -> DriverKind {
            DriverKind::Redis
        }

        fn capabilities(&self) -> qdx_core::DriverCapabilities {
            qdx_core::DriverCapabilities::KEY_VALUE
        }

        async fn health_check(&self) -> qdx_core::Result<qdx_core::ConnectionHealth> {
            Ok(qdx_core::ConnectionHealth {
                driver_version: STAND_IN_VERSION.into(),
                latency_ms: 1,
            })
        }

        async fn list_databases(&self) -> qdx_core::Result<Vec<String>> {
            Ok(vec![STAND_IN_DB.into()])
        }

        async fn introspect_schema(&self) -> qdx_core::Result<qdx_core::SchemaTree> {
            self.note("schema".into());
            Ok(qdx_core::SchemaTree {
                namespaces: vec![qdx_core::NamespaceNode {
                    name: STAND_IN_DB.into(),
                    kind: qdx_core::NamespaceKind::Database,
                    containers: vec![qdx_core::ContainerNode {
                        name: "users".into(),
                        kind: qdx_core::ContainerKind::KeyPrefix,
                        estimated_rows: Some(2),
                    }],
                }],
            })
        }

        async fn describe_object(
            &self,
            namespace: &str,
            name: &str,
        ) -> qdx_core::Result<qdx_core::ObjectSchema> {
            self.note(format!("describe {namespace} {name}"));
            stand_in_bound(namespace)?;
            Ok(stand_in_schema(name))
        }

        async fn object_stats(
            &self,
            namespace: &str,
            name: &str,
        ) -> qdx_core::Result<qdx_core::ObjectStats> {
            self.note(format!("stats {namespace} {name}"));
            stand_in_bound(namespace)?;
            Ok(qdx_core::ObjectStats {
                namespace: STAND_IN_DB.into(),
                name: name.into(),
                estimated_rows: Some(2),
                table_size_bytes: Some(144),
                index_size_bytes: None,
                total_size_bytes: Some(144),
            })
        }

        async fn count_rows(
            &self,
            namespace: &str,
            name: &str,
            _filter: Option<&str>,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<u64> {
            self.note(format!("count {namespace} {name}"));
            stand_in_bound(namespace)?;
            Ok(2)
        }

        async fn suggest_joins(
            &self,
            _namespace: Option<&str>,
            _object: Option<&str>,
        ) -> qdx_core::Result<Vec<qdx_core::JoinSuggestion>> {
            Ok(Vec::new())
        }

        async fn execute_query(
            &self,
            query: &str,
            policy: &ExecutionPolicy,
        ) -> qdx_core::Result<Vec<QueryResult>> {
            let commands = qdx_core::parse_and_validate_redis_commands(query, policy)?;
            self.note(format!("query {}", commands.len()));
            Ok(commands
                .iter()
                .enumerate()
                .map(|(index, command)| QueryResult {
                    statement_index: index,
                    elapsed_ms: 1,
                    result: QueryResultKind::Tabular(TabularResult {
                        columns: vec![text_column("value")],
                        rows: vec![vec![DataValue::String(command.join(" "))]],
                        total_rows: Some(1),
                        truncated: false,
                    }),
                    warnings: Vec::new(),
                })
                .collect())
        }

        async fn browse_object(
            &self,
            request: &BrowseRequest,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<QueryResult> {
            self.note(format!(
                "browse {} {}",
                request.namespace, request.container
            ));
            stand_in_bound(&request.namespace)?;
            Ok(QueryResult {
                statement_index: 0,
                elapsed_ms: 1,
                result: QueryResultKind::Tabular(stand_in_rows()),
                warnings: Vec::new(),
            })
        }

        async fn explain_query(
            &self,
            _query: &str,
            _analyze: bool,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<qdx_core::ExplainPlan> {
            Err(QdxError::UnsupportedCapability(
                "Redis does not support EXPLAIN plans".into(),
            ))
        }

        async fn apply_staged_edits(
            &self,
            _edits: &[qdx_core::StagedEdit],
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<qdx_core::MutationResult> {
            unreachable!("MCP has no tool that applies staged edits")
        }
    }

    struct RedisStandInFactory(Arc<RedisStandIn>);

    #[async_trait]
    impl qdx_core::DriverFactory for RedisStandInFactory {
        fn kind(&self) -> DriverKind {
            DriverKind::Redis
        }

        async fn connect(
            &self,
            _profile: &ConnectionProfile,
            _secret_uri: &SecretString,
        ) -> qdx_core::Result<Arc<dyn qdx_core::DatabaseDriver>> {
            Ok(self.0.clone())
        }
    }

    /// A server over a temporary config dir whose Redis driver is the stand-in.
    async fn server_over_redis(stand_in: Arc<RedisStandIn>) -> (TempDir, QdxMcpServer) {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "cache",
            DriverKind::Redis,
            "redis://:pw@localhost:6379/2",
            false,
        );
        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(RedisStandInFactory(stand_in)));
        let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
        (
            dir,
            QdxMcpServer::new(store, manager, McpServerConfig::default()),
        )
    }

    #[tokio::test]
    async fn redis_tools_target_the_connected_database_and_only_ever_read() {
        let stand_in = Arc::new(RedisStandIn::default());
        let (_dir, server) = server_over_redis(Arc::clone(&stand_in)).await;

        // The connection is on database 2: that index, not "public" or a default, is the
        // namespace every object tool hands down.
        let health = server
            .test_connection(Parameters(ConnectionParam {
                connection: "cache".into(),
            }))
            .await
            .unwrap();
        assert!(health.contains(STAND_IN_VERSION), "{health}");

        let schemas = server
            .list_schemas(Parameters(ConnectionParam {
                connection: "cache".into(),
            }))
            .await
            .unwrap();
        assert!(schemas.contains("\"name\": \"2\""), "{schemas}");
        assert!(schemas.contains("\"kind\": \"key_prefix\""), "{schemas}");

        let described = server
            .describe_object(Parameters(DescribeObjectParams {
                connection: "cache".into(),
                object: "users".into(),
            }))
            .await
            .unwrap();
        assert!(described.contains("\"namespace\": \"2\""), "{described}");
        assert!(
            described.contains("\"kind\": \"key_prefix\""),
            "{described}"
        );

        let sampled = server
            .sample_rows(Parameters(SampleRowsParams {
                connection: "cache".into(),
                object: "users".into(),
                limit: Some(10),
            }))
            .await
            .unwrap();
        let sampled: serde_json::Value = serde_json::from_str(&sampled).unwrap();
        assert_eq!(sampled["row_count"], 2);
        assert_eq!(sampled["rows"][0]["key"], "users:1");
        let count = server
            .count_rows(Parameters(CountRowsParams {
                connection: "cache".into(),
                object: "users".into(),
                filter: Some("users:*".into()),
            }))
            .await
            .unwrap();
        assert!(count.contains("\"object\": \"2.users\""), "{count}");
        assert!(count.contains("\"count\": 2"), "{count}");
        let stats = server
            .get_object_stats(Parameters(DescribeObjectParams {
                connection: "cache".into(),
                object: "users".into(),
            }))
            .await
            .unwrap();
        assert!(stats.contains("\"estimated_rows\": 2"), "{stats}");
        assert_eq!(
            server
                .suggest_joins(Parameters(SuggestJoinsParams {
                    connection: "cache".into(),
                    namespace: None,
                    object: None,
                }))
                .await
                .unwrap(),
            "[]"
        );
        assert_eq!(
            stand_in.saw(),
            [
                "schema",
                "describe 2 users",
                "browse 2 users",
                "count 2 users",
                "stats 2 users",
            ]
        );

        // Another database is refused before the driver hears of it ...
        stand_in.forget();
        for object in ["0.users", "1.*"] {
            let err = server
                .describe_object(Parameters(DescribeObjectParams {
                    connection: "cache".into(),
                    object: object.into(),
                }))
                .await
                .unwrap_err();
            assert!(
                err.message.to_string().contains("outside the database '2'"),
                "{object}: {err:?}"
            );
        }
        assert!(stand_in.saw().is_empty(), "{:?}", stand_in.saw());

        // ... while a key prefix that merely contains a dot is not a database reference.
        server
            .describe_object(Parameters(DescribeObjectParams {
                connection: "cache".into(),
                object: "cache.user".into(),
            }))
            .await
            .unwrap();
        assert_eq!(stand_in.saw(), ["describe 2 cache.user"]);
    }

    #[tokio::test]
    async fn redis_queries_run_read_only_and_explain_is_reported_unsupported() {
        let stand_in = Arc::new(RedisStandIn::default());
        let (dir, server) = server_over_redis(Arc::clone(&stand_in)).await;
        let run = |query: &str| RunQueryParams {
            connection: "cache".into(),
            query: query.into(),
            params: None,
            max_rows: None,
            timeout_ms: None,
        };

        // A batch of reads runs, one result per command.
        let out = server
            .run_query(Parameters(run("GET users:1\nHGETALL users:2")))
            .await
            .unwrap();
        let results: Vec<serde_json::Value> = serde_json::from_str(&out).unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["statement_index"], 0);
        assert_eq!(results[1]["statement_index"], 1);
        assert_eq!(results[0]["rows"][0]["value"], "GET users:1");
        assert_eq!(stand_in.saw(), ["query 2"]);

        // MCP is read-only whatever the profile says: a write is refused by name ...
        for (query, detail) in [
            ("SET users:1 mallory", "refused in readonly mode"),
            ("KEYS *", "use SCAN"),
            ("EVAL \"return 1\" 0", "refused in readonly mode"),
            ("SELECT 0", "another database"),
            ("GET users:1\nDEL users:2", "'DEL'"),
        ] {
            let err = server.run_query(Parameters(run(query))).await.unwrap_err();
            let message = err.message.to_string();
            assert!(message.contains(detail), "{query}: {message}");
        }
        // ... and so is text that is not a command at all.
        for query in ["GET \"unterminated", "  ", "# only a comment"] {
            assert!(
                server.run_query(Parameters(run(query))).await.is_err(),
                "{query}"
            );
        }
        assert_eq!(
            stand_in.saw(),
            ["query 2"],
            "nothing above reached a driver"
        );

        // `:param` bindings are rendered in, then validated like any other text.
        let mut params = BTreeMap::new();
        params.insert("key".to_string(), "users:1".to_string());
        server
            .run_query(Parameters(RunQueryParams {
                params: Some(params),
                ..run("TYPE :key\nTTL :key")
            }))
            .await
            .unwrap();
        let mut params = BTreeMap::new();
        params.insert("key".to_string(), "x\nFLUSHALL".to_string());
        let err = server
            .run_query(Parameters(RunQueryParams {
                params: Some(params),
                ..run("DEL :key")
            }))
            .await
            .unwrap_err();
        assert!(
            err.message.to_string().contains("refused in readonly mode"),
            "{err:?}"
        );

        // There are no plans to explain.
        let err = server
            .explain_query(Parameters(ExplainQueryParams {
                connection: "cache".into(),
                query: "GET users:1".into(),
                params: None,
            }))
            .await
            .unwrap_err();
        assert!(
            err.message.to_string().contains("does not support EXPLAIN"),
            "{err:?}"
        );

        // Exporting a read needs no table: the result is its rows.
        let csv = server
            .export_query_result(Parameters(ExportQueryResultParams {
                connection: "cache".into(),
                query: "GET users:1".into(),
                format: "csv".into(),
                params: None,
                max_rows: None,
            }))
            .await
            .unwrap();
        assert_eq!(csv, "value\nGET users:1\n");

        // Formatting is a pure function of the driver named.
        let formatted = server
            .format_query(Parameters(FormatQueryParams {
                driver: "redis".into(),
                query: "  GET   users:1\r\n\n# note\nTYPE users:2  ".into(),
            }))
            .await
            .unwrap();
        assert_eq!(formatted, "GET users:1\n# note\nTYPE users:2");

        // A drafted Redis write is classified so the operator sees what it is.
        let drafted = server
            .draft_query(Parameters(DraftQueryParams {
                connection: "cache".into(),
                title: "Clear the cache".into(),
                query: "FLUSHALL".into(),
                rationale: "start over".into(),
                params: None,
            }))
            .await
            .unwrap();
        let draft: qdx_core::QueryDraft = serde_json::from_str(&drafted).unwrap();
        assert_eq!(draft.risk, QueryRiskLevel::Destructive);
        assert!(draft.requires_typed_confirmation);
        assert!(
            draft.hazards.iter().any(|h| h.code == "redis_destructive"),
            "{drafted}"
        );

        // Of the history, only confirmed reads are served.
        let history = HistoryStore::with_dir(dir.path());
        history
            .record("cache", DriverKind::Redis, "GET users:1", 1, 1)
            .unwrap();
        history
            .record("cache", DriverKind::Redis, "DEL users:2", 0, 1)
            .unwrap();
        history
            .record("cache", DriverKind::Redis, "KEYS *", 15, 1)
            .unwrap();
        let out = server
            .list_query_history(Parameters(OptionalConnectionFilterParams {
                connection: None,
                limit: Some(10),
            }))
            .await
            .unwrap();
        let queries: Vec<String> = serde_json::from_str::<Vec<QueryHistoryRecord>>(&out)
            .unwrap()
            .into_iter()
            .map(|entry| entry.query)
            .collect();
        assert_eq!(queries, ["GET users:1"]);
    }

    /// Stands in for a MySQL driver at the MCP boundary. It validates nothing itself: it
    /// records what the layer hands down and answers where the layer can observe it, so that
    /// whatever is refused below was refused by the MCP layer alone.
    #[derive(Default)]
    struct SqlStandIn {
        seen: std::sync::Mutex<Vec<String>>,
    }

    impl SqlStandIn {
        fn saw(&self) -> Vec<String> {
            self.seen.lock().unwrap().clone()
        }
    }

    fn not_exercised() -> QdxError {
        QdxError::UnsupportedCapability("not exercised by this test".into())
    }

    #[async_trait]
    impl qdx_core::DatabaseDriver for SqlStandIn {
        fn kind(&self) -> DriverKind {
            DriverKind::Mysql
        }

        fn capabilities(&self) -> qdx_core::DriverCapabilities {
            qdx_core::DriverCapabilities::SQL | qdx_core::DriverCapabilities::EXPLAIN
        }

        async fn health_check(&self) -> qdx_core::Result<qdx_core::ConnectionHealth> {
            Ok(qdx_core::ConnectionHealth {
                driver_version: "stand-in".into(),
                latency_ms: 0,
            })
        }

        async fn introspect_schema(&self) -> qdx_core::Result<qdx_core::SchemaTree> {
            Err(not_exercised())
        }

        async fn describe_object(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> qdx_core::Result<qdx_core::ObjectSchema> {
            Err(not_exercised())
        }

        async fn object_stats(
            &self,
            _namespace: &str,
            _name: &str,
        ) -> qdx_core::Result<qdx_core::ObjectStats> {
            Err(not_exercised())
        }

        async fn count_rows(
            &self,
            _namespace: &str,
            _name: &str,
            _filter: Option<&str>,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<u64> {
            Err(not_exercised())
        }

        async fn suggest_joins(
            &self,
            _namespace: Option<&str>,
            _object: Option<&str>,
        ) -> qdx_core::Result<Vec<qdx_core::JoinSuggestion>> {
            Err(not_exercised())
        }

        async fn execute_query(
            &self,
            query: &str,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<Vec<QueryResult>> {
            self.seen.lock().unwrap().push(format!("query {query}"));
            Ok(vec![QueryResult {
                statement_index: 0,
                elapsed_ms: 1,
                result: QueryResultKind::Tabular(TabularResult {
                    columns: vec![text_column("query")],
                    rows: vec![vec![DataValue::String(query.into())]],
                    total_rows: Some(1),
                    truncated: false,
                }),
                warnings: Vec::new(),
            }])
        }

        async fn browse_object(
            &self,
            _request: &BrowseRequest,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<QueryResult> {
            Err(not_exercised())
        }

        async fn explain_query(
            &self,
            query: &str,
            _analyze: bool,
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<qdx_core::ExplainPlan> {
            self.seen.lock().unwrap().push(format!("explain {query}"));
            Err(QdxError::UnsupportedCapability("the stand-in has no plans".into()))
        }

        async fn apply_staged_edits(
            &self,
            _edits: &[qdx_core::StagedEdit],
            _policy: &ExecutionPolicy,
        ) -> qdx_core::Result<qdx_core::MutationResult> {
            Err(not_exercised())
        }
    }

    struct SqlStandInFactory(Arc<SqlStandIn>);

    #[async_trait]
    impl qdx_core::DriverFactory for SqlStandInFactory {
        fn kind(&self) -> DriverKind {
            DriverKind::Mysql
        }

        async fn connect(
            &self,
            _profile: &ConnectionProfile,
            _secret_uri: &SecretString,
        ) -> qdx_core::Result<Arc<dyn qdx_core::DatabaseDriver>> {
            Ok(self.0.clone())
        }
    }

    /// A server over a temporary config dir whose MySQL driver is the SQL stand-in, with one
    /// profile bound to database `shop`.
    async fn server_over_sql(
        stand_in: Arc<SqlStandIn>,
        show_all_databases: bool,
    ) -> (TempDir, QdxMcpServer) {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        let shop = add_profile(
            &store,
            "shop-mysql",
            DriverKind::Mysql,
            "mysql://dev:pw@localhost:3306/shop",
            show_all_databases,
        );
        assert_eq!(shop.database.as_deref(), Some("shop"));
        assert_eq!(shop.show_all_databases, show_all_databases);
        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(SqlStandInFactory(stand_in)));
        let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
        (dir, QdxMcpServer::new(store, manager, McpServerConfig::default()))
    }

    /// Asserts `err` is the refusal of the confinement check itself (`expected`, its answer
    /// for the same profile), not an error of a driver that was reached.
    fn assert_confined_like(err: McpError, expected: &McpError) {
        assert_eq!(err.code, expected.code, "{err:?}");
        assert_eq!(err.message.to_string(), expected.message.to_string(), "{err:?}");
    }

    #[tokio::test]
    async fn sql_tools_refuse_another_database_before_touching_a_driver() {
        let stand_in = Arc::new(SqlStandIn::default());
        let (_dir, server) = server_over_sql(Arc::clone(&stand_in), false).await;
        // For MySQL a two-part name is a database and a table: the query reads another
        // database of the same server, with the credentials of the profile.
        const OUTSIDE: &str = "SELECT * FROM otherdb.users";
        let run = |query: &str| RunQueryParams {
            connection: "shop-mysql".into(),
            query: query.into(),
            params: None,
            max_rows: None,
            timeout_ms: None,
        };
        let explain = |query: &str| ExplainQueryParams {
            connection: "shop-mysql".into(),
            query: query.into(),
            params: None,
        };
        let export = |query: &str| ExportQueryResultParams {
            connection: "shop-mysql".into(),
            query: query.into(),
            format: "json".into(),
            params: None,
            max_rows: None,
        };
        let profile = server.ensure_allowed("shop-mysql").unwrap();
        assert!(!profile.show_all_databases);
        let confinement = ensure_sql_confined(&profile, OUTSIDE).unwrap_err();

        // Every query tool refuses it before a driver hears of it.
        for err in [
            server.run_query(Parameters(run(OUTSIDE))).await.unwrap_err(),
            server.explain_query(Parameters(explain(OUTSIDE))).await.unwrap_err(),
            server.export_query_result(Parameters(export(OUTSIDE))).await.unwrap_err(),
        ] {
            assert_confined_like(err, &confinement);
        }
        assert!(
            stand_in.saw().is_empty(),
            "nothing above may reach a driver: {:?}",
            stand_in.saw()
        );

        // SQL inside the database of the profile goes on to the driver...
        let out = server.run_query(Parameters(run("SELECT * FROM users"))).await.unwrap();
        assert!(out.contains("SELECT * FROM users"), "{out}");
        server.run_query(Parameters(run("SELECT * FROM shop.users"))).await.unwrap();
        // ...and so does a `:param` binding rendered inside it...
        let mut params = BTreeMap::new();
        params.insert("name".to_string(), "users".to_string());
        server
            .run_query(Parameters(RunQueryParams {
                params: Some(params),
                ..run("SELECT * FROM :name")
            }))
            .await
            .unwrap();
        // ...but never one that renders a reference to another database: the check reads what
        // the driver would have been given, not the text the client typed.
        let mut params = BTreeMap::new();
        params.insert("table".to_string(), "otherdb.users".to_string());
        let err = server
            .run_query(Parameters(RunQueryParams {
                params: Some(params),
                ..run("SELECT * FROM :table")
            }))
            .await
            .unwrap_err();
        assert_confined_like(err, &confinement);
        assert_eq!(
            stand_in.saw(),
            [
                "query SELECT * FROM users",
                "query SELECT * FROM shop.users",
                "query SELECT * FROM users",
            ]
        );

        // `show_all_databases` is the explicit opt-out: the very same SQL goes on to the driver.
        let stand_in = Arc::new(SqlStandIn::default());
        let (_dir, server) = server_over_sql(Arc::clone(&stand_in), true).await;
        server.run_query(Parameters(run(OUTSIDE))).await.unwrap();
        let err = server.explain_query(Parameters(explain(OUTSIDE))).await.unwrap_err();
        assert!(
            err.message.to_string().contains("the stand-in has no plans"),
            "the query must reach the driver: {err:?}"
        );
        server.export_query_result(Parameters(export(OUTSIDE))).await.unwrap();
        assert_eq!(
            stand_in.saw(),
            [
                format!("query {OUTSIDE}"),
                format!("explain {OUTSIDE}"),
                format!("query {OUTSIDE}"),
            ]
        );
    }

    #[tokio::test]
    async fn list_activity_log_filters_and_isolates_allowlist() {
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
            "postgres://prod:pw@prod.example:5432/app",
            true,
        );
        let activity = ActivityLogStore::with_dir(dir.path());
        activity
            .record("list_connections", None, true, 1, None)
            .unwrap();
        activity
            .record("run_query", Some("local-pg".into()), true, 12, None)
            .unwrap();
        activity
            .record(
                "describe_object",
                Some("local-pg:users".into()),
                false,
                5,
                Some("permission denied".into()),
            )
            .unwrap();
        activity
            .record(
                "run_query",
                Some("prod-pg".into()),
                false,
                40,
                Some("prod secret context".into()),
            )
            .unwrap();
        activity
            .record(
                "read_resource",
                Some("qdx://schema/prod-pg/secrets".into()),
                false,
                3,
                Some("blocked".into()),
            )
            .unwrap();
        activity
            .record(
                "read_resource",
                Some("qdx://nope".into()),
                false,
                1,
                Some("unknown resource".into()),
            )
            .unwrap();
        activity
            .record(
                "read_resource",
                Some("qdx://connections".into()),
                true,
                2,
                None,
            )
            .unwrap();

        let restricted = server_with(
            Arc::clone(&store),
            McpServerConfig {
                connections: vec!["local-pg".into()],
                ..McpServerConfig::default()
            },
        );
        let out = restricted
            .list_activity_log(Parameters(ListActivityLogParams {
                tool: None,
                connection: None,
                errors_only: None,
                limit: None,
            }))
            .await
            .unwrap();
        assert!(out.contains("local-pg"), "{out}");
        assert!(out.contains("local-pg:users"), "{out}");
        assert!(out.contains("list_connections"), "{out}");
        assert!(out.contains("qdx://connections"), "{out}");
        assert!(!out.contains("prod-pg"), "{out}");
        assert!(!out.contains("prod secret context"), "{out}");
        assert!(!out.contains("qdx://nope"), "{out}");

        // Requesting a disallowed connection filter is rejected.
        let err = restricted
            .list_activity_log(Parameters(ListActivityLogParams {
                tool: None,
                connection: Some("prod-pg".into()),
                errors_only: None,
                limit: None,
            }))
            .await
            .unwrap_err();
        assert!(err.message.contains("not enabled"), "{err:?}");

        // Filter by connection + errors_only matches `connection:object` targets too.
        let errs = restricted
            .list_activity_log(Parameters(ListActivityLogParams {
                tool: Some("describe_object".into()),
                connection: Some("local-pg".into()),
                errors_only: Some(true),
                limit: Some(5),
            }))
            .await
            .unwrap();
        assert!(errs.contains("permission denied"), "{errs}");
        assert!(!errs.contains("\"ok\": true"), "{errs}");

        // Prefix collision check: "local" must not match "local-pg".
        let empty = server(Arc::clone(&store))
            .list_activity_log(Parameters(ListActivityLogParams {
                tool: None,
                connection: Some("local".into()),
                errors_only: None,
                limit: None,
            }))
            .await;
        assert!(empty.is_err());

        // Unrestricted server sees prod and unknown resource errors too.
        let open = server(Arc::clone(&store));
        let all_errs = open
            .list_activity_log(Parameters(ListActivityLogParams {
                tool: None,
                connection: None,
                errors_only: Some(true),
                limit: Some(10),
            }))
            .await
            .unwrap();
        assert!(all_errs.contains("prod-pg"), "{all_errs}");
        assert!(all_errs.contains("qdx://nope"), "{all_errs}");
    }

    #[tokio::test]
    async fn diagnose_connection_reports_health_errors_and_redacted_history() {
        let dir = TempDir::new().unwrap();
        let store = temp_store(&dir);
        add_profile(
            &store,
            "local-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@127.0.0.1:1/app",
            false,
        );
        let history = HistoryStore::with_dir(dir.path());
        history
            .record("local-pg", DriverKind::Postgres, "SELECT 'secret'", 1, 4)
            .unwrap();
        history
            .record("local-pg", DriverKind::Postgres, "DELETE FROM users", 0, 2)
            .unwrap();
        let activity = ActivityLogStore::with_dir(dir.path());
        activity
            .record(
                "run_query",
                Some("local-pg".into()),
                false,
                15,
                Some("connection refused".into()),
            )
            .unwrap();
        activity
            .record(
                "run_query",
                Some("other-pg".into()),
                false,
                15,
                Some("other error".into()),
            )
            .unwrap();

        // Failing health check still returns a full report (not an MCP error).
        let stand_in = Arc::new(SqlStandIn::default());
        let (_tmp, srv) = server_over_sql(Arc::clone(&stand_in), false).await;
        let report_raw = srv
            .diagnose_connection(Parameters(ConnectionParam {
                connection: "shop-mysql".into(),
            }))
            .await
            .unwrap();
        let report: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
        assert_eq!(report["health"]["ok"], true);
        assert_eq!(report["profile"]["name"], "shop-mysql");
        assert!(report["issues"].as_array().unwrap().is_empty());

        // Broken profile (no driver / unreachable) reports health.ok = false and recent errors/reads.
        let broken = server(Arc::clone(&store));
        let broken_raw = broken
            .diagnose_connection(Parameters(ConnectionParam {
                connection: "local-pg".into(),
            }))
            .await
            .unwrap();
        let broken_report: serde_json::Value = serde_json::from_str(&broken_raw).unwrap();
        assert_eq!(broken_report["health"]["ok"], false);
        assert!(broken_report["health"]["error"].as_str().is_some());
        assert_eq!(broken_report["recent_errors"].as_array().unwrap().len(), 1);
        assert_eq!(
            broken_report["recent_errors"][0]["note"],
            "connection refused"
        );
        assert_eq!(broken_report["recent_queries"].as_array().unwrap().len(), 1);
        assert!(!broken_raw.contains("DELETE FROM users"), "{broken_raw}");
        assert!(!broken_raw.contains("'secret'"), "{broken_raw}");
        assert!(!broken_raw.contains("other error"), "{broken_raw}");
        assert!(!broken_report["issues"].as_array().unwrap().is_empty());

        // Disallowed connection is refused before touching anything.
        let restricted = server_with(
            Arc::clone(&store),
            McpServerConfig {
                connections: vec!["other-pg".into()],
                ..McpServerConfig::default()
            },
        );
        let err = restricted
            .diagnose_connection(Parameters(ConnectionParam {
                connection: "local-pg".into(),
            }))
            .await
            .unwrap_err();
        assert!(err.message.contains("not enabled"), "{err:?}");
    }

    /// `list_workspaces` reports non-secret metadata only, and the api tools
    /// stay strictly inside the workspace the server was started for: data of
    /// other workspaces (including the default one) never appears, and drafts
    /// written through MCP land in the configured workspace's database only.
    #[tokio::test]
    async fn list_workspaces_is_metadata_only_and_api_tools_stay_in_the_workspace() {
        use qdx_api::model::{ApiDraftStatus, Collection};
        use qdx_api::store::ApiStore;
        use qdx_core::{
            CreateWorkspaceRequest, MemorySecretStore, SecretStore, WorkspaceKind,
            WorkspaceRegistry, DEFAULT_WORKSPACE_ID,
        };

        let dir = TempDir::new().unwrap();
        let root: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let team = registry
            .create(CreateWorkspaceRequest {
                name: "Team".into(),
                kind: WorkspaceKind::Local,
                folder_path: None,
                remote_host: None,
            })
            .unwrap();
        let folder_root = dir.path().join("super-secret-project");
        std::fs::create_dir_all(folder_root.join(".qdx")).unwrap();
        registry
            .create(CreateWorkspaceRequest {
                name: "Proj".into(),
                kind: WorkspaceKind::Folder,
                folder_path: Some(folder_root.clone()),
                remote_host: None,
            })
            .unwrap();
        registry
            .create(CreateWorkspaceRequest {
                name: "Prod Remote".into(),
                kind: WorkspaceKind::Remote,
                folder_path: None,
                remote_host: Some("bastion-prod".into()),
            })
            .unwrap();
        registry.set_active(&team.id).unwrap();

        // The server is bound to the TEAM workspace's profile store.
        let store = Arc::new(registry.open_profile_store(&team, root.clone()).unwrap());
        let manager = Arc::new(ConnectionManager::new(
            store.clone(),
            Arc::new(DriverRegistry::new()),
        ));
        let srv = QdxMcpServer::new(store, manager, McpServerConfig::default());

        // -- list_workspaces: metadata only ----------------------------------
        let raw = srv.list_workspaces().await.unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["current_workspace"], team.id);
        let entries = parsed["workspaces"].as_array().unwrap();
        assert_eq!(entries.len(), 4);
        let find = |id: &str| {
            entries
                .iter()
                .find(|entry| entry["id"] == id)
                .cloned()
                .expect("workspace entry")
        };
        assert_eq!(find("team")["name"], "Team");
        assert_eq!(find("team")["kind"], "Local");
        assert_eq!(find("team")["is_active"], true);
        assert_eq!(find("default")["kind"], "Default");
        assert_eq!(find("default")["is_active"], false);
        assert_eq!(find("prod-remote")["kind"], "Remote");

        // Non-secret metadata only: never a filesystem path, remote host name,
        // URL, vault file or connection manifest. (User-chosen workspace names
        // are listed; the remote host entry name is not.)
        assert!(!raw.contains("folder_path"), "{raw}");
        assert!(!raw.contains("remote_host"), "{raw}");
        assert!(!raw.contains(&folder_root.display().to_string()), "{raw}");
        assert!(!raw.contains("bastion-prod"), "{raw}");
        assert!(!raw.contains("http"), "{raw}");
        assert!(!raw.contains("remotes.yaml"), "{raw}");
        assert!(!raw.contains("vault.enc"), "{raw}");
        assert!(!raw.contains("connections.toml"), "{raw}");

        // -- api tools cannot leave the configured workspace -----------------
        let team_api = ApiStore::open_for_workspace(&registry.paths_for(&team).unwrap(), root.clone())
            .unwrap();
        let mut team_collection = Collection::default();
        team_collection.name = "Team Collection".into();
        team_api.upsert_collection(&team_collection).unwrap();

        let default_ws = registry.get(DEFAULT_WORKSPACE_ID).unwrap();
        let default_api =
            ApiStore::open_for_workspace(&registry.paths_for(&default_ws).unwrap(), root).unwrap();
        let mut private_collection = Collection::default();
        private_collection.name = "Default Only Collection".into();
        default_api.upsert_collection(&private_collection).unwrap();

        let listed = srv.list_api_collections().await.unwrap();
        assert!(listed.contains("Team Collection"), "{listed}");
        assert!(!listed.contains("Default Only Collection"), "{listed}");

        // Drafts created through MCP land in the TEAM workspace database only.
        let draft = srv
            .draft_api_request(Parameters(crate::api_tools::DraftApiRequestParams {
                title: "Check status".into(),
                rationale: "Verify the service is up.".into(),
                method: "GET".into(),
                url: "https://api.example.com/health".into(),
                protocol: None,
                collection_id: None,
                folder_id: None,
                headers: None,
                body_json: None,
                pre_request_script: None,
                post_response_script: None,
            }))
            .await
            .unwrap();
        assert!(draft.contains("pending"), "{draft}");
        assert_eq!(
            team_api
                .list_drafts(Some(ApiDraftStatus::Pending))
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            default_api
                .list_drafts(Some(ApiDraftStatus::Pending))
                .unwrap()
                .len(),
            0
        );
        let resource = srv.read_resource_text("qdx://api/drafts").await.unwrap();
        assert!(resource.contains("Check status"));
    }

    #[tokio::test]
    async fn folder_workspace_mcp_keeps_operational_files_out_of_repo() {
        use qdx_api::model::{EnvVariable, Environment};
        use qdx_core::{
            CreateWorkspaceRequest, MemorySecretStore, SecretStore, WorkspaceKind,
            WorkspaceRegistry,
        };

        let dir = TempDir::new().unwrap();
        let root: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let folder_root = dir.path().join("repo");
        std::fs::create_dir_all(folder_root.join(".qdx")).unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let ws = registry
            .create(CreateWorkspaceRequest {
                name: "Repo".into(),
                kind: WorkspaceKind::Folder,
                folder_path: Some(folder_root.clone()),
                remote_host: None,
            })
            .unwrap();
        let paths = registry.paths_for(&ws).unwrap();
        let scoped_store = Arc::new(registry.open_profile_store(&ws, root.clone()).unwrap());
        let manager = Arc::new(ConnectionManager::new(
            scoped_store.clone(),
            Arc::new(DriverRegistry::new()),
        ));
        let mut srv = QdxMcpServer::new(scoped_store, manager, McpServerConfig::default());
        // Bind the resolved folder paths explicitly (in production `resolve_workspace_paths`
        // finds them via the default registry without touching process env in tests).
        srv.workspace = WorkspaceScope { paths: paths.clone() };
        let state_dir = paths.state_dir.as_deref().unwrap();
        srv.drafts = Arc::new(DraftStore::with_dir(state_dir));
        srv.saved_queries = Arc::new(SavedQueryStore::with_dir(state_dir));
        srv.history = Arc::new(HistoryStore::with_dir(state_dir));
        srv.activity = Arc::new(ActivityLogStore::with_dir(&paths.root_config_dir));

        // Seed an environment with a secret in the folder workspace's API store.
        let api = qdx_api::store::ApiStore::open_for_workspace(&paths, root.clone()).unwrap();
        api.upsert_environment(&Environment {
            id: "env-repo".into(),
            name: "Repo Env".into(),
            variables: vec![EnvVariable {
                key: "TOKEN".into(),
                value: "repo-secret".into(),
                secret: true,
                enabled: true,
                ..EnvVariable::default()
            }],
            ..Environment::default()
        })
        .unwrap();

        // Calling list_api_environments must succeed without double-wrapping ScopedSecretStore.
        let envs_json = srv.list_api_environments().await.unwrap();
        assert!(envs_json.contains("Repo Env"), "{envs_json}");
        assert!(!envs_json.contains("repo-secret"), "{envs_json}");

        // Operational files must NEVER be created inside `<repo>/.qdx/`.
        for private_file in ["drafts.json", "history.json", "saved_queries.json", "mcp_activity.json"] {
            assert!(
                !folder_root.join(".qdx").join(private_file).exists(),
                "{private_file} leaked into Git-tracked .qdx/"
            );
        }
        // Activity log must live under the root config dir instead.
        assert!(dir.path().join("mcp_activity.json").exists());
    }
}
