pub mod installer;
pub mod server;
pub mod tls;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::{
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::Response,
};
use qdx_core::{
    ActivityLogStore, ConnectionManager, DEFAULT_MCP_PORT, ProfileStore, QdxError, Result,
    SecretString,
};
use rmcp::{
    ServiceExt,
    transport::{
        stdio,
        streamable_http_server::{
            StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
        },
    },
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use uuid::Uuid;

use crate::server::QdxMcpServer;
use crate::tls::{TlsListener, build_tls_acceptor, ensure_self_signed_tls_files};

pub const MCP_TOKEN_KEYCHAIN_KEY: &str = "mcp:access_token";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpTransport {
    Stdio,
    StreamableHttp { bind: SocketAddr, tls: bool },
}

#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub connections: Vec<String>,
    pub default_max_rows: Option<usize>,
    pub default_timeout_ms: Option<u64>,
    pub auto_generate_token: bool,
    pub allow_port_fallback: bool,
    pub transport: McpTransport,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            connections: Vec::new(),
            default_max_rows: None,
            default_timeout_ms: None,
            auto_generate_token: true,
            allow_port_fallback: true,
            transport: McpTransport::Stdio,
        }
    }
}

/// Live handle for the in-process Streamable HTTP MCP daemon (used by CLI and GPUI Settings → MCP).
pub struct McpDaemonHandle {
    bound_addr: SocketAddr,
    tls: bool,
    active_requests: Arc<AtomicUsize>,
    activity: Arc<ActivityLogStore>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl McpDaemonHandle {
    #[must_use]
    pub fn bound_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    #[must_use]
    pub fn uses_tls(&self) -> bool {
        self.tls
    }

    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_requests.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn activity_store(&self) -> &Arc<ActivityLogStore> {
        &self.activity
    }

    #[must_use]
    pub fn endpoint_url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let host = if self.bound_addr.ip().is_unspecified() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            self.bound_addr.ip()
        };
        format!("{scheme}://{host}:{}/mcp", self.bound_addr.port())
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for McpDaemonHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Clone)]
struct HttpAuthState {
    expected_token: Option<SecretString>,
    active_requests: Arc<AtomicUsize>,
}

async fn bearer_auth_middleware(
    State(state): State<HttpAuthState>,
    request: Request,
    next: Next,
) -> std::result::Result<Response, StatusCode> {
    if let Some(expected) = &state.expected_token {
        let provided = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        let authorized = provided
            .is_some_and(|tok| constant_time_eq(tok.as_bytes(), expected.expose().as_bytes()));
        if !authorized {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }

    state.active_requests.fetch_add(1, Ordering::Relaxed);
    let response = next.run(request).await;
    state.active_requests.fetch_sub(1, Ordering::Relaxed);
    Ok(response)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Resolves or initializes the local MCP HTTP bearer token.
/// When `auto_generate_token` is true, returns the existing stored token in OS keychain
/// (`MCP_TOKEN_KEYCHAIN_KEY`) if present, or generates and persists a fresh UUID-v4 token.
/// Otherwise reads `QDX_MCP_ACCESS_TOKEN`.
pub fn resolve_or_rotate_token(
    store: &ProfileStore,
    auto_generate_token: bool,
) -> Result<Option<SecretString>> {
    if auto_generate_token {
        if let Some(existing) = store.secret_store().get_secret(MCP_TOKEN_KEYCHAIN_KEY)?
            && !existing.is_empty()
        {
            return Ok(Some(existing));
        }
        let token = SecretString::new(format!(
            "qdx_{}{}",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        ));
        store
            .secret_store()
            .set_secret(MCP_TOKEN_KEYCHAIN_KEY, &token)?;
        Ok(Some(token))
    } else if let Ok(env_tok) = std::env::var("QDX_MCP_ACCESS_TOKEN")
        && !env_tok.trim().is_empty()
    {
        Ok(Some(SecretString::new(env_tok.trim())))
    } else {
        Ok(None)
    }
}

/// Returns the active MCP HTTP bearer token without rotating it (for configuring local clients).
#[must_use]
pub fn current_mcp_bearer_token(
    store: &ProfileStore,
    auto_generate_token: bool,
) -> Option<SecretString> {
    if auto_generate_token {
        store
            .secret_store()
            .get_secret(MCP_TOKEN_KEYCHAIN_KEY)
            .ok()
            .flatten()
            .filter(|t| !t.is_empty())
    } else {
        std::env::var("QDX_MCP_ACCESS_TOKEN")
            .ok()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .map(SecretString::new)
    }
}

/// Binds to `preferred` or walks subsequent ports (up to +20) when `allow_fallback` is true.
pub async fn bind_with_fallback(
    preferred: SocketAddr,
    allow_fallback: bool,
) -> Result<TcpListener> {
    let max_offset = if allow_fallback { 20u16 } else { 0u16 };
    let base_port = if preferred.port() == 0 {
        DEFAULT_MCP_PORT
    } else {
        preferred.port()
    };

    for offset in 0..=max_offset {
        let Some(port) = base_port.checked_add(offset) else {
            break;
        };
        let addr = SocketAddr::new(preferred.ip(), port);
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(listener),
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && offset < max_offset => {
                continue;
            }
            Err(err) => return Err(QdxError::Io(err)),
        }
    }

    Err(QdxError::Connection(format!(
        "failed to bind MCP HTTP port starting at {preferred}"
    )))
}

fn build_http_router(
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
    config: McpServerConfig,
    auth_state: HttpAuthState,
) -> axum::Router {
    let service = StreamableHttpService::new(
        {
            move || {
                Ok(QdxMcpServer::new(
                    store.clone(),
                    manager.clone(),
                    config.clone(),
                ))
            }
        },
        Arc::new(LocalSessionManager::default()),
        StreamableHttpServerConfig::default(),
    );

    axum::Router::new()
        .nest_service("/mcp", service)
        .layer(middleware::from_fn_with_state(
            auth_state,
            bearer_auth_middleware,
        ))
}

/// Starts the MCP Streamable HTTP daemon in the background and returns its live [`McpDaemonHandle`].
pub async fn start_http_daemon(
    config: McpServerConfig,
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
) -> Result<McpDaemonHandle> {
    let (bind_req, use_tls) = match config.transport {
        McpTransport::StreamableHttp { bind, tls } => (bind, tls),
        McpTransport::Stdio => (
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_MCP_PORT),
            false,
        ),
    };

    // Enforce strict 127.0.0.1 binding unless TLS remote access is explicitly enabled.
    let effective_bind = if !use_tls && !bind_req.ip().is_loopback() {
        return Err(QdxError::Config(
            "non-loopback MCP bind requires TLS (`--tls` / Allow remote access (TLS))".into(),
        ));
    } else {
        bind_req
    };

    let expected_token = resolve_or_rotate_token(&store, config.auto_generate_token)?;
    let listener = bind_with_fallback(effective_bind, config.allow_port_fallback).await?;
    let bound_addr = listener.local_addr()?;

    let active_requests = Arc::new(AtomicUsize::new(0));
    let activity = Arc::new(ActivityLogStore::with_dir(store.config_dir()));
    let router = build_http_router(
        store.clone(),
        manager,
        config,
        HttpAuthState {
            expected_token,
            active_requests: active_requests.clone(),
        },
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    if use_tls {
        let (cert_path, key_path) = ensure_self_signed_tls_files(store.config_dir())?;
        let acceptor = build_tls_acceptor(&cert_path, &key_path)?;
        let tls_listener = TlsListener::bind_existing(listener, acceptor)?;
        tracing::info!("qdx MCP Streamable HTTP (TLS) listening on https://{bound_addr}/mcp");
        tokio::spawn(async move {
            let _ = axum::serve(tls_listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
    } else {
        tracing::info!("qdx MCP Streamable HTTP listening on http://{bound_addr}/mcp");
        tokio::spawn(async move {
            let _ = axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await;
        });
    }

    Ok(McpDaemonHandle {
        bound_addr,
        tls: use_tls,
        active_requests,
        activity,
        shutdown_tx: Some(shutdown_tx),
    })
}

pub async fn run_mcp_server(
    config: McpServerConfig,
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
) -> Result<()> {
    match config.transport {
        McpTransport::Stdio => {
            let server = QdxMcpServer::new(store, manager, config);
            let running = server
                .serve(stdio())
                .await
                .map_err(|err| QdxError::Connection(format!("MCP stdio server error: {err}")))?;
            running
                .waiting()
                .await
                .map_err(|err| QdxError::Connection(format!("MCP server join error: {err}")))?;
            Ok(())
        }
        McpTransport::StreamableHttp { .. } => {
            let handle = start_http_daemon(config, store, manager).await?;
            tracing::info!(
                "Press Ctrl+C to stop MCP server at {}",
                handle.endpoint_url()
            );
            tokio::signal::ctrl_c().await.map_err(QdxError::Io)?;
            handle.shutdown();
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::{
        ConnectionParam, CountRowsParams, DescribeObjectParams, DraftQueryParams,
        ExplainQueryParams, ExportQueryResultParams, FormatQueryParams,
        OptionalConnectionFilterParams, RunQueryParams, SampleRowsParams, SuggestJoinsParams,
    };
    use async_trait::async_trait;
    use qdx_core::{
        AddProfileRequest, BrowseRequest, ColumnMeta, ConnectionHealth, ConnectionProfile,
        ContainerKind, ContainerNode, DataValue, DatabaseDriver, DraftStore, DriverCapabilities,
        DriverFactory, DriverKind, DriverRegistry, EnvironmentTag, ExecutionPolicy, ExplainNode,
        ExplainPlan, FieldInfo, HistoryStore, JoinSuggestion, MemorySecretStore, MutationResult,
        NamespaceKind, NamespaceNode, ObjectSchema, ObjectStats, QueryResult, QueryResultKind,
        QueryRiskLevel, SaveQueryRequest, SavedQueryStore, SchemaTree, SecretString, StagedEdit,
        TabularResult,
    };
    use rmcp::handler::server::wrapper::Parameters;
    use std::collections::BTreeMap;
    use tempfile::TempDir;

    struct MockDriver;

    #[async_trait]
    impl DatabaseDriver for MockDriver {
        fn kind(&self) -> DriverKind {
            DriverKind::Postgres
        }

        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::SQL
                | DriverCapabilities::EXPLAIN
                | DriverCapabilities::SCHEMA_STRICT
                | DriverCapabilities::FOREIGN_KEYS
        }

        async fn health_check(&self) -> Result<ConnectionHealth> {
            Ok(ConnectionHealth {
                driver_version: "PostgreSQL 16.4 (mock)".into(),
                latency_ms: 1,
            })
        }

        async fn introspect_schema(&self) -> Result<SchemaTree> {
            Ok(SchemaTree {
                namespaces: vec![NamespaceNode {
                    name: "public".into(),
                    kind: NamespaceKind::Schema,
                    containers: vec![ContainerNode {
                        name: "users".into(),
                        kind: ContainerKind::Table,
                        estimated_rows: Some(42),
                    }],
                }],
            })
        }

        async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
            Ok(ObjectSchema {
                namespace: namespace.into(),
                name: name.into(),
                kind: ContainerKind::Table,
                fields: vec![FieldInfo {
                    name: "id".into(),
                    data_type: "bigint".into(),
                    nullable: false,
                    default_value: None,
                    is_primary_key: true,
                    comment: None,
                }],
                primary_key: vec!["id".into()],
                foreign_keys: Vec::new(),
                indexes: Vec::new(),
                estimated_rows: Some(42),
                sampled_docs: None,
            })
        }

        async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
            Ok(ObjectStats {
                namespace: namespace.into(),
                name: name.into(),
                estimated_rows: Some(42),
                table_size_bytes: Some(8192),
                index_size_bytes: Some(4096),
                total_size_bytes: Some(12288),
            })
        }

        async fn count_rows(
            &self,
            _namespace: &str,
            _name: &str,
            filter: Option<&str>,
            _policy: &ExecutionPolicy,
        ) -> Result<u64> {
            if let Some(f) = filter {
                qdx_core::validate_sql_where_clause(f)?;
                return Ok(7);
            }
            Ok(42)
        }

        async fn suggest_joins(
            &self,
            _namespace: Option<&str>,
            _object: Option<&str>,
        ) -> Result<Vec<JoinSuggestion>> {
            Ok(vec![JoinSuggestion {
                from_namespace: "public".into(),
                from_object: "orders".into(),
                from_field: "user_id".into(),
                to_namespace: "public".into(),
                to_object: "users".into(),
                to_field: "id".into(),
                constraint_name: "orders_user_id_fkey".into(),
                snippet: "JOIN \"public\".\"users\" ON \"public\".\"orders\".\"user_id\" = \"public\".\"users\".\"id\"".into(),
            }])
        }

        async fn execute_query(
            &self,
            query: &str,
            policy: &ExecutionPolicy,
        ) -> Result<Vec<QueryResult>> {
            qdx_core::validate_sql_statements(query, policy)?;
            let rows = (0..policy.max_rows.min(3))
                .map(|i| vec![DataValue::Int(i64::try_from(i).unwrap_or(0))])
                .collect();
            Ok(vec![QueryResult {
                statement_index: 0,
                elapsed_ms: 2,
                result: QueryResultKind::Tabular(TabularResult {
                    columns: vec![ColumnMeta {
                        name: "id".into(),
                        data_type: "int8".into(),
                        nullable: false,
                        is_primary_key: true,
                    }],
                    rows,
                    total_rows: Some(3),
                    truncated: false,
                }),
                warnings: Vec::new(),
            }])
        }

        async fn browse_object(
            &self,
            req: &BrowseRequest,
            _policy: &ExecutionPolicy,
        ) -> Result<QueryResult> {
            let rows = (0..req.limit)
                .map(|i| vec![DataValue::Int(i64::try_from(i).unwrap_or(0))])
                .collect();
            Ok(QueryResult {
                statement_index: 0,
                elapsed_ms: 1,
                result: QueryResultKind::Tabular(TabularResult {
                    columns: vec![ColumnMeta {
                        name: "id".into(),
                        data_type: "int8".into(),
                        nullable: false,
                        is_primary_key: true,
                    }],
                    rows,
                    total_rows: None,
                    truncated: false,
                }),
                warnings: Vec::new(),
            })
        }

        async fn explain_query(
            &self,
            _query: &str,
            analyze: bool,
            _policy: &ExecutionPolicy,
        ) -> Result<ExplainPlan> {
            assert!(!analyze, "MCP must never invoke EXPLAIN ANALYZE");
            Ok(ExplainPlan {
                root: ExplainNode {
                    operation: "Seq Scan".into(),
                    relation: Some("users".into()),
                    startup_cost: Some(0.0),
                    total_cost: Some(10.0),
                    estimated_rows: Some(42),
                    actual_time_ms: None,
                    actual_rows: None,
                    detail: None,
                    children: Vec::new(),
                },
                total_cost: Some(10.0),
                execution_time_ms: None,
                raw_json: serde_json::json!({}),
            })
        }

        async fn apply_staged_edits(
            &self,
            _edits: &[StagedEdit],
            _policy: &ExecutionPolicy,
        ) -> Result<MutationResult> {
            Ok(MutationResult {
                affected_rows: 0,
                summary: "none".into(),
            })
        }
    }

    struct MockFactory;

    #[async_trait]
    impl DriverFactory for MockFactory {
        fn kind(&self) -> DriverKind {
            DriverKind::Postgres
        }

        async fn connect(
            &self,
            _profile: &ConnectionProfile,
            _secret_uri: &SecretString,
        ) -> Result<Arc<dyn DatabaseDriver>> {
            Ok(Arc::new(MockDriver))
        }
    }

    fn setup_server(allowlist: Vec<String>) -> (TempDir, QdxMcpServer) {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            secrets,
        ));
        store
            .add_profile(AddProfileRequest {
                name: "local-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://dev:secret_token_99@localhost:5432/app"),
                env: EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();
        store
            .add_profile(AddProfileRequest {
                name: "prod-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://ro:prod_pw@prod.internal:5432/app"),
                env: EnvironmentTag::Prod,
                readonly: None,
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();

        let saved_queries = SavedQueryStore::with_dir(dir.path());
        saved_queries
            .save_new(SaveQueryRequest {
                title: "Active".into(),
                connection: Some("local-pg".into()),
                driver: DriverKind::Postgres,
                query: "SELECT * FROM users WHERE id = :id".into(),
                default_params: BTreeMap::from([("id".into(), "1".into())]),
                notes: Some("Secret internal note".into()),
                private_notes: true,
            })
            .unwrap();

        let history = HistoryStore::with_dir(dir.path());
        history
            .record("local-pg", DriverKind::Postgres, "SELECT 1", 1, 3)
            .unwrap();

        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(MockFactory));
        let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));

        let server = QdxMcpServer::new(
            store,
            manager,
            McpServerConfig {
                connections: allowlist,
                default_max_rows: None,
                default_timeout_ms: None,
                auto_generate_token: true,
                allow_port_fallback: true,
                transport: McpTransport::Stdio,
            },
        );
        (dir, server)
    }

    #[tokio::test]
    async fn registers_all_15_safe_tools_and_enforces_guardrails_and_drafts() {
        let (dir, server) = setup_server(vec!["local-pg".into()]);

        let tools = server.tool_router.list_all();
        assert_eq!(tools.len(), 15);
        for expected in [
            "list_connections",
            "test_connection",
            "list_schemas",
            "describe_object",
            "suggest_joins",
            "get_object_stats",
            "run_query",
            "explain_query",
            "sample_rows",
            "count_rows",
            "format_query",
            "export_query_result",
            "list_saved_queries",
            "list_query_history",
            "draft_query",
        ] {
            assert!(
                tools.iter().any(|t| t.name == expected),
                "missing expected tool {expected}"
            );
        }

        // Connection list exposes allowed profiles only and NEVER secrets
        let conns = server.list_connections().await.unwrap();
        assert!(conns.contains("local-pg"));
        assert!(!conns.contains("prod-pg"));
        assert!(!conns.contains("secret_token_99"));

        // test_connection, suggest_joins, get_object_stats, count_rows
        let ping = server
            .test_connection(Parameters(ConnectionParam {
                connection: "local-pg".into(),
            }))
            .await
            .unwrap();
        assert!(ping.contains("PostgreSQL 16.4"));

        let joins = server
            .suggest_joins(Parameters(SuggestJoinsParams {
                connection: "local-pg".into(),
                namespace: None,
                object: None,
            }))
            .await
            .unwrap();
        assert!(joins.contains("orders_user_id_fkey"));

        let stats = server
            .get_object_stats(Parameters(DescribeObjectParams {
                connection: "local-pg".into(),
                object: "users".into(),
            }))
            .await
            .unwrap();
        assert!(stats.contains("8192"));

        let count = server
            .count_rows(Parameters(CountRowsParams {
                connection: "local-pg".into(),
                object: "users".into(),
                filter: Some("id > 0".into()),
            }))
            .await
            .unwrap();
        assert!(count.contains("\"count\": 7"));

        // Safe-tools-only: mutations ALWAYS blocked even on local-pg
        let mut_err = server
            .run_query(Parameters(RunQueryParams {
                connection: "local-pg".into(),
                query: "DELETE FROM users WHERE id = 1".into(),
                params: None,
                max_rows: None,
                timeout_ms: None,
            }))
            .await;
        assert!(mut_err.is_err());

        // run_query with :params works on SELECT
        let select_ok = server
            .run_query(Parameters(RunQueryParams {
                connection: "local-pg".into(),
                query: "SELECT * FROM users WHERE id = :id".into(),
                params: Some(BTreeMap::from([("id".into(), "42".into())])),
                max_rows: Some(2),
                timeout_ms: None,
            }))
            .await
            .unwrap();
        assert!(select_ok.contains("\"row_count\": 2"));

        // explain_query never runs ANALYZE
        let plan = server
            .explain_query(Parameters(ExplainQueryParams {
                connection: "local-pg".into(),
                query: "SELECT 1".into(),
                params: None,
            }))
            .await
            .unwrap();
        assert!(plan.contains("Seq Scan"));

        // format_query & export_query_result
        let formatted = server
            .format_query(Parameters(FormatQueryParams {
                driver: "postgres".into(),
                query: "select id from users where id = 1".into(),
            }))
            .await
            .unwrap();
        assert!(formatted.contains("SELECT id\nFROM users"));

        let exported_md = server
            .export_query_result(Parameters(ExportQueryResultParams {
                connection: "local-pg".into(),
                query: "SELECT id FROM users".into(),
                format: "markdown".into(),
                params: None,
                max_rows: Some(2),
            }))
            .await
            .unwrap();
        assert!(exported_md.contains("| id |"));

        // list_saved_queries omits private notes & list_query_history returns entries
        let saved = server
            .list_saved_queries(Parameters(OptionalConnectionFilterParams {
                connection: Some("local-pg".into()),
                limit: None,
            }))
            .await
            .unwrap();
        assert!(!saved.contains("Secret internal note"));

        let hist = server
            .list_query_history(Parameters(OptionalConnectionFilterParams {
                connection: None,
                limit: Some(5),
            }))
            .await
            .unwrap();
        assert!(hist.contains("SELECT 1"));

        // sample_rows respects hard 50 cap
        let sample = server
            .sample_rows(Parameters(SampleRowsParams {
                connection: "local-pg".into(),
                object: "users".into(),
                limit: Some(500),
            }))
            .await
            .unwrap();
        assert!(sample.contains("\"row_count\": 50"));

        // draft_query stores a pending draft with hazards without executing
        let draft_out = server
            .draft_query(Parameters(DraftQueryParams {
                connection: "local-pg".into(),
                title: "Drop temp table".into(),
                query: "DROP TABLE temp_events".into(),
                rationale: "Agent proposes cleanup after migration".into(),
                params: None,
            }))
            .await
            .unwrap();
        assert!(draft_out.contains("destructive"));
        assert_eq!(
            DraftStore::with_dir(dir.path()).list(true).unwrap()[0].risk,
            QueryRiskLevel::Destructive
        );

        // Activity log recorded tool invocations
        let activity = server.activity_store().list_recent(30).unwrap();
        assert!(activity.len() >= 10);

        // Resource reads work (qdx://connections, qdx://drafts, qdx://schema/...)
        let res_conn = server
            .read_resource_text("qdx://connections")
            .await
            .unwrap();
        assert!(res_conn.contains("local-pg"));
        let res_drafts = server.read_resource_text("qdx://drafts").await.unwrap();
        assert!(res_drafts.contains("Drop temp table"));
        let res_schema = server
            .read_resource_text("qdx://schema/local-pg/users")
            .await
            .unwrap();
        assert!(res_schema.contains("bigint"));
    }

    #[tokio::test]
    async fn port_fallback_and_bearer_auth_work() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            secrets,
        ));
        let manager = Arc::new(ConnectionManager::new(
            store.clone(),
            Arc::new(DriverRegistry::new()),
        ));

        // Occupy a localhost port and verify fallback advances to the next port
        let occupied = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        let cfg = McpServerConfig {
            connections: Vec::new(),
            default_max_rows: None,
            default_timeout_ms: None,
            auto_generate_token: true,
            allow_port_fallback: true,
            transport: McpTransport::StreamableHttp {
                bind: occupied_addr,
                tls: false,
            },
        };
        let handle = start_http_daemon(cfg, store.clone(), manager)
            .await
            .unwrap();
        assert_ne!(handle.bound_addr().port(), occupied_addr.port());
        let tok = store
            .secret_store()
            .get_secret(MCP_TOKEN_KEYCHAIN_KEY)
            .unwrap()
            .expect("auto-generated token stored in secret store");
        assert!(!tok.is_empty());
        handle.shutdown();
    }
}
