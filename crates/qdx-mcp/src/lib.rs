pub mod api_tools;
pub mod installer;
pub mod server;
pub mod tls;

use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::PoisonError;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::{
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::Response,
    serve::ListenerExt,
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
use crate::tls::{
    ConnectionLimitedListener, TlsListener, build_tls_acceptor, ensure_self_signed_tls_files_for,
    parse_tls_sans,
};

pub const MCP_TOKEN_KEYCHAIN_KEY: &str = "mcp:access_token";
/// Environment variable holding an operator-supplied MCP HTTP bearer token, read instead of
/// the keychain token when `auto_generate_token` is disabled.
pub const MCP_ACCESS_TOKEN_ENV: &str = "QDX_MCP_ACCESS_TOKEN";
/// Minimum length of an operator-supplied [`MCP_ACCESS_TOKEN_ENV`] value; shorter tokens are
/// rejected so the daemon never protects its tool surface with a guessable secret.
pub const MIN_ENV_ACCESS_TOKEN_CHARS: usize = 32;

/// Failed bearer-token attempts from one client IP within [`AUTH_FAILURE_WINDOW`] after which
/// further failed attempts from that IP are throttled. A request presenting the valid token is
/// never affected, so one client's failures cannot lock out the others sharing its address.
const AUTH_MAX_FAILURES: u32 = 10;
const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Upper bound on the number of client IPs the failure tracker remembers, so failed attempts
/// cannot grow its memory without bound.
const AUTH_TRACKED_IP_CAP: usize = 10_000;

const MISSING_MCP_TOKEN_MESSAGE: &str = "MCP HTTP transport requires a bearer token: enable auto-generate \
     or set QDX_MCP_ACCESS_TOKEN to at least 32 characters";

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
    /// Extra DNS names or IP addresses the self-signed certificate has to cover beyond the
    /// loopback names and the bind address (`--tls-san`). They are validated with
    /// [`tls::parse_tls_sans`]; an invalid one makes the daemon refuse to start.
    pub tls_sans: Vec<String>,
    pub transport: McpTransport,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            connections: Vec::new(),
            default_max_rows: None,
            default_timeout_ms: None,
            auto_generate_token: true,
            allow_port_fallback: false,
            tls_sans: Vec::new(),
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
    /// `true` for exactly as long as the background task serving the daemon runs; see
    /// [`McpDaemonHandle::is_alive`].
    alive: Arc<AtomicBool>,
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

    /// Whether the background task serving the daemon is still running. It is `false` once that
    /// task has exited, whether through [`Self::shutdown`], a dropped handle or a serve error,
    /// so a holder of the handle can tell a live daemon from one that died on its own.
    #[must_use]
    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Acquire)
    }

    #[must_use]
    pub fn active_clients(&self) -> usize {
        self.active_requests.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn activity_store(&self) -> &Arc<ActivityLogStore> {
        &self.activity
    }

    #[cfg(test)]
    fn alive_flag(&self) -> &Arc<AtomicBool> {
        &self.alive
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
    /// Store holding `mcp:access_token`; re-read on every request so removing or rotating the
    /// token takes effect immediately instead of pinning the value captured at start-up.
    store: Arc<ProfileStore>,
    /// When false the expected token is read from [`MCP_ACCESS_TOKEN_ENV`] instead of the store.
    auto_generate_token: bool,
    active_requests: Arc<AtomicUsize>,
    failures: Arc<AuthFailureTracker>,
}

async fn bearer_auth_middleware(
    State(state): State<HttpAuthState>,
    request: Request,
    next: Next,
) -> std::result::Result<Response, StatusCode> {
    let client_ip = client_ip(&request);
    authorize(&state, request.headers(), client_ip)?;

    state.active_requests.fetch_add(1, Ordering::Relaxed);
    let response = next.run(request).await;
    state.active_requests.fetch_sub(1, Ordering::Relaxed);
    Ok(response)
}

/// Client IP used for the failed-attempt lockout: the peer address when axum attached
/// `ConnectInfo`, otherwise loopback.
fn client_ip(request: &Request) -> IpAddr {
    request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// Bearer-token decision for one request. Fails closed: a missing expected token or a
/// missing/mismatching `Authorization: Bearer` header rejects it.
///
/// The token is verified before the lockout is consulted, and only a request that fails the
/// token check can be throttled: every loopback (or same-NAT) client shares one IP bucket, so
/// the failures of one of them must never keep the others from their own valid token.
fn authorize(
    state: &HttpAuthState,
    headers: &HeaderMap,
    client_ip: IpAddr,
) -> std::result::Result<(), StatusCode> {
    let expected = current_mcp_bearer_token(&state.store, state.auto_generate_token);
    let authorized = match (provided_bearer_token(headers), expected.as_ref()) {
        (Some(provided), Some(token)) => {
            constant_time_eq(provided.as_bytes(), token.expose().as_bytes())
        }
        _ => false,
    };
    if authorized {
        state.failures.clear(client_ip);
        return Ok(());
    }

    // Only a request that just failed the token check reaches the throttle.
    if state.failures.is_locked_out(client_ip) {
        tracing::warn!(
            %client_ip,
            "MCP HTTP request rejected: client locked out after repeated bearer auth failures"
        );
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    state.failures.record_failure(client_ip);
    if expected.is_none() {
        tracing::error!(
            %client_ip,
            "MCP HTTP request rejected: no bearer token is configured (failing closed)"
        );
    } else {
        tracing::warn!(
            %client_ip,
            "MCP HTTP request rejected: missing or invalid bearer token"
        );
    }
    Err(StatusCode::UNAUTHORIZED)
}

fn provided_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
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

/// Per-client-IP failed bearer-token counter with a sliding lockout window.
#[derive(Default)]
struct AuthFailureTracker {
    /// `(failures, window start)` per client IP.
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl AuthFailureTracker {
    fn with_map<R>(&self, f: impl FnOnce(&mut HashMap<IpAddr, (u32, Instant)>) -> R) -> R {
        let mut map = self.failures.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut map)
    }

    /// Returns `true` while `ip` is locked out.
    fn is_locked_out(&self, ip: IpAddr) -> bool {
        self.with_map(|map| {
            matches!(map.get(&ip), Some((failures, window_start))
                if *failures >= AUTH_MAX_FAILURES && window_start.elapsed() < AUTH_FAILURE_WINDOW)
        })
    }

    fn record_failure(&self, ip: IpAddr) {
        self.with_map(|map| {
            if let Some((failures, window_start)) = map.get_mut(&ip)
                && window_start.elapsed() < AUTH_FAILURE_WINDOW
            {
                *failures += 1;
                return;
            }

            if map.len() >= AUTH_TRACKED_IP_CAP {
                // Expire closed windows first; if every slot is still live, evict the oldest.
                map.retain(|_, (_, start)| start.elapsed() < AUTH_FAILURE_WINDOW);
                if map.len() >= AUTH_TRACKED_IP_CAP
                    && let Some(oldest) = map
                        .iter()
                        .min_by_key(|(_, (_, start))| *start)
                        .map(|(tracked_ip, _)| *tracked_ip)
                {
                    map.remove(&oldest);
                }
            }
            map.insert(ip, (1, Instant::now()));
        });
    }

    fn clear(&self, ip: IpAddr) {
        self.with_map(|map| {
            map.remove(&ip);
        });
    }
}

/// Resolves or initializes the local MCP HTTP bearer token.
/// When `auto_generate_token` is true, returns the existing stored token in OS keychain
/// (`MCP_TOKEN_KEYCHAIN_KEY`) if present, or generates and persists a fresh UUID-v4 token.
/// Otherwise reads `QDX_MCP_ACCESS_TOKEN`, rejecting values shorter than
/// [`MIN_ENV_ACCESS_TOKEN_CHARS`].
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
    } else {
        env_access_token()
    }
}

/// Returns the active MCP HTTP bearer token without rotating it (for configuring local clients
/// and for the per-request bearer check). Weak or unreadable environment tokens yield `None`.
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
        env_access_token().ok().flatten()
    }
}

/// Reads and validates [`MCP_ACCESS_TOKEN_ENV`]. An unset or blank variable means "no token";
/// a value shorter than [`MIN_ENV_ACCESS_TOKEN_CHARS`] is a configuration error.
fn env_access_token() -> Result<Option<SecretString>> {
    let Ok(raw) = std::env::var(MCP_ACCESS_TOKEN_ENV) else {
        return Ok(None);
    };
    validate_env_access_token(&raw)
}

/// Validates a raw [`MCP_ACCESS_TOKEN_ENV`] value: blank values mean "no token", a token with
/// fewer than [`MIN_ENV_ACCESS_TOKEN_CHARS`] characters is rejected as too easy to guess.
fn validate_env_access_token(raw: &str) -> Result<Option<SecretString>> {
    let token = raw.trim();
    if token.is_empty() {
        return Ok(None);
    }
    let len = token.chars().count();
    if len < MIN_ENV_ACCESS_TOKEN_CHARS {
        return Err(QdxError::Config(format!(
            "{MCP_ACCESS_TOKEN_ENV} must be at least {MIN_ENV_ACCESS_TOKEN_CHARS} characters long (got {len})"
        )));
    }
    Ok(Some(SecretString::new(token)))
}

/// Binds to `preferred`, or walks subsequent ports (up to +20) only when `allow_fallback` is
/// true. Fallback is off by default so a busy preferred port fails cleanly instead of silently
/// moving the daemon away from the port configured in client configs.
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

/// Serves `serve` in a background task and reports through `alive` for how long it runs: the
/// flag is set to `false` the moment that task exits, whether it completed a graceful shutdown,
/// failed, or was dropped with its runtime, so a holder of the flag never mistakes a dead
/// daemon for a live one.
fn spawn_serving_task<F>(alive: &Arc<AtomicBool>, serve: F)
where
    F: Future<Output = std::io::Result<()>> + Send + 'static,
{
    /// Drop guard marking the serving task as gone.
    struct Serving(Arc<AtomicBool>);

    impl Drop for Serving {
        fn drop(&mut self) {
            self.0.store(false, Ordering::Release);
        }
    }

    let serving = Serving(Arc::clone(alive));
    tokio::spawn(async move {
        let _serving = serving;
        if let Err(err) = serve.await {
            tracing::error!(error = %err, "qdx MCP HTTP daemon stopped");
        }
    });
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

    // Names the certificate has to cover beyond the loopback ones. An invalid one is refused
    // here, before the keychain or a port is touched, rather than left out of the certificate.
    let tls_sans = parse_tls_sans(&config.tls_sans)?;

    // Fail closed: the HTTP transport never serves without a usable bearer token. The token
    // itself is re-resolved on every request by `bearer_auth_middleware`, so after resolving
    // (or generating) one it is confirmed readable exactly the way that middleware reads it;
    // a keychain that swallows the write must not yield a token-less daemon.
    resolve_or_rotate_token(&store, config.auto_generate_token)?;
    current_mcp_bearer_token(&store, config.auto_generate_token)
        .ok_or_else(|| QdxError::Config(MISSING_MCP_TOKEN_MESSAGE.into()))?;
    let listener = bind_with_fallback(effective_bind, config.allow_port_fallback).await?;
    let bound_addr = listener.local_addr()?;

    let auto_generate_token = config.auto_generate_token;
    let active_requests = Arc::new(AtomicUsize::new(0));
    let ws_paths = server::resolve_workspace_paths(store.config_dir(), store.manifest_path());
    // Audit logs and TLS keys always live in the root config dir, never inside
    // a folder workspace's Git-tracked `.qdx/` directory.
    let daemon_dir = ws_paths.root_config_dir;
    let activity = Arc::new(ActivityLogStore::with_dir(&daemon_dir));
    let router = build_http_router(
        store.clone(),
        manager,
        config,
        HttpAuthState {
            store: store.clone(),
            auto_generate_token,
            active_requests: active_requests.clone(),
            failures: Arc::new(AuthFailureTracker::default()),
        },
    );

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    // `true` for exactly as long as the serving task below runs.
    let alive = Arc::new(AtomicBool::new(true));

    // Both transports attach the peer address, which is what makes the bearer failure tracker
    // per client IP. `SocketAddr` is only `Connected` to `TcpListener` streams and to
    // `ListenerExt::tap_io`-wrapped listeners, hence the no-op tap on both wrapped listeners:
    // without it every TLS client would share the single loopback failure bucket, so one
    // misconfigured client's failures would throttle the others' failed attempts as well.
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    if use_tls {
        // The certificate has to cover the address clients are told to connect to, so one that
        // lacks a requested name is replaced before anything is served.
        let (cert_path, key_path) = ensure_self_signed_tls_files_for(
            &daemon_dir,
            Some(effective_bind.ip()),
            &tls_sans,
        )?;
        let acceptor = build_tls_acceptor(&cert_path, &key_path)?;
        let tls_listener = TlsListener::bind_existing(listener, acceptor)?;
        tracing::info!("qdx MCP Streamable HTTP (TLS) listening on https://{bound_addr}/mcp");
        spawn_serving_task(&alive, async move {
            axum::serve(tls_listener.tap_io(|_| {}), make_service)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
    } else {
        // The plaintext twin of the limits above, so a local process cannot exhaust the
        // daemon's sockets by opening them and holding them idle: at most 64 connections are
        // served at once and a silent one is closed after 30 seconds.
        let listener = ConnectionLimitedListener::new(listener).tap_io(|_| {});
        tracing::info!("qdx MCP Streamable HTTP listening on http://{bound_addr}/mcp");
        spawn_serving_task(&alive, async move {
            axum::serve(listener, make_service)
                .with_graceful_shutdown(async move {
                    let _ = shutdown_rx.await;
                })
                .await
        });
    }

    Ok(McpDaemonHandle {
        bound_addr,
        tls: use_tls,
        active_requests,
        activity,
        alive,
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
        QueryRiskLevel, SaveQueryRequest, SavedQueryStore, SchemaTree, SecretStore, SecretString,
        StagedEdit, TabularResult,
    };
    use rmcp::handler::server::wrapper::Parameters;
    use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
    use std::collections::BTreeMap;
    use std::path::Path;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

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
                tls_sans: Vec::new(),
                transport: McpTransport::Stdio,
            },
        );
        (dir, server)
    }

    #[tokio::test]
    async fn registers_all_17_safe_tools_and_enforces_guardrails_and_drafts() {
        let (dir, server) = setup_server(vec!["local-pg".into()]);

        let tools = server.tool_router.list_all();
        assert_eq!(tools.len(), 22);
        for expected in [
            "list_connections",
            "list_workspaces",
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
            "list_activity_log",
            "diagnose_connection",
            "draft_query",
            "list_api_collections",
            "describe_api_request",
            "list_api_environments",
            "draft_api_request",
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
            tls_sans: Vec::new(),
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

    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
    const LOCKED_OUT: std::result::Result<(), StatusCode> = Err(StatusCode::TOO_MANY_REQUESTS);
    const UNAUTHORIZED: std::result::Result<(), StatusCode> = Err(StatusCode::UNAUTHORIZED);

    fn empty_store(dir: &TempDir, secrets: Arc<dyn SecretStore>) -> Arc<ProfileStore> {
        Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            secrets,
        ))
    }

    fn auth_state(store: Arc<ProfileStore>) -> HttpAuthState {
        HttpAuthState {
            store,
            auto_generate_token: true,
            active_requests: Arc::new(AtomicUsize::new(0)),
            failures: Arc::new(AuthFailureTracker::default()),
        }
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            AUTHORIZATION,
            format!("Bearer {token}")
                .parse()
                .expect("valid header value"),
        );
        headers
    }

    fn http_config(bind: SocketAddr, tls: bool) -> McpServerConfig {
        McpServerConfig {
            connections: Vec::new(),
            default_max_rows: None,
            default_timeout_ms: None,
            auto_generate_token: true,
            allow_port_fallback: false,
            tls_sans: Vec::new(),
            transport: McpTransport::StreamableHttp { bind, tls },
        }
    }

    #[test]
    fn env_access_token_rejects_values_too_short_to_be_safe() {
        // Blank means "no token" rather than an empty bearer token.
        assert_eq!(validate_env_access_token("  \n").unwrap().map(|_| ()), None);

        let short = "s".repeat(MIN_ENV_ACCESS_TOKEN_CHARS - 1);
        let err = validate_env_access_token(&short).unwrap_err();
        assert!(err.to_string().contains("at least 32 characters"), "{err}");

        let long = "t".repeat(MIN_ENV_ACCESS_TOKEN_CHARS);
        let token = validate_env_access_token(&format!("  {long}  "))
            .unwrap()
            .expect("long enough");
        assert_eq!(
            token.expose(),
            long,
            "surrounding whitespace is not part of the token"
        );
    }

    #[test]
    fn client_ip_comes_from_the_peer_address() {
        let mut request = Request::default();
        assert_eq!(
            client_ip(&request),
            LOOPBACK,
            "without peer info the loopback bucket is used"
        );

        let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), 4242);
        request.extensions_mut().insert(ConnectInfo(peer));
        assert_eq!(client_ip(&request), peer.ip());
    }

    #[test]
    fn bearer_auth_fails_closed_without_a_configured_token() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let state = auth_state(Arc::clone(&store));
        let client = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

        // No token in the keychain: every request is refused, with or without a header.
        assert_eq!(authorize(&state, &HeaderMap::new(), client), UNAUTHORIZED);
        assert_eq!(
            authorize(&state, &bearer_headers("anything"), client),
            UNAUTHORIZED
        );

        // Resolving stores a fresh token; only that exact value passes.
        let token = resolve_or_rotate_token(&store, true)
            .unwrap()
            .expect("token generated");
        assert_eq!(
            authorize(&state, &bearer_headers("anything"), client),
            UNAUTHORIZED
        );
        assert_eq!(
            authorize(&state, &bearer_headers(token.expose()), client),
            Ok(())
        );

        // The token is re-read on every request: rotating it takes effect immediately ...
        let rotated = SecretString::new("qdx_rotated_token_value");
        store
            .secret_store()
            .set_secret(MCP_TOKEN_KEYCHAIN_KEY, &rotated)
            .unwrap();
        assert_eq!(
            authorize(&state, &bearer_headers(token.expose()), client),
            UNAUTHORIZED
        );
        assert_eq!(
            authorize(&state, &bearer_headers(rotated.expose()), client),
            Ok(())
        );

        // ... and removing it fails closed again instead of trusting the value seen before.
        store
            .secret_store()
            .delete_secret(MCP_TOKEN_KEYCHAIN_KEY)
            .unwrap();
        assert_eq!(
            authorize(&state, &bearer_headers(rotated.expose()), client),
            UNAUTHORIZED
        );
    }

    #[test]
    fn failed_bearer_attempts_lock_out_only_the_offending_client_ip() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let good_token = SecretString::new("qdx_correct_token_value");
        store
            .secret_store()
            .set_secret(MCP_TOKEN_KEYCHAIN_KEY, &good_token)
            .unwrap();
        let state = auth_state(store);
        let client = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        let bystander = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
        let good = bearer_headers(good_token.expose());
        let bad = bearer_headers("wrong");

        for _ in 1..AUTH_MAX_FAILURES {
            assert_eq!(authorize(&state, &bad, client), UNAUTHORIZED);
        }
        // One failure short of the limit, and a success clears the counter.
        assert_eq!(authorize(&state, &good, client), Ok(()));

        for _ in 0..AUTH_MAX_FAILURES {
            assert_eq!(authorize(&state, &bad, client), UNAUTHORIZED);
        }
        // Locked out: further failures are throttled and other addresses are untouched, while
        // a request presenting the right token is still authorized and clears the counter.
        assert_eq!(authorize(&state, &bad, client), LOCKED_OUT);
        assert_eq!(authorize(&state, &good, client), Ok(()));
        assert_eq!(authorize(&state, &bad, client), UNAUTHORIZED);
        assert_eq!(authorize(&state, &good, bystander), Ok(()));
    }

    #[test]
    fn valid_token_bypasses_the_lockout_of_other_clients_sharing_the_ip() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let good_token = SecretString::new("qdx_correct_token_value");
        store
            .secret_store()
            .set_secret(MCP_TOKEN_KEYCHAIN_KEY, &good_token)
            .unwrap();
        let state = auth_state(store);
        // Every local client is seen as loopback, so all of them share this one bucket.
        let good = bearer_headers(good_token.expose());
        let bad = bearer_headers("wrong");

        for _ in 0..AUTH_MAX_FAILURES {
            assert_eq!(authorize(&state, &bad, LOOPBACK), UNAUTHORIZED);
        }
        // The bucket is throttled: more bad or missing tokens from it get 429 ...
        assert_eq!(authorize(&state, &bad, LOOPBACK), LOCKED_OUT);
        assert_eq!(authorize(&state, &HeaderMap::new(), LOOPBACK), LOCKED_OUT);
        // ... but a legitimate client on the same address is served its own valid token.
        assert_eq!(authorize(&state, &good, LOOPBACK), Ok(()));
        // That success cleared the bucket, so the next failure starts counting again.
        assert_eq!(authorize(&state, &bad, LOOPBACK), UNAUTHORIZED);
    }

    #[test]
    fn failure_tracker_stays_bounded() {
        let tracker = AuthFailureTracker::default();
        for i in 0..AUTH_TRACKED_IP_CAP {
            tracker.record_failure(IpAddr::V4(Ipv4Addr::from(
                u32::try_from(i).expect("fits in u32"),
            )));
        }
        tracker.record_failure(LOOPBACK);
        assert_eq!(
            tracker.with_map(|map| map.len()),
            AUTH_TRACKED_IP_CAP,
            "a full table evicts instead of growing"
        );
    }

    /// Keychain that cannot store anything (locked, full or read-only).
    struct LockedSecretStore;

    impl SecretStore for LockedSecretStore {
        fn set_secret(&self, _: &str, _: &SecretString) -> Result<()> {
            Err(QdxError::Keychain("keychain is locked".into()))
        }

        fn get_secret(&self, _: &str) -> Result<Option<SecretString>> {
            Ok(None)
        }

        fn delete_secret(&self, _: &str) -> Result<()> {
            Ok(())
        }
    }

    /// Keychain that acknowledges writes but never returns them.
    struct ForgetfulSecretStore;

    impl SecretStore for ForgetfulSecretStore {
        fn set_secret(&self, _: &str, _: &SecretString) -> Result<()> {
            Ok(())
        }

        fn get_secret(&self, _: &str) -> Result<Option<SecretString>> {
            Ok(None)
        }

        fn delete_secret(&self, _: &str) -> Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn http_daemon_refuses_to_start_without_a_usable_token() {
        let dir = TempDir::new().unwrap();
        let manager = Arc::new(ConnectionManager::new(
            Arc::new(ProfileStore::in_memory(Arc::new(MemorySecretStore::new()))),
            Arc::new(DriverRegistry::new()),
        ));
        let bind = SocketAddr::new(LOOPBACK, free_loopback_port().await);

        // The token cannot even be generated and stored: the keychain error surfaces.
        let err = start_http_daemon(
            http_config(bind, false),
            empty_store(&dir, Arc::new(LockedSecretStore)),
            Arc::clone(&manager),
        )
        .await
        .err()
        .expect("must refuse to start");
        assert!(matches!(err, QdxError::Keychain(_)), "{err}");

        // The token cannot be read back, so no request could ever be authorized: refuse
        // instead of listening on a port that rejects everything.
        let err = start_http_daemon(
            http_config(bind, false),
            empty_store(&dir, Arc::new(ForgetfulSecretStore)),
            Arc::clone(&manager),
        )
        .await
        .err()
        .expect("must refuse to start");
        assert!(matches!(err, QdxError::Config(_)), "{err}");
        assert!(err.to_string().contains("bearer token"), "{err}");
    }

    #[tokio::test]
    async fn non_loopback_bind_is_refused_without_tls() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        let bind = SocketAddr::new(
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            free_loopback_port().await,
        );

        let err = start_http_daemon(http_config(bind, false), store, manager)
            .await
            .err()
            .expect("plaintext remote bind must be refused");
        assert!(matches!(err, QdxError::Config(_)), "{err}");
        assert!(err.to_string().contains("requires TLS"), "{err}");
    }

    #[tokio::test]
    async fn busy_port_is_an_error_unless_fallback_is_allowed() {
        assert!(!McpServerConfig::default().allow_port_fallback);
        let busy = TcpListener::bind(SocketAddr::new(LOOPBACK, 0))
            .await
            .unwrap();
        let addr = busy.local_addr().unwrap();

        let err = bind_with_fallback(addr, false)
            .await
            .err()
            .expect("a busy port must be refused");
        assert!(
            matches!(&err, QdxError::Io(io_err) if io_err.kind() == std::io::ErrorKind::AddrInUse),
            "the configured port is an error, never silently moved away from: {err}"
        );

        // The daemon itself fails instead of silently moving away from the configured port.
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        let err = start_http_daemon(http_config(addr, false), store, manager)
            .await
            .err()
            .expect("the daemon must refuse the busy port");
        assert!(
            matches!(&err, QdxError::Io(io_err) if io_err.kind() == std::io::ErrorKind::AddrInUse),
            "{err}"
        );

        // The opt-in still walks up to the next free port.
        let fallback = bind_with_fallback(addr, true).await.unwrap();
        assert!(fallback.local_addr().unwrap().port() > addr.port());
    }

    /// Picks a loopback port that is free right now. (`bind_with_fallback` reads port 0 as
    /// "the default port", so it is no way to ask for an ephemeral port.)
    async fn free_loopback_port() -> u16 {
        let probe = TcpListener::bind(SocketAddr::new(LOOPBACK, 0))
            .await
            .unwrap();
        probe.local_addr().unwrap().port()
    }

    /// Sends one bare `GET /mcp` over an established stream and returns the HTTP status code.
    async fn mcp_status<S>(mut stream: S, token: Option<&str>) -> u16
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut request =
            String::from("GET /mcp HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n");
        if let Some(token) = token {
            request.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await.unwrap();

        let mut raw = Vec::new();
        // `Connection: close` makes the server end the response with EOF.
        let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw)).await;
        let head = String::from_utf8_lossy(&raw);
        head.split_whitespace()
            .nth(1)
            .and_then(|code| code.parse().ok())
            .unwrap_or_else(|| panic!("no HTTP status line in {head:?}"))
    }

    async fn plain_mcp_status(addr: SocketAddr, token: Option<&str>) -> u16 {
        mcp_status(TcpStream::connect(addr).await.unwrap(), token).await
    }

    async fn tls_mcp_status(addr: SocketAddr, cert_path: &Path, token: Option<&str>) -> u16 {
        let connector = client_connector_trusting(cert_path);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from("localhost".to_string()).expect("valid server name");
        mcp_status(connector.connect(name, tcp).await.unwrap(), token).await
    }

    /// TLS client that trusts exactly the daemon's self-signed certificate.
    fn client_connector_trusting(cert_path: &Path) -> tokio_rustls::TlsConnector {
        #[expect(
            deprecated,
            reason = "uses ring crypto provider matching qdx-pg and mongodb"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(cert_path).expect("cert PEM is readable") {
            roots
                .add(cert.expect("valid PEM certificate"))
                .expect("cert in roots");
        }
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
    }

    #[tokio::test]
    async fn http_daemon_serves_only_requests_presenting_the_current_token() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        let bind = SocketAddr::new(LOOPBACK, free_loopback_port().await);
        let handle = start_http_daemon(http_config(bind, false), Arc::clone(&store), manager)
            .await
            .unwrap();
        let addr = handle.bound_addr();
        assert!(!handle.uses_tls());
        assert!(handle.endpoint_url().starts_with("http://127.0.0.1:"));
        let token = store
            .secret_store()
            .get_secret(MCP_TOKEN_KEYCHAIN_KEY)
            .unwrap()
            .expect("token minted when the daemon started");

        // Missing and wrong tokens never reach the MCP service ...
        assert_eq!(plain_mcp_status(addr, None).await, 401);
        assert_eq!(plain_mcp_status(addr, Some("qdx_wrong_token")).await, 401);
        // ... while the keychain token passes the bearer check.
        assert_ne!(plain_mcp_status(addr, Some(token.expose())).await, 401);

        // Rotating the stored token is honored by the running daemon, with no restart.
        let rotated = SecretString::new("qdx_rotated_token_value");
        store
            .secret_store()
            .set_secret(MCP_TOKEN_KEYCHAIN_KEY, &rotated)
            .unwrap();
        assert_eq!(plain_mcp_status(addr, Some(token.expose())).await, 401);
        assert_ne!(plain_mcp_status(addr, Some(rotated.expose())).await, 401);

        // Removing it fails closed for everybody.
        store
            .secret_store()
            .delete_secret(MCP_TOKEN_KEYCHAIN_KEY)
            .unwrap();
        assert_eq!(plain_mcp_status(addr, Some(rotated.expose())).await, 401);
        handle.shutdown();
    }

    #[tokio::test]
    async fn http_daemon_throttles_repeated_failures_but_still_serves_the_valid_token() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        let bind = SocketAddr::new(LOOPBACK, free_loopback_port().await);
        let handle = start_http_daemon(http_config(bind, false), Arc::clone(&store), manager)
            .await
            .unwrap();
        let addr = handle.bound_addr();
        let token = store
            .secret_store()
            .get_secret(MCP_TOKEN_KEYCHAIN_KEY)
            .unwrap()
            .expect("token minted when the daemon started");

        for _ in 0..AUTH_MAX_FAILURES {
            assert_eq!(plain_mcp_status(addr, Some("qdx_wrong_token")).await, 401);
        }
        // Further failures from this address are throttled ...
        assert_eq!(plain_mcp_status(addr, Some("qdx_wrong_token")).await, 429);
        // ... but every local client shares it, so the valid token is never refused on
        // their account.
        let status = plain_mcp_status(addr, Some(token.expose())).await;
        assert!(
            !matches!(status, 401 | 429),
            "the valid token must still be served, got {status}"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn tls_daemon_enforces_the_same_bearer_checks() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        let bind = SocketAddr::new(LOOPBACK, free_loopback_port().await);
        let handle = start_http_daemon(http_config(bind, true), Arc::clone(&store), manager)
            .await
            .unwrap();
        let addr = handle.bound_addr();
        assert!(handle.uses_tls());
        assert!(handle.endpoint_url().starts_with("https://"));
        let cert_path = dir.path().join("tls").join("mcp-cert.pem");
        store
            .secret_store()
            .set_secret(
                MCP_TOKEN_KEYCHAIN_KEY,
                &SecretString::new("qdx_correct_token_value"),
            )
            .unwrap();

        macro_rules! get {
            ($token:expr) => {
                tls_mcp_status(addr, &cert_path, $token).await
            };
        }

        assert_eq!(get!(None), 401);
        assert_eq!(get!(Some("qdx_wrong_token")), 401);
        assert_ne!(get!(Some("qdx_correct_token_value")), 401);

        // Rotation is honored under TLS as well ...
        store
            .secret_store()
            .set_secret(
                MCP_TOKEN_KEYCHAIN_KEY,
                &SecretString::new("qdx_rotated_token_value"),
            )
            .unwrap();
        assert_eq!(get!(Some("qdx_correct_token_value")), 401);
        assert_ne!(get!(Some("qdx_rotated_token_value")), 401);

        // ... and so is the per-client throttle: further failures get 429 while the valid
        // token keeps being served.
        for _ in 0..AUTH_MAX_FAILURES {
            assert_eq!(get!(Some("qdx_wrong_token")), 401);
        }
        assert_eq!(get!(Some("qdx_wrong_token")), 429);
        let status = get!(Some("qdx_rotated_token_value"));
        assert!(
            !matches!(status, 401 | 429),
            "the valid token must still be served, got {status}"
        );
        handle.shutdown();
    }

    /// Connects to `addr` asserting `server_name`, with a client that verifies the daemon's
    /// certificate in `cert_path`. `true` once the handshake completed, i.e. the certificate
    /// covers that name.
    async fn tls_handshake_as(addr: SocketAddr, cert_path: &Path, server_name: &str) -> bool {
        let connector = client_connector_trusting(cert_path);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::try_from(server_name.to_string()).expect("valid server name");
        matches!(
            tokio::time::timeout(Duration::from_secs(10), connector.connect(name, tcp)).await,
            Ok(Ok(_))
        )
    }

    /// Waits until `addr` can be bound again, i.e. the daemon that served it has let it go.
    async fn wait_for_port_release(addr: SocketAddr) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while TcpListener::bind(addr).await.is_err() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "port {addr} must be released by the previous daemon"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn handle_reports_whether_the_serving_task_is_still_running() {
        for tls in [false, true] {
            let dir = TempDir::new().unwrap();
            let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
            let manager = Arc::new(ConnectionManager::new(
                Arc::clone(&store),
                Arc::new(DriverRegistry::new()),
            ));
            let bind = SocketAddr::new(LOOPBACK, free_loopback_port().await);
            let handle = start_http_daemon(http_config(bind, tls), Arc::clone(&store), manager)
                .await
                .unwrap();
            let alive = Arc::clone(handle.alive_flag());
            assert!(
                handle.is_alive(),
                "the serving task runs as soon as the daemon started (tls = {tls})"
            );

            // Shutting the daemon down ends its serving task, which reports that it is gone.
            handle.shutdown();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while alive.load(Ordering::Relaxed) {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "the serving task must exit once shut down (tls = {tls})"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    }

    #[tokio::test]
    async fn tls_certificate_covers_the_requested_sans_across_restarts() {
        let dir = TempDir::new().unwrap();
        let store = empty_store(&dir, Arc::new(MemorySecretStore::new()));
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        let bind = SocketAddr::new(LOOPBACK, free_loopback_port().await);
        let cert_path = dir.path().join("tls").join("mcp-cert.pem");
        let mut config = http_config(bind, true);

        // Without extra SANs the certificate covers the loopback names and nothing else.
        let handle = start_http_daemon(config.clone(), Arc::clone(&store), Arc::clone(&manager))
            .await
            .unwrap();
        assert!(
            tls_handshake_as(handle.bound_addr(), &cert_path, "localhost").await,
            "the built-in loopback names are covered"
        );
        assert!(
            !tls_handshake_as(handle.bound_addr(), &cert_path, "box.example.com").await,
            "a name that was never requested is not covered"
        );
        let original = std::fs::read(&cert_path).unwrap();
        handle.shutdown();
        wait_for_port_release(bind).await;

        // Asking for names the certificate lacks replaces it with one that covers them, while
        // the loopback names stay covered.
        config.tls_sans = vec!["box.example.com".into(), "10.0.0.5".into()];
        let handle = start_http_daemon(config.clone(), Arc::clone(&store), Arc::clone(&manager))
            .await
            .unwrap();
        assert!(
            tls_handshake_as(handle.bound_addr(), &cert_path, "box.example.com").await,
            "the requested DNS name is covered"
        );
        assert!(
            tls_handshake_as(handle.bound_addr(), &cert_path, "10.0.0.5").await,
            "the requested IP address is covered"
        );
        assert!(
            tls_handshake_as(handle.bound_addr(), &cert_path, "localhost").await,
            "the built-in loopback names are still covered"
        );
        let replaced = std::fs::read(&cert_path).unwrap();
        assert_ne!(replaced, original);
        handle.shutdown();
        wait_for_port_release(bind).await;

        // Restarting with the same request keeps that certificate, so clients that were given
        // it keep trusting the daemon.
        let handle = start_http_daemon(config.clone(), Arc::clone(&store), Arc::clone(&manager))
            .await
            .unwrap();
        assert_eq!(std::fs::read(&cert_path).unwrap(), replaced);
        handle.shutdown();
        wait_for_port_release(bind).await;

        // A name that is neither an IP address nor a DNS name is refused, not silently skipped.
        config.tls_sans = vec!["box.example.com".into(), "https://10.0.0.5".into()];
        let err = start_http_daemon(config, store, manager)
            .await
            .err()
            .expect("an invalid SAN is refused");
        assert!(err.to_string().contains("https://10.0.0.5"), "{err}");
    }
}
