use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use axum::{
    Extension, Json, Router,
    extract::{Path as AxumPath, Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
};
use chrono::Utc;
use qdx_core::{
    ActivityLogStore, ApiKeyRecord, ApiKeyStore, ConnectionHealth, ConnectionManager,
    ConnectionProfile, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, ProfileStore, QdxError, QueryResult, RemoteConnectionInfo, Result,
    SchemaTree, parse_and_validate_mongo_command, redact_secrets, validate_sql_statements,
};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::protocol::{
    ApiError, ApiErrorResponse, ApplyStagedEditsRequest, BrowseApiRequest, CountRowsRequest,
    CountRowsResponse, DatabaseTargetRequest, DescribeObjectRequest, ExecuteQueryRequest,
    ExplainQueryRequest, HealthzResponse, ListConnectionsResponse, ServerInfoResponse,
    SuggestJoinsRequest, default_capabilities_for_driver,
};
use crate::tls::{
    TlsConfig, TlsListener, build_tls_acceptor, ensure_remote_self_signed_tls_files,
};

const API_KEY_HEADER: &str = "x-qdx-api-key";

#[derive(Debug, Clone)]
pub struct RemoteServerConfig {
    pub bind: SocketAddr,
    pub tls: TlsConfig,
    pub allow_insecure_http: bool,
    pub allow_port_fallback: bool,
    /// Optional server-wide connection allowlist (`[]` or `["*"]` exposes all local profiles).
    pub exposed_connections: Vec<String>,
    pub default_max_rows: usize,
    pub default_timeout_ms: u64,
    pub static_api_keys: Vec<ApiKeyRecord>,
    pub dynamic_key_store: Option<Arc<ApiKeyStore>>,
    pub config_dir: Option<PathBuf>,
}

impl Default for RemoteServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                qdx_core::DEFAULT_REMOTE_API_PORT,
            ),
            tls: TlsConfig::Disabled,
            allow_insecure_http: false,
            allow_port_fallback: true,
            exposed_connections: Vec::new(),
            default_max_rows: 10_000,
            default_timeout_ms: 30_000,
            static_api_keys: Vec::new(),
            dynamic_key_store: None,
            config_dir: None,
        }
    }
}

/// Live handle for a running `qdx` remote HTTP/HTTPS API server.
pub struct RemoteApiDaemonHandle {
    bound_addr: SocketAddr,
    tls: bool,
    active_requests: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl RemoteApiDaemonHandle {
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
    pub fn endpoint_url(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        let host = if self.bound_addr.ip().is_unspecified() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            self.bound_addr.ip()
        };
        format!("{scheme}://{host}:{}", self.bound_addr.port())
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for RemoteApiDaemonHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

#[derive(Clone)]
struct ServerState {
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
    config: Arc<RemoteServerConfig>,
    active_requests: Arc<AtomicUsize>,
    activity: Option<Arc<ActivityLogStore>>,
}

#[derive(Clone)]
struct AuthenticatedKey(ApiKeyRecord);

fn extract_api_key(request: &Request) -> Option<String> {
    if let Some(bearer) = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
    {
        let trimmed = bearer.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    if let Some(header_val) = request
        .headers()
        .get(API_KEY_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        let trimmed = header_val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

async fn api_key_auth_middleware(
    State(state): State<ServerState>,
    mut request: Request,
    next: Next,
) -> std::result::Result<Response, (StatusCode, Json<ApiErrorResponse>)> {
    let Some(raw_key) = extract_api_key(&request) else {
        let (status, body) = ApiErrorResponse::from_qdx_error(&QdxError::Unauthorized(
            "missing API key (send Authorization: Bearer <key> or X-QDX-API-Key)".into(),
        ));
        return Err((status, Json(body)));
    };

    let now = Utc::now();
    let mut matched_dynamic = false;
    let found = state
        .config
        .static_api_keys
        .iter()
        .find(|rec| rec.is_active_at(now) && rec.matches_raw_key(&raw_key))
        .cloned()
        .or_else(|| {
            let dyn_store = state.config.dynamic_key_store.as_ref()?;
            let rec = dyn_store.authenticate(&raw_key).ok().flatten()?;
            matched_dynamic = true;
            Some(rec)
        });

    let Some(key_record) = found else {
        let (status, body) = ApiErrorResponse::from_qdx_error(&QdxError::Unauthorized(
            "invalid, disabled, or expired API key".into(),
        ));
        return Err((status, Json(body)));
    };

    if matched_dynamic && let Some(ref dyn_store) = state.config.dynamic_key_store {
        let _ = dyn_store.touch_last_used(&key_record.id);
    }

    request.extensions_mut().insert(AuthenticatedKey(key_record));
    state.active_requests.fetch_add(1, Ordering::Relaxed);
    let response = next.run(request).await;
    state.active_requests.fetch_sub(1, Ordering::Relaxed);
    Ok(response)
}

fn server_allows_connection(config: &RemoteServerConfig, conn_name: &str) -> bool {
    config.exposed_connections.is_empty()
        || config
            .exposed_connections
            .iter()
            .any(|c| c == "*" || c.eq_ignore_ascii_case("all") || c == conn_name)
}

fn resolve_authorized_profile(
    state: &ServerState,
    key: &ApiKeyRecord,
    connection_name: &str,
) -> std::result::Result<ConnectionProfile, ApiError> {
    let profile = state.store.get_profile(connection_name)?;
    if profile.is_remote() {
        return Err(ApiError(QdxError::Forbidden(format!(
            "connection '{connection_name}' is itself a remote proxy and cannot be re-exported"
        ))));
    }
    if !server_allows_connection(&state.config, connection_name) {
        return Err(ApiError(QdxError::Forbidden(format!(
            "connection '{connection_name}' is not exposed by this server"
        ))));
    }
    if !key.allows_connection(connection_name) {
        return Err(ApiError(QdxError::Forbidden(format!(
            "API key '{}' does not permit access to connection '{connection_name}'",
            key.id
        ))));
    }
    Ok(profile)
}

fn intersect_policy(
    profile: &ConnectionProfile,
    key: &ApiKeyRecord,
    server: &RemoteServerConfig,
    requested: ExecutionPolicy,
) -> ExecutionPolicy {
    let max_rows_cap = key.max_rows.unwrap_or(server.default_max_rows).max(1);
    let timeout_cap = key.timeout_ms.unwrap_or(server.default_timeout_ms).max(100);
    ExecutionPolicy {
        readonly: profile.readonly || !key.allow_write || requested.readonly,
        max_rows: requested.max_rows.max(1).min(max_rows_cap),
        timeout_ms: requested.timeout_ms.max(100).min(timeout_cap),
    }
}

fn sanitize_driver_error(state: &ServerState, profile_name: &str, err: QdxError) -> ApiError {
    if let Ok(secret) = state.store.resolve_secret(profile_name) {
        let s = secret.expose();
        let scrub = |m: String| redact_secrets(&m, &[s]);
        let sanitized = match err {
            QdxError::ReadOnlyViolation(m) => QdxError::ReadOnlyViolation(scrub(m)),
            QdxError::Unauthorized(m) => QdxError::Unauthorized(scrub(m)),
            QdxError::Forbidden(m) => QdxError::Forbidden(scrub(m)),
            QdxError::ProfileNotFound(m) => QdxError::ProfileNotFound(scrub(m)),
            QdxError::Query(m) => QdxError::Query(scrub(m)),
            QdxError::Timeout(ms) => QdxError::Timeout(ms),
            QdxError::Config(m) => QdxError::Config(scrub(m)),
            other => QdxError::Connection(scrub(other.to_string())),
        };
        ApiError(sanitized)
    } else {
        ApiError(err)
    }
}

fn log_activity(
    state: &ServerState,
    key: &ApiKeyRecord,
    op: &str,
    target: &str,
    ok: bool,
    started: Instant,
) {
    if let Some(ref activity) = state.activity {
        let elapsed = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let _ = activity.record(
            format!("api:{op}"),
            Some(target.to_string()),
            ok,
            elapsed,
            Some(format!("key:{}", key.id)),
        );
    }
}

async fn handle_healthz() -> Json<HealthzResponse> {
    Json(HealthzResponse {
        status: "ok".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

async fn handle_info(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
) -> std::result::Result<Json<ServerInfoResponse>, ApiError> {
    let exposed = list_exposed_connections(&state, &key)?;
    Ok(Json(ServerInfoResponse {
        version: env!("CARGO_PKG_VERSION").to_string(),
        key_id: key.id,
        key_label: key.label,
        allow_write: key.allow_write,
        connections_count: exposed.len(),
    }))
}

fn list_exposed_connections(
    state: &ServerState,
    key: &ApiKeyRecord,
) -> Result<Vec<RemoteConnectionInfo>> {
    let profiles = state.store.list_profiles()?;
    let out = profiles
        .into_iter()
        .filter(|p| {
            !p.is_remote()
                && server_allows_connection(&state.config, &p.name)
                && key.allows_connection(&p.name)
        })
        .map(|p| RemoteConnectionInfo {
            capabilities: default_capabilities_for_driver(p.driver),
            name: p.name,
            driver: p.driver,
            env: p.env,
            readonly: p.readonly || !key.allow_write,
            show_all_databases: p.show_all_databases,
            host: p.host,
            port: p.port,
            database: p.database,
            username: p.username,
            tls_mode: p.tls_mode,
        })
        .collect();
    Ok(out)
}

async fn handle_list_connections(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
) -> std::result::Result<Json<ListConnectionsResponse>, ApiError> {
    let started = Instant::now();
    let connections = list_exposed_connections(&state, &key)?;
    log_activity(&state, &key, "connections", "*", true, started);
    Ok(Json(ListConnectionsResponse { connections }))
}

async fn handle_health(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<DatabaseTargetRequest>,
) -> std::result::Result<Json<ConnectionHealth>, ApiError> {
    let started = Instant::now();
    let _ = resolve_authorized_profile(&state, &key, &name)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .health_check()
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "health", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_databases(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<DatabaseTargetRequest>,
) -> std::result::Result<Json<Vec<String>>, ApiError> {
    let started = Instant::now();
    let _ = resolve_authorized_profile(&state, &key, &name)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .list_databases()
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "databases", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_schema(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<DatabaseTargetRequest>,
) -> std::result::Result<Json<SchemaTree>, ApiError> {
    let started = Instant::now();
    let _ = resolve_authorized_profile(&state, &key, &name)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .introspect_schema()
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "schema", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_describe(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<DescribeObjectRequest>,
) -> std::result::Result<Json<ObjectSchema>, ApiError> {
    let started = Instant::now();
    let _ = resolve_authorized_profile(&state, &key, &name)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .describe_object(&req.namespace, &req.name)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "describe", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_stats(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<DescribeObjectRequest>,
) -> std::result::Result<Json<ObjectStats>, ApiError> {
    let started = Instant::now();
    let _ = resolve_authorized_profile(&state, &key, &name)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .object_stats(&req.namespace, &req.name)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "stats", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_count(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<CountRowsRequest>,
) -> std::result::Result<Json<CountRowsResponse>, ApiError> {
    let started = Instant::now();
    let profile = resolve_authorized_profile(&state, &key, &name)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .count_rows(&req.namespace, &req.name, req.filter.as_deref(), &policy)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "count", &name, res.is_ok(), started);
    res.map(|count| Json(CountRowsResponse { count }))
}

async fn handle_joins(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<SuggestJoinsRequest>,
) -> std::result::Result<Json<Vec<JoinSuggestion>>, ApiError> {
    let started = Instant::now();
    let _ = resolve_authorized_profile(&state, &key, &name)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .suggest_joins(req.namespace.as_deref(), req.object.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "joins", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_query(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<ExecuteQueryRequest>,
) -> std::result::Result<Json<Vec<QueryResult>>, ApiError> {
    let started = Instant::now();
    let profile = resolve_authorized_profile(&state, &key, &name)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .execute_query(&req.query, &policy)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "query", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_browse(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<BrowseApiRequest>,
) -> std::result::Result<Json<QueryResult>, ApiError> {
    let started = Instant::now();
    let profile = resolve_authorized_profile(&state, &key, &name)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    let mut browse_req = req.request;
    browse_req.limit = browse_req.limit.max(1).min(policy.max_rows);
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .browse_object(&browse_req, &policy)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "browse", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_explain(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<ExplainQueryRequest>,
) -> std::result::Result<Json<ExplainPlan>, ApiError> {
    let started = Instant::now();
    let profile = resolve_authorized_profile(&state, &key, &name)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    if req.analyze && policy.readonly {
        match profile.driver {
            DriverKind::Postgres => {
                validate_sql_statements(&req.query, &policy)?;
            }
            DriverKind::Mongo => {
                parse_and_validate_mongo_command(&req.query, &policy)?;
            }
        }
    }
    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .explain_query(&req.query, req.analyze, &policy)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "explain", &name, res.is_ok(), started);
    res.map(Json)
}

async fn handle_staged_edits(
    State(state): State<ServerState>,
    Extension(AuthenticatedKey(key)): Extension<AuthenticatedKey>,
    AxumPath(name): AxumPath<String>,
    Json(req): Json<ApplyStagedEditsRequest>,
) -> std::result::Result<Json<MutationResult>, ApiError> {
    let started = Instant::now();
    let profile = resolve_authorized_profile(&state, &key, &name)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    if policy.readonly {
        let reason = if profile.readonly {
            format!("profile '{name}' is readonly")
        } else if !key.allow_write {
            format!("API key '{}' is read-only", key.id)
        } else {
            "request policy is readonly".to_string()
        };
        let err = QdxError::ReadOnlyViolation(reason);
        log_activity(&state, &key, "staged-edits", &name, false, started);
        return Err(ApiError(err));
    }

    let driver = state
        .manager
        .get_or_connect_for_database(&name, req.database.as_deref())
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .apply_staged_edits(&req.edits, &policy)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e));
    log_activity(&state, &key, "staged-edits", &name, res.is_ok(), started);
    res.map(Json)
}

fn build_router(state: ServerState) -> Router {
    let api = Router::new()
        .route("/api/v1/info", get(handle_info))
        .route("/api/v1/connections", get(handle_list_connections))
        .route("/api/v1/connections/{name}/health", post(handle_health))
        .route(
            "/api/v1/connections/{name}/databases",
            post(handle_databases),
        )
        .route("/api/v1/connections/{name}/schema", post(handle_schema))
        .route("/api/v1/connections/{name}/describe", post(handle_describe))
        .route("/api/v1/connections/{name}/stats", post(handle_stats))
        .route("/api/v1/connections/{name}/count", post(handle_count))
        .route("/api/v1/connections/{name}/joins", post(handle_joins))
        .route("/api/v1/connections/{name}/query", post(handle_query))
        .route("/api/v1/connections/{name}/browse", post(handle_browse))
        .route("/api/v1/connections/{name}/explain", post(handle_explain))
        .route(
            "/api/v1/connections/{name}/staged-edits",
            post(handle_staged_edits),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            api_key_auth_middleware,
        ));

    Router::new()
        .route("/healthz", get(handle_healthz))
        .merge(api)
        .with_state(state)
}

async fn bind_with_fallback(preferred: SocketAddr, allow_fallback: bool) -> Result<TcpListener> {
    if preferred.port() == 0 {
        return TcpListener::bind(preferred).await.map_err(QdxError::Io);
    }

    let max_offset = if allow_fallback { 20u16 } else { 0u16 };
    let base_port = preferred.port();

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
        "failed to bind remote API port starting at {preferred}"
    )))
}

/// Starts the remote API server in the background and returns a live [`RemoteApiDaemonHandle`].
pub async fn start_remote_api_daemon(
    config: RemoteServerConfig,
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
) -> Result<RemoteApiDaemonHandle> {
    if !config.bind.ip().is_loopback()
        && matches!(config.tls, TlsConfig::Disabled)
        && !config.allow_insecure_http
    {
        return Err(QdxError::Config(
            "non-loopback remote API bind requires TLS (`--tls` / Allow remote access (TLS)) or explicit `--allow-insecure-http`".into(),
        ));
    }

    let listener = bind_with_fallback(config.bind, config.allow_port_fallback).await?;
    let bound_addr = listener.local_addr()?;

    let active_requests = Arc::new(AtomicUsize::new(0));
    let activity = config
        .config_dir
        .as_deref()
        .map(|d| Arc::new(ActivityLogStore::with_dir(d)));
    let state = ServerState {
        store: store.clone(),
        manager,
        config: Arc::new(config.clone()),
        active_requests: active_requests.clone(),
        activity,
    };
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let uses_tls = !matches!(config.tls, TlsConfig::Disabled);
    match &config.tls {
        TlsConfig::Disabled => {
            tracing::info!("qdx remote API listening on http://{bound_addr}");
            tokio::spawn(async move {
                let _ = axum::serve(listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        }
        TlsConfig::AutoSelfSigned { extra_sans } => {
            let dir = config
                .config_dir
                .as_deref()
                .unwrap_or_else(|| store.config_dir());
            let (cert_path, key_path) = ensure_remote_self_signed_tls_files(dir, extra_sans)?;
            let acceptor = build_tls_acceptor(&cert_path, &key_path)?;
            let tls_listener = TlsListener::bind_existing(listener, acceptor)?;
            tracing::info!("qdx remote API (TLS) listening on https://{bound_addr}");
            tokio::spawn(async move {
                let _ = axum::serve(tls_listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        }
        TlsConfig::CustomFiles {
            cert_path,
            key_path,
        } => {
            let acceptor = build_tls_acceptor(cert_path, key_path)?;
            let tls_listener = TlsListener::bind_existing(listener, acceptor)?;
            tracing::info!("qdx remote API (TLS) listening on https://{bound_addr}");
            tokio::spawn(async move {
                let _ = axum::serve(tls_listener, router)
                    .with_graceful_shutdown(async move {
                        let _ = shutdown_rx.await;
                    })
                    .await;
            });
        }
    }

    Ok(RemoteApiDaemonHandle {
        bound_addr,
        tls: uses_tls,
        active_requests,
        shutdown_tx: Some(shutdown_tx),
    })
}

/// Runs the remote API server in the foreground until Ctrl+C (or SIGTERM on Unix).
pub async fn run_remote_api_server(
    config: RemoteServerConfig,
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
) -> Result<()> {
    let handle = start_remote_api_daemon(config, store, manager).await?;
    tracing::info!(
        "qdx remote API ready at {} (press Ctrl+C to stop)",
        handle.endpoint_url()
    );
    wait_for_shutdown_signal().await?;
    handle.shutdown();
    Ok(())
}

async fn wait_for_shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).map_err(QdxError::Io)?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.map_err(QdxError::Io)?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.map_err(QdxError::Io)
    }
}
