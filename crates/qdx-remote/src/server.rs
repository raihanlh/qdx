use std::collections::{HashMap, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use axum::{
    Extension, Json, Router,
    extract::{ConnectInfo, Path as AxumPath, Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    serve::{Listener, ListenerExt},
};
use chrono::{DateTime, Utc};
use qdx_core::{
    ActivityLogStore, ApiKeyRecord, ApiKeyStore, ConnectionHealth, ConnectionManager,
    ConnectionProfile, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, ProfileStore, QdxError, QueryResult, RemoteConnectionInfo, Result,
    SchemaTree, SqlDialect, ensure_sql_confined_to_database, parse_and_validate_mongo_command,
    parse_and_validate_redis_commands, redact_secrets, validate_sql_statements_for_driver,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::protocol::{
    ApiError, ApiErrorResponse, ApplyStagedEditsRequest, BrowseApiRequest, CountRowsRequest,
    CountRowsResponse, DatabaseTargetRequest, DescribeObjectRequest, ExecuteQueryRequest,
    ExplainQueryRequest, HealthzResponse, ListConnectionsResponse, ServerInfoResponse,
    SuggestJoinsRequest, default_capabilities_for_driver,
};
use crate::tls::{
    PeerBudget, TlsConfig, TlsListener, build_tls_acceptor, claim_warn_slot,
    ensure_remote_self_signed_tls_files, epoch_secs,
};

const API_KEY_HEADER: &str = "x-qdx-api-key";

/// Failed API-key authentications one client address may accumulate before it is throttled.
const MAX_AUTH_FAILURES: usize = 10;
/// Window over which [`MAX_AUTH_FAILURES`] failed authentications are counted.
const AUTH_FAILURE_WINDOW: Duration = Duration::from_secs(60);
/// Upper bound on the client addresses tracked by the failed-authentication limiter, so
/// unauthenticated peers cannot grow the table without limit.
const MAX_TRACKED_AUTH_PEERS: usize = 4_096;
/// Minimum interval between `last_used_at` rewrites of the API key manifest for one key.
const TOUCH_LAST_USED_INTERVAL: Duration = Duration::from_secs(60);
/// Maximum age of the keys loaded from the dynamic API key manifest (`api_keys.yaml`) while
/// the file cannot be read or parsed to refresh them. Past it the loaded keys are dropped and
/// every dynamic key is refused until a read succeeds, so a manifest that stays unreadable or
/// corrupt cannot keep revoked or downgraded keys alive.
const MAX_STALE_KEY_CACHE_AGE: Duration = Duration::from_secs(30);
/// Maximum number of requests one API key may have in flight at the same time, so a single
/// key cannot hold every pooled connection of a profile it shares with other keys.
const MAX_IN_FLIGHT_PER_KEY: usize = 4;
/// Upper bound on the key IDs tracked by the per-key in-flight limiter; keys without a request
/// in flight are forgotten once it is reached.
const MAX_TRACKED_KEY_IDS: usize = 4_096;
/// Upper bound on the execution of one request, so a handler that never returns cannot hold
/// its connection and its key's permits indefinitely.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);
/// Upper bound on the connections served at the same time, once the TLS handshake is done.
/// One more is closed as soon as it is accepted instead of being served.
const MAX_ACTIVE_CONNECTIONS: usize = 256;
/// Time a served connection may stay silent. One that carries no byte in either direction for
/// this long is closed, which also releases its connection permit, so a peer that opens
/// connections and never sends a request cannot hold every [`MAX_ACTIVE_CONNECTIONS`] permit.
pub const IDLE_CONNECTION_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound on the connections served at the same time for one client address (or IPv6
/// `/64` prefix), so a single peer cannot take every [`MAX_ACTIVE_CONNECTIONS`] slot. The idle
/// keep-alive connections of a client's pool hold their slot too, but only until
/// [`IDLE_CONNECTION_TIMEOUT`] closes them.
const MAX_CONNECTIONS_PER_PEER: usize = 8;
/// Age at which a served connection is closed, however active it is. The idle timeout alone
/// would let a peer keep its slots forever by sending (or asking for) a byte now and then.
const MAX_CONNECTION_LIFETIME: Duration = Duration::from_secs(120);

/// Epoch seconds of the last `warn!` about a connection refused by the connection limit; see
/// [`claim_warn_slot`]. Unauthenticated peers reach that branch on every connection attempt.
static CONNECTION_LIMIT_WARNED_AT: AtomicU64 = AtomicU64::new(0);

/// Epoch seconds of the last `warn!` about a connection refused by the per-address connection
/// limit; see [`claim_warn_slot`]. Unauthenticated peers reach that branch on every connection
/// attempt as well.
static PEER_CONNECTION_LIMIT_WARNED_AT: AtomicU64 = AtomicU64::new(0);

/// Epoch seconds of the last `warn!` about an API key manifest that could not be read; see
/// [`claim_warn_slot`]. Every request retries the read while it keeps failing.
static MANIFEST_LOAD_FAILED_AT: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct RemoteServerConfig {
    pub bind: SocketAddr,
    pub tls: TlsConfig,
    pub allow_insecure_http: bool,
    /// Opt-in only: by default the server fails to start when its configured port is busy, so
    /// clients never send their API key to whichever process holds that port.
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
            allow_port_fallback: false,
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
#[derive(Debug)]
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
    /// Failed-authentication throttle keyed by client address.
    auth_failures: Arc<AuthFailureLimiter>,
    /// In-flight request budget keyed by API key ID.
    key_in_flight: Arc<KeyConcurrencyLimiter>,
    /// Cached dynamic key manifest; `None` when only static keys are configured.
    dynamic_keys: Option<Arc<DynamicKeyCache>>,
}

#[derive(Clone)]
struct AuthenticatedKey(ApiKeyRecord);

/// In-flight request budget per API key ID.
///
/// Every key gets its own semaphore of [`MAX_IN_FLIGHT_PER_KEY`] permits; the table is pruned
/// of idle keys once it reaches [`MAX_TRACKED_KEY_IDS`], so key churn in the manifest cannot
/// grow it without limit.
#[derive(Debug, Default)]
struct KeyConcurrencyLimiter {
    semaphores: Mutex<HashMap<String, Arc<Semaphore>>>,
}

impl KeyConcurrencyLimiter {
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Arc<Semaphore>>> {
        self.semaphores
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes one of `key_id`'s in-flight slots, or `None` while they are all taken.
    fn try_acquire(&self, key_id: &str) -> Option<OwnedSemaphorePermit> {
        let mut semaphores = self.lock();
        if !semaphores.contains_key(key_id) && semaphores.len() >= MAX_TRACKED_KEY_IDS {
            // The table holds one handle per key; a key with a request in flight holds more.
            semaphores.retain(|_, semaphore| Arc::strong_count(semaphore) > 1);
        }
        semaphores
            .entry(key_id.to_string())
            .or_insert_with(|| Arc::new(Semaphore::new(MAX_IN_FLIGHT_PER_KEY)))
            .clone()
            .try_acquire_owned()
            .ok()
    }
}

/// Counts a request in `active_requests` until dropped, so a request that is cancelled (timeout,
/// client disconnect) never leaves the count behind.
struct ActiveRequest(Arc<AtomicUsize>);

impl ActiveRequest {
    fn new(counter: &Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(counter))
    }
}

impl Drop for ActiveRequest {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Sliding window of failed API-key authentications per client address.
#[derive(Debug, Default)]
struct AuthFailureLimiter {
    failures: Mutex<HashMap<IpAddr, VecDeque<Instant>>>,
}

impl AuthFailureLimiter {
    fn lock(&self) -> MutexGuard<'_, HashMap<IpAddr, VecDeque<Instant>>> {
        self.failures.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Returns `true` while `peer` has at least [`MAX_AUTH_FAILURES`] failures inside the window,
    /// or when the failure table is saturated with active entries for other peers (fail closed).
    fn is_throttled(&self, peer: IpAddr, now: Instant) -> bool {
        let bucket = crate::tls::peer_bucket_ip(peer);
        let mut failures = self.lock();
        if let Some(window) = failures.get(&bucket)
            && active_failures(window, now) >= MAX_AUTH_FAILURES
        {
            return true;
        }
        if !failures.contains_key(&bucket) && failures.len() >= MAX_TRACKED_AUTH_PEERS {
            failures.retain(|_, window| prune(window, now) > 0);
            if failures.len() >= MAX_TRACKED_AUTH_PEERS {
                return true;
            }
        }
        false
    }

    /// Records a failed authentication for `peer` and returns `true` once it is throttled
    /// (or when the tracker is saturated after pruning expired entries).
    fn record_failure(&self, peer: IpAddr, now: Instant) -> bool {
        let bucket = crate::tls::peer_bucket_ip(peer);
        let mut failures = self.lock();
        failures.retain(|_, window| prune(window, now) > 0);
        if !failures.contains_key(&bucket) && failures.len() >= MAX_TRACKED_AUTH_PEERS {
            return true;
        }
        let window = failures.entry(bucket).or_default();
        window.push_back(now);
        prune(window, now) >= MAX_AUTH_FAILURES
    }

    /// Forgets the failures of `peer` after a successful authentication.
    fn clear(&self, peer: IpAddr) {
        self.lock().remove(&crate::tls::peer_bucket_ip(peer));
    }
}

fn active_failures(window: &VecDeque<Instant>, now: Instant) -> usize {
    window
        .iter()
        .filter(|at| now.duration_since(**at) < AUTH_FAILURE_WINDOW)
        .count()
}

/// Drops the failures that left the window and returns how many remain.
fn prune(window: &mut VecDeque<Instant>, now: Instant) -> usize {
    while window
        .front()
        .is_some_and(|at| now.duration_since(*at) >= AUTH_FAILURE_WINDOW)
    {
        window.pop_front();
    }
    window.len()
}

/// Identity of the on-disk API key manifest, used to decide whether the cached copy is stale.
///
/// The manifest is always replaced by a fresh file (`write_private_file` renames a temp file
/// over it), so every write changes the inode on Unix, the mtime and (for `revoke`) the size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ManifestFingerprint {
    modified: Option<SystemTime>,
    len: u64,
    #[cfg(unix)]
    inode: u64,
}

fn manifest_fingerprint(path: &Path) -> Option<ManifestFingerprint> {
    let meta = fs::metadata(path).ok()?;
    Some(ManifestFingerprint {
        modified: meta.modified().ok(),
        len: meta.len(),
        #[cfg(unix)]
        inode: {
            use std::os::unix::fs::MetadataExt;
            meta.ino()
        },
    })
}

/// In-memory view of the dynamic API key manifest (`api_keys.yaml`).
///
/// The file is only re-read and parsed when its [`ManifestFingerprint`] changes or when the
/// loaded copy is [`MAX_STALE_KEY_CACHE_AGE`] old, so a request costs one `stat` instead of a
/// synchronous read + YAML parse, while a `revoke` (which always replaces the file) is honored
/// on the very next request instead of being served from a stale copy.
///
/// A manifest that cannot be read or parsed is never cached. The keys loaded before are kept
/// under their own fingerprint for at most [`MAX_STALE_KEY_CACHE_AGE`], so the next request
/// reads the file again; past that they are dropped and no dynamic key is served until a read
/// succeeds. A cache that never loaded a manifest fails closed the same way.
#[derive(Debug)]
struct DynamicKeyCache {
    store: Arc<ApiKeyStore>,
    /// The keys of the last manifest that was read and parsed successfully, if any.
    manifest: Mutex<Option<LoadedManifest>>,
    /// Instant of the last scheduled `touch_last_used` write, per key ID.
    last_touch: Mutex<HashMap<String, Instant>>,
}

/// The keys of a manifest that was read and parsed successfully.
#[derive(Debug)]
struct LoadedManifest {
    /// Identity of the file they were read from, as `stat` reported it.
    fingerprint: Option<ManifestFingerprint>,
    /// When they were read and parsed. A copy that cannot be refreshed for
    /// [`MAX_STALE_KEY_CACHE_AGE`] after that is dropped.
    loaded_at: Instant,
    keys: Vec<ApiKeyRecord>,
}

/// Whether the manifest loaded at `loaded_at` is too old to be served at `now` without a
/// successful re-read; see [`MAX_STALE_KEY_CACHE_AGE`].
fn manifest_is_stale(loaded_at: Instant, now: Instant) -> bool {
    now.duration_since(loaded_at) >= MAX_STALE_KEY_CACHE_AGE
}

impl DynamicKeyCache {
    fn new(store: Arc<ApiKeyStore>) -> Self {
        Self {
            store,
            manifest: Mutex::new(None),
            last_touch: Mutex::new(HashMap::new()),
        }
    }

    /// Verifies a raw key against the current manifest, reloading it when the file changed
    /// or when the loaded copy is [`MAX_STALE_KEY_CACHE_AGE`] old.
    ///
    /// `key_now` decides whether a key is active; `now` measures how long the loaded copy
    /// went without a successful refresh.
    ///
    /// Fails closed while no manifest was ever loaded, and once the last one loaded could not
    /// be refreshed for [`MAX_STALE_KEY_CACHE_AGE`] because it cannot be read (for example
    /// descriptor exhaustion) or parsed. A shorter failure keeps the last known good keys
    /// instead of caching an empty list that would refuse every key until the file changes;
    /// one that lasts drops them, so a revoked or downgraded key cannot stay alive behind it.
    fn authenticate(
        &self,
        raw_key: &str,
        key_now: DateTime<Utc>,
        now: Instant,
    ) -> Option<ApiKeyRecord> {
        let fingerprint = manifest_fingerprint(self.store.path());
        let mut cached = self.manifest.lock().unwrap_or_else(PoisonError::into_inner);
        let needs_reload = cached.as_ref().is_none_or(|loaded| {
            loaded.fingerprint != fingerprint || manifest_is_stale(loaded.loaded_at, now)
        });
        if needs_reload {
            match self.store.list() {
                Ok(keys) => {
                    *cached = Some(LoadedManifest {
                        fingerprint,
                        loaded_at: now,
                        keys,
                    });
                }
                Err(err) => {
                    let expired = cached
                        .as_ref()
                        .is_some_and(|loaded| manifest_is_stale(loaded.loaded_at, now));
                    if expired {
                        // Dropped, so nothing is served from a copy that old. Logged on every
                        // drop unlike the failures below: it happens once per failure, since
                        // nothing is loaded again until a read succeeds.
                        *cached = None;
                        tracing::warn!(
                            error = %err,
                            max_age_secs = MAX_STALE_KEY_CACHE_AGE.as_secs(),
                            "qdx remote API: failed to read the API key manifest, dropping the loaded keys"
                        );
                    } else if claim_warn_slot(&MANIFEST_LOAD_FAILED_AT, epoch_secs()) {
                        // Neither the keys nor the fingerprint change, so the next request
                        // retries.
                        tracing::warn!(
                            error = %err,
                            "qdx remote API: failed to read the API key manifest, keeping the loaded keys"
                        );
                    }
                }
            }
        }
        let Some(loaded) = cached.as_ref() else {
            return None;
        };
        loaded
            .keys
            .iter()
            .find(|rec| rec.is_active_at(key_now) && rec.matches_raw_key(raw_key))
            .cloned()
    }

    /// Schedules the `last_used_at` rewrite of key `id` on the blocking pool, at most once per
    /// [`TOUCH_LAST_USED_INTERVAL`], so no request ever performs the fsync on a runtime worker.
    fn touch_last_used(&self, id: &str) {
        let now = Instant::now();
        let mut last_touch = self.last_touch.lock().unwrap_or_else(PoisonError::into_inner);
        if last_touch
            .get(id)
            .is_some_and(|previous| now.duration_since(*previous) < TOUCH_LAST_USED_INTERVAL)
        {
            return;
        }
        last_touch.insert(id.to_string(), now);
        drop(last_touch);

        let store = Arc::clone(&self.store);
        let id = id.to_string();
        tokio::task::spawn_blocking(move || {
            let _ = store.touch_last_used(&id);
        });
    }
}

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
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip());

    let Some(raw_key) = extract_api_key(&request) else {
        let (status, body) = ApiErrorResponse::from_qdx_error(&QdxError::Unauthorized(
            "missing API key (send Authorization: Bearer <key> or X-QDX-API-Key)".into(),
        ));
        return Err((status, Json(body)));
    };

    // A throttled address is refused before its key is verified at all. Verifying it first
    // would only relabel the wrong guesses of a peer that keeps failing, leaving it free to
    // keep guessing at full speed and to walk in on a right one. The price is that a client
    // sharing an address (loopback, NAT) with such a peer is held off until the window slides.
    let now = Instant::now();
    if let Some(peer) = peer
        && state.auth_failures.is_throttled(peer, now)
    {
        tracing::debug!(
            %peer,
            "qdx remote API: refusing a throttled client before verifying its API key"
        );
        return Err(auth_throttle_response());
    }

    let key_now = Utc::now();
    let mut matched_dynamic = false;
    let found = state
        .config
        .static_api_keys
        .iter()
        .find(|rec| rec.is_active_at(key_now) && rec.matches_raw_key(&raw_key))
        .cloned()
        .or_else(|| {
            let cache = state.dynamic_keys.as_ref()?;
            let rec = cache.authenticate(&raw_key, key_now, now)?;
            matched_dynamic = true;
            Some(rec)
        });

    let Some(key_record) = found else {
        // Only failed authentications are counted, and only for the address that failed.
        if let Some(peer) = peer
            && state.auth_failures.record_failure(peer, now)
        {
            tracing::warn!(
                %peer,
                failures = MAX_AUTH_FAILURES,
                "qdx remote API: throttling a client after repeated failed API key authentication"
            );
        }
        let (status, body) = ApiErrorResponse::from_qdx_error(&QdxError::Unauthorized(
            "invalid, disabled, or expired API key".into(),
        ));
        return Err((status, Json(body)));
    };

    if let Some(peer) = peer {
        state.auth_failures.clear(peer);
    }

    // The permit is held until the request completes and released even when it is cancelled,
    // so one key can never occupy more than its share of a shared profile's pool.
    let Some(permit) = state.key_in_flight.try_acquire(&key_record.id) else {
        tracing::debug!(
            key = %key_record.id,
            limit = MAX_IN_FLIGHT_PER_KEY,
            "qdx remote API: refusing a request because the key has too many requests in flight"
        );
        return Err(too_many_concurrent_requests());
    };

    if matched_dynamic && let Some(ref cache) = state.dynamic_keys {
        cache.touch_last_used(&key_record.id);
    }

    request.extensions_mut().insert(AuthenticatedKey(key_record));
    let _active = ActiveRequest::new(&state.active_requests);
    let response = next.run(request).await;
    drop(permit);
    Ok(response)
}

/// `429` answered to an address that kept failing authentication inside the window, whatever
/// key it presents next: its key is not even looked at.
fn auth_throttle_response() -> (StatusCode, Json<ApiErrorResponse>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ApiErrorResponse {
            code: "rate_limited".into(),
            message: format!(
                "too many failed authentication attempts from this address; retry in {} s",
                AUTH_FAILURE_WINDOW.as_secs()
            ),
        }),
    )
}

/// `429` answered to a key that already has [`MAX_IN_FLIGHT_PER_KEY`] requests in flight.
fn too_many_concurrent_requests() -> (StatusCode, Json<ApiErrorResponse>) {
    (
        StatusCode::TOO_MANY_REQUESTS,
        Json(ApiErrorResponse {
            code: "too_many_requests".into(),
            message: format!(
                "too many concurrent requests for this API key (at most {MAX_IN_FLIGHT_PER_KEY}); retry later"
            ),
        }),
    )
}

fn server_allows_connection(config: &RemoteServerConfig, conn_name: &str) -> bool {
    config.exposed_connections.is_empty()
        || config
            .exposed_connections
            .iter()
            .any(|c| c == "*" || c.eq_ignore_ascii_case("all") || c == conn_name)
}

/// Resolves the profile behind `connection_name` for `key` and enforces the database boundary
/// (`database` must be the profile's own database unless `show_all_databases` is set).
///
/// A missing connection and one this key may not use are deliberately indistinguishable: both
/// answer with the same 404 so connection names cannot be enumerated (404 vs 403).
fn resolve_authorized_profile(
    state: &ServerState,
    key: &ApiKeyRecord,
    connection_name: &str,
    database: Option<&str>,
) -> std::result::Result<ConnectionProfile, ApiError> {
    let not_found =
        || ApiError(QdxError::ProfileNotFound(format!("connection '{connection_name}' not found")));
    let profile = match state.store.get_profile(connection_name) {
        Ok(profile) => profile,
        Err(QdxError::ProfileNotFound(_)) => return Err(not_found()),
        Err(err) => return Err(ApiError(err)),
    };
    if profile.is_remote()
        || !server_allows_connection(&state.config, connection_name)
        || !key.allows_connection(connection_name)
    {
        tracing::warn!(
            key = %key.id,
            connection = %connection_name,
            "qdx remote API: refused access to a connection that is not available to this key"
        );
        return Err(not_found());
    }
    ensure_database_allowed(key, &profile, database)?;
    Ok(profile)
}

fn database_boundary_violation(
    key: &ApiKeyRecord,
    profile: &ConnectionProfile,
    requested: &str,
) -> ApiError {
    // Debug formatting escapes control characters, so a requester cannot forge or split log lines.
    tracing::warn!(
        key = %key.id,
        connection = %profile.name,
        database = ?requested,
        "qdx remote API: refused a request targeting a database outside the connection profile"
    );
    ApiError(QdxError::Forbidden(format!(
        "connection '{}' does not allow selecting database '{requested}'",
        profile.name
    )))
}

/// The database a request targets, normalized exactly as the boundary check sees it: without
/// surrounding whitespace, and `None` when blank (the profile default), exactly as in
/// `get_or_connect_for_database`.
///
/// Handlers give the driver only this value, never the raw one: a padded name must not pass
/// the check as one database and then be opened as another.
fn normalized_database(database: Option<&str>) -> Option<&str> {
    database.map(str::trim).filter(|db| !db.is_empty())
}

/// Rejects a requested database that differs from the profile's own database unless the
/// profile explicitly allows browsing other databases on the same server.
///
/// A file-based driver (SQLite) has no other databases to browse: every path is a database
/// of its own, so for it an override is accepted only when it is the profile's own file,
/// whatever `show_all_databases` says.
fn ensure_database_allowed(
    key: &ApiKeyRecord,
    profile: &ConnectionProfile,
    database: Option<&str>,
) -> std::result::Result<(), ApiError> {
    let Some(requested) = normalized_database(database) else {
        return Ok(());
    };
    if profile.database.as_deref() == Some(requested) {
        return Ok(());
    }
    if profile.show_all_databases && !profile.driver.is_file_based() {
        return Ok(());
    }
    Err(database_boundary_violation(key, profile, requested))
}

/// Database a Redis profile connects to when its URI names no index: database `0`.
const REDIS_DEFAULT_DATABASE: &str = "0";

/// Database a ClickHouse profile connects to when its URI names none: `default`.
const CLICKHOUSE_DEFAULT_DATABASE: &str = "default";

/// Database a MySQL or MariaDB profile connects to when its URI names none: there is none,
/// so only an empty namespace (the connection's own) is the profile's database.
const MYSQL_DEFAULT_DATABASE: &str = "";

/// Checks the `namespace` of a request and returns the one the driver must be given.
///
/// For MongoDB and Redis profiles `namespace` is the database (a name, or an index), confined
/// to the profile's database exactly like an explicit `database` override. The driver opens the
/// whole string as the database (it never splits at a dot), so a dotted namespace
/// (`<db>.<collection>`, `0.users`) names a different database and is refused unless
/// `show_all_databases` is set; a profile whose URI names no database is confined to the
/// driver default (`test` for MongoDB, `0` for Redis). SQL namespaces are schemas inside the
/// profile database and are never restricted.
///
/// The driver is handed the namespace without its surrounding whitespace, which is exactly the
/// name checked here: a padded one (`" shop "`) must not pass as the profile database and then
/// be opened as another one. The checked name and the used name are thus one and the same.
fn ensure_namespace_allowed<'a>(
    key: &ApiKeyRecord,
    profile: &ConnectionProfile,
    namespace: &'a str,
) -> std::result::Result<&'a str, ApiError> {
    let default_database = match profile.driver {
        // SQL namespaces are schemas the driver itself keeps to the ones that exist.
        DriverKind::Postgres | DriverKind::Sqlite | DriverKind::DuckDb => return Ok(namespace),
        DriverKind::Mongo => "test",
        DriverKind::Redis => REDIS_DEFAULT_DATABASE,
        DriverKind::ClickHouse => CLICKHOUSE_DEFAULT_DATABASE,
        // A MySQL or MariaDB namespace is a database, confined to the profile's exactly like
        // a ClickHouse one.
        DriverKind::Mysql | DriverKind::MariaDb => MYSQL_DEFAULT_DATABASE,
    };
    let namespace = namespace.trim();
    if !profile.show_all_databases {
        let is_profile_database = namespace.is_empty()
            || namespace == profile.database.as_deref().unwrap_or(default_database);
        if namespace.contains('.') || !is_profile_database {
            return Err(database_boundary_violation(key, profile, namespace));
        }
    }
    Ok(namespace)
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

/// The database a profile is bound to, as its driver names it: the database a server
/// connects to, or the file a file-based driver opens. `None` when it is bound to none.
fn profile_database(profile: &ConnectionProfile) -> Option<&str> {
    profile.database.as_deref().map(str::trim).filter(|database| !database.is_empty())
}

/// Refuses SQL that is not confined to the database of a profile which does not allow browsing
/// other ones.
///
/// [`ensure_database_allowed`] confines the `database` a request selects and
/// [`ensure_namespace_allowed`] the namespace of the object it names, but the text of a query
/// could still name another database of the same server itself (`otherdb.table`,
/// `ATTACH DATABASE`, a foreign-data wrapper, ...), which then ran with the credentials of the
/// profile. So, unless `show_all_databases` is set, SQL is confined to the database the profile
/// is bound to before any driver sees it, whatever the policy of the request. A profile bound
/// to no database has no boundary to check against (the one its driver defaults to is not known
/// here), and the commands of the drivers that are not SQL are checked by their own policy
/// instead.
fn ensure_sql_confined(
    key: &ApiKeyRecord,
    profile: &ConnectionProfile,
    query: &str,
) -> std::result::Result<(), ApiError> {
    if profile.show_all_databases {
        return Ok(());
    }
    let Some(dialect) = sql_dialect(profile.driver) else {
        return Ok(());
    };
    let allowed_database = profile_database(profile).or(match profile.driver {
        DriverKind::ClickHouse => Some("default"),
        DriverKind::Sqlite | DriverKind::DuckDb => Some("main"),
        _ => None,
    });
    let Some(allowed_database) = allowed_database else {
        return Ok(());
    };
    ensure_sql_confined_to_database(query, dialect, allowed_database).map_err(|err| {
        // Debug formatting escapes control characters, so a requester cannot forge or split
        // log lines.
        tracing::warn!(
            key = %key.id,
            connection = %profile.name,
            database = ?allowed_database,
            error = %err,
            "qdx remote API: refused SQL that is not confined to the database of its connection profile"
        );
        ApiError(err)
    })
}

fn ensure_filter_confined(
    key: &ApiKeyRecord,
    profile: &ConnectionProfile,
    filter: Option<&str>,
    order_by: Option<&str>,
) -> std::result::Result<(), ApiError> {
    if profile.show_all_databases || sql_dialect(profile.driver).is_none() {
        return Ok(());
    }
    if let Some(f) = filter
        .map(qdx_core::normalize_sql_where_clause)
        .filter(|s| !s.is_empty())
    {
        let probe = format!("SELECT 1 FROM _qdx_probe WHERE {f}");
        ensure_sql_confined(key, profile, &probe)?;
    }
    if let Some(ord) = order_by.map(str::trim).filter(|s| !s.is_empty()) {
        let probe = format!("SELECT 1 FROM _qdx_probe ORDER BY {ord}");
        ensure_sql_confined(key, profile, &probe)?;
    }
    Ok(())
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
    let database = normalized_database(req.database.as_deref());
    let _ = resolve_authorized_profile(&state, &key, &name, database)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    // Without `show_all_databases` the driver is not even asked for the list: its answer would
    // name sibling databases on the server that neither the profile nor the key grants.
    if !profile.show_all_databases {
        let databases: Vec<String> = profile.database.into_iter().collect();
        log_activity(&state, &key, "databases", &name, true, started);
        return Ok(Json(databases));
    }
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .introspect_schema()
        .await
        .map(|mut tree| {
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
            tree
        })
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    let namespace = ensure_namespace_allowed(&key, &profile, &req.namespace)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .describe_object(namespace, &req.name)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    let namespace = ensure_namespace_allowed(&key, &profile, &req.namespace)?;
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .object_stats(namespace, &req.name)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    let namespace = ensure_namespace_allowed(&key, &profile, &req.namespace)?;
    ensure_filter_confined(&key, &profile, req.filter.as_deref(), None)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .count_rows(namespace, &req.name, req.filter.as_deref(), &policy)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    let namespace = match req.namespace.as_deref() {
        Some(namespace) => Some(ensure_namespace_allowed(&key, &profile, namespace)?),
        None => None,
    };
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .suggest_joins(namespace, req.object.as_deref())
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    // The text of the query must stay inside the database of the profile too, whatever the
    // policy of the request: it is checked before any driver sees it.
    ensure_sql_confined(&key, &profile, &req.query)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    let mut browse_req = req.request;
    // The driver browses exactly the namespace the boundary check looked at.
    browse_req.namespace =
        ensure_namespace_allowed(&key, &profile, &browse_req.namespace)?.to_string();
    ensure_filter_confined(
        &key,
        &profile,
        browse_req.filter.as_deref(),
        browse_req.order_by.as_deref(),
    )?;
    browse_req.limit = browse_req.limit.max(1).min(policy.max_rows);
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    // A plan names the tables and indexes it walks, so the text of the query is confined to the
    // database of the profile whether or not `analyze` would execute it.
    ensure_sql_confined(&key, &profile, &req.query)?;
    let policy = intersect_policy(&profile, &key, &state.config, req.policy);
    // `analyze = true` actually executes the query/pipeline/commands, so validate under every
    // policy (including non-readonly MongoDB cross-database `$out`/`$merge` checks).
    if req.analyze {
        match profile.driver {
            // Each SQL dialect is read with its own grammar and readonly rules.
            DriverKind::Postgres
            | DriverKind::Sqlite
            | DriverKind::DuckDb
            | DriverKind::ClickHouse
            | DriverKind::Mysql
            | DriverKind::MariaDb => {
                validate_sql_statements_for_driver(profile.driver, &req.query, &policy)?;
            }
            DriverKind::Mongo => {
                parse_and_validate_mongo_command(&req.query, &policy)?;
            }
            // Redis has no plans; the batch is still validated, so `analyze` can never be used
            // to run a write past the policy. The driver then reports EXPLAIN unsupported.
            DriverKind::Redis => {
                parse_and_validate_redis_commands(&req.query, &policy)?;
            }
        }
    }
    let driver = state
        .manager
        .get_or_connect_for_database(&name, database)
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
    let database = normalized_database(req.database.as_deref());
    let profile = resolve_authorized_profile(&state, &key, &name, database)?;
    // The driver applies exactly the namespaces the boundary check looked at.
    let mut edits = req.edits;
    for edit in &mut edits {
        edit.namespace = ensure_namespace_allowed(&key, &profile, &edit.namespace)?.to_string();
    }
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
        .get_or_connect_for_database(&name, database)
        .await
        .map_err(|e| sanitize_driver_error(&state, &name, e))?;
    let res = driver
        .apply_staged_edits(&edits, &policy)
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
        .layer(middleware::from_fn(request_timeout_middleware))
        .with_state(state)
}

/// Cancels a request whose handler did not finish within [`REQUEST_TIMEOUT`], so a stuck
/// handler cannot hold its connection and its key's permits indefinitely.
async fn request_timeout_middleware(request: Request, next: Next) -> Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(request)).await {
        Ok(response) => response,
        Err(_) => {
            let timeout_ms = u64::try_from(REQUEST_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
            tracing::warn!(
                timeout_ms,
                "qdx remote API: cancelled a request that exceeded the request timeout"
            );
            let (status, body) =
                ApiErrorResponse::from_qdx_error(&QdxError::Timeout(timeout_ms));
            (status, Json(body)).into_response()
        }
    }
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
            Err(err) if err.kind() == std::io::ErrorKind::AddrInUse => {
                let hint = if allow_fallback {
                    format!("remote API ports {base_port}-{port} are already in use")
                } else {
                    format!("remote API port {port} is already in use (port fallback is disabled)")
                };
                return Err(QdxError::Connection(hint));
            }
            Err(err) => return Err(QdxError::Io(err)),
        }
    }

    Err(QdxError::Connection(format!(
        "failed to bind remote API port starting at {preferred}"
    )))
}

/// Limits applied to the connections the server serves.
#[derive(Debug, Clone, Copy)]
struct ConnectionLimits {
    /// Connections served at the same time, whichever their address.
    max_active: usize,
    /// Connections served at the same time for one client address.
    max_per_peer: usize,
    /// Silence that closes a connection.
    idle_timeout: Duration,
    /// Age that closes a connection, however active it is.
    max_lifetime: Duration,
}

impl ConnectionLimits {
    /// Limits of the remote API server.
    const SERVER: Self = Self {
        max_active: MAX_ACTIVE_CONNECTIONS,
        max_per_peer: MAX_CONNECTIONS_PER_PEER,
        idle_timeout: IDLE_CONNECTION_TIMEOUT,
        max_lifetime: MAX_CONNECTION_LIFETIME,
    };
}

/// Serves `router` on `listener` until `shutdown_rx` fires. Every request is annotated with
/// its peer address, which drives the per-client authentication throttle. At most
/// [`MAX_ACTIVE_CONNECTIONS`] connections are served at the same time, at most
/// [`MAX_CONNECTIONS_PER_PEER`] of them per address, and each for as long as it stays active:
/// one that is silent for [`IDLE_CONNECTION_TIMEOUT`] is closed, and so is one that reached
/// [`MAX_CONNECTION_LIFETIME`] however busy it kept itself.
///
/// `SocketAddr` is only `Connected` to streams of `TcpListener` and of
/// [`ListenerExt::tap_io`]-wrapped listeners, so every listener goes through that wrapper:
/// it is what makes the peer address reach the requests of the custom TLS listener too.
/// Without it the throttle would never see a peer address under TLS and the per-client
/// lockout would silently never engage.
async fn serve_router<L>(listener: L, router: Router, shutdown_rx: oneshot::Receiver<()>)
where
    L: Listener<Addr = SocketAddr> + Send + 'static,
{
    serve_router_capped(listener, router, ConnectionLimits::SERVER, shutdown_rx).await
}

/// [`serve_router`] with explicit connection limits.
async fn serve_router_capped<L>(
    listener: L,
    router: Router,
    limits: ConnectionLimits,
    shutdown_rx: oneshot::Receiver<()>,
) where
    L: Listener<Addr = SocketAddr> + Send + 'static,
{
    let make_service = router.into_make_service_with_connect_info::<SocketAddr>();
    let listener = ConnectionLimitedListener::new(listener, limits);
    let served = axum::serve(listener.tap_io(no_tap), make_service)
        .with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        })
        .await;
    if let Err(err) = served {
        tracing::error!(error = %err, "qdx remote API server stopped with an error");
    }
}

/// No-op IO tap used with [`ListenerExt::tap_io`]; see [`serve_router`].
fn no_tap<I>(_: &mut I) {}

/// [`Listener`] wrapper capping the connections served at the same time, globally at
/// [`ConnectionLimits::max_active`] and at [`ConnectionLimits::max_per_peer`] for one client
/// address (an IPv6 one counting for its `/64` prefix, as [`PeerBudget`] buckets every address):
/// every accepted stream holds one slot of each budget (see [`ConnectionSlots`]) until the
/// connection closes, and a connection that arrives while either is exhausted is closed as soon
/// as it is accepted instead of being served.
struct ConnectionLimitedListener<L> {
    inner: L,
    budget: Arc<Semaphore>,
    per_peer: PeerBudget,
    limits: ConnectionLimits,
}

impl<L: Listener> ConnectionLimitedListener<L> {
    fn new(inner: L, limits: ConnectionLimits) -> Self {
        Self {
            inner,
            budget: Arc::new(Semaphore::new(limits.max_active)),
            per_peer: PeerBudget::new(limits.max_per_peer),
            limits,
        }
    }
}

impl<L: Listener<Addr = SocketAddr> + Send> Listener for ConnectionLimitedListener<L> {
    type Io = PermittedStream<L::Io>;
    type Addr = L::Addr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let (io, addr) = self.inner.accept().await;
            let Ok(global) = self.budget.clone().try_acquire_owned() else {
                // An unauthenticated peer reaches this on every connection attempt, so the
                // warning is rate limited and each refusal is only traced.
                if claim_warn_slot(&CONNECTION_LIMIT_WARNED_AT, epoch_secs()) {
                    tracing::warn!(
                        %addr,
                        max = self.limits.max_active,
                        "qdx remote API: too many active connections, closing a new one"
                    );
                } else {
                    tracing::debug!(
                        %addr,
                        max = self.limits.max_active,
                        "qdx remote API: too many active connections, closing a new one"
                    );
                }
                // `io` is dropped here, which closes the connection at once.
                continue;
            };
            let Some(per_peer) = self.per_peer.try_acquire(addr.ip()) else {
                if claim_warn_slot(&PEER_CONNECTION_LIMIT_WARNED_AT, epoch_secs()) {
                    tracing::warn!(
                        %addr,
                        max = self.limits.max_per_peer,
                        "qdx remote API: too many active connections from this address, closing a new one"
                    );
                } else {
                    tracing::debug!(
                        %addr,
                        max = self.limits.max_per_peer,
                        "qdx remote API: too many active connections from this address, closing a new one"
                    );
                }
                // `io` and `global` are dropped here, which closes the connection at once and
                // returns the global slot before the next connection is accepted.
                continue;
            };
            return (
                PermittedStream::new(
                    io,
                    ConnectionSlots {
                        _global: global,
                        _per_peer: per_peer,
                    },
                    self.limits.idle_timeout,
                    self.limits.max_lifetime,
                ),
                addr,
            );
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

/// Slots held by one served connection: one of the global [`MAX_ACTIVE_CONNECTIONS`] and one
/// of the [`MAX_CONNECTIONS_PER_PEER`] of its address. Both are returned when this guard is
/// dropped, which happens as soon as the connection closes, whatever closed it.
struct ConnectionSlots {
    _global: OwnedSemaphorePermit,
    _per_peer: OwnedSemaphorePermit,
}

/// Accepted stream holding its [`ConnectionSlots`] for as long as the connection lives, and
/// failing with [`io::ErrorKind::TimedOut`] once no byte was read or written for its idle
/// timeout, or once it reached its maximum lifetime whatever it carried. The server then drops
/// the stream, which closes the connection and releases both slots, so no peer can hold them:
/// neither one that never sends a request, nor one that keeps a keep-alive connection busy with
/// a trickle of traffic.
struct PermittedStream<Io> {
    inner: Io,
    _slots: ConnectionSlots,
    /// Fires when the connection stayed silent for `idle_timeout`; re-armed on every byte.
    idle_sleep: Pin<Box<tokio::time::Sleep>>,
    idle_timeout: Duration,
    /// Fires when the connection reaches its maximum lifetime; never re-armed.
    lifetime_sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<Io: Unpin> PermittedStream<Io> {
    fn new(
        inner: Io,
        slots: ConnectionSlots,
        idle_timeout: Duration,
        max_lifetime: Duration,
    ) -> Self {
        Self {
            inner,
            _slots: slots,
            idle_sleep: Box::pin(tokio::time::sleep(idle_timeout)),
            idle_timeout,
            lifetime_sleep: Box::pin(tokio::time::sleep(max_lifetime)),
        }
    }

    /// Restarts the idle deadline after a read or a write carried bytes.
    fn restart_idle_deadline(&mut self) {
        let timeout = self.idle_timeout;
        self.idle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + timeout);
    }

    /// Fails once the connection reached its maximum lifetime, so that it is closed however
    /// busy it kept itself.
    fn check_lifetime(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.lifetime_sleep.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection maximum lifetime exceeded",
            ));
        }
        Ok(())
    }
}

impl<Io: AsyncRead + Unpin> AsyncRead for PermittedStream<Io> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // `Self` is `Unpin` (`Io: Unpin`), so the pinned stream is reached in place.
        let this = self.get_mut();
        // Checked before anything is read, so the connection is closed at its maximum lifetime
        // even while the peer keeps it busy.
        if let Err(err) = this.check_lifetime(cx) {
            return Poll::Ready(Err(err));
        }
        let before = buf.filled().len();
        let read = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(read, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.restart_idle_deadline();
        }
        // The deadline is only checked while the peer is silent: a read that carried bytes
        // has just re-armed it, and one that returned EOF or an error ends the connection.
        if read.is_pending() && this.idle_sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection idle timeout",
            )));
        }
        read
    }
}

impl<Io: AsyncWrite + Unpin> AsyncWrite for PermittedStream<Io> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Checked on the way out too: a response the peer takes forever to download must not
        // keep the connection alive past its maximum lifetime.
        if let Err(err) = this.check_lifetime(cx) {
            return Poll::Ready(Err(err));
        }
        let written = Pin::new(&mut this.inner).poll_write(cx, buf);
        if matches!(written, Poll::Ready(Ok(n)) if n > 0) {
            this.restart_idle_deadline();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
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
        auth_failures: Arc::new(AuthFailureLimiter::default()),
        key_in_flight: Arc::new(KeyConcurrencyLimiter::default()),
        dynamic_keys: config
            .dynamic_key_store
            .clone()
            .map(|store| Arc::new(DynamicKeyCache::new(store))),
    };
    let router = build_router(state);
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();

    let uses_tls = !matches!(config.tls, TlsConfig::Disabled);
    match &config.tls {
        TlsConfig::Disabled => {
            tracing::info!("qdx remote API listening on http://{bound_addr}");
            tokio::spawn(serve_router(listener, router, shutdown_rx));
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
            tokio::spawn(serve_router(tls_listener, router, shutdown_rx));
        }
        TlsConfig::CustomFiles {
            cert_path,
            key_path,
        } => {
            let acceptor = build_tls_acceptor(cert_path, key_path)?;
            let tls_listener = TlsListener::bind_existing(listener, acceptor)?;
            tracing::info!("qdx remote API (TLS) listening on https://{bound_addr}");
            tokio::spawn(serve_router(tls_listener, router, shutdown_rx));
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

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use qdx_core::{
        AddProfileRequest, BrowseRequest, CreateApiKeyRequest, DataValue, DatabaseDriver,
        DriverCapabilities, DriverFactory, DriverRegistry, MemorySecretStore, SecretString,
        StagedEdit, UpdateApiKeyRequest, hash_api_key,
    };
    use serde::Serialize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    const POLICY: ExecutionPolicy = ExecutionPolicy {
        readonly: true,
        max_rows: 10,
        timeout_ms: 1_000,
    };

    fn profile_request(
        name: &str,
        driver: DriverKind,
        uri: &str,
        show_all_databases: bool,
    ) -> AddProfileRequest {
        AddProfileRequest {
            name: name.into(),
            driver,
            uri: SecretString::new(uri),
            env: qdx_core::EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases,
            tls_mode: None,
            replace: false,
        }
    }

    fn app_profiles() -> Vec<AddProfileRequest> {
        vec![
            profile_request(
                "app-pg",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app",
                false,
            ),
            profile_request(
                "wide-pg",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app",
                true,
            ),
            profile_request(
                "shop-mongo",
                DriverKind::Mongo,
                "mongodb://dev:pw@localhost:27017/shop",
                false,
            ),
        ]
    }

    fn test_key(id: &str, connections: &[&str], raw: &str) -> ApiKeyRecord {
        ApiKeyRecord {
            id: id.into(),
            label: id.into(),
            key_prefix: "qdx_ak_test".into(),
            key_sha256: hash_api_key(raw),
            connections: connections.iter().map(ToString::to_string).collect(),
            allow_write: true,
            max_rows: None,
            timeout_ms: None,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            last_used_at: None,
        }
    }

    fn staged_edit(namespace: &str) -> StagedEdit {
        StagedEdit {
            id: uuid::Uuid::new_v4(),
            namespace: namespace.into(),
            container: "orders".into(),
            primary_key: vec![("id".into(), DataValue::Int(1))],
            column: "email".into(),
            old_value: DataValue::String("a".into()),
            new_value: DataValue::String("b".into()),
        }
    }

    fn test_runtime(
        requests: Vec<AddProfileRequest>,
    ) -> (Arc<ProfileStore>, Arc<ConnectionManager>) {
        let store = Arc::new(ProfileStore::in_memory(Arc::new(MemorySecretStore::new())));
        for req in requests {
            store.add_profile(req).unwrap();
        }
        let manager = Arc::new(ConnectionManager::new(
            Arc::clone(&store),
            Arc::new(DriverRegistry::new()),
        ));
        (store, manager)
    }

    fn test_state(config: RemoteServerConfig, requests: Vec<AddProfileRequest>) -> ServerState {
        let (store, manager) = test_runtime(requests);
        ServerState {
            store,
            manager,
            config: Arc::new(config),
            active_requests: Arc::new(AtomicUsize::new(0)),
            activity: None,
            auth_failures: Arc::new(AuthFailureLimiter::default()),
            key_in_flight: Arc::new(KeyConcurrencyLimiter::default()),
            dynamic_keys: None,
        }
    }

    fn http_config(keys: Vec<ApiKeyRecord>, exposed: Vec<&str>) -> RemoteServerConfig {
        RemoteServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            exposed_connections: exposed.iter().map(ToString::to_string).collect(),
            static_api_keys: keys,
            ..RemoteServerConfig::default()
        }
    }

    /// Renders an [`ApiError`] exactly as the HTTP layer does.
    fn http_error(err: &ApiError) -> (StatusCode, serde_json::Value) {
        let (status, body) = ApiErrorResponse::from_qdx_error(&err.0);
        (status, serde_json::to_value(&body).unwrap())
    }

    async fn start_test_server(
        config: RemoteServerConfig,
        requests: Vec<AddProfileRequest>,
    ) -> RemoteApiDaemonHandle {
        let (store, manager) = test_runtime(requests);
        start_remote_api_daemon(config, store, manager)
            .await
            .unwrap()
    }

    async fn post_json<T: Serialize + ?Sized>(
        client: &reqwest::Client,
        base: &str,
        raw_key: &str,
        action: &str,
        body: &T,
    ) -> (StatusCode, serde_json::Value) {
        let resp = client
            .post(format!("{base}/api/v1/connections/{action}"))
            .bearer_auth(raw_key)
            .json(body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        (status, resp.json().await.unwrap())
    }

    #[test]
    fn missing_and_forbidden_profiles_answer_with_the_same_404() {
        let state = test_state(http_config(Vec::new(), Vec::new()), app_profiles());
        let scoped = test_key("scoped", &["app-pg"], "secret");

        let missing = resolve_authorized_profile(&state, &scoped, "nope", None).unwrap_err();
        let out_of_scope =
            resolve_authorized_profile(&state, &scoped, "shop-mongo", None).unwrap_err();
        assert!(matches!(missing.0, QdxError::ProfileNotFound(_)));
        assert_eq!(
            http_error(&missing),
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "code": "profile_not_found",
                    "message": "connection 'nope' not found"
                })
            )
        );
        assert_eq!(
            http_error(&out_of_scope),
            (
                StatusCode::NOT_FOUND,
                serde_json::json!({
                    "code": "profile_not_found",
                    "message": "connection 'shop-mongo' not found"
                })
            )
        );

        // Hidden by the server-wide allowlist rather than by the key: still the same 404.
        let hidden_state = test_state(http_config(Vec::new(), vec!["app-pg"]), app_profiles());
        let all = test_key("all", &["*"], "secret");
        let hidden =
            resolve_authorized_profile(&hidden_state, &all, "wide-pg", None).unwrap_err();
        assert_eq!(
            http_error(&hidden).0,
            StatusCode::NOT_FOUND,
            "must not be a 403"
        );
        assert!(resolve_authorized_profile(&hidden_state, &all, "app-pg", None).is_ok());
    }

    #[test]
    fn database_override_is_confined_to_the_profile_database() {
        let state = test_state(RemoteServerConfig::default(), app_profiles());
        let key = test_key("all", &["*"], "secret");

        // The profile database and blank overrides are fine.
        assert!(resolve_authorized_profile(&state, &key, "app-pg", None).is_ok());
        assert!(resolve_authorized_profile(&state, &key, "app-pg", Some("app")).is_ok());
        assert!(resolve_authorized_profile(&state, &key, "app-pg", Some("  ")).is_ok());

        let err = resolve_authorized_profile(&state, &key, "app-pg", Some("analytics")).unwrap_err();
        assert!(matches!(err.0, QdxError::Forbidden(_)));
        assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN);

        // `show_all_databases` is the explicit opt-in to other databases on the same server.
        assert!(resolve_authorized_profile(&state, &key, "wide-pg", Some("analytics")).is_ok());
    }

    #[test]
    fn mongodb_namespace_cannot_select_another_database() {
        let state = test_state(RemoteServerConfig::default(), app_profiles());
        let key = test_key("all", &["*"], "secret");
        let mongo = state.store.get_profile("shop-mongo").unwrap();
        let postgres = state.store.get_profile("app-pg").unwrap();

        // Only the profile database itself and the driver default pass: the driver opens the
        // whole namespace as the database, so a dotted one (`<db>.<collection>`) is refused.
        assert!(ensure_namespace_allowed(&key, &mongo, "shop").is_ok());
        assert!(ensure_namespace_allowed(&key, &mongo, " shop ").is_ok());
        assert!(ensure_namespace_allowed(&key, &mongo, "").is_ok());

        for namespace in [
            "other",
            "shop.orders",
            "shop.",
            ".shop",
            " other.orders ",
        ] {
            let err = ensure_namespace_allowed(&key, &mongo, namespace).unwrap_err();
            assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN, "{namespace}");
        }

        // A profile whose URI names no database is confined to the driver default, `test`.
        let mut default_only = mongo.clone();
        default_only.database = None;
        assert!(ensure_namespace_allowed(&key, &default_only, "test").is_ok());
        assert!(ensure_namespace_allowed(&key, &default_only, "shop").is_err());

        // `show_all_databases` is the explicit opt-out of the boundary.
        let mut wide_mongo = mongo.clone();
        wide_mongo.show_all_databases = true;
        assert!(ensure_namespace_allowed(&key, &wide_mongo, "shop.archive").is_ok());
        assert!(ensure_namespace_allowed(&key, &wide_mongo, "other").is_ok());

        // SQL namespaces are schemas inside the profile database and are never restricted.
        assert!(ensure_namespace_allowed(&key, &postgres, "anything").is_ok());
        assert!(ensure_namespace_allowed(&key, &postgres, "public.users").is_ok());
    }

    #[test]
    fn failed_authentications_are_throttled_per_client_address() {
        let limiter = AuthFailureLimiter::default();
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let start = Instant::now();

        for _ in 0..MAX_AUTH_FAILURES - 1 {
            assert!(!limiter.record_failure(peer, start));
        }
        assert!(!limiter.is_throttled(peer, start));
        assert!(limiter.record_failure(peer, start));
        assert!(limiter.is_throttled(peer, start));
        assert!(!limiter.is_throttled(other, start));

        // The window slides: failures older than it no longer count.
        assert!(!limiter.is_throttled(peer, start + AUTH_FAILURE_WINDOW));

        // A successful authentication resets the counter.
        limiter.clear(peer);
        assert!(!limiter.is_throttled(peer, start));
    }

    #[test]
    fn failure_tracker_is_bounded() {
        let limiter = AuthFailureLimiter::default();
        let start = Instant::now();
        for i in 0..MAX_TRACKED_AUTH_PEERS {
            let peer = IpAddr::V4(Ipv4Addr::from(u32::try_from(i).unwrap()));
            limiter.record_failure(peer, start);
        }
        let latecomer = IpAddr::V4(Ipv4Addr::LOCALHOST);

        // Full table: fail closed for unknown peers without growing the table.
        assert!(limiter.record_failure(latecomer, start));
        assert!(limiter.is_throttled(latecomer, start));
        assert_eq!(limiter.lock().len(), MAX_TRACKED_AUTH_PEERS);

        // Expired entries are pruned, so the table recovers.
        assert!(!limiter.record_failure(latecomer, start + AUTH_FAILURE_WINDOW));
        assert_eq!(limiter.lock().len(), 1);
    }

    #[test]
    fn failed_authentications_bucket_ipv6_by_64_prefix() {
        let limiter = AuthFailureLimiter::default();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        let start = Instant::now();
        for _ in 0..MAX_AUTH_FAILURES {
            limiter.record_failure(a, start);
        }
        assert!(limiter.is_throttled(b, start));
    }

    /// `DynamicKeyCache::authenticate` as the middleware calls it, with the monotonic clock
    /// set to `at`. The wall clock, which only matters to key expiry, is set to now.
    fn authenticate_at(
        cache: &DynamicKeyCache,
        raw_key: &str,
        at: Instant,
    ) -> Option<ApiKeyRecord> {
        cache.authenticate(raw_key, Utc::now(), at)
    }

    /// A key store holding its manifest in a fresh temporary directory.
    fn dynamic_key_store() -> (tempfile::TempDir, Arc<ApiKeyStore>) {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(ApiKeyStore::with_dir(dir.path()));
        (dir, store)
    }

    /// Creates key `id` in `store` and returns its raw key.
    fn create_dynamic_key(store: &ApiKeyStore, id: &str) -> String {
        store
            .create(CreateApiKeyRequest {
                id: Some(id.into()),
                label: "CI".into(),
                connections: vec!["*".into()],
                allow_write: false,
                max_rows: None,
                timeout_ms: None,
                expires_at: None,
            })
            .unwrap()
            .raw_key
            .expose()
            .to_string()
    }

    /// Puts a directory in place of the manifest: `stat` succeeds, so the cache sees a new
    /// fingerprint and reads, while reading it fails, like an exhausted descriptor table.
    fn make_manifest_unreadable(store: &ApiKeyStore) {
        std::fs::remove_file(store.path()).unwrap();
        std::fs::create_dir(store.path()).unwrap();
    }

    /// Writes `contents` in place of whatever sits at the manifest path.
    fn replace_manifest(store: &ApiKeyStore, contents: &str) {
        if store.path().is_dir() {
            std::fs::remove_dir(store.path()).unwrap();
        } else {
            std::fs::remove_file(store.path()).unwrap();
        }
        std::fs::write(store.path(), contents).unwrap();
    }

    #[tokio::test]
    async fn dynamic_key_cache_never_serves_a_revoked_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(ApiKeyStore::with_dir(dir.path()));
        let cache = DynamicKeyCache::new(Arc::clone(&store));
        let create = |id: &str| {
            store
                .create(CreateApiKeyRequest {
                    id: Some(id.into()),
                    label: "CI".into(),
                    connections: vec!["*".into()],
                    allow_write: false,
                    max_rows: None,
                    timeout_ms: None,
                    expires_at: None,
                })
                .unwrap()
        };

        let revoked = create("revoked");
        let raw = revoked.raw_key.expose().to_string();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());

        // A successful authentication schedules at most one rewrite per minute, off the
        // request path.
        cache.touch_last_used("revoked");
        cache.touch_last_used("revoked");
        let deadline = Instant::now() + Duration::from_secs(5);
        while store.get("revoked").unwrap().last_used_at.is_none() {
            assert!(Instant::now() < deadline, "last_used_at was never persisted");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let persisted = store.get("revoked").unwrap().last_used_at;
        cache.touch_last_used("revoked");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(store.get("revoked").unwrap().last_used_at, persisted);

        // Revocation is honored on the very next request: the manifest is replaced, so the
        // cached copy is never served.
        store.revoke("revoked").unwrap();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_none());

        // So is disabling a key.
        let disabled = create("disabled");
        let raw = disabled.raw_key.expose().to_string();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());
        store
            .update(
                "disabled",
                UpdateApiKeyRequest {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_none());

        // An unchanged manifest (same inode, mtime and size) is served from the cache without
        // being read again, as long as the loaded copy is not `MAX_STALE_KEY_CACHE_AGE` old.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cached = create("cached");
            let raw = cached.raw_key.expose().to_string();
            assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());
            std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
            assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());
        }
    }

    #[tokio::test]
    async fn dynamic_key_cache_keeps_the_loaded_keys_while_the_manifest_cannot_be_read() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = Arc::new(ApiKeyStore::with_dir(dir.path()));
        let create = |id: &str| {
            store
                .create(CreateApiKeyRequest {
                    id: Some(id.into()),
                    label: "CI".into(),
                    connections: vec!["*".into()],
                    allow_write: false,
                    max_rows: None,
                    timeout_ms: None,
                    expires_at: None,
                })
                .unwrap()
        };
        let key = create("key");
        let raw = key.raw_key.expose().to_string();
        let manifest = std::fs::read_to_string(store.path()).unwrap();
        // The manifest path holds a directory: `stat` succeeds (so the cache sees a new
        // fingerprint and reads) while reading it fails, like an exhausted descriptor table.
        let make_unreadable = || {
            std::fs::remove_file(store.path()).unwrap();
            std::fs::create_dir(store.path()).unwrap();
        };

        // Nothing was ever loaded: a manifest that cannot be read grants nothing...
        let fresh = DynamicKeyCache::new(Arc::clone(&store));
        make_unreadable();
        assert!(authenticate_at(&fresh, &raw, Instant::now()).is_none());
        // ...and the next request reads again instead of remembering the failure.
        std::fs::remove_dir(store.path()).unwrap();
        std::fs::write(store.path(), &manifest).unwrap();
        assert!(authenticate_at(&fresh, &raw, Instant::now()).is_some());

        // A failed read keeps the keys that were loaded before it, for at most
        // `MAX_STALE_KEY_CACHE_AGE`...
        let cache = DynamicKeyCache::new(Arc::clone(&store));
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());
        let loaded = cache.manifest.lock().unwrap().as_ref().unwrap().fingerprint;
        make_unreadable();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());
        // ...and leaves the fingerprint alone, so the read is retried on every request rather
        // than pinned until the file changes.
        assert_eq!(cache.manifest.lock().unwrap().as_ref().unwrap().fingerprint, loaded);

        // An unparseable manifest is never served either, and is not cached as "no keys".
        std::fs::remove_dir(store.path()).unwrap();
        std::fs::write(store.path(), "{{{ not a manifest").unwrap();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_some());
        assert_eq!(cache.manifest.lock().unwrap().as_ref().unwrap().fingerprint, loaded);

        // Once the manifest is readable again it is re-read, so a revocation is honored on the
        // very next request instead of being hidden behind the kept keys.
        std::fs::remove_file(store.path()).unwrap();
        std::fs::write(store.path(), &manifest).unwrap();
        store.revoke("key").unwrap();
        assert!(authenticate_at(&cache, &raw, Instant::now()).is_none());
    }

    /// F-665d1fc289: a manifest that cannot be read must not keep the keys loaded before it
    /// alive indefinitely. They answer only until the loaded copy is `MAX_STALE_KEY_CACHE_AGE`
    /// old, then the copy is dropped and every dynamic key is refused.
    #[test]
    fn dynamic_key_cache_drops_the_loaded_keys_once_the_manifest_stays_unreadable() {
        let (_dir, store) = dynamic_key_store();
        let cache = DynamicKeyCache::new(Arc::clone(&store));
        let raw = create_dynamic_key(&store, "key");
        let manifest = std::fs::read_to_string(store.path()).unwrap();

        let loaded_at = Instant::now();
        assert!(authenticate_at(&cache, &raw, loaded_at).is_some());
        make_manifest_unreadable(&store);

        // A read that fails keeps the keys loaded before it: a transient failure must not
        // refuse every key until the file changes.
        let just_within = loaded_at + MAX_STALE_KEY_CACHE_AGE - Duration::from_millis(1);
        assert!(authenticate_at(&cache, &raw, just_within).is_some());

        // Past the bound the copy is dropped, and the key with it: a manifest that cannot be
        // read for that long refuses every key instead of keeping the loaded ones alive.
        let past = loaded_at + MAX_STALE_KEY_CACHE_AGE;
        assert!(authenticate_at(&cache, &raw, past).is_none());
        assert!(
            cache.manifest.lock().unwrap().is_none(),
            "the stale copy was not dropped"
        );
        // Nothing is loaded anymore, so every request reads again and keeps failing closed.
        assert!(authenticate_at(&cache, &raw, past + Duration::from_secs(1)).is_none());

        // A readable manifest is loaded again on the very next request.
        replace_manifest(&store, &manifest);
        let key = authenticate_at(&cache, &raw, past + Duration::from_secs(2))
            .expect("the manifest is readable again");
        assert_eq!(key.id, "key");
    }

    #[test]
    fn dynamic_key_cache_serves_a_revoked_key_for_at_most_the_stale_bound() {
        let (_dir, store) = dynamic_key_store();
        let cache = DynamicKeyCache::new(Arc::clone(&store));
        let raw = create_dynamic_key(&store, "key");

        let loaded_at = Instant::now();
        assert!(authenticate_at(&cache, &raw, loaded_at).is_some());

        // The key is revoked, and the manifest becomes unreadable before the next request
        // reads the new copy.
        store.revoke("key").unwrap();
        let revoked = std::fs::read_to_string(store.path()).unwrap();
        make_manifest_unreadable(&store);

        // The revocation is hidden behind the failure only until the bound...
        let just_within = loaded_at + MAX_STALE_KEY_CACHE_AGE - Duration::from_millis(1);
        assert!(authenticate_at(&cache, &raw, just_within).is_some());
        // ...and not past it.
        let past = loaded_at + MAX_STALE_KEY_CACHE_AGE;
        assert!(authenticate_at(&cache, &raw, past).is_none());

        // A readable manifest is honored on the very next request, revoked keys first.
        replace_manifest(&store, &revoked);
        assert!(authenticate_at(&cache, &raw, past + Duration::from_secs(1)).is_none());
    }

    #[test]
    fn dynamic_key_cache_serves_a_disabled_key_for_at_most_the_stale_bound() {
        let (_dir, store) = dynamic_key_store();
        let cache = DynamicKeyCache::new(Arc::clone(&store));
        let raw = create_dynamic_key(&store, "key");

        let loaded_at = Instant::now();
        assert!(authenticate_at(&cache, &raw, loaded_at).is_some());

        // The key is disabled, and the manifest is corrupted before the next request reads
        // the new copy.
        store
            .update(
                "key",
                UpdateApiKeyRequest {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .unwrap();
        let disabled = std::fs::read_to_string(store.path()).unwrap();
        replace_manifest(&store, "{{{ not a manifest");

        // An unparseable manifest is never served: the keys loaded before it answer only
        // until the bound.
        let just_within = loaded_at + MAX_STALE_KEY_CACHE_AGE - Duration::from_millis(1);
        assert!(authenticate_at(&cache, &raw, just_within).is_some());
        let past = loaded_at + MAX_STALE_KEY_CACHE_AGE;
        assert!(authenticate_at(&cache, &raw, past).is_none());
        assert!(
            cache.manifest.lock().unwrap().is_none(),
            "the stale copy was not dropped"
        );

        // A manifest that parses again is loaded on the very next request, disabled keys
        // included.
        replace_manifest(&store, &disabled);
        assert!(authenticate_at(&cache, &raw, past + Duration::from_secs(1)).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn dynamic_key_cache_drops_an_unchanged_unreadable_manifest_past_the_stale_bound() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, store) = dynamic_key_store();
        let cache = DynamicKeyCache::new(Arc::clone(&store));
        let raw = create_dynamic_key(&store, "key");

        let loaded_at = Instant::now();
        assert!(authenticate_at(&cache, &raw, loaded_at).is_some());
        std::fs::set_permissions(store.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads the file whatever its mode, so the failure cannot be reproduced.
        if std::fs::read_to_string(store.path()).is_ok() {
            return;
        }

        // The mode is not part of the fingerprint, so the loaded copy still answers...
        let just_within = loaded_at + MAX_STALE_KEY_CACHE_AGE - Duration::from_millis(1);
        assert!(authenticate_at(&cache, &raw, just_within).is_some());
        // ...but only until the bound: past it the file is read again, and a read that fails
        // drops the copy although the file never changed.
        let past = loaded_at + MAX_STALE_KEY_CACHE_AGE;
        assert!(authenticate_at(&cache, &raw, past).is_none());
        assert!(
            cache.manifest.lock().unwrap().is_none(),
            "the stale copy was not dropped"
        );
    }

    #[tokio::test]
    async fn busy_port_is_an_error_unless_fallback_is_allowed() {
        assert!(!RemoteServerConfig::default().allow_port_fallback);

        let busy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = busy.local_addr().unwrap();

        let err = bind_with_fallback(addr, false).await.unwrap_err();
        assert!(matches!(err, QdxError::Connection(_)));
        assert!(err.to_string().contains(&addr.port().to_string()), "{err}");

        let (store, manager) = test_runtime(Vec::new());
        let err = start_remote_api_daemon(
            RemoteServerConfig {
                bind: addr,
                ..RemoteServerConfig::default()
            },
            store,
            manager,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, QdxError::Connection(_)));

        // The opt-in still walks up to the next free port.
        let fallback = bind_with_fallback(addr, true).await.unwrap();
        assert!(fallback.local_addr().unwrap().port() > addr.port());
    }

    #[tokio::test]
    async fn http_missing_and_hidden_connections_are_indistinguishable() {
        let raw = "qdx_ak_scoped_secret";
        let handle = start_test_server(
            http_config(vec![test_key("scoped", &["app-pg"], raw)], Vec::new()),
            app_profiles(),
        )
        .await;
        let client = reqwest::Client::new();

        // Unknown, outside the key's scope and hidden by the server: identical 404 bodies.
        for name in ["nope", "shop-mongo", "wide-pg"] {
            let (status, body) = post_json(
                &client,
                &handle.endpoint_url(),
                raw,
                &format!("{name}/health"),
                &DatabaseTargetRequest { database: None },
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
            assert_eq!(
                body,
                serde_json::json!({
                    "code": "profile_not_found",
                    "message": format!("connection '{name}' not found")
                })
            );
        }

        // A permitted connection proceeds past authorization (and fails later only because
        // this test server has no database driver registered).
        let (status, body) = post_json(
            &client,
            &handle.endpoint_url(),
            raw,
            "app-pg/health",
            &DatabaseTargetRequest { database: None },
        )
        .await;
        assert_ne!(status, StatusCode::NOT_FOUND, "{body}");

        handle.shutdown();
    }

    #[tokio::test]
    async fn http_rejects_databases_and_namespaces_outside_the_profile() {
        let raw = "qdx_ak_all_secret";
        let handle =
            start_test_server(http_config(vec![test_key("all", &["*"], raw)], Vec::new()), app_profiles())
                .await;
        let base = handle.endpoint_url();
        let client = reqwest::Client::new();
        let other = || DatabaseTargetRequest {
            database: Some("other".into()),
        };

        // Every handler refuses a `database` other than the profile's own.
        let database_cases = [
            ("app-pg/health", serde_json::to_value(other()).unwrap()),
            ("app-pg/databases", serde_json::to_value(other()).unwrap()),
            ("app-pg/schema", serde_json::to_value(other()).unwrap()),
            (
                "app-pg/query",
                serde_json::to_value(ExecuteQueryRequest {
                    query: "SELECT 1".into(),
                    policy: POLICY,
                    database: Some("other".into()),
                })
                .unwrap(),
            ),
            (
                "app-pg/explain",
                serde_json::to_value(ExplainQueryRequest {
                    query: "SELECT 1".into(),
                    analyze: false,
                    policy: POLICY,
                    database: Some("other".into()),
                })
                .unwrap(),
            ),
            (
                "app-pg/joins",
                serde_json::to_value(SuggestJoinsRequest {
                    namespace: None,
                    object: None,
                    database: Some("other".into()),
                })
                .unwrap(),
            ),
            (
                "app-pg/staged-edits",
                serde_json::to_value(ApplyStagedEditsRequest {
                    edits: vec![staged_edit("public")],
                    policy: POLICY,
                    database: Some("other".into()),
                })
                .unwrap(),
            ),
        ];
        for (action, body) in &database_cases {
            let (status, resp) = post_json(&client, &base, raw, action, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{action}: {resp}");
            assert_eq!(resp["code"], "forbidden", "{action}");
        }

        // `show_all_databases` is the explicit opt-in: the request proceeds past the boundary.
        let (status, resp) = post_json(&client, &base, raw, "wide-pg/health", &other()).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{resp}");

        // MongoDB namespaces are databases: every handler that takes one refuses another.
        let browse_in = |namespace: &str| BrowseApiRequest {
            request: qdx_core::BrowseRequest {
                namespace: namespace.into(),
                container: "orders".into(),
                filter: None,
                order_by: None,
                limit: 10,
                offset: 0,
            },
            policy: POLICY,
            database: None,
        };
        let namespace_cases = [
            (
                "shop-mongo/count",
                serde_json::to_value(CountRowsRequest {
                    namespace: "other".into(),
                    name: "orders".into(),
                    filter: None,
                    policy: POLICY,
                    database: None,
                })
                .unwrap(),
            ),
            ("shop-mongo/browse", serde_json::to_value(browse_in("other")).unwrap()),
            // The driver opens the whole namespace as the database: a dotted one that merely
            // starts with the profile database is still another database.
            ("shop-mongo/browse", serde_json::to_value(browse_in("shop.orders")).unwrap()),
            (
                "shop-mongo/describe",
                serde_json::to_value(DescribeObjectRequest {
                    namespace: "other".into(),
                    name: "orders".into(),
                    database: None,
                })
                .unwrap(),
            ),
            (
                "shop-mongo/stats",
                serde_json::to_value(DescribeObjectRequest {
                    namespace: "other".into(),
                    name: "orders".into(),
                    database: None,
                })
                .unwrap(),
            ),
            (
                "shop-mongo/joins",
                serde_json::to_value(SuggestJoinsRequest {
                    namespace: Some("other".into()),
                    object: None,
                    database: None,
                })
                .unwrap(),
            ),
            (
                "shop-mongo/staged-edits",
                serde_json::to_value(ApplyStagedEditsRequest {
                    edits: vec![staged_edit("other")],
                    policy: ExecutionPolicy {
                        readonly: false,
                        ..POLICY
                    },
                    database: None,
                })
                .unwrap(),
            ),
        ];
        for (action, body) in &namespace_cases {
            let (status, resp) = post_json(&client, &base, raw, action, body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{action}: {resp}");
            assert_eq!(resp["code"], "forbidden", "{action}");
        }

        // The profile's own database passes the boundary.
        let (status, resp) = post_json(&client, &base, raw, "shop-mongo/browse", &browse_in("shop")).await;
        assert_ne!(status, StatusCode::FORBIDDEN, "{resp}");

        handle.shutdown();
    }

    /// Locks the test client's address out for bad keys with [`MAX_AUTH_FAILURES`] failures.
    async fn lock_out_bad_keys(client: &reqwest::Client, base: &str) {
        for attempt in 1..=MAX_AUTH_FAILURES {
            let (status, body) = post_json(
                client,
                base,
                "qdx_ak_wrong",
                "nope/health",
                &DatabaseTargetRequest { database: None },
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "attempt {attempt}: {body}");
        }
    }

    #[tokio::test]
    async fn http_repeated_failed_authentication_is_throttled() {
        let handle = start_test_server(http_config(Vec::new(), Vec::new()), Vec::new()).await;
        let client = reqwest::Client::new();
        let base = handle.endpoint_url();
        lock_out_bad_keys(&client, &base).await;

        // The next bad key from this address is refused without being checked.
        let (status, body) = post_json(
            &client,
            &base,
            "qdx_ak_wrong",
            "nope/health",
            &DatabaseTargetRequest { database: None },
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["code"], "rate_limited");

        handle.shutdown();
    }

    #[tokio::test]
    async fn http_valid_key_is_not_locked_out_by_failures_from_the_same_address() {
        const GOOD: &str = "qdx_ak_good_secret";
        let handle = start_test_server(
            http_config(vec![test_key("all", &["*"], GOOD)], Vec::new()),
            app_profiles(),
        )
        .await;
        let client = reqwest::Client::new();
        let base = handle.endpoint_url();

        // Ten bad keys from this address throttle bad keys only.
        lock_out_bad_keys(&client, &base).await;
        let (status, body) = post_json(
            &client,
            &base,
            "qdx_ak_wrong",
            "nope/health",
            &DatabaseTargetRequest { database: None },
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

        // F-5fe38e09da: the per-IP throttle runs *before* API key verification, so once the
        // address exceeds its failure budget even a guess with a valid key is rejected with
        // 429 until the lockout window expires.
        let (status, body) = post_json(
            &client,
            &base,
            GOOD,
            "app-pg/health",
            &DatabaseTargetRequest { database: None },
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");

        handle.shutdown();
    }

    #[test]
    fn key_in_flight_budget_is_per_key_and_freed_when_requests_complete() {
        let limiter = KeyConcurrencyLimiter::default();
        let mut parked: Vec<_> = (0..MAX_IN_FLIGHT_PER_KEY)
            .map(|_| limiter.try_acquire("busy").expect("within the budget"))
            .collect();
        assert!(
            limiter.try_acquire("busy").is_none(),
            "the budget of the key is exhausted"
        );

        // Another key has a budget of its own.
        assert!(limiter.try_acquire("other").is_some());

        // Completing a request frees its slot.
        drop(parked.pop());
        let reacquired = limiter.try_acquire("busy").expect("the freed slot is reusable");
        assert!(limiter.try_acquire("busy").is_none());

        // A full table forgets idle keys but never one with a request in flight.
        for i in 0..MAX_TRACKED_KEY_IDS {
            drop(limiter.try_acquire(&format!("idle-{i}")));
        }
        let table = limiter.lock();
        assert!(table.len() <= MAX_TRACKED_KEY_IDS);
        assert!(table.contains_key("busy"));
        assert!(!table.contains_key("other"));
        drop(table);
        assert!(limiter.try_acquire("busy").is_none());
        drop(reacquired);
    }

    #[test]
    fn active_request_count_is_released_even_when_a_request_is_cancelled() {
        let counter = Arc::new(AtomicUsize::new(0));
        let guard = ActiveRequest::new(&counter);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        drop(guard);
        assert_eq!(counter.load(Ordering::Relaxed), 0);
    }

    /// Driver whose `health_check` parks until the test adds permits to `gate`.
    struct ParkingDriver {
        gate: Arc<Semaphore>,
        entered: Arc<AtomicUsize>,
    }

    fn not_exercised() -> QdxError {
        QdxError::UnsupportedCapability("not exercised by this test".into())
    }

    #[async_trait]
    impl DatabaseDriver for ParkingDriver {
        fn kind(&self) -> DriverKind {
            DriverKind::Postgres
        }

        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::SQL
        }

        async fn health_check(&self) -> Result<ConnectionHealth> {
            self.entered.fetch_add(1, Ordering::Relaxed);
            let _permit = self.gate.acquire().await;
            Ok(ConnectionHealth {
                driver_version: "parking".into(),
                latency_ms: 0,
            })
        }

        async fn introspect_schema(&self) -> Result<SchemaTree> {
            Err(not_exercised())
        }

        async fn describe_object(&self, _: &str, _: &str) -> Result<ObjectSchema> {
            Err(not_exercised())
        }

        async fn object_stats(&self, _: &str, _: &str) -> Result<ObjectStats> {
            Err(not_exercised())
        }

        async fn count_rows(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &ExecutionPolicy,
        ) -> Result<u64> {
            Err(not_exercised())
        }

        async fn suggest_joins(
            &self,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<JoinSuggestion>> {
            Err(not_exercised())
        }

        async fn execute_query(&self, _: &str, _: &ExecutionPolicy) -> Result<Vec<QueryResult>> {
            Err(not_exercised())
        }

        async fn browse_object(
            &self,
            _: &BrowseRequest,
            _: &ExecutionPolicy,
        ) -> Result<QueryResult> {
            Err(not_exercised())
        }

        async fn explain_query(
            &self,
            _: &str,
            _: bool,
            _: &ExecutionPolicy,
        ) -> Result<ExplainPlan> {
            Err(not_exercised())
        }

        async fn apply_staged_edits(
            &self,
            _: &[StagedEdit],
            _: &ExecutionPolicy,
        ) -> Result<MutationResult> {
            Err(not_exercised())
        }
    }

    struct ParkingFactory {
        gate: Arc<Semaphore>,
        entered: Arc<AtomicUsize>,
    }

    #[async_trait]
    impl DriverFactory for ParkingFactory {
        fn kind(&self) -> DriverKind {
            DriverKind::Postgres
        }

        async fn connect(
            &self,
            _profile: &ConnectionProfile,
            _secret_uri: &SecretString,
        ) -> Result<Arc<dyn DatabaseDriver>> {
            Ok(Arc::new(ParkingDriver {
                gate: Arc::clone(&self.gate),
                entered: Arc::clone(&self.entered),
            }))
        }
    }

    #[tokio::test]
    async fn http_requests_in_flight_are_capped_per_key() {
        const BUSY: &str = "qdx_ak_busy_secret";
        const OTHER: &str = "qdx_ak_other_secret";
        let gate = Arc::new(Semaphore::new(0));
        let entered = Arc::new(AtomicUsize::new(0));
        let (store, _) = test_runtime(app_profiles());
        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(ParkingFactory {
            gate: Arc::clone(&gate),
            entered: Arc::clone(&entered),
        }));
        let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
        let handle = start_remote_api_daemon(
            http_config(
                vec![test_key("busy", &["*"], BUSY), test_key("other", &["*"], OTHER)],
                Vec::new(),
            ),
            store,
            manager,
        )
        .await
        .unwrap();
        let client = reqwest::Client::new();
        let base = handle.endpoint_url();
        let health = |raw_key: &'static str| {
            let client = client.clone();
            let base = base.clone();
            async move {
                post_json(
                    &client,
                    &base,
                    raw_key,
                    "app-pg/health",
                    &DatabaseTargetRequest { database: None },
                )
                .await
            }
        };
        let wait_until_entered = |count: usize| {
            let entered = &entered;
            async move {
                let deadline = Instant::now() + Duration::from_secs(5);
                while entered.load(Ordering::Relaxed) < count {
                    assert!(Instant::now() < deadline, "requests never reached the driver");
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        };

        // The key's whole budget is parked inside the driver.
        let mut parked = Vec::new();
        for _ in 0..MAX_IN_FLIGHT_PER_KEY {
            parked.push(tokio::spawn(health(BUSY)));
        }
        wait_until_entered(MAX_IN_FLIGHT_PER_KEY).await;

        // One more request of the same key is refused without reaching the driver.
        let (status, body) = health(BUSY).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["code"], "too_many_requests");
        assert_eq!(entered.load(Ordering::Relaxed), MAX_IN_FLIGHT_PER_KEY);

        // Another key has a budget of its own.
        let other = tokio::spawn(health(OTHER));
        wait_until_entered(MAX_IN_FLIGHT_PER_KEY + 1).await;

        // Releasing the driver completes every parked request and frees the budgets.
        gate.add_permits(MAX_IN_FLIGHT_PER_KEY + 1);
        for task in parked {
            let (status, body) = task.await.unwrap();
            assert_eq!(status, StatusCode::OK, "{body}");
        }
        assert_eq!(other.await.unwrap().0, StatusCode::OK);
        assert_eq!(handle.active_clients(), 0);
        gate.add_permits(1);
        let (status, body) = health(BUSY).await;
        assert_eq!(status, StatusCode::OK, "{body}");

        handle.shutdown();
    }

    #[tokio::test]
    async fn http_databases_discloses_only_the_profile_database_without_show_all() {
        const RAW: &str = "qdx_ak_all_secret";
        let mut profiles = app_profiles();
        profiles.push(profile_request(
            "nodb-pg",
            DriverKind::Postgres,
            "postgres://dev:pw@localhost:5432",
            false,
        ));
        let handle = start_test_server(
            http_config(vec![test_key("all", &["*"], RAW)], Vec::new()),
            profiles,
        )
        .await;
        let client = reqwest::Client::new();
        let base = handle.endpoint_url();
        let target = |database: Option<&str>| DatabaseTargetRequest {
            database: database.map(ToString::to_string),
        };

        // Only the profile's own database is disclosed: the driver is never asked for the
        // full list (this test server registers none), with or without an explicit target.
        for database in [None, Some("app")] {
            let (status, body) =
                post_json(&client, &base, RAW, "app-pg/databases", &target(database)).await;
            assert_eq!(status, StatusCode::OK, "{database:?}: {body}");
            assert_eq!(body, serde_json::json!(["app"]), "{database:?}");
        }
        // Another database is refused exactly like by the other handlers.
        let (status, body) =
            post_json(&client, &base, RAW, "app-pg/databases", &target(Some("analytics"))).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");

        // A profile without a database has nothing to disclose.
        let (status, body) =
            post_json(&client, &base, RAW, "nodb-pg/databases", &target(None)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body, serde_json::json!([]));

        // `show_all_databases` keeps asking the driver for the full list.
        let (status, body) =
            post_json(&client, &base, RAW, "wide-pg/databases", &target(None)).await;
        assert_ne!(status, StatusCode::OK, "{body}");

        handle.shutdown();
    }

    /// Sends a one-off `/healthz` request on `conn` and returns the raw response (empty when
    /// the server closed the connection without answering).
    async fn healthz_raw(conn: &mut TcpStream) -> Vec<u8> {
        let _ = conn
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await;
        let mut response = Vec::new();
        let _ = conn.read_to_end(&mut response).await;
        response
    }

    #[tokio::test]
    async fn connections_over_the_cap_are_closed_until_one_frees_up() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(serve_router_capped(
            listener,
            Router::new().route("/healthz", get(handle_healthz)),
            ConnectionLimits {
                max_active: 2,
                ..ConnectionLimits::SERVER
            },
            shutdown_rx,
        ));

        // Two idle connections hold both permits.
        let mut idle = Vec::new();
        for _ in 0..2 {
            idle.push(TcpStream::connect(addr).await.unwrap());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;

        // A third one is closed without ever being answered.
        let mut over_cap = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), over_cap.read(&mut byte))
            .await
            .expect("a connection over the cap must be closed right away")
            .unwrap();
        assert_eq!(read, 0, "expected EOF");

        // The connections that hold a permit are served as usual.
        let mut kept = idle.pop().unwrap();
        let response = healthz_raw(&mut kept).await;
        assert!(
            response.starts_with(b"HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        drop(kept);
        drop(over_cap);
        drop(idle.pop().unwrap());

        // Freed permits admit new connections again.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            let response = healthz_raw(&mut conn).await;
            if response.starts_with(b"HTTP/1.1 200") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "a freed permit must admit new connections"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server must stop once shutdown is requested")
            .unwrap();
    }

    /// `PermittedStream` over one end of a `duplex` pair, built as the listener builds it, and
    /// the peer's end.
    fn permitted_duplex(
        idle_timeout: Duration,
    ) -> (PermittedStream<tokio::io::DuplexStream>, tokio::io::DuplexStream) {
        let (server, peer) = tokio::io::duplex(64);
        let budget = Arc::new(Semaphore::new(1));
        let permit = budget.clone().try_acquire_owned().unwrap();
        (
            PermittedStream::new(server, test_slots(permit), idle_timeout, MAX_CONNECTION_LIFETIME),
            peer,
        )
    }

    /// The slots of one connection, taken the way the listener takes them: `global` and one
    /// slot of a fresh per-address budget.
    fn test_slots(global: OwnedSemaphorePermit) -> ConnectionSlots {
        ConnectionSlots {
            _global: global,
            _per_peer: PeerBudget::new(1)
                .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .expect("a fresh per-peer budget has a free slot"),
        }
    }

    #[tokio::test]
    async fn a_silent_connection_fails_with_the_idle_timeout_and_frees_its_permit() {
        const IDLE: Duration = Duration::from_millis(100);
        let budget = Arc::new(Semaphore::new(1));
        let permit = budget.clone().try_acquire_owned().unwrap();
        let (server, _peer) = tokio::io::duplex(64);
        let mut stream = PermittedStream::new(server, test_slots(permit), IDLE, MAX_CONNECTION_LIFETIME);
        assert!(
            budget.try_acquire().is_err(),
            "the permit is held while the connection lives"
        );

        // The peer never sends anything: once the idle deadline passed, the read fails...
        let mut byte = [0u8; 1];
        let started = Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .expect("a silent connection must be closed by the idle timeout")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(err.to_string(), "connection idle timeout");
        assert!(started.elapsed() >= IDLE / 2, "closed before the deadline");

        // ...and dropping the failed connection, as the server does, releases the permit.
        drop(stream);
        assert!(budget.try_acquire().is_ok());
    }

    #[tokio::test]
    async fn traffic_on_the_connection_restarts_the_idle_deadline() {
        const IDLE: Duration = Duration::from_millis(200);
        let mut byte = [0u8; 1];
        let mut buf = [0u8; 4];

        // Bytes read half-way through the window restart the deadline from that read...
        let (mut stream, mut peer) = permitted_duplex(IDLE);
        tokio::time::sleep(IDLE / 2).await;
        peer.write_all(b"ping").await.unwrap();
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // ...so the connection outlives its original deadline...
        tokio::time::sleep(IDLE / 2 + Duration::from_millis(50)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(10), stream.read(&mut byte))
                .await
                .is_err(),
            "the connection was closed by the deadline the read had restarted"
        );
        // ...until the restarted one passes.
        let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .expect("the connection must be closed once the restarted deadline passed")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);

        // Bytes written restart it too, so a peer that slowly reads a response is not cut off.
        let (mut stream, mut peer) = permitted_duplex(IDLE);
        tokio::time::sleep(IDLE / 2).await;
        stream.write_all(b"pong").await.unwrap();
        peer.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        tokio::time::sleep(IDLE / 2 + Duration::from_millis(50)).await;
        assert!(
            tokio::time::timeout(Duration::from_millis(10), stream.read(&mut byte))
                .await
                .is_err(),
            "the connection was closed by the deadline the write had restarted"
        );
        let err = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut byte))
            .await
            .expect("the connection must be closed once the restarted deadline passed")
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn silent_connections_release_their_permit_after_the_idle_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = tokio::spawn(serve_router_capped(
            listener,
            Router::new().route("/healthz", get(handle_healthz)),
            ConnectionLimits {
                max_active: 1,
                idle_timeout: Duration::from_millis(500),
                ..ConnectionLimits::SERVER
            },
            shutdown_rx,
        ));

        // One silent connection holds the only permit, so a second one is closed at once...
        let mut silent = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut over_cap = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), over_cap.read(&mut byte))
            .await
            .expect("a connection over the cap must be closed right away")
            .unwrap();
        assert_eq!(read, 0, "expected EOF");

        // ...until the idle timeout closes the silent one, which frees its permit...
        let read = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut byte))
            .await
            .expect("a silent connection must be closed by the idle timeout")
            .unwrap();
        assert_eq!(read, 0, "expected EOF");

        // ...and new connections are served again although no peer closed a socket by hand.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut conn = TcpStream::connect(addr).await.unwrap();
            let response = healthz_raw(&mut conn).await;
            if response.starts_with(b"HTTP/1.1 200") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the permit of the closed connection must admit new connections"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        shutdown_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("the server must stop once shutdown is requested")
            .unwrap();
    }

    /// One Redis profile bound to database 2.
    fn redis_profiles(show_all_databases: bool) -> Vec<AddProfileRequest> {
        vec![profile_request(
            "cache",
            DriverKind::Redis,
            "redis://:pw@localhost:6379/2",
            show_all_databases,
        )]
    }

    #[test]
    fn redis_namespace_cannot_select_another_database() {
        let state = test_state(RemoteServerConfig::default(), redis_profiles(false));
        let key = test_key("all", &["*"], "raw");
        let cache = state.store.get_profile("cache").unwrap();

        // A Redis connection is bound to one numbered database: its index is the only
        // namespace, and the name is trimmed before it is handed on.
        assert!(matches!(
            ensure_namespace_allowed(&key, &cache, " 2 "),
            Ok("2")
        ));
        assert!(ensure_namespace_allowed(&key, &cache, "").is_ok());
        for namespace in ["0", "users", "2.users"] {
            let err = ensure_namespace_allowed(&key, &cache, namespace).unwrap_err();
            assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN, "{namespace}");
        }

        // A `database` override obeys the same boundary ...
        assert!(ensure_database_allowed(&key, &cache, Some("2")).is_ok());
        assert!(ensure_database_allowed(&key, &cache, None).is_ok());
        let err = ensure_database_allowed(&key, &cache, Some("0")).unwrap_err();
        assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN);
        // ... unless the profile opted out.
        let mut wide = cache.clone();
        wide.show_all_databases = true;
        assert!(ensure_namespace_allowed(&key, &wide, "0").is_ok());
        assert!(ensure_database_allowed(&key, &wide, Some("0")).is_ok());

        // A profile whose URI names no index is bound to database 0.
        let unbound = vec![profile_request(
            "cache",
            DriverKind::Redis,
            "redis://localhost:6379/",
            false,
        )];
        let state = test_state(RemoteServerConfig::default(), unbound);
        let cache = state.store.get_profile("cache").unwrap();
        assert_eq!(cache.database, None);
        assert!(ensure_namespace_allowed(&key, &cache, "0").is_ok());
        assert!(ensure_namespace_allowed(&key, &cache, "2").is_err());

        // Redis connections advertise the key-value capability and nothing else.
        assert_eq!(
            default_capabilities_for_driver(DriverKind::Redis),
            qdx_core::DriverCapabilities::KEY_VALUE
        );
    }

    #[test]
    fn a_duckdb_profile_opens_its_own_file_and_no_other() {
        let state = test_state(
            RemoteServerConfig::default(),
            vec![profile_request(
                "app",
                DriverKind::DuckDb,
                "duckdb:///data/warehouse.duckdb",
                false,
            )],
        );
        let key = test_key("all", &["*"], "raw");
        let app = state.store.get_profile("app").unwrap();
        assert_eq!(app.database.as_deref(), Some("/data/warehouse.duckdb"));

        // A DuckDB namespace is a schema of that file, which the driver keeps to the ones
        // the database has; a `database` override is the profile's own file, or nothing.
        assert!(matches!(
            ensure_namespace_allowed(&key, &app, "main"),
            Ok("main")
        ));
        assert!(matches!(
            ensure_namespace_allowed(&key, &app, "analytics"),
            Ok("analytics")
        ));
        assert!(ensure_database_allowed(&key, &app, None).is_ok());
        assert!(ensure_database_allowed(&key, &app, Some("/data/warehouse.duckdb")).is_ok());
        for other in ["/etc/passwd", "/data/other.duckdb", ":memory:"] {
            let err = ensure_database_allowed(&key, &app, Some(other)).unwrap_err();
            assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN, "{other}");
        }
        let mut wide = app.clone();
        wide.show_all_databases = true;
        let err = ensure_database_allowed(&key, &wide, Some("/data/other.duckdb")).unwrap_err();
        assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN);

        // Relational like PostgreSQL: plans, transactions, a strict schema, foreign keys.
        assert_eq!(
            default_capabilities_for_driver(DriverKind::DuckDb),
            default_capabilities_for_driver(DriverKind::Postgres)
        );
    }

    #[test]
    fn a_sqlite_profile_opens_its_own_file_and_no_other() {
        let state = test_state(
            RemoteServerConfig::default(),
            vec![profile_request(
                "app",
                DriverKind::Sqlite,
                "sqlite:///data/app.db",
                false,
            )],
        );
        let key = test_key("all", &["*"], "raw");
        let app = state.store.get_profile("app").unwrap();
        assert_eq!(app.database.as_deref(), Some("/data/app.db"));

        // The namespace is the file's one schema; the driver keeps every object inside it.
        assert!(matches!(
            ensure_namespace_allowed(&key, &app, "main"),
            Ok("main")
        ));
        // A `database` override is the profile's own file, or nothing.
        assert!(ensure_database_allowed(&key, &app, None).is_ok());
        assert!(ensure_database_allowed(&key, &app, Some("/data/app.db")).is_ok());
        for other in ["/etc/passwd", "/data/other.db", ":memory:"] {
            let err = ensure_database_allowed(&key, &app, Some(other)).unwrap_err();
            assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN, "{other}");
        }
        // `show_all_databases` opens no other file either: every path is a database of its own.
        let mut wide = app.clone();
        wide.show_all_databases = true;
        let err = ensure_database_allowed(&key, &wide, Some("/data/other.db")).unwrap_err();
        assert_eq!(http_error(&err).0, StatusCode::FORBIDDEN);

        // A file is relational like a server: the same capabilities PostgreSQL advertises.
        assert_eq!(
            default_capabilities_for_driver(DriverKind::Sqlite),
            default_capabilities_for_driver(DriverKind::Postgres)
        );
        assert_eq!(
            default_capabilities_for_driver(DriverKind::Sqlite),
            qdx_core::DriverCapabilities::SQL
                | qdx_core::DriverCapabilities::EXPLAIN
                | qdx_core::DriverCapabilities::TRANSACTIONS
                | qdx_core::DriverCapabilities::SCHEMA_STRICT
                | qdx_core::DriverCapabilities::FOREIGN_KEYS
        );
    }

    #[tokio::test]
    async fn http_validates_a_redis_explain_whenever_it_would_execute() {
        let raw = "qdx_ak_redis_secret";
        let handle = start_test_server(
            http_config(vec![test_key("all", &["*"], raw)], Vec::new()),
            redis_profiles(false),
        )
        .await;
        let base = handle.endpoint_url();
        let client = reqwest::Client::new();
        let explain = |query: &str, analyze: bool| {
            serde_json::to_value(ExplainQueryRequest {
                query: query.into(),
                analyze,
                policy: POLICY,
                database: None,
            })
            .unwrap()
        };

        // `analyze = true` would execute the commands, so every one of them is validated under
        // the request's (readonly) policy first: nothing reaches a driver.
        for query in ["FLUSHALL", "KEYS *", "GET k\nDEL k", "SELECT 0"] {
            let (status, body) =
                post_json(&client, &base, raw, "cache/explain", &explain(query, true)).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{query}: {body}");
            assert_eq!(body["code"], "readonly_violation", "{query}: {body}");
        }
        // A read passes validation and is handed on. No Redis driver is registered here, so
        // that is where it ends; had the validation been skipped, the writes above would have
        // ended this same way instead of being refused.
        let reached_driver = |body: &serde_json::Value| {
            assert_eq!(body["code"], "connection_error", "{body}");
            assert_eq!(body["message"], "unsupported driver 'redis'", "{body}");
        };
        let (status, body) = post_json(
            &client,
            &base,
            raw,
            "cache/explain",
            &explain("GET k", true),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        reached_driver(&body);

        // Without `analyze` nothing is executed, so nothing is validated either: even a
        // destructive command goes straight on to the driver.
        let (status, body) = post_json(
            &client,
            &base,
            raw,
            "cache/explain",
            &explain("FLUSHALL", false),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        reached_driver(&body);

        // A namespace other than the bound database is refused on every namespace-bearing
        // route before any driver is involved.
        let outside = |namespace: &str| {
            serde_json::to_value(DescribeObjectRequest {
                namespace: namespace.into(),
                name: "*".into(),
                database: None,
            })
            .unwrap()
        };
        let (status, body) = post_json(&client, &base, raw, "cache/describe", &outside("0")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body["code"], "forbidden", "{body}");
        // ... while the bound database itself, padded or not, goes on to the driver.
        let (status, body) =
            post_json(&client, &base, raw, "cache/describe", &outside(" 2 ")).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{body}");
        reached_driver(&body);
    }

    /// MySQL profiles bound to database `shop`, with and without `show_all_databases`.
    fn mysql_profiles() -> Vec<AddProfileRequest> {
        vec![
            profile_request(
                "shop-mysql",
                DriverKind::Mysql,
                "mysql://dev:pw@localhost:3306/shop",
                false,
            ),
            profile_request(
                "wide-mysql",
                DriverKind::Mysql,
                "mysql://dev:pw@localhost:3306/shop",
                true,
            ),
        ]
    }

    #[test]
    fn sql_is_confined_to_the_profile_database_unless_show_all_is_set() {
        let mut profiles = app_profiles();
        profiles.extend(mysql_profiles());
        let state = test_state(RemoteServerConfig::default(), profiles);
        let key = test_key("all", &["*"], "raw");
        let shop = state.store.get_profile("shop-mysql").unwrap();
        assert_eq!(shop.database.as_deref(), Some("shop"));
        // For MySQL a two-part name is a database and a table: another database, named by the
        // text of the query itself, is refused like a `database` override is.
        let err = ensure_sql_confined(&key, &shop, "SELECT * FROM otherdb.users").unwrap_err();
        assert!(http_error(&err).0.is_client_error(), "{:?}", err.0);
        // Unqualified SQL resolves inside the database of the connection, and SQL naming that
        // database itself stays inside the boundary.
        assert!(ensure_sql_confined(&key, &shop, "SELECT * FROM users").is_ok());
        assert!(ensure_sql_confined(&key, &shop, "SELECT * FROM shop.users").is_ok());

        // `show_all_databases` is the explicit opt-out.
        let wide = state.store.get_profile("wide-mysql").unwrap();
        assert!(ensure_sql_confined(&key, &wide, "SELECT * FROM otherdb.users").is_ok());

        // A profile bound to no database, or to a blank name, has no boundary to check against.
        for database in [None, Some("  ".to_string())] {
            let mut unbound = shop.clone();
            unbound.database = database;
            assert!(ensure_sql_confined(&key, &unbound, "SELECT * FROM otherdb.users").is_ok());
        }

        // The commands of the drivers that are not SQL are never read as SQL: another MongoDB
        // database is refused by the MongoDB policy, not here.
        let mongo = state.store.get_profile("shop-mongo").unwrap();
        assert_eq!(mongo.database.as_deref(), Some("shop"));
        assert!(!mongo.show_all_databases);
        assert!(ensure_sql_confined(&key, &mongo, "SELECT * FROM otherdb.users").is_ok());
    }

    #[tokio::test]
    async fn http_query_and_explain_refuse_sql_outside_the_profile_database() {
        const RAW: &str = "qdx_ak_all_secret";
        let handle = start_test_server(
            http_config(vec![test_key("all", &["*"], RAW)], Vec::new()),
            mysql_profiles(),
        )
        .await;
        let client = reqwest::Client::new();
        let base = handle.endpoint_url();
        // For MySQL a two-part name is a database and a table: the query reads another database
        // of the same server, with the credentials of the profile.
        const OUTSIDE: &str = "SELECT * FROM otherdb.users";
        let query = |query: &str| {
            serde_json::to_value(ExecuteQueryRequest {
                query: query.into(),
                policy: POLICY,
                database: None,
            })
            .unwrap()
        };
        let explain = |query: &str, analyze: bool| {
            serde_json::to_value(ExplainQueryRequest {
                query: query.into(),
                analyze,
                policy: POLICY,
                database: None,
            })
            .unwrap()
        };
        // No driver is registered: a query that gets past the boundary ends on the missing
        // driver, as the requests on the opt-out profile do below.
        let reached_driver = |status: StatusCode, resp: &serde_json::Value| {
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{resp}");
            assert_eq!(resp["code"], "connection_error", "{resp}");
        };

        // Both handlers refuse it before any driver hears of it, `analyze` or not.
        for (action, body) in [
            ("shop-mysql/query", query(OUTSIDE)),
            ("shop-mysql/explain", explain(OUTSIDE, false)),
            ("shop-mysql/explain", explain(OUTSIDE, true)),
        ] {
            let (status, resp) = post_json(&client, &base, RAW, action, &body).await;
            assert!(status.is_client_error(), "{action}: {resp}");
            assert_ne!(resp["code"], "connection_error", "{action}: {resp}");
        }

        // SQL inside the database of the profile goes on to the driver, `analyze` or not...
        for (action, body) in [
            ("shop-mysql/query", query("SELECT * FROM users")),
            ("shop-mysql/explain", explain("SELECT * FROM users", false)),
            ("shop-mysql/explain", explain("SELECT * FROM users", true)),
        ] {
            let (status, resp) = post_json(&client, &base, RAW, action, &body).await;
            reached_driver(status, &resp);
        }
        // ...and so does the very same SQL under the explicit opt-out.
        for (action, body) in [
            ("wide-mysql/query", query(OUTSIDE)),
            ("wide-mysql/explain", explain(OUTSIDE, false)),
            ("wide-mysql/explain", explain(OUTSIDE, true)),
        ] {
            let (status, resp) = post_json(&client, &base, RAW, action, &body).await;
            reached_driver(status, &resp);
        }

        handle.shutdown();
    }
}
