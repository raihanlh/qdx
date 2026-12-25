//! Redis driver for qdx, speaking RESP2 to Redis and to the wire-compatible Valkey and
//! Dragonfly servers.
//!
//! A Redis "database" is one numbered keyspace, so the driver's namespace is the database
//! index of the connection (`"0"`, `"2"`). Its containers are *key prefixes*: `*` for every
//! key, or the part of a key name before its first `:` (`users` groups `users:1`, `users:2`).
//! Nothing in here ever runs `KEYS`: every listing is a bounded `SCAN`.
//!
//! Commands run on one multiplexed connection that every call shares. That connection is
//! dropped, never recycled, whenever a command times out (the stalled command would otherwise
//! hold up everything queued behind it) or whenever a batch contained anything but an
//! allowlisted read: `SELECT`, `AUTH`, `HELLO` or a subscription would change what the shared
//! connection is for every later caller.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use qdx_core::{
    BrowseRequest, ConnectionHealth, ConnectionProfile, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, QdxError, QueryResult, Result, SchemaTree, SecretString, StagedEdit,
};
use redis::aio::MultiplexedConnection;
use tokio::sync::Mutex;

mod client;
mod decode;
mod keyspace;
mod query;
mod scan;
mod schema;

pub use client::{
    METADATA_TIMEOUT, METADATA_TIMEOUT_MS, RedisClient, RedisUri, Transport, parse_redis_uri,
};
pub use decode::{ByteBudget, MAX_CELL_BYTES, MAX_RESULT_BYTES};
pub use keyspace::ALL_KEYS;

/// Redis [`DriverFactory`] implementation backed by the `redis` crate.
#[derive(Debug, Default)]
pub struct RedisDriverFactory;

impl RedisDriverFactory {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl DriverFactory for RedisDriverFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Redis
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = RedisDriver::connect(profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active Redis driver: a client built from the stored URI and the one connection its calls
/// share.
pub struct RedisDriver {
    client: RedisClient,
    /// The shared connection, opened on first use and replaced whenever it is discarded.
    connection: Mutex<Option<MultiplexedConnection>>,
    /// Whether the profile opted into reaching databases other than its own.
    show_all_databases: bool,
    secret_uri: SecretString,
}

impl RedisDriver {
    /// Builds the driver for `profile`: the URI is read and the profile's TLS mode enforced
    /// here. The connection itself is opened by the first command, under that command's own
    /// deadline, so an unreachable server fails with a timeout rather than blocking here.
    pub async fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let client = RedisClient::build(profile, secret_uri)?;
        Ok(Self {
            client,
            connection: Mutex::new(None),
            show_all_databases: profile.show_all_databases,
            secret_uri: secret_uri.clone(),
        })
    }

    /// Database index the connection is bound to, as qdx names it (`"0"`, `"2"`).
    #[must_use]
    pub fn db_label(&self) -> String {
        self.client.db_label()
    }

    #[must_use]
    pub fn show_all_databases(&self) -> bool {
        self.show_all_databases
    }

    /// The shared connection, opened on first use. The lock is held while a connection is
    /// opened, so concurrent first calls wait for one connection instead of racing to open
    /// several.
    pub(crate) async fn connection(&self) -> Result<MultiplexedConnection> {
        let mut slot = self.connection.lock().await;
        if let Some(live) = slot.as_ref() {
            return Ok(live.clone());
        }
        let fresh = self.client.connect(self.secret_uri.expose()).await?;
        *slot = Some(fresh.clone());
        Ok(fresh)
    }

    /// Drops the shared connection so that the next command opens a new one, bound to the
    /// profile's database and credentials again.
    ///
    /// Dropping the last clone closes the socket: a command that outlived the caller's
    /// patience keeps running on the server until it next writes, but it can no longer delay
    /// any other command of this driver.
    pub(crate) async fn discard_connection(&self) {
        self.connection.lock().await.take();
    }

    /// Runs `call` under the operation's timeout. When it expires the connection is discarded
    /// before the timeout is reported, so nothing queued behind the stalled command waits for
    /// it as well.
    pub(crate) async fn within<T: Send>(
        &self,
        timeout: Duration,
        timeout_ms: u64,
        call: impl Future<Output = Result<T>> + Send,
    ) -> Result<T> {
        match tokio::time::timeout(timeout, call).await {
            Ok(result) => result,
            Err(_) => {
                self.discard_connection().await;
                Err(QdxError::Timeout(timeout_ms))
            }
        }
    }

    /// [`Self::within`] with the metadata deadline every driver call without a policy shares.
    pub(crate) async fn within_metadata<T: Send>(
        &self,
        call: impl Future<Output = Result<T>> + Send,
    ) -> Result<T> {
        self.within(METADATA_TIMEOUT, METADATA_TIMEOUT_MS, call)
            .await
    }

    /// Sends one command on the shared connection.
    ///
    /// A failure is handed back in redis-rs's own words so that callers can tell a spent
    /// connection from a refused command; the connection is discarded here already when
    /// redis-rs says it can no longer be used.
    async fn send(&self, cmd: &redis::Cmd) -> std::result::Result<redis::Value, SendFailure> {
        let mut connection = self.connection().await.map_err(SendFailure::Connect)?;
        // A reply the server rejected comes back from redis-rs as a value, not as an error:
        // it is turned into one here, so that nothing downstream mistakes a refusal for data.
        let reply = match connection.send_packed_command(cmd).await {
            Ok(value) => value.extract_error(),
            Err(err) => Err(self.note_spent(err).await),
        };
        reply.map_err(SendFailure::Redis)
    }

    async fn send_pipeline(
        &self,
        pipeline: &redis::Pipeline,
    ) -> std::result::Result<Vec<redis::Value>, SendFailure> {
        let mut connection = self.connection().await.map_err(SendFailure::Connect)?;
        let count = pipeline.len();
        match connection.send_packed_commands(pipeline, 0, count).await {
            Ok(values) => Ok(values),
            Err(err) => Err(SendFailure::Redis(self.note_spent(err).await)),
        }
    }

    /// Discards the connection when the error leaves it unusable, and hands the error back.
    async fn note_spent(&self, err: redis::RedisError) -> redis::RedisError {
        if client::connection_is_spent(&err) {
            self.discard_connection().await;
        }
        err
    }

    /// Sends one command qdx issues itself for a read.
    ///
    /// A read is safe to repeat, so when the connection turned out to be closed (the server
    /// restarted since it was opened) the command runs once more on a fresh one instead of
    /// failing the whole operation. User commands never get that second try: a write whose
    /// reply was lost may already have been applied. A connection that cannot be opened at all
    /// is not tried again either; that would only wait for the same failure twice.
    pub(crate) async fn read(&self, cmd: &redis::Cmd) -> Result<redis::Value> {
        match self.send(cmd).await {
            Ok(value) => Ok(value),
            Err(SendFailure::Redis(err)) if client::connection_is_spent(&err) => self
                .send(cmd)
                .await
                .map_err(|failure| failure.into_qdx(self)),
            Err(failure) => Err(failure.into_qdx(self)),
        }
    }

    /// [`Self::read`] for a batch of commands sent in one round trip.
    ///
    /// Unlike a single command, the replies come back exactly as the server sent them, a
    /// refusal included: the driver's probe pipelines rely on most of their commands being
    /// answered with `WRONGTYPE`. Only a failure of the round trip itself is an error here, so
    /// a pipeline must be built from reads whose refusals the caller is prepared to read.
    pub(crate) async fn read_pipeline(
        &self,
        pipeline: &redis::Pipeline,
    ) -> Result<Vec<redis::Value>> {
        match self.send_pipeline(pipeline).await {
            Ok(values) => Ok(values),
            Err(SendFailure::Redis(err)) if client::connection_is_spent(&err) => self
                .send_pipeline(pipeline)
                .await
                .map_err(|failure| failure.into_qdx(self)),
            Err(failure) => Err(failure.into_qdx(self)),
        }
    }

    /// Runs one user command with the time `deadline` has left.
    ///
    /// The command is sent as it was validated, argument by argument; no text is rendered or
    /// spliced in between.
    async fn execute(
        &self,
        cmd: &redis::Cmd,
        deadline: Instant,
        timeout_ms: u64,
    ) -> Result<redis::Value> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(QdxError::Timeout(timeout_ms));
        }
        self.within(remaining, timeout_ms, async {
            self.send(cmd)
                .await
                .map_err(|failure| failure.into_qdx(self))
        })
        .await
    }
}

/// Why a command ended without a reply.
enum SendFailure {
    /// No connection could be opened; already a qdx error, bounded and redacted.
    Connect(QdxError),
    /// redis-rs failed the command.
    Redis(redis::RedisError),
}

impl SendFailure {
    fn into_qdx(self, driver: &RedisDriver) -> QdxError {
        match self {
            Self::Connect(err) => err,
            Self::Redis(err) => client::map_redis_error(err, driver.secret_uri.expose()),
        }
    }
}

#[async_trait]
impl DatabaseDriver for RedisDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Redis
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::KEY_VALUE
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        schema::health_check(self).await
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        schema::list_databases(self).await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        schema::introspect_schema(self).await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        query::ensure_namespace(self, namespace)?;
        schema::describe_object(self, name).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        query::ensure_namespace(self, namespace)?;
        schema::object_stats(self, name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        query::ensure_namespace(self, namespace)?;
        query::count_rows(self, name, filter, policy).await
    }

    async fn suggest_joins(
        &self,
        _namespace: Option<&str>,
        _object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        // A keyspace has no foreign keys: there is nothing to suggest.
        Ok(Vec::new())
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        query::execute_query(self, query, policy).await
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        query::ensure_namespace(self, &request.namespace)?;
        query::browse_object(self, request, policy).await
    }

    async fn explain_query(
        &self,
        _query: &str,
        _analyze: bool,
        _policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        Err(QdxError::UnsupportedCapability(
            "Redis does not support EXPLAIN plans".into(),
        ))
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        query::apply_staged_edits(self, edits, policy).await
    }
}
