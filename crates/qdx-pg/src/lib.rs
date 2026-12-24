pub mod decode;
pub mod explain;
pub mod introspect;
pub mod query;
pub mod tls;

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use deadpool_postgres::{
    Config as PgPoolConfig, ManagerConfig, Pool, PoolConfig, RecyclingMethod, Runtime,
    SslMode as PoolSslMode, Timeouts,
};
use qdx_core::{
    BrowseRequest, ConnectionHealth, ConnectionProfile, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, QdxError, QueryResult, Result, SchemaTree, SecretString, StagedEdit,
    TlsMode, redact_secrets,
};
use tokio_postgres::NoTls;

use crate::tls::build_tls_connector;

/// PostgreSQL [`DriverFactory`] implementation backed by `deadpool-postgres` and `rustls`.
#[derive(Debug, Default)]
pub struct PgDriverFactory;

impl PgDriverFactory {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl DriverFactory for PgDriverFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = PgDriver::connect(profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active PostgreSQL driver backed by a `deadpool_postgres::Pool`.
pub struct PgDriver {
    pool: Pool,
    secret_uri: SecretString,
    /// The TLS mode the pool was built with: `Disable` once a `Prefer` profile fell back to
    /// plaintext, so out-of-band requests reach the server the way its sessions do.
    tls_mode: TlsMode,
}

impl PgDriver {
    pub async fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let pool = build_pool(profile.tls_mode, secret_uri)?;
        // Verify connectivity once at connect time; for Prefer mode, fall back to NoTls only
        // when the server itself refused TLS.
        match pool.get().await {
            Ok(_) => Ok(Self {
                pool,
                secret_uri: secret_uri.clone(),
                tls_mode: profile.tls_mode,
            }),
            Err(err) if profile.tls_mode == TlsMode::Prefer && is_tls_refusal(&err.to_string()) => {
                // Downgrading is the one case that may carry the login in plaintext, so it
                // is both narrow and loud.
                tracing::warn!(
                    error = %redact_secrets(&err.to_string(), &[secret_uri.expose()]),
                    "PostgreSQL server refused TLS; retrying the Prefer profile without TLS"
                );
                let no_tls_pool = build_pool(TlsMode::Disable, secret_uri)?;
                let _ = no_tls_pool.get().await.map_err(|e2| {
                    let msg = format!("{err}; fallback without TLS also failed: {e2}");
                    QdxError::Connection(redact_secrets(&msg, &[secret_uri.expose()]))
                })?;
                Ok(Self {
                    pool: no_tls_pool,
                    secret_uri: secret_uri.clone(),
                    tls_mode: TlsMode::Disable,
                })
            }
            Err(err) => Err(QdxError::Connection(redact_secrets(
                &err.to_string(),
                &[secret_uri.expose()],
            ))),
        }
    }

    fn scrub_conn(&self, err: impl ToString) -> QdxError {
        QdxError::Connection(redact_secrets(
            &err.to_string(),
            &[self.secret_uri.expose()],
        ))
    }

    /// Asks the server, out of band, to stop the statement a timed-out batch left running.
    ///
    /// The request runs on a detached task: the caller has already been told the batch timed
    /// out and must not wait on a session that may be stuck. It is best effort: when it does
    /// not get through, the server still stops the statement at its `statement_timeout`, and
    /// the connection is thrown away by [`discard_connection`] whatever happens here.
    fn cancel_and_evict(
        &self,
        cancel_token: tokio_postgres::CancelToken,
        client: deadpool_postgres::Object,
    ) {
        // The cancel request must reach the server the way its session did.
        match self.tls_mode {
            TlsMode::Disable => {
                self.cancel_running_statement(async move {
                    cancel_token.cancel_query(NoTls).await
                });
            }
            tls_mode => {
                if let Ok(tls) = build_tls_connector(tls_mode) {
                    self.cancel_running_statement(async move {
                        cancel_token.cancel_query(tls).await
                    });
                } else {
                    tracing::warn!(
                        "PostgreSQL TLS connector could not be rebuilt; a statement left by a timed-out call was not cancelled"
                    );
                }
            }
        }
        discard_connection(client);
    }

    fn cancel_running_statement<F>(&self, cancel: F)
    where
        F: std::future::Future<Output = std::result::Result<(), tokio_postgres::Error>>
            + Send
            + 'static,
    {
        let secret_uri = self.secret_uri.clone();
        tokio::spawn(async move {
            if let Err(err) = cancel.await {
                tracing::debug!(
                    error = %redact_secrets(&err.to_string(), &[secret_uri.expose()]),
                    "PostgreSQL cancel request after a batch timeout was not delivered"
                );
            }
        });
    }
}

/// Takes a pooled connection out of its wrapper so the pool forgets it.
///
/// A batch that hit its total timeout is dropped mid-statement, which stops only the client
/// side: the backend can still be running inside the transaction the batch opened. Handing
/// that connection to the next caller would run its statements inside the leftover
/// transaction, so the bare client is taken out here and dropped, which closes the
/// connection instead of recycling it.
fn discard_connection(client: deadpool_postgres::Object) {
    let _bare = deadpool_postgres::Object::take(client);
}

/// True only when a failed `Prefer` connection says the server would not take TLS.
///
/// This covers the `SSLRequest` being answered with `N` ("server refused TLS upgrade") and
/// the driver's own TLS setup failures. Database, authentication and missing-database
/// errors never qualify, and neither does a plain TCP "connection refused": those are
/// returned as-is so no caller can make qdx authenticate in plaintext.
fn is_tls_refusal(error_message: &str) -> bool {
    let msg = strip_quoted(error_message).to_ascii_lowercase();
    let mentions_tls = msg.contains("ssl") || msg.contains("tls");
    // An `hba` rejection arrives after the channel was already negotiated, whatever it says
    // about SSL, so a second attempt cannot change the outcome.
    mentions_tls && !msg.contains("pg_hba")
}

/// Drops every double-quoted span from a server error before it is inspected for TLS
/// keywords. PostgreSQL quotes identifiers in its messages, and those identifiers are not
/// ours to trust: with `show_all_databases` an API key picks the database name, so
/// `database "tls_evil" does not exist` must not read as a TLS refusal.
fn strip_quoted(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars().peekable();
    let mut in_quotes = false;
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    // A doubled quote is part of the identifier; the span stays open.
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            _ if !in_quotes => out.push(c),
            _ => {}
        }
    }
    out
}

/// Driver-level `sslmode` matching `tls_mode`, so the mode tokio-postgres negotiates never
/// drifts from the connector [`build_pool`] installs.
fn pg_ssl_mode(tls_mode: TlsMode) -> PoolSslMode {
    match tls_mode {
        TlsMode::Disable => PoolSslMode::Disable,
        TlsMode::Prefer => PoolSslMode::Prefer,
        TlsMode::Require | TlsMode::VerifyFull => PoolSslMode::Require,
    }
}

/// The `tokio_postgres::Config` every pooled connection is built from: the stored URI with the
/// driver's `sslmode` forced from `tls_mode` *after* any `sslmode` query parameter has been read.
fn pg_config(tls_mode: TlsMode, secret_uri: &SecretString) -> Result<tokio_postgres::Config> {
    pool_config(tls_mode, secret_uri)
        .get_pg_config()
        .map_err(|err| {
            QdxError::Connection(redact_secrets(&err.to_string(), &[secret_uri.expose()]))
        })
}

/// Pool settings for one profile. `create_pool` turns this into a manager through
/// [`pg_config`], so nothing here can end up disagreeing with the driver-level `sslmode`.
fn pool_config(tls_mode: TlsMode, secret_uri: &SecretString) -> PgPoolConfig {
    let mut cfg = PgPoolConfig::new();
    cfg.url = Some(secret_uri.expose().to_string());
    // The profile's TLS mode always wins over the URI: `get_pg_config` parses the URL first
    // and then applies this field, so a stored `?sslmode=disable` (or the driver's
    // plaintext-tolerant default) cannot silently downgrade a `require` profile.
    cfg.ssl_mode = Some(pg_ssl_mode(tls_mode));
    cfg.application_name = Some("qdx".to_string());
    cfg.connect_timeout = Some(Duration::from_secs(10));
    cfg.manager = Some(ManagerConfig {
        // Connections come back in whatever state their last request left them. `Fast` hands
        // one out again without looking, even with a transaction still open after a client-side
        // timeout; `Clean` resets the session first and a session it cannot reset is dropped.
        recycling_method: RecyclingMethod::Clean,
    });
    cfg.pool = Some(PoolConfig {
        max_size: 8,
        timeouts: Timeouts {
            wait: Some(Duration::from_secs(5)),
            create: Some(Duration::from_secs(10)),
            recycle: Some(Duration::from_secs(5)),
        },
        ..Default::default()
    });

    cfg
}

fn build_pool(tls_mode: TlsMode, secret_uri: &SecretString) -> Result<Pool> {
    // Reject a malformed URI here, scrubbed, before any connection is attempted.
    pg_config(tls_mode, secret_uri)?;
    let cfg = pool_config(tls_mode, secret_uri);

    match tls_mode {
        TlsMode::Disable => cfg
            .create_pool(Some(Runtime::Tokio1), NoTls)
            .map_err(|err| {
                QdxError::Connection(redact_secrets(&err.to_string(), &[secret_uri.expose()]))
            }),
        TlsMode::Prefer | TlsMode::Require | TlsMode::VerifyFull => {
            let tls = build_tls_connector(tls_mode)?;
            cfg.create_pool(Some(Runtime::Tokio1), tls).map_err(|err| {
                QdxError::Connection(redact_secrets(&err.to_string(), &[secret_uri.expose()]))
            })
        }
    }
}

#[async_trait]
impl DatabaseDriver for PgDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL
            | DriverCapabilities::EXPLAIN
            | DriverCapabilities::TRANSACTIONS
            | DriverCapabilities::SCHEMA_STRICT
            | DriverCapabilities::FOREIGN_KEYS
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        let start = Instant::now();
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();
        let version = match tokio::time::timeout(
            introspect::CATALOG_TIMEOUT,
            introspect::server_version(&mut client),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => {
                self.cancel_and_evict(cancel_token, client);
                return Err(introspect::catalog_timeout_error());
            }
        };
        Ok(ConnectionHealth {
            driver_version: format!("PostgreSQL {version}"),
            latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();
        match tokio::time::timeout(
            introspect::CATALOG_TIMEOUT,
            introspect::list_databases(&mut client),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                self.cancel_and_evict(cancel_token, client);
                Err(introspect::catalog_timeout_error())
            }
        }
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();
        match tokio::time::timeout(
            introspect::CATALOG_TIMEOUT,
            introspect::introspect_schema(&mut client),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                self.cancel_and_evict(cancel_token, client);
                Err(introspect::catalog_timeout_error())
            }
        }
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();
        match tokio::time::timeout(
            introspect::CATALOG_TIMEOUT,
            introspect::describe_object(&mut client, namespace, name),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                self.cancel_and_evict(cancel_token, client);
                Err(introspect::catalog_timeout_error())
            }
        }
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();
        match tokio::time::timeout(
            introspect::CATALOG_TIMEOUT,
            introspect::object_stats(&mut client, namespace, name),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                self.cancel_and_evict(cancel_token, client);
                Err(introspect::catalog_timeout_error())
            }
        }
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        query::count_rows(
            &mut client,
            namespace,
            name,
            filter,
            policy,
            self.secret_uri.expose(),
        )
        .await
    }

    async fn suggest_joins(
        &self,
        namespace: Option<&str>,
        object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();
        match tokio::time::timeout(
            introspect::CATALOG_TIMEOUT,
            introspect::suggest_joins(&mut client, namespace, object),
        )
        .await
        {
            Ok(res) => res,
            Err(_) => {
                self.cancel_and_evict(cancel_token, client);
                Err(introspect::catalog_timeout_error())
            }
        }
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        // Validate before a connection is checked out, so a rejected batch never holds one.
        let batch = query::PreparedBatch::prepare(query, policy)?;
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let cancel_token = client.cancel_token();

        match batch.run_timed(&mut client, policy, self.secret_uri.expose()).await {
            Ok(results) => Ok(results),
            Err(query::BatchFailure::Failed(err)) => Err(err),
            Err(query::BatchFailure::TimedOut) => {
                self.cancel_and_evict(cancel_token, client);
                Err(batch.timeout_error())
            }
        }
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        query::browse_object(&mut client, request, policy, self.secret_uri.expose()).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        query::explain_query(
            &mut client,
            query,
            analyze,
            policy,
            self.secret_uri.expose(),
        )
        .await
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        query::apply_staged_edits(&mut client, edits, policy, self.secret_uri.expose()).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_postgres::config::SslMode;

    #[test]
    fn pg_config_forces_ssl_mode_over_the_stored_uri() {
        // Each URI asks for the opposite of what the profile mandates.
        for (tls_mode, expected, uri_mode) in [
            (TlsMode::Disable, SslMode::Disable, "require"),
            (TlsMode::Prefer, SslMode::Prefer, "disable"),
            (TlsMode::Require, SslMode::Require, "disable"),
            (TlsMode::VerifyFull, SslMode::Require, "disable"),
        ] {
            let uri = SecretString::new(format!(
                "postgres://user:secret@db.internal:5432/app?sslmode={uri_mode}"
            ));
            let driver_config = pg_config(tls_mode, &uri).expect("driver config builds");
            assert_eq!(driver_config.get_ssl_mode(), expected, "for {tls_mode:?}");
        }

        // A URI without any `sslmode` must not fall back to the driver's plaintext-tolerant
        // default either.
        for (tls_mode, expected) in [
            (TlsMode::Disable, SslMode::Disable),
            (TlsMode::Prefer, SslMode::Prefer),
            (TlsMode::Require, SslMode::Require),
            (TlsMode::VerifyFull, SslMode::Require),
        ] {
            let uri = SecretString::new("postgres://user:secret@db.internal:5432/app");
            let driver_config = pg_config(tls_mode, &uri).expect("driver config builds");
            assert_eq!(driver_config.get_ssl_mode(), expected, "for {tls_mode:?}");
        }
    }

    #[test]
    fn pool_config_keeps_its_tuning_on_top_of_the_uri() {
        let uri = SecretString::new("postgres://user:secret@db.internal:5432/app");
        let driver_config = pg_config(TlsMode::Require, &uri).expect("driver config builds");
        assert_eq!(driver_config.get_application_name(), Some("qdx"));
        assert_eq!(
            driver_config.get_connect_timeout(),
            Some(&Duration::from_secs(10))
        );
        assert_eq!(
            pool_config(TlsMode::Require, &uri)
                .get_pool_config()
                .max_size,
            8
        );
    }

    #[test]
    fn pool_config_resets_a_connection_before_it_is_handed_out_again() {
        // A batch that hit its total timeout can leave its backend inside an open
        // transaction. `Clean` runs `DISCARD ALL` before a connection is reused, and a
        // session that cannot be reset is dropped rather than handed to the next caller as
        // it is.
        for tls_mode in [
            TlsMode::Disable,
            TlsMode::Prefer,
            TlsMode::Require,
            TlsMode::VerifyFull,
        ] {
            let uri = SecretString::new("postgres://user:secret@db.internal:5432/app");
            let cfg = pool_config(tls_mode, &uri);
            assert_eq!(
                cfg.manager.expect("pool manager settings").recycling_method,
                RecyclingMethod::Clean,
                "for {tls_mode:?}"
            );
        }
    }

    #[test]
    fn pg_config_rejects_a_malformed_uri_without_leaking_it() {
        let uri = SecretString::new("postgres://user:s3cr3t@db.internal:5432/app?sslmode=bogus");
        let err = pg_config(TlsMode::Require, &uri).expect_err("bogus sslmode must be rejected");
        assert!(!err.to_string().contains("s3cr3t"));
    }

    #[test]
    fn prefer_downgrades_only_on_a_tls_refusal() {
        for refused in [
            "error creating database client: server refused TLS upgrade",
            "error performing TLS handshake: received fatal alert: HandshakeFailure",
            "error establishing TLS connection",
            "SSL is not supported on this server",
            "error creating database client: io error: the SSLRequest was rejected",
            "TlsConnector does not support this stream",
        ] {
            assert!(is_tls_refusal(refused), "{refused}");
        }
    }

    #[test]
    fn prefer_never_downgrades_on_database_auth_or_network_errors() {
        for kept in [
            "error creating database client: password authentication failed for user \"app\"",
            "error creating database client: FATAL:  database \"app\" does not exist",
            "error creating database client: role \"app\" does not exist",
            "error communicating with database: Connection refused (os error 61)",
            "Connection pool timeout",
            "error connecting to database: timed out",
            "error creating database client: too many connections for role \"app\"",
            "error creating database client: the password for user \"app\" has expired",
            "authentication method 10 not supported",
        ] {
            assert!(!is_tls_refusal(kept), "{kept}");
        }
    }

    #[test]
    fn a_key_chosen_database_name_cannot_read_as_a_tls_refusal() {
        // With `show_all_databases` an API key picks the database, and PostgreSQL echoes
        // the name back inside quotes; none of these may trigger a plaintext retry.
        for planted in [
            "database \"tls_evil\" does not exist",
            "database \"ssl\" does not exist",
            "database \"refused TLS upgrade\" does not exist",
            "database \"x\"\" SSL not supported \"\"y\" does not exist",
            "password authentication failed for user \"tls_admin\"",
            "no pg_hba.conf entry for host \"10.0.0.1\", user \"app\", database \"db\", SSL off",
            "no pg_hba.conf entry for host \"10.0.0.1\", user \"app\", database \"db\", SSL on",
        ] {
            assert!(!is_tls_refusal(planted), "{planted}");
        }
    }

    #[test]
    fn strip_quoted_removes_identifier_spans_and_keeps_the_rest() {
        assert_eq!(strip_quoted("plain text"), "plain text");
        assert_eq!(strip_quoted("database \"app\" does not exist"), "database  does not exist");
        // A doubled quote belongs to the identifier, so the span closes at the last quote.
        assert_eq!(strip_quoted("role \"a\"\"b\" is odd"), "role  is odd");
        // An unterminated quote swallows the remainder rather than leaking it as keywords.
        assert_eq!(strip_quoted("x \"unterminated"), "x ");
    }
}
