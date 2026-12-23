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
        recycling_method: RecyclingMethod::Fast,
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
        let client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        let row = client
            .query_one("SHOW server_version", &[])
            .await
            .map_err(|err| self.scrub_conn(err))?;
        let version: String = row.get(0);
        Ok(ConnectionHealth {
            driver_version: format!("PostgreSQL {version}"),
            latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        let client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        introspect::list_databases(&client).await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        let client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        introspect::introspect_schema(&client).await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        let client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        introspect::describe_object(&client, namespace, name).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        let client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        introspect::object_stats(&client, namespace, name).await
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
        let client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        introspect::suggest_joins(&client, namespace, object).await
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        let mut client = self.pool.get().await.map_err(|err| self.scrub_conn(err))?;
        query::execute_query(&mut client, query, policy, self.secret_uri.expose()).await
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
