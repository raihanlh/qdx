pub mod decode;
pub mod explain;
pub mod introspect;
pub mod query;
pub mod tls;

use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use deadpool_postgres::{
    Config as PgPoolConfig, ManagerConfig, Pool, PoolConfig, RecyclingMethod, Runtime, Timeouts,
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
        // Verify connectivity once at connect time; for Prefer mode, fall back to NoTls if server
        // refuses TLS handshake.
        match pool.get().await {
            Ok(_) => Ok(Self {
                pool,
                secret_uri: secret_uri.clone(),
            }),
            Err(err) if profile.tls_mode == TlsMode::Prefer => {
                tracing::debug!("PostgreSQL TLS prefer handshake failed, retrying without TLS");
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

fn build_pool(tls_mode: TlsMode, secret_uri: &SecretString) -> Result<Pool> {
    let mut cfg = PgPoolConfig::new();
    cfg.url = Some(secret_uri.expose().to_string());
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
