pub mod client;
pub mod query;
pub mod schema;

use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use mongodb::Client;
use mongodb::bson::doc;
use qdx_core::{
    BrowseRequest, ConnectionHealth, ConnectionProfile, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, QdxError, QueryResult, Result, SchemaTree, SecretString, StagedEdit,
    redact_secrets,
};

use crate::client::{METADATA_TIMEOUT, METADATA_TIMEOUT_MS, bounded};

/// MongoDB [`DriverFactory`] implementation backed by the official `mongodb` driver.
#[derive(Debug, Default)]
pub struct MongoDriverFactory;

impl MongoDriverFactory {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl DriverFactory for MongoDriverFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Mongo
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = MongoDriver::connect(profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active MongoDB driver backed by a pooling [`mongodb::Client`].
pub struct MongoDriver {
    client: Client,
    default_db: String,
    secret_uri: SecretString,
}

impl MongoDriver {
    pub async fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let (client, default_db) = client::build_mongo_client(profile, secret_uri).await?;
        Ok(Self {
            client,
            default_db,
            secret_uri: secret_uri.clone(),
        })
    }

    fn scrub_conn(&self, err: impl ToString) -> QdxError {
        QdxError::Connection(redact_secrets(
            &err.to_string(),
            &[self.secret_uri.expose()],
        ))
    }
}

#[async_trait]
impl DatabaseDriver for MongoDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Mongo
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::DOCUMENT | DriverCapabilities::EXPLAIN
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        let start = Instant::now();
        let db = self.client.database(&self.default_db);
        // Bounded client-side: a server that accepts the socket but never answers must
        // still report unhealthy at the metadata deadline.
        bounded(METADATA_TIMEOUT, METADATA_TIMEOUT_MS, async {
            db.run_command(doc! { "ping": 1 })
                .await
                .map_err(|err| self.scrub_conn(err))
        })
        .await?;

        let version = match bounded(METADATA_TIMEOUT, METADATA_TIMEOUT_MS, async {
            self.client
                .database("admin")
                .run_command(doc! { "buildInfo": 1 })
                .await
                .map_err(|err| self.scrub_conn(err))
        })
        .await
        {
            Ok(info) => info
                .get_str("version")
                .map(|v| format!("MongoDB {v}"))
                .unwrap_or_else(|_| "MongoDB".to_string()),
            Err(_) => "MongoDB".to_string(),
        };

        Ok(ConnectionHealth {
            driver_version: version,
            latency_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        })
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        schema::list_databases(&self.client, &self.default_db, self.secret_uri.expose()).await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        schema::introspect_schema(&self.client, &self.default_db, self.secret_uri.expose()).await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        let ns = if namespace.is_empty() {
            &self.default_db
        } else {
            namespace
        };
        schema::describe_object(&self.client, ns, name, self.secret_uri.expose()).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        let ns = if namespace.is_empty() {
            &self.default_db
        } else {
            namespace
        };
        schema::object_stats(&self.client, ns, name, self.secret_uri.expose()).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        let ns = if namespace.is_empty() {
            &self.default_db
        } else {
            namespace
        };
        query::count_rows(
            &self.client,
            ns,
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
        schema::suggest_joins(
            &self.client,
            &self.default_db,
            namespace,
            object,
            self.secret_uri.expose(),
        )
        .await
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        query::execute_query(
            &self.client,
            &self.default_db,
            query,
            policy,
            self.secret_uri.expose(),
        )
        .await
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        let mut req = request.clone();
        if req.namespace.is_empty() {
            req.namespace = self.default_db.clone();
        }
        query::browse_object(&self.client, &req, policy, self.secret_uri.expose()).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        query::explain_query(
            &self.client,
            &self.default_db,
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
        query::apply_staged_edits(&self.client, edits, policy, self.secret_uri.expose()).await
    }
}
