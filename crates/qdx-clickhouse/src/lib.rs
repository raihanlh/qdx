//! ClickHouse driver for qdx, over the server's HTTP interface.
//!
//! A ClickHouse server holds many databases: each is a namespace of the schema tree, and its
//! tables, views and materialized views are the containers. A name in a statement resolves
//! in the database the profile connects to unless it is qualified.
//!
//! Nothing a caller types reaches the server before the policy has parsed it: only the
//! statement the policy hands back runs, exactly as rendered. Readonly is enforced three
//! times over. The policy refuses every statement but a verified read under a readonly
//! policy, every such call is sent with `readonly=1` so that the server refuses a change
//! itself, and the functions that reach outside the query (`file`, `url`, `s3`, `remote`,
//! ...) are refused under every policy, before anything is sent.
//!
//! Tables of an OLAP store are rewritten in bulk, never row by row, so the driver offers no
//! staged cell edits.

mod client;
mod query;
mod schema;

use std::sync::Arc;

use async_trait::async_trait;
use qdx_core::{
    BrowseRequest, ConnectionHealth, ConnectionProfile, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, QdxError, QueryResult, Result, SchemaTree, SecretString, StagedEdit,
};

pub use crate::client::{MAX_CELL_BYTES, MAX_RESULT_BYTES, METADATA_TIMEOUT_MS};

use crate::client::Endpoint;

/// The database unqualified names resolve in when neither the profile nor its URI names
/// one: ClickHouse's own default.
pub const DEFAULT_DATABASE: &str = "default";

/// ClickHouse [`DriverFactory`] implementation over the HTTP interface.
#[derive(Debug, Default)]
pub struct ClickHouseDriverFactory;

impl ClickHouseDriverFactory {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl DriverFactory for ClickHouseDriverFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::ClickHouse
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = ClickHouseDriver::connect(profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active ClickHouse driver: the HTTP endpoint of the profile. HTTP keeps no state between
/// requests, so the driver holds none either: every call starts from the profile alone.
pub struct ClickHouseDriver {
    endpoint: Endpoint,
    /// The database unqualified names resolve in.
    database: String,
    /// The profile may never change data, whatever policy a call carries.
    profile_readonly: bool,
    show_all_databases: bool,
}

impl ClickHouseDriver {
    /// Reads the profile and its URI into an endpoint. Nothing is sent: an unreachable server
    /// is reported by the first call.
    pub async fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let endpoint = Endpoint::connect(profile, secret_uri)?;
        let database = profile
            .database
            .clone()
            .or_else(|| endpoint.uri_database().map(ToString::to_string))
            .unwrap_or_else(|| DEFAULT_DATABASE.to_string());
        Ok(Self {
            endpoint,
            database,
            profile_readonly: profile.readonly,
            show_all_databases: profile.show_all_databases,
        })
    }

    /// The database unqualified names resolve in for this connection.
    #[must_use]
    pub fn database(&self) -> &str {
        &self.database
    }

    /// The database a request's namespace names: the namespace itself, or the connection's
    /// own database when the request left it empty.
    fn database_of<'a>(&'a self, namespace: Option<&'a str>) -> &'a str {
        namespace
            .map(str::trim)
            .filter(|namespace| !namespace.is_empty())
            .unwrap_or(&self.database)
    }
}

impl std::fmt::Debug for ClickHouseDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClickHouseDriver")
            .field("endpoint", &self.endpoint)
            .field("database", &self.database)
            .field("profile_readonly", &self.profile_readonly)
            .finish()
    }
}

/// Refuses an object that is not named.
fn ensure_named(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(QdxError::Query("object name must not be empty".into()));
    }
    Ok(())
}

#[async_trait]
impl DatabaseDriver for ClickHouseDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::ClickHouse
    }

    fn capabilities(&self) -> DriverCapabilities {
        // No transactions to offer across HTTP, and no foreign keys in an OLAP store.
        DriverCapabilities::SQL | DriverCapabilities::EXPLAIN | DriverCapabilities::SCHEMA_STRICT
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        schema::health_check(&self.endpoint, &self.database).await
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        schema::list_databases(&self.endpoint, &self.database, self.show_all_databases).await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        schema::introspect_schema(&self.endpoint, &self.database, self.show_all_databases).await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        ensure_named(name)?;
        schema::describe_object(&self.endpoint, self.database_of(Some(namespace)), name).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        ensure_named(name)?;
        schema::object_stats(&self.endpoint, self.database_of(Some(namespace)), name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        ensure_named(name)?;
        query::count_rows(
            &self.endpoint,
            self.database_of(Some(namespace)),
            name,
            filter,
            policy,
        )
        .await
    }

    async fn suggest_joins(
        &self,
        _namespace: Option<&str>,
        _object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        // Nothing in a ClickHouse table refers to another table.
        Ok(Vec::new())
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        query::execute_query(
            &self.endpoint,
            query,
            policy,
            self.profile_readonly,
            &self.database,
        )
        .await
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        ensure_named(&request.container)?;
        let scoped;
        let request = if request.namespace.trim().is_empty() {
            scoped = BrowseRequest {
                namespace: self.database.clone(),
                ..request.clone()
            };
            &scoped
        } else {
            request
        };
        query::browse_object(&self.endpoint, request, policy).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        query::explain_query(&self.endpoint, query, analyze, policy, &self.database).await
    }

    async fn apply_staged_edits(
        &self,
        _edits: &[StagedEdit],
        _policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        Err(QdxError::UnsupportedCapability(
            "ClickHouse OLAP tables do not support inline row edits".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(readonly: bool, database: Option<&str>) -> ConnectionProfile {
        ConnectionProfile {
            name: "ch".into(),
            driver: DriverKind::ClickHouse,
            env: qdx_core::EnvironmentTag::Local,
            readonly,
            show_all_databases: false,
            host: "host".into(),
            port: Some(8123),
            database: database.map(ToString::to_string),
            username: None,
            tls_mode: qdx_core::TlsMode::Disable,
            secret_key: String::new(),
            remote: None,
            created_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
            updated_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
        }
    }

    async fn connect(profile: &ConnectionProfile, uri: &str) -> ClickHouseDriver {
        ClickHouseDriver::connect(profile, &SecretString::new(uri.to_string()))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_connection_database_comes_from_the_profile_then_the_uri() {
        assert_eq!(
            connect(&profile(false, None), "http://host/analytics")
                .await
                .database(),
            "analytics"
        );
        assert_eq!(
            connect(&profile(false, Some("sales")), "http://host/analytics")
                .await
                .database(),
            "sales"
        );
        assert_eq!(
            connect(&profile(false, None), "http://host")
                .await
                .database(),
            "default"
        );

        let driver = connect(&profile(true, None), "http://host/analytics").await;
        assert_eq!(driver.database_of(None), "analytics");
        assert_eq!(driver.database_of(Some("  ")), "analytics");
        assert_eq!(driver.database_of(Some("other")), "other");
        assert_eq!(driver.kind(), DriverKind::ClickHouse);
        assert_eq!(
            driver.capabilities(),
            DriverCapabilities::SQL
                | DriverCapabilities::EXPLAIN
                | DriverCapabilities::SCHEMA_STRICT
        );
        assert!(driver.suggest_joins(None, None).await.unwrap().is_empty());
        assert!(ClickHouseDriverFactory::new().kind() == DriverKind::ClickHouse);
    }

    #[tokio::test]
    async fn a_uri_of_another_driver_is_refused_before_anything_is_sent() {
        let err = ClickHouseDriver::connect(
            &profile(false, None),
            &SecretString::new("postgres://host/app".to_string()),
        )
        .await
        .err()
        .unwrap();
        assert!(matches!(err, QdxError::InvalidUri(_)), "{err}");
        assert!(ensure_named(" ").is_err());
    }
}
