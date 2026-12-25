//! MySQL and MariaDB driver for qdx, over the native protocol.
//!
//! A MySQL server holds many databases: each is a namespace of the schema tree, and its
//! tables and views are the containers. A name in a statement resolves in the database the
//! profile connects to unless it is qualified. MySQL and MariaDB speak one protocol and
//! share the implementation here; they differ in the few settings that bound a statement on
//! the server and in the form of a query plan, which the flavor of the connection decides.
//!
//! Nothing a caller types reaches the server before the policy has parsed it: only the
//! statement the policy hands back runs, exactly as rendered. Readonly is enforced three
//! times over. The policy refuses every statement but a verified read under a readonly
//! policy, every such batch runs inside `START TRANSACTION READ ONLY` so that the server
//! refuses a change itself, and every statement is bounded on the server by
//! `max_execution_time` / `max_statement_time` as well as by the client's deadline.
//!
//! A connection lives for one call. Nothing it did — a session setting, an open transaction,
//! a statement abandoned at its deadline — can reach another call.

mod client;
mod decode;
mod query;
mod schema;

use std::sync::Arc;

use async_trait::async_trait;
use qdx_core::{
    BrowseRequest, ConnectionHealth, ConnectionProfile, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, QueryResult, Result, SchemaTree, SecretString, StagedEdit,
};

pub use crate::client::{MAX_CELL_BYTES, MAX_RESULT_BYTES, METADATA_TIMEOUT_MS, tls_options};
pub use crate::query::MAX_STAGED_EDITS;

use crate::client::Endpoint;
use crate::query::{
    apply_staged_edits, browse_object, count_rows, ensure_named, execute_query, explain_query,
};

/// [`DriverFactory`] for MySQL (`MysqlDriverFactory::mysql()`) and for MariaDB
/// (`MysqlDriverFactory::mariadb()`): the two share one implementation and differ in the
/// [`DriverKind`] they connect as.
#[derive(Debug, Clone, Copy, Default)]
pub struct MysqlDriverFactory {
    kind: Option<DriverKind>,
}

impl MysqlDriverFactory {
    /// A factory that connects MySQL profiles.
    #[must_use]
    pub fn mysql() -> Self {
        Self {
            kind: Some(DriverKind::Mysql),
        }
    }

    /// A factory that connects MariaDB profiles.
    #[must_use]
    pub fn mariadb() -> Self {
        Self {
            kind: Some(DriverKind::MariaDb),
        }
    }

    /// The flavor a factory of this value connects as; MySQL for the default value.
    #[must_use]
    pub fn flavor(&self) -> DriverKind {
        self.kind.unwrap_or(DriverKind::Mysql)
    }
}

#[async_trait]
impl DriverFactory for MysqlDriverFactory {
    fn kind(&self) -> DriverKind {
        self.flavor()
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = MysqlDriver::connect(self.flavor(), profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active MySQL or MariaDB driver: the server of the profile. A connection is opened per
/// call, so the driver holds the profile's endpoint alone.
pub struct MysqlDriver {
    endpoint: Endpoint,
    /// The database unqualified names resolve in.
    database: Option<String>,
    /// The profile may never change data, whatever policy a call carries.
    profile_readonly: bool,
    show_all_databases: bool,
}

impl MysqlDriver {
    /// Reads the profile and its URI into a driver. Nothing is sent: an unreachable server
    /// is reported by the first call.
    pub async fn connect(
        kind: DriverKind,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Self> {
        let endpoint = Endpoint::connect(kind, profile, secret_uri)?;
        // The profile's database wins over the URI's.
        let database = profile
            .database
            .clone()
            .or_else(|| endpoint.uri_database().map(ToString::to_string));
        Ok(Self {
            endpoint,
            database,
            profile_readonly: profile.readonly,
            show_all_databases: profile.show_all_databases,
        })
    }

    /// The database unqualified names resolve in for this connection, when one is named.
    #[must_use]
    pub fn database(&self) -> Option<&str> {
        self.database.as_deref()
    }

    /// The database a request's namespace names: the namespace itself, or the connection's
    /// own database when the request left it empty.
    fn database_of<'a>(&'a self, namespace: Option<&'a str>) -> Option<&'a str> {
        namespace
            .map(str::trim)
            .filter(|namespace| !namespace.is_empty())
            .or(self.database.as_deref())
    }
}

impl std::fmt::Debug for MysqlDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MysqlDriver")
            .field("kind", &self.endpoint.kind())
            .field("database", &self.database)
            .field("profile_readonly", &self.profile_readonly)
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl DatabaseDriver for MysqlDriver {
    fn kind(&self) -> DriverKind {
        self.endpoint.kind()
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL
            | DriverCapabilities::EXPLAIN
            | DriverCapabilities::TRANSACTIONS
            | DriverCapabilities::SCHEMA_STRICT
            | DriverCapabilities::FOREIGN_KEYS
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        schema::health_check(&self.endpoint, self.database.as_deref()).await
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        schema::list_databases(
            &self.endpoint,
            self.database.as_deref(),
            self.show_all_databases,
        )
        .await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        schema::introspect_schema(
            &self.endpoint,
            self.database.as_deref(),
            self.show_all_databases,
        )
        .await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        ensure_named(name)?;
        let namespace = self.database_of(Some(namespace)).unwrap_or_default();
        schema::describe_object(&self.endpoint, namespace, name).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        ensure_named(name)?;
        let namespace = self.database_of(Some(namespace)).unwrap_or_default();
        schema::object_stats(&self.endpoint, namespace, name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        let namespace = self.database_of(Some(namespace)).unwrap_or_default();
        count_rows(&self.endpoint, namespace, name, filter, policy).await
    }

    async fn suggest_joins(
        &self,
        namespace: Option<&str>,
        object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        schema::suggest_joins(&self.endpoint, self.database.as_deref(), namespace, object).await
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        execute_query(
            &self.endpoint,
            self.database.as_deref(),
            query,
            policy,
            self.profile_readonly,
        )
        .await
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        let scoped;
        let request = if request.namespace.trim().is_empty() {
            scoped = BrowseRequest {
                namespace: self.database_of(None).unwrap_or_default().to_string(),
                ..request.clone()
            };
            &scoped
        } else {
            request
        };
        browse_object(&self.endpoint, request, policy).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        explain_query(
            &self.endpoint,
            self.database.as_deref(),
            query,
            analyze,
            policy,
        )
        .await
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        apply_staged_edits(
            &self.endpoint,
            self.database.as_deref(),
            edits,
            policy,
            self.profile_readonly,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{DriverRegistry, EnvironmentTag, QdxError, TlsMode};
    use uuid::Uuid;

    fn profile(kind: DriverKind, readonly: bool, database: Option<&str>) -> ConnectionProfile {
        ConnectionProfile {
            name: "db".into(),
            driver: kind,
            env: EnvironmentTag::Local,
            readonly,
            show_all_databases: true,
            host: "host".into(),
            port: Some(3306),
            database: database.map(ToString::to_string),
            username: None,
            tls_mode: TlsMode::Require,
            secret_key: String::new(),
            remote: None,
            created_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
            updated_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
        }
    }

    async fn connect(kind: DriverKind, profile: &ConnectionProfile, uri: &str) -> MysqlDriver {
        MysqlDriver::connect(kind, profile, &SecretString::new(uri.to_string()))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn the_connection_database_comes_from_the_profile_then_the_uri() {
        for kind in [DriverKind::Mysql, DriverKind::MariaDb] {
            assert_eq!(
                connect(kind, &profile(kind, false, None), "mysql://host/analytics")
                    .await
                    .database(),
                Some("analytics")
            );
            assert_eq!(
                connect(
                    kind,
                    &profile(kind, false, Some("sales")),
                    "mysql://host/analytics"
                )
                .await
                .database(),
                Some("sales")
            );
            assert_eq!(
                connect(kind, &profile(kind, false, None), "mysql://host")
                    .await
                    .database(),
                None
            );
            let driver = connect(kind, &profile(kind, true, None), "mysql://host/analytics").await;
            assert_eq!(driver.database_of(None), Some("analytics"));
            assert_eq!(driver.database_of(Some("  ")), Some("analytics"));
            assert_eq!(driver.database_of(Some("other")), Some("other"));
            assert_eq!(driver.kind(), kind);
            assert_eq!(
                driver.capabilities(),
                DriverCapabilities::SQL
                    | DriverCapabilities::EXPLAIN
                    | DriverCapabilities::TRANSACTIONS
                    | DriverCapabilities::SCHEMA_STRICT
                    | DriverCapabilities::FOREIGN_KEYS
            );
            assert!(
                format!("{driver:?}").contains("analytics"),
                "the debug output names the database and nothing secret"
            );
        }
    }

    #[tokio::test]
    async fn a_uri_of_another_driver_is_refused_before_anything_is_sent() {
        for (kind, uri) in [
            (DriverKind::Mysql, "postgres://host/app"),
            (DriverKind::Mysql, "mariadb://host/app"),
            (DriverKind::MariaDb, "rediss://host/0"),
        ] {
            let err = MysqlDriver::connect(
                kind,
                &profile(kind, false, None),
                &SecretString::new(uri.to_string()),
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{uri} went through"));
            assert!(matches!(err, QdxError::InvalidUri(_)), "{uri}: {err}");
        }
    }

    #[test]
    fn both_factories_are_registered_under_their_own_kind() {
        let mut registry = DriverRegistry::new();
        registry.register(Arc::new(MysqlDriverFactory::mysql()));
        registry.register(Arc::new(MysqlDriverFactory::mariadb()));
        assert_eq!(
            registry.get(DriverKind::Mysql).unwrap().kind(),
            DriverKind::Mysql
        );
        assert_eq!(
            registry.get(DriverKind::MariaDb).unwrap().kind(),
            DriverKind::MariaDb
        );
        assert_eq!(MysqlDriverFactory::default().flavor(), DriverKind::Mysql);
    }

    #[tokio::test]
    async fn staged_edits_refuse_a_readonly_call_before_anything_is_sent() {
        let driver = connect(
            DriverKind::Mysql,
            &profile(DriverKind::Mysql, false, None),
            "mysql://host",
        )
        .await;
        let edit = StagedEdit {
            id: Uuid::nil(),
            namespace: "shop".into(),
            container: "orders".into(),
            primary_key: vec![("id".into(), qdx_core::DataValue::Int(1))],
            column: "note".into(),
            old_value: qdx_core::DataValue::Null,
            new_value: qdx_core::DataValue::String("x".into()),
        };
        let readonly = ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        let err = driver
            .apply_staged_edits(std::slice::from_ref(&edit), &readonly)
            .await
            .expect_err("refused");
        assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
        // An empty batch is a no-op, and too large a batch is refused, with nothing sent.
        let writable = ExecutionPolicy {
            readonly: false,
            ..readonly
        };
        let applied = driver.apply_staged_edits(&[], &writable).await.unwrap();
        assert_eq!(applied.affected_rows, 0);
        let too_many = vec![edit; MAX_STAGED_EDITS + 1];
        let err = driver
            .apply_staged_edits(&too_many, &writable)
            .await
            .err()
            .unwrap();
        assert!(err.to_string().contains("too many staged edits"), "{err}");
        let _ = tls_options(TlsMode::Prefer);
    }
}
