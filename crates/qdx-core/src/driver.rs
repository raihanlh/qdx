use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::error::{QdxError, Result};
use crate::model::{
    BrowseRequest, ConnectionHealth, DriverCapabilities, ExplainPlan, JoinSuggestion,
    MutationResult, ObjectSchema, ObjectStats, QueryResult, SchemaTree,
};
use crate::policy::ExecutionPolicy;
use crate::profile::{ConnectionProfile, DriverKind, ProfileStore, with_uri_database};
use crate::secret::SecretString;
use crate::staged_edit::StagedEdit;

/// Unified async driver boundary implemented by PostgreSQL, MongoDB, and future backends.
#[async_trait]
pub trait DatabaseDriver: Send + Sync {
    fn kind(&self) -> DriverKind;
    fn capabilities(&self) -> DriverCapabilities;

    async fn health_check(&self) -> Result<ConnectionHealth>;
    async fn list_databases(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }
    async fn introspect_schema(&self) -> Result<SchemaTree>;
    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema>;
    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats>;
    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64>;
    async fn suggest_joins(
        &self,
        namespace: Option<&str>,
        object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>>;

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>>;

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult>;

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan>;

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult>;
}

/// Factory creating a connected [`DatabaseDriver`] from profile metadata and its keychain secret.
#[async_trait]
pub trait DriverFactory: Send + Sync {
    fn kind(&self) -> DriverKind;
    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>>;
}

/// Registry mapping [`DriverKind`] to its concrete [`DriverFactory`].
#[derive(Default)]
pub struct DriverRegistry {
    factories: HashMap<DriverKind, Arc<dyn DriverFactory>>,
}

impl DriverRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, factory: Arc<dyn DriverFactory>) {
        self.factories.insert(factory.kind(), factory);
    }

    pub fn get(&self, kind: DriverKind) -> Result<&Arc<dyn DriverFactory>> {
        self.factories
            .get(&kind)
            .ok_or_else(|| QdxError::UnsupportedDriver(kind.to_string()))
    }
}

type PoolKey = (String, Option<String>);
type DriverPoolMap = HashMap<PoolKey, Arc<dyn DatabaseDriver>>;

/// Caches live driver pools per `(profile_name, database_override)` and resolves credentials
/// strictly on demand from [`ProfileStore`] / OS keychain.
pub struct ConnectionManager {
    store: Arc<ProfileStore>,
    registry: Arc<DriverRegistry>,
    pools: RwLock<DriverPoolMap>,
}

impl ConnectionManager {
    #[must_use]
    pub fn new(store: Arc<ProfileStore>, registry: Arc<DriverRegistry>) -> Self {
        Self {
            store,
            registry,
            pools: RwLock::new(HashMap::new()),
        }
    }

    #[must_use]
    pub fn store(&self) -> &Arc<ProfileStore> {
        &self.store
    }

    pub async fn get_or_connect(&self, profile_name: &str) -> Result<Arc<dyn DatabaseDriver>> {
        self.get_or_connect_for_database(profile_name, None).await
    }

    pub async fn get_or_connect_for_database(
        &self,
        profile_name: &str,
        database: Option<&str>,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let profile = self.store.get_profile(profile_name)?;
        let normalized_db = database
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .filter(|d| profile.database.as_deref() != Some(*d))
            .map(ToString::to_string);
        let key = (profile_name.to_string(), normalized_db.clone());

        if let Some(existing) = self.pools.read().await.get(&key).cloned() {
            return Ok(existing);
        }

        let secret = self.store.resolve_secret(profile_name)?;
        let (effective_profile, effective_secret) = if let Some(ref db) = normalized_db {
            let mut p = profile.clone();
            p.database = Some(db.clone());
            let s = with_uri_database(profile.driver, secret.expose(), db)?;
            (p, s)
        } else {
            (profile, secret)
        };

        let factory = self.registry.get(effective_profile.driver)?;
        let driver = factory
            .connect(&effective_profile, &effective_secret)
            .await?;

        let mut guard = self.pools.write().await;
        let entry = guard.entry(key).or_insert_with(|| driver.clone());
        Ok(entry.clone())
    }

    pub async fn disconnect(&self, profile_name: &str) {
        self.pools
            .write()
            .await
            .retain(|(name, _), _| name != profile_name);
    }

    pub async fn test_profile(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<ConnectionHealth> {
        let factory = self.registry.get(profile.driver)?;
        let driver = factory.connect(profile, secret_uri).await?;
        driver.health_check().await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::model::{
        BrowseRequest, ConnectionHealth, DriverCapabilities, ExplainPlan, JoinSuggestion,
        MutationResult, ObjectSchema, ObjectStats, QueryResult, SchemaTree,
    };
    use crate::policy::ExecutionPolicy;
    use crate::profile::{AddProfileRequest, EnvironmentTag};
    use crate::secret::MemorySecretStore;
    use tempfile::TempDir;

    struct StubDriver {
        db_name: String,
    }

    #[async_trait]
    impl DatabaseDriver for StubDriver {
        fn kind(&self) -> DriverKind {
            DriverKind::Postgres
        }

        fn capabilities(&self) -> DriverCapabilities {
            DriverCapabilities::SQL
        }

        async fn health_check(&self) -> Result<ConnectionHealth> {
            Ok(ConnectionHealth {
                driver_version: format!("Stub {}", self.db_name),
                latency_ms: 1,
            })
        }

        async fn list_databases(&self) -> Result<Vec<String>> {
            Ok(vec!["main_db".into(), "analytics".into()])
        }

        async fn introspect_schema(&self) -> Result<SchemaTree> {
            Ok(SchemaTree {
                namespaces: Vec::new(),
            })
        }

        async fn describe_object(&self, _: &str, _: &str) -> Result<ObjectSchema> {
            unreachable!()
        }

        async fn object_stats(&self, _: &str, _: &str) -> Result<ObjectStats> {
            unreachable!()
        }

        async fn count_rows(
            &self,
            _: &str,
            _: &str,
            _: Option<&str>,
            _: &ExecutionPolicy,
        ) -> Result<u64> {
            unreachable!()
        }

        async fn suggest_joins(
            &self,
            _: Option<&str>,
            _: Option<&str>,
        ) -> Result<Vec<JoinSuggestion>> {
            unreachable!()
        }

        async fn execute_query(&self, _: &str, _: &ExecutionPolicy) -> Result<Vec<QueryResult>> {
            unreachable!()
        }

        async fn browse_object(
            &self,
            _: &BrowseRequest,
            _: &ExecutionPolicy,
        ) -> Result<QueryResult> {
            unreachable!()
        }

        async fn explain_query(
            &self,
            _: &str,
            _: bool,
            _: &ExecutionPolicy,
        ) -> Result<ExplainPlan> {
            unreachable!()
        }

        async fn apply_staged_edits(
            &self,
            _: &[StagedEdit],
            _: &ExecutionPolicy,
        ) -> Result<MutationResult> {
            unreachable!()
        }
    }

    #[derive(Default)]
    struct RecordingFactory {
        calls: Mutex<Vec<(Option<String>, String)>>,
    }

    #[async_trait]
    impl DriverFactory for RecordingFactory {
        fn kind(&self) -> DriverKind {
            DriverKind::Postgres
        }

        async fn connect(
            &self,
            profile: &ConnectionProfile,
            secret_uri: &SecretString,
        ) -> Result<Arc<dyn DatabaseDriver>> {
            let db_name = profile
                .database
                .clone()
                .unwrap_or_else(|| "postgres".to_string());
            self.calls
                .lock()
                .unwrap()
                .push((profile.database.clone(), secret_uri.expose().to_string()));
            Ok(Arc::new(StubDriver { db_name }))
        }
    }

    #[tokio::test]
    async fn caches_pools_per_database_and_rewrites_uri() {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        ));
        store
            .add_profile(AddProfileRequest {
                name: "local-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://dev:pw@localhost:5432/main_db"),
                env: EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: true,
                tls_mode: None,
                replace: false,
            })
            .unwrap();

        let factory = Arc::new(RecordingFactory::default());
        let mut registry = DriverRegistry::new();
        registry.register(factory.clone());
        let manager = ConnectionManager::new(store, Arc::new(registry));

        let d1 = manager.get_or_connect("local-pg").await.unwrap();
        let d2 = manager
            .get_or_connect_for_database("local-pg", Some("main_db"))
            .await
            .unwrap();
        assert_eq!(
            d1.health_check().await.unwrap().driver_version,
            "Stub main_db"
        );
        assert_eq!(
            d2.health_check().await.unwrap().driver_version,
            "Stub main_db"
        );
        assert_eq!(factory.calls.lock().unwrap().len(), 1);

        let d3 = manager
            .get_or_connect_for_database("local-pg", Some("analytics"))
            .await
            .unwrap();
        assert_eq!(
            d3.health_check().await.unwrap().driver_version,
            "Stub analytics"
        );
        let calls = factory.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].0.as_deref(), Some("analytics"));
        assert_eq!(calls[1].1, "postgres://dev:pw@localhost:5432/analytics");

        manager.disconnect("local-pg").await;
        let _ = manager.get_or_connect("local-pg").await.unwrap();
        assert_eq!(factory.calls.lock().unwrap().len(), 3);
    }
}
