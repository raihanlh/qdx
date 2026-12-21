use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock as StdRwLock};

use async_trait::async_trait;
use tokio::sync::RwLock;

use crate::error::{QdxError, Result};
use crate::model::{
    BrowseRequest, ConnectionHealth, DriverCapabilities, ExplainPlan, JoinSuggestion,
    MutationResult, ObjectSchema, ObjectStats, QueryResult, SchemaTree,
};
use crate::policy::ExecutionPolicy;
use crate::profile::{
    ConnectionProfile, DriverKind, ProfileStore, split_federated_name, with_uri_database,
};
use crate::remote::{RemoteConnectionInfo, RemoteConnector, RemoteHostStore, RemoteSyncResult};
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
/// strictly on demand from [`ProfileStore`] / OS keychain, plus optional federated remote hosts.
pub struct ConnectionManager {
    store: Arc<ProfileStore>,
    registry: Arc<DriverRegistry>,
    pools: RwLock<DriverPoolMap>,
    remote_store: Option<Arc<RemoteHostStore>>,
    remote_connector: Option<Arc<dyn RemoteConnector>>,
    remote_cache: StdRwLock<BTreeMap<String, (ConnectionProfile, RemoteConnectionInfo)>>,
    remote_sync_results: StdRwLock<BTreeMap<String, RemoteSyncResult>>,
}

impl ConnectionManager {
    #[must_use]
    pub fn new(store: Arc<ProfileStore>, registry: Arc<DriverRegistry>) -> Self {
        Self {
            store,
            registry,
            pools: RwLock::new(HashMap::new()),
            remote_store: None,
            remote_connector: None,
            remote_cache: StdRwLock::new(BTreeMap::new()),
            remote_sync_results: StdRwLock::new(BTreeMap::new()),
        }
    }

    #[must_use]
    pub fn with_remotes(
        mut self,
        remote_store: Arc<RemoteHostStore>,
        remote_connector: Arc<dyn RemoteConnector>,
    ) -> Self {
        self.remote_store = Some(remote_store);
        self.remote_connector = Some(remote_connector);
        self
    }

    #[must_use]
    pub fn store(&self) -> &Arc<ProfileStore> {
        &self.store
    }

    #[must_use]
    pub fn remote_store(&self) -> Option<&Arc<RemoteHostStore>> {
        self.remote_store.as_ref()
    }

    #[must_use]
    pub fn cached_remote_profiles(&self) -> Vec<ConnectionProfile> {
        self.remote_cache
            .read()
            .map(|guard| guard.values().map(|(p, _)| p.clone()).collect())
            .unwrap_or_default()
    }

    #[must_use]
    pub fn cached_sync_results(&self) -> Vec<RemoteSyncResult> {
        self.remote_sync_results
            .read()
            .map(|guard| guard.values().cloned().collect())
            .unwrap_or_default()
    }

    pub async fn sync_remote(&self, remote_name: &str) -> Result<RemoteSyncResult> {
        let Some(remote_store) = &self.remote_store else {
            return Err(QdxError::Config(
                "remote host support is not configured".into(),
            ));
        };
        let Some(connector) = &self.remote_connector else {
            return Err(QdxError::Config("remote connector is not configured".into()));
        };

        let remote = remote_store.get_remote(remote_name)?;
        if !remote.enabled {
            self.disconnect_remote(remote_name).await;
            let res = RemoteSyncResult {
                remote_name: remote.name.clone(),
                url: remote.url.clone(),
                ok: true,
                connections: Vec::new(),
                latency_ms: 0,
                error: Some("remote host is disabled".into()),
            };
            if let Ok(mut guard) = self.remote_sync_results.write() {
                guard.insert(remote.name, res.clone());
            }
            return Ok(res);
        }

        let api_key = match remote_store.resolve_api_key(&remote) {
            Ok(k) => k,
            Err(err) => {
                self.record_sync_failure(&remote.name, &remote.url, &err);
                return Err(err);
            }
        };

        let (connections, latency_ms) = match connector.discover_connections(&remote, &api_key).await
        {
            Ok(pair) => pair,
            Err(err) => {
                self.record_sync_failure(&remote.name, &remote.url, &err);
                return Err(err);
            }
        };

        let prefix = format!("{}/", remote.name);
        if let Ok(mut guard) = self.remote_cache.write() {
            guard.retain(|k, _| !k.starts_with(&prefix));
            for info in &connections {
                let prof = info.to_federated_profile(&remote);
                guard.insert(prof.name.clone(), (prof, info.clone()));
            }
        }
        self.pools
            .write()
            .await
            .retain(|(name, _), _| !name.starts_with(&prefix));

        let res = RemoteSyncResult {
            remote_name: remote.name.clone(),
            url: remote.url,
            ok: true,
            connections,
            latency_ms,
            error: None,
        };
        if let Ok(mut guard) = self.remote_sync_results.write() {
            guard.insert(remote.name, res.clone());
        }
        Ok(res)
    }

    fn record_sync_failure(&self, remote_name: &str, url: &str, err: &QdxError) {
        let prefix = format!("{remote_name}/");
        if let Ok(mut guard) = self.remote_cache.write() {
            guard.retain(|k, _| !k.starts_with(&prefix));
        }
        if let Ok(mut guard) = self.remote_sync_results.write() {
            guard.insert(
                remote_name.to_string(),
                RemoteSyncResult {
                    remote_name: remote_name.to_string(),
                    url: url.to_string(),
                    ok: false,
                    connections: Vec::new(),
                    latency_ms: 0,
                    error: Some(err.to_string()),
                },
            );
        }
    }

    pub async fn sync_remotes(&self) -> Vec<RemoteSyncResult> {
        let Some(remote_store) = &self.remote_store else {
            return Vec::new();
        };
        let Ok(remotes) = remote_store.list_remotes() else {
            return Vec::new();
        };

        let active_names: std::collections::HashSet<String> =
            remotes.iter().map(|r| r.name.clone()).collect();
        if let Ok(mut guard) = self.remote_cache.write() {
            guard.retain(|_, (prof, _)| {
                prof.remote
                    .as_ref()
                    .is_some_and(|r| active_names.contains(&r.remote_name))
            });
        }
        if let Ok(mut guard) = self.remote_sync_results.write() {
            guard.retain(|k, _| active_names.contains(k));
        }

        let mut results = Vec::with_capacity(remotes.len());
        for remote in remotes {
            if !remote.enabled {
                self.disconnect_remote(&remote.name).await;
                continue;
            }
            match self.sync_remote(&remote.name).await {
                Ok(res) => results.push(res),
                Err(err) => results.push(RemoteSyncResult {
                    remote_name: remote.name,
                    url: remote.url,
                    ok: false,
                    connections: Vec::new(),
                    latency_ms: 0,
                    error: Some(err.to_string()),
                }),
            }
        }
        results
    }

    pub async fn list_all_profiles(&self, sync_if_empty: bool) -> Result<Vec<ConnectionProfile>> {
        let mut profiles = self.store.list_profiles()?;
        if sync_if_empty
            && let Some(remote_store) = &self.remote_store
            && let Ok(remotes) = remote_store.list_remotes()
            && remotes.iter().any(|r| r.enabled)
            && self.cached_remote_profiles().is_empty()
        {
            let _ = self.sync_remotes().await;
        }
        profiles.extend(self.cached_remote_profiles());
        Ok(profiles)
    }

    pub async fn get_profile(&self, name: &str) -> Result<ConnectionProfile> {
        if let Some((remote_name, _)) = split_federated_name(name) {
            if let Ok(guard) = self.remote_cache.read()
                && let Some((profile, _)) = guard.get(name)
            {
                return Ok(profile.clone());
            }
            let _ = self.sync_remote(remote_name).await?;
            if let Ok(guard) = self.remote_cache.read()
                && let Some((profile, _)) = guard.get(name)
            {
                return Ok(profile.clone());
            }
            return Err(QdxError::ProfileNotFound(name.to_string()));
        }
        self.store.get_profile(name)
    }

    pub async fn get_or_connect(&self, profile_name: &str) -> Result<Arc<dyn DatabaseDriver>> {
        self.get_or_connect_for_database(profile_name, None).await
    }

    pub async fn get_or_connect_for_database(
        &self,
        profile_name: &str,
        database: Option<&str>,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        if let Some((remote_name, _)) = split_federated_name(profile_name) {
            return self
                .get_or_connect_remote(remote_name, profile_name, database)
                .await;
        }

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

    async fn get_or_connect_remote(
        &self,
        remote_name: &str,
        federated_name: &str,
        database: Option<&str>,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let Some(remote_store) = &self.remote_store else {
            return Err(QdxError::ProfileNotFound(federated_name.to_string()));
        };
        let Some(connector) = &self.remote_connector else {
            return Err(QdxError::ProfileNotFound(federated_name.to_string()));
        };

        let cached_info = self
            .remote_cache
            .read()
            .ok()
            .and_then(|guard| guard.get(federated_name).map(|(_, info)| info.clone()));
        let info = match cached_info {
            Some(info) => info,
            None => {
                let _ = self.sync_remote(remote_name).await?;
                self.remote_cache
                    .read()
                    .ok()
                    .and_then(|guard| guard.get(federated_name).map(|(_, info)| info.clone()))
                    .ok_or_else(|| QdxError::ProfileNotFound(federated_name.to_string()))?
            }
        };

        let normalized_db = database
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .filter(|d| info.database.as_deref() != Some(*d))
            .map(ToString::to_string);
        let key = (federated_name.to_string(), normalized_db.clone());

        if let Some(existing) = self.pools.read().await.get(&key).cloned() {
            return Ok(existing);
        }

        let remote = remote_store.get_remote(remote_name)?;
        if !remote.enabled {
            return Err(QdxError::Connection(format!(
                "remote host '{remote_name}' is disabled"
            )));
        }
        let api_key = remote_store.resolve_api_key(&remote)?;
        let driver = connector
            .connect(&remote, &api_key, &info, normalized_db.as_deref())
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

    pub async fn disconnect_remote(&self, remote_name: &str) {
        let prefix = format!("{remote_name}/");
        if let Ok(mut guard) = self.remote_cache.write() {
            guard.retain(|k, _| !k.starts_with(&prefix));
        }
        self.pools
            .write()
            .await
            .retain(|(name, _), _| !name.starts_with(&prefix));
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

    struct MockRemoteConnector {
        connects: Mutex<Vec<(String, Option<String>)>>,
    }

    #[async_trait]
    impl RemoteConnector for MockRemoteConnector {
        async fn discover_connections(
            &self,
            _remote: &crate::remote::RemoteHostConfig,
            _api_key: &SecretString,
        ) -> Result<(Vec<RemoteConnectionInfo>, u64)> {
            Ok((
                vec![RemoteConnectionInfo {
                    name: "orders-pg".into(),
                    driver: DriverKind::Postgres,
                    env: EnvironmentTag::Prod,
                    readonly: true,
                    show_all_databases: true,
                    host: "prod-db.internal".into(),
                    port: Some(5432),
                    database: Some("orders".into()),
                    username: Some("ro".into()),
                    tls_mode: crate::profile::TlsMode::Require,
                    capabilities: DriverCapabilities::SQL | DriverCapabilities::EXPLAIN,
                }],
                7,
            ))
        }

        async fn connect(
            &self,
            _remote: &crate::remote::RemoteHostConfig,
            _api_key: &SecretString,
            info: &RemoteConnectionInfo,
            database: Option<&str>,
        ) -> Result<Arc<dyn DatabaseDriver>> {
            self.connects
                .lock()
                .unwrap()
                .push((info.name.clone(), database.map(ToString::to_string)));
            Ok(Arc::new(StubDriver {
                db_name: database.unwrap_or("orders").to_string(),
            }))
        }
    }

    #[tokio::test]
    async fn federated_remote_discovery_cold_lookup_and_pool_caching() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let profile_store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            secrets.clone(),
        ));
        let remote_store = Arc::new(RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets,
        ));
        remote_store
            .add_remote(crate::remote::AddRemoteHostRequest {
                name: "bastion".into(),
                url: "https://bastion.internal:28431".into(),
                api_key: Some(SecretString::new("qdx_ak_test")),
                api_key_env: None,
                ca_cert_path: None,
                insecure_skip_verify: false,
                replace: false,
            })
            .unwrap();

        let connector = Arc::new(MockRemoteConnector {
            connects: Mutex::new(Vec::new()),
        });
        let manager = ConnectionManager::new(profile_store, Arc::new(DriverRegistry::new()))
            .with_remotes(remote_store, connector.clone());

        // Cold federated lookup auto-syncs and discovers remote profile
        let prof = manager.get_profile("bastion/orders-pg").await.unwrap();
        assert!(prof.is_remote());
        assert!(prof.readonly);
        assert_eq!(prof.driver, DriverKind::Postgres);

        let d1 = manager.get_or_connect("bastion/orders-pg").await.unwrap();
        assert_eq!(
            d1.health_check().await.unwrap().driver_version,
            "Stub orders"
        );
        let d2 = manager
            .get_or_connect_for_database("bastion/orders-pg", Some("analytics"))
            .await
            .unwrap();
        assert_eq!(
            d2.health_check().await.unwrap().driver_version,
            "Stub analytics"
        );
        assert_eq!(connector.connects.lock().unwrap().len(), 2);

        // Cached pool hit
        let _ = manager
            .get_or_connect_for_database("bastion/orders-pg", Some("analytics"))
            .await
            .unwrap();
        assert_eq!(connector.connects.lock().unwrap().len(), 2);
    }
}
