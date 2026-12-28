use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock as StdRwLock};

use async_trait::async_trait;
use ring::digest::{Context as DigestContext, SHA256};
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
use crate::remote::{
    RemoteConnectionInfo, RemoteConnector, RemoteHostConfig, RemoteHostStore, RemoteSyncResult,
};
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

/// Cached pool identity: `(workspace_id, profile_name, database_override)`. The workspace id is
/// part of the key so two workspaces never share a live driver pool even when they resolve the
/// same profile name.
type PoolKey = (String, String, Option<String>);

/// Maximum number of live driver pools cached in memory; the oldest entry is evicted once a new
/// pool would exceed this size.
pub const MAX_CACHED_POOLS: usize = 64;

/// Opaque digest of the exact inputs a cached pool was built from (workspace, profile revision,
/// TLS mode and resolved credential). Deliberately neither `Debug` nor serializable: a
/// credential digest must never reach logs or disk.
#[derive(Clone, PartialEq, Eq)]
struct PoolFingerprint([u8; 32]);

impl PoolFingerprint {
    fn for_profile(workspace_id: &str, profile: &ConnectionProfile, secret: &SecretString) -> Self {
        let mut ctx = DigestContext::new(&SHA256);
        ctx.update(b"profile\0");
        ctx.update(workspace_id.as_bytes());
        ctx.update(b"\0");
        ctx.update(profile.updated_at.to_rfc3339().as_bytes());
        ctx.update(profile.tls_mode.as_str().as_bytes());
        ctx.update(secret.expose().as_bytes());
        Self(finish_digest(ctx))
    }

    fn for_remote(remote: &RemoteHostConfig) -> Self {
        let mut ctx = DigestContext::new(&SHA256);
        ctx.update(b"remote\0");
        ctx.update(remote.updated_at.to_rfc3339().as_bytes());
        ctx.update(remote.url.as_bytes());
        Self(finish_digest(ctx))
    }
}

fn finish_digest(ctx: DigestContext) -> [u8; 32] {
    let digest = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

/// A cached driver together with the fingerprint of the connection inputs it was built from.
struct PooledDriver {
    driver: Arc<dyn DatabaseDriver>,
    fingerprint: PoolFingerprint,
    /// Insertion order; the smallest sequence is evicted when [`MAX_CACHED_POOLS`] is reached.
    inserted_seq: u64,
}

type DriverPoolMap = HashMap<PoolKey, PooledDriver>;

/// Inserts a freshly connected driver, evicting the oldest pool once the cache is full. When
/// another task connected with the same inputs in the meantime, its pool is reused instead.
fn insert_pooled(
    guard: &mut DriverPoolMap,
    key: PoolKey,
    driver: Arc<dyn DatabaseDriver>,
    fingerprint: PoolFingerprint,
) -> Arc<dyn DatabaseDriver> {
    if let Some(existing) = guard.get(&key)
        && existing.fingerprint == fingerprint
    {
        return existing.driver.clone();
    }
    if guard.len() >= MAX_CACHED_POOLS && !guard.contains_key(&key) {
        let oldest = guard
            .iter()
            .min_by_key(|(_, entry)| entry.inserted_seq)
            .map(|(k, _)| k.clone());
        if let Some(oldest) = oldest {
            guard.remove(&oldest);
        }
    }
    let inserted_seq = guard
        .values()
        .map(|entry| entry.inserted_seq)
        .max()
        .unwrap_or(0)
        .wrapping_add(1);
    guard.insert(
        key,
        PooledDriver {
            driver: driver.clone(),
            fingerprint,
            inserted_seq,
        },
    );
    driver
}

/// Caches live driver pools per `(workspace_id, profile_name, database_override)` and resolves
/// credentials strictly on demand from [`ProfileStore`] / OS keychain, plus optional federated
/// remote hosts. A manager is bound to one workspace: pools, cached remote profiles and the
/// optional remote-host filter all belong to that workspace and are never shared.
pub struct ConnectionManager {
    store: Arc<ProfileStore>,
    registry: Arc<DriverRegistry>,
    pools: RwLock<DriverPoolMap>,
    remote_store: Option<Arc<RemoteHostStore>>,
    remote_connector: Option<Arc<dyn RemoteConnector>>,
    remote_cache: StdRwLock<BTreeMap<String, (ConnectionProfile, RemoteConnectionInfo)>>,
    remote_sync_results: StdRwLock<BTreeMap<String, RemoteSyncResult>>,
    workspace_id: String,
    remote_host_filter: Option<String>,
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
            workspace_id: crate::workspace::DEFAULT_WORKSPACE_ID.to_string(),
            remote_host_filter: None,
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

    /// Binds this manager to `workspace_id` (pool keys and fingerprints include it).
    #[must_use]
    pub fn with_workspace_id(mut self, workspace_id: impl Into<String>) -> Self {
        self.workspace_id = workspace_id.into();
        self
    }

    /// The workspace this manager caches pools for.
    #[must_use]
    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    /// Restricts remote-host syncing and exposure to a single host entry name. A manager bound
    /// to a Remote workspace sets this to its own host so no other remote is ever contacted.
    #[must_use]
    pub fn with_remote_host_filter(mut self, host: Option<String>) -> Self {
        self.remote_host_filter = host
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty());
        self
    }

    /// The remote host entry this manager is restricted to, if any.
    #[must_use]
    pub fn remote_host_filter(&self) -> Option<&str> {
        self.remote_host_filter.as_deref()
    }

    /// Creates an independent manager for `workspace_id` over a workspace-scoped [`ProfileStore`]
    /// (and optional workspace-scoped [`RemoteHostStore`]). The driver registry and remote
    /// connector are shared with `self`, but pools and the remote cache start empty so the new
    /// workspace can never reuse a connection authenticated in another workspace.
    #[must_use]
    pub fn for_workspace(
        &self,
        workspace_id: impl Into<String>,
        store: Arc<ProfileStore>,
        remote_store: Option<Arc<RemoteHostStore>>,
    ) -> Self {
        Self {
            store,
            registry: self.registry.clone(),
            pools: RwLock::new(HashMap::new()),
            remote_store,
            remote_connector: self.remote_connector.clone(),
            remote_cache: StdRwLock::new(BTreeMap::new()),
            remote_sync_results: StdRwLock::new(BTreeMap::new()),
            workspace_id: workspace_id.into(),
            remote_host_filter: None,
        }
    }

    /// Returns `true` when `remote_name` may be synced or exposed by this manager.
    fn remote_allowed(&self, remote_name: &str) -> bool {
        match &self.remote_host_filter {
            Some(host) => remote_name == host,
            None => true,
        }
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
        // A workspace bound to host X never contacts any other remote host.
        if let Some(bound) = &self.remote_host_filter
            && remote_name != bound
        {
            return Err(QdxError::Config(format!(
                "remote host '{remote_name}' is outside this workspace (bound to '{bound}')"
            )));
        }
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
            .retain(|(workspace, name, _), _| {
                !(workspace == &self.workspace_id && name.starts_with(&prefix))
            });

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
        // A workspace bound to host X only ever syncs and exposes that host.
        let Ok(remotes) = remote_store
            .list_remotes()
            .map(|list| {
                list.into_iter()
                    .filter(|remote| self.remote_allowed(&remote.name))
                    .collect::<Vec<_>>()
            })
        else {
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

    /// Lists local profiles plus the federated profiles that have already been discovered.
    ///
    /// Deliberately never contacts a remote host: a passive listing must not send stored
    /// credentials over the network, so discovery has to be requested explicitly through
    /// [`Self::sync_remotes`] or [`Self::sync_remote`]. `_sync_if_empty` is only kept so
    /// existing callers keep compiling; it has no effect.
    pub async fn list_all_profiles(&self, _sync_if_empty: bool) -> Result<Vec<ConnectionProfile>> {
        let mut profiles = self.store.list_profiles()?;
        profiles.extend(self.cached_remote_profiles());
        Ok(profiles)
    }

    pub async fn get_profile(&self, name: &str) -> Result<ConnectionProfile> {
        if let Some((remote_name, _)) = split_federated_name(name) {
            if !self.remote_allowed(remote_name) {
                return Err(QdxError::ProfileNotFound(name.to_string()));
            }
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
        let key = (
            self.workspace_id.clone(),
            profile_name.to_string(),
            normalized_db.clone(),
        );

        // Resolve the current credential up front: a cached pool is reused only when it was
        // built from the very same workspace, profile revision, TLS mode and secret, so rotated
        // credentials or tightened profile settings take effect without restarting the process.
        let secret = self.store.resolve_secret(profile_name)?;
        let (effective_profile, effective_secret) = if let Some(ref db) = normalized_db {
            let mut p = profile.clone();
            p.database = Some(db.clone());
            let s = with_uri_database(profile.driver, secret.expose(), db)?;
            (p, s)
        } else {
            (profile.clone(), secret)
        };
        let fingerprint = PoolFingerprint::for_profile(&self.workspace_id, &profile, &effective_secret);

        if let Some(existing) = self.cached_pool(&key, &fingerprint).await {
            return Ok(existing);
        }

        let factory = self.registry.get(effective_profile.driver)?;
        let driver = factory
            .connect(&effective_profile, &effective_secret)
            .await?;

        let mut guard = self.pools.write().await;
        Ok(insert_pooled(&mut guard, key, driver, fingerprint))
    }

    /// Returns the cached driver for `key` when it was built from the same connection inputs as
    /// `fingerprint`. An entry built from older inputs is evicted so the caller reconnects.
    async fn cached_pool(
        &self,
        key: &PoolKey,
        fingerprint: &PoolFingerprint,
    ) -> Option<Arc<dyn DatabaseDriver>> {
        let stale = {
            let guard = self.pools.read().await;
            match guard.get(key) {
                Some(entry) if &entry.fingerprint == fingerprint => {
                    return Some(entry.driver.clone());
                }
                Some(_) => true,
                None => false,
            }
        };
        if stale {
            let mut guard = self.pools.write().await;
            if guard
                .get(key)
                .is_some_and(|entry| entry.fingerprint != *fingerprint)
            {
                guard.remove(key);
            }
        }
        None
    }

    async fn get_or_connect_remote(
        &self,
        remote_name: &str,
        federated_name: &str,
        database: Option<&str>,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        // A workspace bound to host X never resolves federated names of other hosts.
        if !self.remote_allowed(remote_name) {
            return Err(QdxError::ProfileNotFound(federated_name.to_string()));
        }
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
        let key = (
            self.workspace_id.clone(),
            federated_name.to_string(),
            normalized_db.clone(),
        );

        let remote = remote_store.get_remote(remote_name)?;
        if !remote.enabled {
            return Err(QdxError::Connection(format!(
                "remote host '{remote_name}' is disabled"
            )));
        }
        // Revalidate against the current remote configuration so a rotated API key or changed
        // URL reconnects instead of reusing a pool authenticated with the previous settings.
        let fingerprint = PoolFingerprint::for_remote(&remote);
        if let Some(existing) = self.cached_pool(&key, &fingerprint).await {
            return Ok(existing);
        }

        let api_key = remote_store.resolve_api_key(&remote)?;
        let driver = connector
            .connect(&remote, &api_key, &info, normalized_db.as_deref())
            .await?;

        let mut guard = self.pools.write().await;
        Ok(insert_pooled(&mut guard, key, driver, fingerprint))
    }

    pub async fn disconnect(&self, profile_name: &str) {
        self.pools.write().await.retain(|(workspace, name, _), _| {
            !(workspace == &self.workspace_id && name == profile_name)
        });
    }

    pub async fn disconnect_remote(&self, remote_name: &str) {
        let prefix = format!("{remote_name}/");
        if let Ok(mut guard) = self.remote_cache.write() {
            guard.retain(|k, _| !k.starts_with(&prefix));
        }
        self.pools
            .write()
            .await
            .retain(|(workspace, name, _), _| {
                !(workspace == &self.workspace_id && name.starts_with(&prefix))
            });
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
    use std::sync::atomic::{AtomicUsize, Ordering};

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
        // Profiles saved without an explicit TLS choice default to `require`, which is carried
        // in the rewritten URI.
        assert_eq!(
            calls[1].1,
            "postgres://dev:pw@localhost:5432/analytics?sslmode=require"
        );

        manager.disconnect("local-pg").await;
        let _ = manager.get_or_connect("local-pg").await.unwrap();
        assert_eq!(factory.calls.lock().unwrap().len(), 3);
    }

    struct MockRemoteConnector {
        connects: Mutex<Vec<(String, Option<String>)>>,
        discovers: AtomicUsize,
    }

    impl MockRemoteConnector {
        fn new() -> Self {
            Self {
                connects: Mutex::new(Vec::new()),
                discovers: AtomicUsize::new(0),
            }
        }

        fn discover_count(&self) -> usize {
            self.discovers.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl RemoteConnector for MockRemoteConnector {
        async fn discover_connections(
            &self,
            _remote: &crate::remote::RemoteHostConfig,
            _api_key: &SecretString,
        ) -> Result<(Vec<RemoteConnectionInfo>, u64)> {
            self.discovers.fetch_add(1, Ordering::SeqCst);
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

    fn add_profile_request(uri: &str, replace: bool) -> AddProfileRequest {
        AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new(uri),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: true,
            tls_mode: None,
            replace,
        }
    }

    /// Local profile store with one profile (`local-pg`, `show_all_databases`) and a manager
    /// whose connections are counted by a [`RecordingFactory`].
    fn local_fixture() -> (
        TempDir,
        Arc<ProfileStore>,
        ConnectionManager,
        Arc<RecordingFactory>,
    ) {
        let dir = TempDir::new().unwrap();
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        ));
        store
            .add_profile(add_profile_request(
                "postgres://dev:pw@localhost:5432/main_db",
                false,
            ))
            .unwrap();
        let factory = Arc::new(RecordingFactory::default());
        let mut registry = DriverRegistry::new();
        registry.register(factory.clone());
        let manager = ConnectionManager::new(store.clone(), Arc::new(registry));
        (dir, store, manager, factory)
    }

    /// Manager without local profiles, wired to one enabled remote host served by a mock connector.
    fn remote_fixture() -> (TempDir, ConnectionManager, Arc<MockRemoteConnector>) {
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
        let connector = Arc::new(MockRemoteConnector::new());
        let manager = ConnectionManager::new(profile_store, Arc::new(DriverRegistry::new()))
            .with_remotes(remote_store, connector.clone());
        (dir, manager, connector)
    }

    #[tokio::test]
    async fn stale_pool_is_evicted_when_profile_or_credential_changes() {
        let (_dir, store, manager, factory) = local_fixture();

        let first = manager.get_or_connect("local-pg").await.unwrap();
        let again = manager.get_or_connect("local-pg").await.unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(factory.calls.lock().unwrap().len(), 1);

        // Rotating the credential in place (same profile name and secret key) must not keep
        // serving the pool that was authenticated with the previous secret.
        store
            .add_profile(add_profile_request(
                "postgres://dev:rotated@localhost:5432/main_db",
                true,
            ))
            .unwrap();
        let rotated = manager.get_or_connect("local-pg").await.unwrap();
        assert!(!Arc::ptr_eq(&first, &rotated));
        let calls = factory.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1].1,
            "postgres://dev:rotated@localhost:5432/main_db?sslmode=require"
        );

        // Tightening the profile to read-only is picked up the same way.
        std::thread::sleep(std::time::Duration::from_millis(5));
        store.set_readonly("local-pg", true).unwrap();
        let readonly = manager.get_or_connect("local-pg").await.unwrap();
        assert!(!Arc::ptr_eq(&rotated, &readonly));
        assert_eq!(factory.calls.lock().unwrap().len(), 3);

        // Without any change the pool keeps being reused and the stale one is gone.
        let same = manager.get_or_connect("local-pg").await.unwrap();
        assert!(Arc::ptr_eq(&readonly, &same));
        assert_eq!(manager.pools.read().await.len(), 1);
        assert_eq!(factory.calls.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn pool_cache_is_capped_and_evicts_the_oldest_entry() {
        let (_dir, _store, manager, factory) = local_fixture();

        for i in 0..=MAX_CACHED_POOLS {
            manager
                .get_or_connect_for_database("local-pg", Some(&format!("db{i}")))
                .await
                .unwrap();
        }
        assert_eq!(manager.pools.read().await.len(), MAX_CACHED_POOLS);
        assert_eq!(factory.calls.lock().unwrap().len(), MAX_CACHED_POOLS + 1);

        // The newest pool is still cached, while the oldest one had to reconnect.
        let newest = format!("db{MAX_CACHED_POOLS}");
        let _ = manager
            .get_or_connect_for_database("local-pg", Some(&newest))
            .await
            .unwrap();
        assert_eq!(factory.calls.lock().unwrap().len(), MAX_CACHED_POOLS + 1);
        let _ = manager
            .get_or_connect_for_database("local-pg", Some("db0"))
            .await
            .unwrap();
        assert_eq!(factory.calls.lock().unwrap().len(), MAX_CACHED_POOLS + 2);
        assert_eq!(manager.pools.read().await.len(), MAX_CACHED_POOLS);
    }

    #[tokio::test]
    async fn list_all_profiles_never_syncs_remotes_implicitly() {
        let (_dir, manager, connector) = remote_fixture();
        assert!(manager.remote_store().is_some());

        // A passive listing never resolves a key nor contacts the remote host ...
        let listed = manager.list_all_profiles(true).await.unwrap();
        assert!(listed.iter().all(|p| !p.is_remote()));
        assert_eq!(connector.discover_count(), 0);

        // ... not even when callers still pass the legacy "sync if empty" flag.
        let listed = manager.list_all_profiles(true).await.unwrap();
        assert!(listed.is_empty());
        assert_eq!(connector.discover_count(), 0);

        // Discovery only happens on an explicit sync, after which listings include the profiles.
        let results = manager.sync_remotes().await;
        assert_eq!(results.len(), 1);
        assert!(results[0].ok);
        assert_eq!(connector.discover_count(), 1);
        let listed = manager.list_all_profiles(true).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "bastion/orders-pg");
        assert_eq!(connector.discover_count(), 1);
    }

    #[tokio::test]
    async fn federated_remote_discovery_cold_lookup_and_pool_caching() {
        let (_dir, manager, connector) = remote_fixture();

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

        // A disabled remote host never serves from the cache, even for an already pooled driver.
        manager
            .remote_store()
            .unwrap()
            .set_enabled("bastion", false)
            .unwrap();
        let err = match manager.get_or_connect("bastion/orders-pg").await {
            Ok(_) => panic!("a disabled remote host must not serve from the pool cache"),
            Err(err) => err,
        };
        assert!(matches!(err, QdxError::Connection(_)));
        assert_eq!(connector.connects.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn connection_manager_defaults_to_default_workspace_without_filter() {
        let (_dir, store, manager, _factory) = local_fixture();
        assert_eq!(manager.workspace_id(), "default");
        assert_eq!(manager.remote_host_filter(), None);

        let registry = Arc::new(DriverRegistry::new());
        let bound = ConnectionManager::new(store.clone(), registry.clone())
            .with_workspace_id("ws-x")
            .with_remote_host_filter(Some("  bastion  ".into()));
        assert_eq!(bound.workspace_id(), "ws-x");
        assert_eq!(bound.remote_host_filter(), Some("bastion"));

        // An empty or whitespace-only filter means "no filter".
        let unbound = ConnectionManager::new(store, registry)
            .with_remote_host_filter(Some("   ".into()));
        assert_eq!(unbound.workspace_id(), "default");
        assert_eq!(unbound.remote_host_filter(), None);
    }

    #[tokio::test]
    async fn for_workspace_isolates_pools_and_includes_workspace_id_in_keys() {
        let (_dir, store, manager, factory) = local_fixture();
        let ws_manager = manager.for_workspace("team", store.clone(), None);
        assert_eq!(ws_manager.workspace_id(), "team");

        // Both managers resolve the same profile, but each builds its own pool: the workspace
        // manager can never inherit a connection authenticated for the default workspace.
        let d1 = manager.get_or_connect("local-pg").await.unwrap();
        let d2 = ws_manager.get_or_connect("local-pg").await.unwrap();
        assert!(!Arc::ptr_eq(&d1, &d2));
        assert_eq!(factory.calls.lock().unwrap().len(), 2);

        {
            let pools = manager.pools.read().await;
            assert_eq!(pools.len(), 1);
            assert!(
                pools.contains_key(&(
                    "default".to_string(),
                    "local-pg".to_string(),
                    None
                ))
            );
        }
        {
            let pools = ws_manager.pools.read().await;
            assert_eq!(pools.len(), 1);
            assert!(
                pools.contains_key(&("team".to_string(), "local-pg".to_string(), None))
            );
        }

        // Repeated connects stay cached within their own workspace.
        let _ = manager.get_or_connect("local-pg").await.unwrap();
        let _ = ws_manager.get_or_connect("local-pg").await.unwrap();
        assert_eq!(factory.calls.lock().unwrap().len(), 2);

        // Disconnects are scoped to the manager's own workspace.
        ws_manager.disconnect("local-pg").await;
        assert_eq!(ws_manager.pools.read().await.len(), 0);
        assert_eq!(manager.pools.read().await.len(), 1);
    }

    #[tokio::test]
    async fn remote_host_filter_scopes_sync_and_exposure_to_one_host() {
        let (_dir, manager, connector) = remote_fixture();
        let remote_store = manager.remote_store().unwrap().clone();
        remote_store
            .add_remote(crate::remote::AddRemoteHostRequest {
                name: "second".into(),
                url: "https://second.internal:28431".into(),
                api_key: Some(SecretString::new("qdx_ak_second")),
                api_key_env: None,
                ca_cert_path: None,
                insecure_skip_verify: false,
                replace: false,
            })
            .unwrap();

        // Without a filter both hosts are synced.
        let results = manager.sync_remotes().await;
        assert_eq!(results.len(), 2);
        assert_eq!(connector.discover_count(), 2);

        // A Remote workspace bound to "bastion" only ever syncs and exposes that host.
        let workspace_store = Arc::new(ProfileStore::in_memory(Arc::new(
            MemorySecretStore::new(),
        )));
        let scoped = manager
            .for_workspace("remote-ws", workspace_store, Some(remote_store))
            .with_remote_host_filter(Some("bastion".into()));

        let results = scoped.sync_remotes().await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].remote_name, "bastion");
        assert_eq!(connector.discover_count(), 3);

        // Exposure: only the bound host's federated profiles are cached and listed.
        let listed = scoped.list_all_profiles(false).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(
            listed[0]
                .remote
                .as_ref()
                .is_some_and(|r| r.remote_name == "bastion")
        );

        // Other hosts are unreachable through every entry point.
        assert!(
            scoped
                .get_profile("second/orders-pg")
                .await
                .is_err()
        );
        assert!(scoped.sync_remote("second").await.is_err());
        assert!(
            scoped
                .get_or_connect("second/orders-pg")
                .await
                .is_err()
        );

        // The bound host still works, and its pool key carries the workspace id.
        let driver = scoped.get_or_connect("bastion/orders-pg").await.unwrap();
        assert_eq!(
            driver.health_check().await.unwrap().driver_version,
            "Stub orders"
        );
        {
            let pools = scoped.pools.read().await;
            assert!(
                pools.contains_key(&(
                    "remote-ws".to_string(),
                    "bastion/orders-pg".to_string(),
                    None
                ))
            );
        }

        // The unfiltered manager is unaffected by the scoped manager's filter.
        assert_eq!(manager.remote_host_filter(), None);
        assert!(manager.get_profile("second/orders-pg").await.is_ok());
    }
}
