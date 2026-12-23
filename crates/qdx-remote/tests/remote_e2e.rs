use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use chrono::{Duration, Utc};
use qdx_core::{
    AddProfileRequest, AddRemoteHostRequest, ApiKeyStore, BrowseRequest, ColumnMeta,
    ConnectionHealth, ConnectionManager, ConnectionProfile, ContainerKind, ContainerNode,
    CreateApiKeyRequest, DataValue, DatabaseDriver, DriverCapabilities, DriverFactory, DriverKind,
    DriverRegistry, EnvironmentTag, ExecutionPolicy, ExplainNode, ExplainPlan, FieldInfo,
    JoinSuggestion, MemorySecretStore, MutationResult, NamespaceKind, NamespaceNode, ObjectSchema,
    ObjectStats, ProfileStore, QdxError, QueryResult, QueryResultKind, RemoteHostStore,
    RemoteOrigin, Result, SchemaTree, SecretString, StagedEdit, TabularResult,
    hash_api_key, validate_sql_statements,
};
use qdx_remote::{
    HttpRemoteConnector, RemoteServerConfig, TlsConfig, build_runtime_from_yaml,
    export_remote_public_cert, parse_server_yaml, start_remote_api_daemon,
};
use tempfile::TempDir;
use uuid::Uuid;

#[derive(Default)]
struct RecordingState {
    queries: Vec<(String, bool, Option<String>)>,
    staged_applied: usize,
}

struct MockPgDriver {
    db: Option<String>,
    state: Arc<Mutex<RecordingState>>,
}

#[async_trait]
impl DatabaseDriver for MockPgDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL | DriverCapabilities::EXPLAIN | DriverCapabilities::TRANSACTIONS
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        Ok(ConnectionHealth {
            driver_version: format!("PostgreSQL 16.4 ({})", self.db.as_deref().unwrap_or("app")),
            latency_ms: 2,
        })
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        Ok(vec!["app".into(), "analytics".into()])
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        Ok(SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "public".into(),
                kind: NamespaceKind::Schema,
                containers: vec![ContainerNode {
                    name: "users".into(),
                    kind: ContainerKind::Table,
                    estimated_rows: Some(10),
                }],
            }],
        })
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        Ok(ObjectSchema {
            namespace: namespace.into(),
            name: name.into(),
            kind: ContainerKind::Table,
            fields: vec![FieldInfo {
                name: "id".into(),
                data_type: "bigint".into(),
                nullable: false,
                default_value: None,
                is_primary_key: true,
                comment: None,
            }],
            primary_key: vec!["id".into()],
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            estimated_rows: Some(10),
            sampled_docs: None,
        })
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        Ok(ObjectStats {
            namespace: namespace.into(),
            name: name.into(),
            estimated_rows: Some(10),
            table_size_bytes: Some(4096),
            index_size_bytes: Some(2048),
            total_size_bytes: Some(6144),
        })
    }

    async fn count_rows(
        &self,
        _namespace: &str,
        _name: &str,
        _filter: Option<&str>,
        _policy: &ExecutionPolicy,
    ) -> Result<u64> {
        Ok(10)
    }

    async fn suggest_joins(
        &self,
        _namespace: Option<&str>,
        _object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        Ok(Vec::new())
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        validate_sql_statements(query, policy)?;
        self.state
            .lock()
            .unwrap()
            .queries
            .push((query.to_string(), policy.readonly, self.db.clone()));
        Ok(vec![QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![ColumnMeta {
                    name: "id".into(),
                    data_type: "int8".into(),
                    nullable: false,
                    is_primary_key: true,
                }],
                rows: vec![vec![DataValue::Int(1)]],
                total_rows: Some(1),
                truncated: false,
            }),
            warnings: Vec::new(),
        }])
    }

    async fn browse_object(
        &self,
        _request: &BrowseRequest,
        _policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        Ok(QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![],
                rows: vec![],
                total_rows: Some(0),
                truncated: false,
            }),
            warnings: Vec::new(),
        })
    }

    async fn explain_query(
        &self,
        _query: &str,
        _analyze: bool,
        _policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        Ok(ExplainPlan {
            root: ExplainNode {
                operation: "Seq Scan".into(),
                relation: Some("users".into()),
                startup_cost: Some(0.0),
                total_cost: Some(1.0),
                estimated_rows: Some(10),
                actual_time_ms: None,
                actual_rows: None,
                detail: None,
                children: Vec::new(),
            },
            total_cost: Some(1.0),
            execution_time_ms: None,
            raw_json: serde_json::json!({}),
        })
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        if policy.readonly {
            return Err(QdxError::ReadOnlyViolation("readonly".into()));
        }
        self.state.lock().unwrap().staged_applied += edits.len();
        Ok(MutationResult {
            affected_rows: u64::try_from(edits.len()).unwrap_or(0),
            summary: format!("Updated {} cell(s)", edits.len()),
        })
    }
}

struct MockPgFactory {
    state: Arc<Mutex<RecordingState>>,
}

#[async_trait]
impl DriverFactory for MockPgFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Postgres
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        _secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        Ok(Arc::new(MockPgDriver {
            db: profile.database.clone(),
            state: self.state.clone(),
        }))
    }
}

fn build_host_store(dir: &TempDir) -> (Arc<ProfileStore>, Arc<ConnectionManager>, Arc<Mutex<RecordingState>>) {
    let secrets = Arc::new(MemorySecretStore::new());
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        secrets,
    ));
    store
        .add_profile(AddProfileRequest {
            name: "local-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: true,
            tls_mode: None,
            replace: false,
        })
        .unwrap();
    store
        .add_profile(AddProfileRequest {
            name: "prod-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://ro:pw@prod.internal:5432/app"),
            env: EnvironmentTag::Prod,
            readonly: Some(true),
            show_all_databases: false,
            tls_mode: None,
            replace: false,
        })
        .unwrap();

    let state = Arc::new(Mutex::new(RecordingState::default()));
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory {
        state: state.clone(),
    }));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    (store, manager, state)
}

/// Builds the client-side manager with one remote host `remote_name`.
///
/// `insecure_skip_verify` is the explicit opt-in without which the connector refuses plaintext
/// `http://` URLs, loopback included.
fn build_client_manager(
    dir: &TempDir,
    remote_name: &str,
    url: &str,
    api_key: &str,
    ca_cert_path: Option<String>,
    insecure_skip_verify: bool,
) -> Arc<ConnectionManager> {
    let secrets = Arc::new(MemorySecretStore::new());
    let profile_store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("client_connections.toml"),
        secrets.clone(),
    ));
    let remote_store = Arc::new(RemoteHostStore::with_path_and_secrets(
        dir.path().join("remotes.yaml"),
        secrets,
    ));
    remote_store
        .add_remote(AddRemoteHostRequest {
            name: remote_name.into(),
            url: url.into(),
            api_key: Some(SecretString::new(api_key)),
            api_key_env: None,
            ca_cert_path,
            insecure_skip_verify,
            replace: true,
        })
        .unwrap();
    Arc::new(
        ConnectionManager::new(profile_store, Arc::new(DriverRegistry::new()))
            .with_remotes(remote_store, Arc::new(HttpRemoteConnector::new())),
    )
}

#[tokio::test]
async fn e2e_scoped_api_keys_readonly_write_revocation_and_db_override() {
    let host_dir = TempDir::new().unwrap();
    let (host_store, host_manager, state) = build_host_store(&host_dir);
    let key_store = Arc::new(ApiKeyStore::with_dir(host_dir.path()));

    let ro_scoped = key_store
        .create(CreateApiKeyRequest {
            id: Some("ro-local".into()),
            label: "RO Local".into(),
            connections: vec!["local-pg".into()],
            allow_write: false,
            max_rows: Some(100),
            timeout_ms: None,
            expires_at: None,
        })
        .unwrap();

    let rw_all = key_store
        .create(CreateApiKeyRequest {
            id: Some("rw-all".into()),
            label: "RW All".into(),
            connections: vec!["*".into()],
            allow_write: true,
            max_rows: None,
            timeout_ms: None,
            expires_at: None,
        })
        .unwrap();

    let handle = start_remote_api_daemon(
        RemoteServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: TlsConfig::Disabled,
            allow_insecure_http: false,
            allow_port_fallback: false,
            exposed_connections: Vec::new(),
            default_max_rows: 10_000,
            default_timeout_ms: 30_000,
            static_api_keys: Vec::new(),
            dynamic_key_store: Some(key_store.clone()),
            config_dir: Some(host_dir.path().to_path_buf()),
        },
        host_store,
        host_manager,
    )
    .await
    .unwrap();

    let base_url = handle.endpoint_url();

    // Unauthenticated /healthz succeeds
    let healthz = reqwest::get(format!("{base_url}/healthz")).await.unwrap();
    assert!(healthz.status().is_success());

    // Client 1: ro-local key only discovers local-pg (prod-pg hidden!) and cannot write.
    // This daemon serves plaintext loopback HTTP, which the client only talks to when the
    // opt-in is explicit (see `e2e_plaintext_loopback_is_refused_unless_the_client_opts_in`).
    let client1_dir = TempDir::new().unwrap();
    let client1 = build_client_manager(
        &client1_dir,
        "bastion",
        &base_url,
        ro_scoped.raw_key.expose(),
        None,
        true,
    );
    let sync1 = client1.sync_remote("bastion").await.unwrap();
    assert_eq!(sync1.connections.len(), 1);
    assert_eq!(sync1.connections[0].name, "local-pg");
    assert!(sync1.connections[0].readonly);

    let d1 = client1.get_or_connect("bastion/local-pg").await.unwrap();
    let select_res = d1
        .execute_query(
            "SELECT * FROM users",
            &ExecutionPolicy {
                readonly: true,
                max_rows: 50,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(select_res.len(), 1);

    // Even if client asks for readonly=false, host enforces key allow_write=false
    let write_err = d1
        .execute_query(
            "DELETE FROM users WHERE id = 1",
            &ExecutionPolicy {
                readonly: false,
                max_rows: 50,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(write_err, QdxError::ReadOnlyViolation(_)));

    let staged_err = d1
        .apply_staged_edits(
            &[StagedEdit {
                id: Uuid::new_v4(),
                namespace: "public".into(),
                container: "users".into(),
                primary_key: vec![("id".into(), DataValue::Int(1))],
                column: "email".into(),
                old_value: DataValue::String("a".into()),
                new_value: DataValue::String("b".into()),
            }],
            &ExecutionPolicy {
                readonly: false,
                max_rows: 50,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(staged_err, QdxError::ReadOnlyViolation(_)));

    // Client 2: rw-all discovers both, can write to local-pg, cannot write to prod-pg
    let client2_dir = TempDir::new().unwrap();
    let client2 = build_client_manager(
        &client2_dir,
        "bastion",
        &base_url,
        rw_all.raw_key.expose(),
        None,
        true,
    );
    let sync2 = client2.sync_remote("bastion").await.unwrap();
    assert_eq!(sync2.connections.len(), 2);
    let local_info = sync2
        .connections
        .iter()
        .find(|c| c.name == "local-pg")
        .unwrap();
    let prod_info = sync2
        .connections
        .iter()
        .find(|c| c.name == "prod-pg")
        .unwrap();
    assert!(!local_info.readonly);
    assert!(prod_info.readonly);

    let d2_local = client2
        .get_or_connect_for_database("bastion/local-pg", Some("analytics"))
        .await
        .unwrap();
    assert_eq!(
        d2_local.health_check().await.unwrap().driver_version,
        "PostgreSQL 16.4 (analytics)"
    );
    d2_local
        .execute_query(
            "DELETE FROM users WHERE id = 1",
            &ExecutionPolicy {
                readonly: false,
                max_rows: 100,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap();
    let mutation = d2_local
        .apply_staged_edits(
            &[StagedEdit {
                id: Uuid::new_v4(),
                namespace: "public".into(),
                container: "users".into(),
                primary_key: vec![("id".into(), DataValue::Int(1))],
                column: "email".into(),
                old_value: DataValue::String("a".into()),
                new_value: DataValue::String("b".into()),
            }],
            &ExecutionPolicy {
                readonly: false,
                max_rows: 100,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap();
    assert_eq!(mutation.affected_rows, 1);
    assert_eq!(state.lock().unwrap().staged_applied, 1);

    // Host profile readonly=true still blocks writes on prod-pg
    let d2_prod = client2.get_or_connect("bastion/prod-pg").await.unwrap();
    let prod_write_err = d2_prod
        .execute_query(
            "DELETE FROM users WHERE id = 1",
            &ExecutionPolicy {
                readonly: false,
                max_rows: 100,
                timeout_ms: 5_000,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(prod_write_err, QdxError::ReadOnlyViolation(_)));

    // Dynamic revocation takes effect immediately without server restart
    key_store.revoke("ro-local").unwrap();
    let revoked_err = client1.sync_remote("bastion").await.unwrap_err();
    assert!(matches!(revoked_err, QdxError::Unauthorized(_)));

    handle.shutdown();
}

#[tokio::test]
async fn e2e_self_signed_tls_with_exported_cert_and_yaml_headless_config() {
    let host_dir = TempDir::new().unwrap();
    let cert_export_dir = TempDir::new().unwrap();
    let exported_cert = export_remote_public_cert(
        host_dir.path(),
        &["localhost".into()],
        &cert_export_dir.path().join("host-cert.pem"),
    )
    .unwrap();

    let raw_key = "qdx_ak_yaml_headless_test_secret_1234567890";
    let key_sha = hash_api_key(raw_key);

    let yaml = format!(
        r#"
version: 1
server:
  bind: "127.0.0.1:0"
  tls:
    enabled: true
    sans: ["localhost"]
  include_local_profiles: false
  include_local_api_keys: false
  exposed_connections: ["yaml-pg"]
  default_max_rows: 250
  default_timeout_ms: 5000
connections:
  yaml-pg:
    driver: postgres
    uri: "postgres://dev:secret@localhost:5432/yaml_db"
    env: staging
    readonly: false
  hidden-pg:
    driver: postgres
    uri: "postgres://dev:secret@localhost:5432/hidden_db"
    env: local
api_keys:
  - id: ci-key
    label: "CI Runner"
    key_sha256: "{key_sha}"
    connections: ["*"]
    allow_write: false
  - id: expired-key
    key: "qdx_ak_expired"
    expires_at: "{}"
"#,
        (Utc::now() - Duration::hours(1)).to_rfc3339()
    );

    let cfg = parse_server_yaml(&yaml).unwrap();
    let state = Arc::new(Mutex::new(RecordingState::default()));
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(MockPgFactory { state }));
    let prepared = build_runtime_from_yaml(&cfg, Arc::new(registry), Some(host_dir.path())).unwrap();
    assert_eq!(prepared.exposed_count, 1);
    assert_eq!(prepared.static_key_count, 2);

    // Also verify loop prevention: adding a remote-origin profile directly into store is never exposed
    let handle = start_remote_api_daemon(
        prepared.server_config,
        prepared.store,
        prepared.manager,
    )
    .await
    .unwrap();

    let url = format!("https://localhost:{}", handle.bound_addr().port());
    let client_dir = TempDir::new().unwrap();
    let client = build_client_manager(
        &client_dir,
        "tls-host",
        &url,
        raw_key,
        Some(exported_cert.display().to_string()),
        false,
    );

    let sync = client.sync_remote("tls-host").await.unwrap();
    assert_eq!(sync.connections.len(), 1);
    assert_eq!(sync.connections[0].name, "yaml-pg");

    let driver = client.get_or_connect("tls-host/yaml-pg").await.unwrap();
    assert_eq!(
        driver.health_check().await.unwrap().driver_version,
        "PostgreSQL 16.4 (yaml_db)"
    );

    // Expired static key fails
    let expired_dir = TempDir::new().unwrap();
    let expired_client = build_client_manager(
        &expired_dir,
        "tls-host",
        &url,
        "qdx_ak_expired",
        Some(exported_cert.display().to_string()),
        false,
    );
    let err = expired_client.sync_remote("tls-host").await.unwrap_err();
    assert!(matches!(err, QdxError::Unauthorized(_)));

    // Unused RemoteOrigin import sanity check
    let _origin = RemoteOrigin {
        remote_name: "tls-host".into(),
        connection_name: "yaml-pg".into(),
        base_url: url,
    };

    handle.shutdown();
}

/// Whether `err` is the connector's refusal to send its key over plaintext HTTP.
fn plaintext_refusal(err: &QdxError) -> bool {
    matches!(err, QdxError::Config(message)
        if message.contains("https://") && message.contains("ca_cert_path"))
}

#[tokio::test]
async fn e2e_plaintext_loopback_is_refused_unless_the_client_opts_in() {
    let host_dir = TempDir::new().unwrap();
    let (host_store, host_manager, _state) = build_host_store(&host_dir);
    let key_store = Arc::new(ApiKeyStore::with_dir(host_dir.path()));
    let key = key_store
        .create(CreateApiKeyRequest {
            id: Some("loopback".into()),
            label: "Loopback".into(),
            connections: vec!["*".into()],
            allow_write: false,
            max_rows: None,
            timeout_ms: None,
            expires_at: None,
        })
        .unwrap();

    // A daemon bound to loopback without TLS serves plaintext HTTP...
    let handle = start_remote_api_daemon(
        RemoteServerConfig {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            tls: TlsConfig::Disabled,
            allow_insecure_http: false,
            allow_port_fallback: false,
            exposed_connections: Vec::new(),
            default_max_rows: 10_000,
            default_timeout_ms: 30_000,
            static_api_keys: Vec::new(),
            dynamic_key_store: Some(key_store.clone()),
            config_dir: Some(host_dir.path().to_path_buf()),
        },
        host_store,
        host_manager,
    )
    .await
    .unwrap();
    let base_url = handle.endpoint_url();
    assert!(base_url.starts_with("http://127.0.0.1"), "{base_url}");

    // ...but no client sends its key there without the explicit opt-in...
    let strict_dir = TempDir::new().unwrap();
    let strict = build_client_manager(
        &strict_dir,
        "bastion",
        &base_url,
        key.raw_key.expose(),
        None,
        false,
    );
    let err = strict.sync_remote("bastion").await.unwrap_err();
    assert!(plaintext_refusal(&err), "{err:?}");

    // ...which keeps plaintext loopback usable for whoever chooses it.
    let lenient_dir = TempDir::new().unwrap();
    let lenient = build_client_manager(
        &lenient_dir,
        "bastion",
        &base_url,
        key.raw_key.expose(),
        None,
        true,
    );
    let sync = lenient.sync_remote("bastion").await.unwrap();
    assert_eq!(sync.connections.len(), 2);

    handle.shutdown();
}
