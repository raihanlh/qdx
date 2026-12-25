//! The real `RedisDriver` behind the real remote API, driven the way the desktop drives a
//! `qdx serve` host: through the federated client.

#[macro_use]
mod common;
use common::*;
use qdx_core::{
    AddProfileRequest, AddRemoteHostRequest, ApiKeyStore, ConnectionManager,
    CreateApiKeyRequest, DriverRegistry, MemorySecretStore, ProfileStore, RemoteHostStore,
};
use std::sync::Arc;
use qdx_remote::{
    HttpRemoteConnector, RemoteApiDaemonHandle, RemoteServerConfig, TlsConfig,
    start_remote_api_daemon,
};

/// A `qdx serve` host exposing the seeded server as one profile, `cache`, with a read-only and
/// a write key, each reached through its own client.
struct Host {
    /// The host's profiles, keys and the clients' state live here.
    _dir: tempfile::TempDir,
    /// The daemon runs for as long as the host does.
    _daemon: RemoteApiDaemonHandle,
    read_only: ConnectionManager,
    read_write: ConnectionManager,
}

/// A client that knows one remote host, `host`, and authenticates with `api_key`.
fn client(dir: std::path::PathBuf, url: &str, api_key: SecretString) -> ConnectionManager {
    let secrets = Arc::new(MemorySecretStore::new());
    let profile_store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.join("client_connections.toml"),
        secrets.clone(),
    ));
    let remote_store = Arc::new(RemoteHostStore::with_path_and_secrets(
        dir.join("remotes.yaml"),
        secrets,
    ));
    remote_store
        .add_remote(AddRemoteHostRequest {
            name: "host".into(),
            url: url.into(),
            api_key: Some(api_key),
            api_key_env: None,
            ca_cert_path: None,
            // The daemon speaks plaintext on loopback, which a client only uses when the
            // opt-in is explicit.
            insecure_skip_verify: true,
            replace: true,
        })
        .unwrap();
    ConnectionManager::new(profile_store, Arc::new(DriverRegistry::new()))
        .with_remotes(remote_store, Arc::new(HttpRemoteConnector::new()))
}

async fn host(server: &RedisServer) -> Host {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(ProfileStore::with_path_and_secrets(
        dir.path().join("connections.toml"),
        Arc::new(MemorySecretStore::new()),
    ));
    store
        .add_profile(AddProfileRequest {
            name: "cache".into(),
            driver: DriverKind::Redis,
            uri: SecretString::new(server.uri("redis", 0)),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: false,
            // The test server speaks plaintext on loopback: TLS is opted out of explicitly.
            tls_mode: Some(TlsMode::Disable),
            replace: false,
        })
        .unwrap();

    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(RedisDriverFactory::new()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));

    let keys = Arc::new(ApiKeyStore::with_dir(dir.path()));
    let key = |id: &str, allow_write: bool| {
        keys.create(CreateApiKeyRequest {
            id: Some(id.into()),
            label: id.into(),
            connections: vec!["cache".into()],
            allow_write,
            max_rows: None,
            timeout_ms: None,
            expires_at: None,
        })
        .unwrap()
        .raw_key
    };
    let read_only_key = key("ro", false);
    let read_write_key = key("rw", true);

    let daemon = start_remote_api_daemon(
        RemoteServerConfig {
            bind: "127.0.0.1:0".parse().unwrap(),
            tls: TlsConfig::Disabled,
            allow_insecure_http: false,
            allow_port_fallback: false,
            exposed_connections: Vec::new(),
            default_max_rows: 10_000,
            default_timeout_ms: 30_000,
            static_api_keys: Vec::new(),
            dynamic_key_store: Some(keys),
            config_dir: Some(dir.path().to_path_buf()),
        },
        store,
        manager,
    )
    .await
    .unwrap();

    let base = daemon.endpoint_url();
    Host {
        read_only: client(dir.path().join("ro"), &base, read_only_key),
        read_write: client(dir.path().join("rw"), &base, read_write_key),
        _daemon: daemon,
        _dir: dir,
    }
}

#[tokio::test]
async fn the_read_only_key_reads_everything_and_writes_nothing() {
    let server = server!();
    seeded_server(&server).await;
    let host = host(&server).await;

    // Discovery advertises the connection as a keyspace, read-only for this key.
    let sync = host.read_only.sync_remote("host").await.unwrap();
    assert_eq!(sync.connections.len(), 1);
    let info = &sync.connections[0];
    assert_eq!((info.name.as_str(), info.driver), ("cache", DriverKind::Redis));
    assert_eq!(info.capabilities, DriverCapabilities::KEY_VALUE);
    assert!(info.readonly);
    assert_eq!(info.database.as_deref(), Some("0"));

    let d = host.read_only.get_or_connect("host/cache").await.unwrap();
    assert_eq!(d.kind(), DriverKind::Redis);
    assert_eq!(d.capabilities(), DriverCapabilities::KEY_VALUE);
    assert!(
        d.health_check()
            .await
            .unwrap()
            .driver_version
            .starts_with("Redis ")
    );
    assert!(d.suggest_joins(None, None).await.unwrap().is_empty());

    // Without `show_all_databases` only the profile's own database is offered.
    assert_eq!(d.list_databases().await.unwrap(), ["0"]);
    let tree = d.introspect_schema().await.unwrap();
    assert_eq!(tree.namespaces[0].name, "0");
    assert_eq!(tree.namespaces[0].containers[0].name, ALL_KEYS);
    assert!(
        tree.namespaces[0]
            .containers
            .iter()
            .all(|c| c.kind == ContainerKind::KeyPrefix)
    );

    let described = d.describe_object("0", "users").await.unwrap();
    assert_eq!(
        (described.sampled_docs, described.primary_key.clone()),
        (Some(2), vec!["key".to_string()])
    );
    assert_eq!(described.kind, ContainerKind::KeyPrefix);
    let stats = d.object_stats("0", "users").await.unwrap();
    assert_eq!(stats.estimated_rows, Some(2));
    assert!(stats.table_size_bytes.unwrap() > 0);

    // Key names and every kind of preview cross the wire as they are.
    let users = d
        .browse_object(&browse("0", "users"), &policy(true))
        .await
        .unwrap();
    assert_eq!(sorted(texts(&users, "key")), ["users:1", "users:2"]);
    let all = d
        .browse_object(&browse("0", ALL_KEYS), &policy(true))
        .await
        .unwrap();
    assert_eq!(all.row_count_and_truncated(), Some((15, false)));
    let hash_row = texts(&all, "key")
        .iter()
        .position(|key| key == "hash:small")
        .unwrap();
    assert_eq!(
        values(&all, "value")[hash_row],
        DataValue::Json(json!({ "name": "alice", "age": "30" }))
    );
    assert_eq!(texts(&all, "type")[hash_row], "hash");
    assert_eq!(
        d.count_rows("0", ALL_KEYS, None, &policy(true)).await.unwrap(),
        15
    );

    let results = d
        .execute_query(
            "GET users:1\nHGETALL hash:small\nZRANGE zset:small 0 100 WITHSCORES",
            &policy(true),
        )
        .await
        .unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(values(&results[0], "value"), vec![string("ann")]);
    assert_eq!(sorted(texts(&results[1], "field")), ["age", "name"]);
    assert_eq!(texts(&results[2], "score"), ["1", "2.5"]);

    // Every write is refused by the key, whatever policy the client asks for.
    let err = d
        .execute_query("SET users:1 mallory\nDEL users:2", &policy(false))
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
    let err = d
        .apply_staged_edits(
            &[staged("users", "users:1", "value", string("mallory"))],
            &policy(false),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");
    assert_eq!(values(&d.execute_query("GET users:1", &policy(true)).await.unwrap()[0], "value"), vec![string("ann")]);
    assert_eq!(
        d.count_rows("0", ALL_KEYS, None, &policy(true)).await.unwrap(),
        15
    );

    // There are no plans to explain. `analyze` is validated first, since it would execute.
    let err = d
        .explain_query("GET users:1", true, &policy(true))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("does not support EXPLAIN"), "{err}");
    let err = d
        .explain_query("FLUSHALL", true, &policy(true))
        .await
        .unwrap_err();
    assert!(matches!(err, QdxError::ReadOnlyViolation(_)), "{err}");

    // Another database than the profile is bound to is refused on every route.
    for refused in [
        d.describe_object("1", ALL_KEYS).await.map(|_| ()),
        d.object_stats("1", ALL_KEYS).await.map(|_| ()),
        d.count_rows("1", ALL_KEYS, None, &policy(true))
            .await
            .map(|_| ()),
        d.browse_object(&browse("1", ALL_KEYS), &policy(true))
            .await
            .map(|_| ()),
    ] {
        let err = refused.unwrap_err();
        assert!(matches!(err, QdxError::Forbidden(_)), "{err}");
    }

    // A `database` override is the host's to judge, request by request: the client hands out
    // a handle for any name, and every request made through it is refused there.
    let outside = host
        .read_only
        .get_or_connect_for_database("host/cache", Some("1"))
        .await
        .unwrap();
    for refused in [
        outside.health_check().await.map(|_| ()),
        outside.introspect_schema().await.map(|_| ()),
        outside
            .execute_query("GET users:1", &policy(true))
            .await
            .map(|_| ()),
    ] {
        let err = refused.unwrap_err();
        assert!(matches!(err, QdxError::Forbidden(_)), "{err}");
    }
    // The profile's own database is accepted by its name as well as by default.
    let own = host
        .read_only
        .get_or_connect_for_database("host/cache", Some("0"))
        .await
        .unwrap();
    assert!(own.health_check().await.is_ok());
}

#[tokio::test]
async fn the_write_key_writes_and_still_cannot_leave_the_profile_database() {
    let server = server!();
    seeded_server(&server).await;
    let host = host(&server).await;
    let d = host.read_write.get_or_connect("host/cache").await.unwrap();

    let results = d
        .execute_query(
            "SET users:1 'ann updated'\nINCR counter\nDEL users2",
            &policy(false),
        )
        .await
        .unwrap();
    assert_eq!(mutation(&results[0]), (1, "SET: OK".into()));
    assert_eq!(values(&results[1], "value"), vec![DataValue::Int(6)]);
    assert_eq!(mutation(&results[2]), (1, "Deleted 1 key(s)".into()));
    assert_eq!(
        d.count_rows("0", ALL_KEYS, None, &policy(false)).await.unwrap(),
        14
    );

    let applied = d
        .apply_staged_edits(
            &[staged("users", "users:2", "value", string("bob updated"))],
            &policy(false),
        )
        .await
        .unwrap();
    assert_eq!(applied.affected_rows, 1);
    assert_eq!(
        sorted(texts(
            &d.browse_object(&browse("0", "users"), &policy(true))
                .await
                .unwrap(),
            "value"
        )),
        ["ann updated", "bob updated"]
    );
    // A staged edit that is not a string key's value is refused, and changes nothing.
    let err = d
        .apply_staged_edits(
            &[staged("hash", "hash:small", "value", string("clobbered"))],
            &policy(false),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("no longer holds a string"), "{err}");

    // `SELECT` needs the profile to allow other databases: the key alone is not enough.
    let err = d.execute_query("SELECT 1", &policy(false)).await.unwrap_err();
    assert!(matches!(err, QdxError::Forbidden(_)), "{err}");
    assert!(
        host.read_write
            .get_or_connect_for_database("host/cache", Some("0"))
            .await
            .unwrap()
            .health_check()
            .await
            .is_ok()
    );
    // A `database` override may name no other database: the host refuses each request made
    // through a handle for one, a write as much as a read.
    let outside = host
        .read_write
        .get_or_connect_for_database("host/cache", Some("1"))
        .await
        .unwrap();
    for refused in [
        outside.health_check().await.map(|_| ()),
        outside
            .execute_query("SET users:1 stolen", &policy(false))
            .await
            .map(|_| ()),
        outside
            .apply_staged_edits(
                &[staged("users", "users:1", "value", string("stolen"))],
                &policy(false),
            )
            .await
            .map(|_| ()),
    ] {
        let err = refused.unwrap_err();
        assert!(matches!(err, QdxError::Forbidden(_)), "{err}");
    }
    assert_eq!(
        values(&d.execute_query("GET users:1", &policy(true)).await.unwrap()[0], "value"),
        vec![string("ann updated")]
    );

    // A command the server refuses comes back in the server's own words, and a read is still
    // a read under a write key when the policy says so.
    let err = d
        .execute_query("LRANGE hash:small 0 100", &policy(false))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("WRONGTYPE"), "{err}");
    assert!(d.execute_query("SET k v", &policy(true)).await.is_err());
    assert_eq!(
        values(&d.execute_query("TYPE hash:small", &policy(true)).await.unwrap()[0], "value"),
        vec![string("hash")]
    );
}
