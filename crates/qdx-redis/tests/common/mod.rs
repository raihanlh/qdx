#![allow(dead_code)]
#![allow(unused_imports)]

//! Shared harness for the live tests: an ephemeral local `redis-server`, a seeded fixture, and
//! helpers for reading results.
//!
//! A server runs on a free loopback port, with a password and without persistence, and is shut
//! down when dropped. The binary is taken from `QDX_REDIS_SERVER` when that is set, and is
//! otherwise looked up on `PATH` and in the usual Homebrew and system locations. A test that
//! finds none returns at once with a note on stderr rather than failing.

pub use std::io::{Read, Write};
pub use std::net::{SocketAddr, TcpStream};
pub use std::path::PathBuf;
pub use std::process::{Command, Stdio};
pub use std::time::{Duration, Instant};

pub use qdx_core::{
    BrowseRequest, ConnectionProfile, ContainerKind, DataValue, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, EnvironmentTag, ExecutionPolicy, NamespaceKind, QdxError,
    QueryResult, QueryResultKind, Result, SecretString, StagedEdit, TabularResult, TlsMode,
};
pub use qdx_redis::{ALL_KEYS, RedisDriver, RedisDriverFactory};
pub use serde_json::json;

pub const PASSWORD: &str = "s3cr3t-pw";
pub const SKIPPED: &str = "skipping: redis-server is not installed";

/// Where a `redis-server` binary is looked for, after `PATH`.
pub const KNOWN_BINARIES: &[&str] = &[
    "/opt/homebrew/bin/redis-server",
    "/usr/local/bin/redis-server",
    "/usr/bin/redis-server",
];

pub fn redis_server_binary() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("QDX_REDIS_SERVER") {
        let path = PathBuf::from(explicit);
        return path.is_file().then_some(path);
    }
    let on_path = std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join("redis-server"))
            .find(|candidate| candidate.is_file())
    });
    on_path.or_else(|| {
        KNOWN_BINARIES
            .iter()
            .map(PathBuf::from)
            .find(|candidate| candidate.is_file())
    })
}

/// Held from picking a port until the server on it answers, so that tests starting at the
/// same time cannot be handed the same just-freed port.
static STARTING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// One `redis-server` bound to a loopback port, shut down when dropped.
pub struct RedisServer {
    child: std::process::Child,
    /// Keeps the server's working directory alive for as long as it runs.
    pub _dir: tempfile::TempDir,
    pub addr: SocketAddr,
}

impl RedisServer {
    /// Starts a server and waits until it answers `AUTH` and `PING`. `None` when no binary is
    /// installed; anything else going wrong (the server exiting, never getting ready) fails.
    pub fn start() -> Option<Self> {
        let binary = redis_server_binary()?;
        let _starting = STARTING.lock().unwrap_or_else(|err| err.into_inner());
        // Bind, read the port, release: the server takes the port right after.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let addr = listener.local_addr().expect("a free loopback port");
        drop(listener);
        let dir = tempfile::tempdir().expect("a working directory for redis-server");

        let child = Command::new(&binary)
            .args([
                "--port",
                &addr.port().to_string(),
                "--bind",
                "127.0.0.1",
                "--save",
                "",
                "--appendonly",
                "no",
                "--requirepass",
                PASSWORD,
                "--dir",
            ])
            .arg(dir.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|err| panic!("failed to start {}: {err}", binary.display()));

        let mut server = Self {
            child,
            _dir: dir,
            addr,
        };
        let deadline = Instant::now() + Duration::from_secs(15);
        while !server.exchanges("*1\r\n$4\r\nPING\r\n", "+PONG") {
            if let Some(status) = server.child.try_wait().expect("redis-server status") {
                panic!("redis-server exited before it was ready: {status}");
            }
            assert!(
                Instant::now() < deadline,
                "redis-server on {} did not become ready",
                server.addr
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Some(server)
    }

    /// The stored URI of a profile on database `db` of this server: a password with no
    /// username, the common Redis form.
    pub fn uri(&self, scheme: &str, db: u8) -> String {
        format!("{scheme}://:{PASSWORD}@127.0.0.1:{}/{db}", self.addr.port())
    }

    pub fn profile(&self, db: u8, readonly: bool, show_all_databases: bool) -> ConnectionProfile {
        let now = chrono::Utc::now();
        ConnectionProfile {
            name: "cache".into(),
            driver: DriverKind::Redis,
            env: EnvironmentTag::Local,
            readonly,
            show_all_databases,
            host: "127.0.0.1".into(),
            port: Some(self.addr.port()),
            database: Some(db.to_string()),
            username: None,
            tls_mode: TlsMode::Disable,
            secret_key: String::new(),
            remote: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// A writable driver on database `db`.
    pub async fn connect(&self, db: u8) -> RedisDriver {
        self.connect_as(&self.profile(db, false, false), &self.uri("redis", db))
            .await
            .unwrap_or_else(|err| panic!("failed to connect to redis-server: {err}"))
    }

    pub async fn connect_as(&self, profile: &ConnectionProfile, uri: &str) -> Result<RedisDriver> {
        RedisDriver::connect(profile, &SecretString::new(uri)).await
    }

    /// Authenticates and sends `command` in plain RESP over a raw socket, with no client
    /// library involved. Returns whether the server wrote something containing `until` before
    /// it closed the connection or stopped answering.
    fn exchanges(&self, command: &str, until: &str) -> bool {
        let Ok(mut stream) = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100))
        else {
            return false;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
        let request = format!(
            "*2\r\n$4\r\nAUTH\r\n${}\r\n{PASSWORD}\r\n{command}",
            PASSWORD.len()
        );
        if stream.write_all(request.as_bytes()).is_err() {
            return false;
        }
        let mut reply = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            match stream.read(&mut chunk) {
                // The server closed the connection, or stopped answering.
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    reply.extend_from_slice(&chunk[..n]);
                    if String::from_utf8_lossy(&reply).contains(until) {
                        return true;
                    }
                }
            }
        }
    }
}

impl Drop for RedisServer {
    /// `SHUTDOWN NOSAVE` is the clean way; a kill makes sure the server is gone even when that
    /// no longer gets through.
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            // `SHUTDOWN` answers with nothing: the server just closes the connection.
            let _ = self.exchanges("*2\r\n$8\r\nSHUTDOWN\r\n$6\r\nNOSAVE\r\n", "\0");
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.child.try_wait().ok().flatten().is_none() {
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.wait();
    }
}

/// Starts a server for the current test, or returns early when none is installed.
macro_rules! server {
    () => {{
        match RedisServer::start() {
            Some(server) => server,
            None => {
                eprintln!("{SKIPPED}");
                return;
            }
        }
    }};
}

pub fn policy(readonly: bool) -> ExecutionPolicy {
    ExecutionPolicy {
        readonly,
        max_rows: 200,
        timeout_ms: 5_000,
    }
}

pub fn browse(namespace: &str, container: &str) -> BrowseRequest {
    BrowseRequest {
        namespace: namespace.into(),
        container: container.into(),
        filter: None,
        order_by: None,
        limit: 200,
        offset: 0,
    }
}

/// Runs commands in write mode; the caller depends on their effect.
pub async fn seed(driver: &RedisDriver, commands: &str) -> Vec<QueryResult> {
    driver
        .execute_query(commands, &policy(false))
        .await
        .unwrap_or_else(|err| panic!("seeding failed: {err}"))
}

/// Runs read-only commands.
pub async fn query(driver: &RedisDriver, commands: &str) -> Vec<QueryResult> {
    driver
        .execute_query(commands, &policy(true))
        .await
        .unwrap_or_else(|err| panic!("query failed: {err}"))
}

pub fn tabular(result: &QueryResult) -> &TabularResult {
    match &result.result {
        QueryResultKind::Tabular(tabular) => tabular,
        other => panic!("expected a tabular result, got {other:?}"),
    }
}

/// The cells of column `name`, in row order.
pub fn values(result: &QueryResult, name: &str) -> Vec<DataValue> {
    let tabular = tabular(result);
    let ix = tabular
        .columns
        .iter()
        .position(|column| column.name == name)
        .unwrap_or_else(|| panic!("no '{name}' column in {:?}", tabular.columns));
    tabular.rows.iter().map(|row| row[ix].clone()).collect()
}

pub fn texts(result: &QueryResult, name: &str) -> Vec<String> {
    values(result, name)
        .iter()
        .map(DataValue::to_display_string)
        .collect()
}

pub fn sorted(mut items: Vec<String>) -> Vec<String> {
    items.sort();
    items
}

pub fn string(text: &str) -> DataValue {
    DataValue::String(text.into())
}

/// A server holding fifteen keys: one or two of every native type under its own prefix, two
/// keys of a `users` prefix, a key that merely starts with those characters (`users2`), and a
/// bare key. Returns a writable driver on database `0`.
pub async fn seeded_server(server: &RedisServer) -> RedisDriver {
    let driver = server.connect(0).await;
    let hash: String = (0..150)
        .map(|i| format!("f{i} v{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let list: String = (0..30)
        .map(|i| format!("item{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let results = seed(
        &driver,
        &format!(
            concat!(
                "# strings\r\n",
                "SET str:plain 'hello world'\n",
                "SET str:ttl soon EX 600\n",
                "SET str:long {}\n",
                // Double quotes: escapes are read inside them, as in redis-cli.
                "SET str:binary \"\\x00\\x01\\x02\"\n",
                "\n",
                "HSET hash:small name alice age 30\n",
                "HSET hash:big {hash}\n",
                "RPUSH list:small a b c\n",
                "RPUSH list:long {list}\n",
                "SADD set:small x y z\n",
                "ZADD zset:small 1 one 2.5 two\n",
                "XADD stream:small * field value\n",
                "SET users:1 ann\n",
                "SET users:2 bob\n",
                "SET users2 not-a-user\n",
                "SET counter 5\n",
            ),
            "x".repeat(10_000),
            hash = hash,
            list = list,
        ),
    )
    .await;
    assert_eq!(results.len(), 15, "every command of the batch answered");
    assert_eq!(
        results[2].result,
        QueryResultKind::Mutation(qdx_core::MutationResult {
            affected_rows: 1,
            summary: "SET: OK".into()
        })
    );
    assert_eq!(
        values(&query(&driver, "DBSIZE").await[0], "value"),
        vec![DataValue::Int(15)],
        "the fixture holds fifteen keys"
    );
    driver
}

/// `affected_rows` and `summary` of a mutation result.
pub fn mutation(result: &QueryResult) -> (u64, String) {
    match &result.result {
        QueryResultKind::Mutation(mutation) => (mutation.affected_rows, mutation.summary.clone()),
        other => panic!("expected a mutation, got {other:?}"),
    }
}

pub fn staged(container: &str, key: &str, column: &str, new_value: DataValue) -> StagedEdit {
    StagedEdit {
        id: uuid::Uuid::new_v4(),
        namespace: "0".into(),
        container: container.into(),
        primary_key: vec![("key".into(), string(key))],
        column: column.into(),
        old_value: DataValue::Null,
        new_value,
    }
}
