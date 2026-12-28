use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::secret::{
    OsKeychainStore, SecretStore, SecretString, VaultSecretStore, write_private_file,
};
use crate::workspace::{TransferConflict, TransferMode};

/// Supported database driver identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriverKind {
    Postgres,
    Mongo,
    /// Redis, and the wire-compatible Valkey and Dragonfly servers.
    Redis,
    /// SQLite: one database in a single local file (or `:memory:`).
    Sqlite,
    /// ClickHouse over its HTTP interface.
    ClickHouse,
    /// MySQL over its native protocol.
    Mysql,
    /// MariaDB, which speaks the same protocol as MySQL.
    MariaDb,
    /// DuckDB: an analytical database in a single local file (or `:memory:`).
    DuckDb,
}

impl DriverKind {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mongo => "mongo",
            Self::Redis => "redis",
            Self::Sqlite => "sqlite",
            Self::ClickHouse => "clickhouse",
            Self::Mysql => "mysql",
            Self::MariaDb => "mariadb",
            Self::DuckDb => "duckdb",
        }
    }

    #[must_use]
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Mongo => "MongoDB",
            Self::Redis => "Redis",
            Self::Sqlite => "SQLite",
            Self::ClickHouse => "ClickHouse",
            Self::Mysql => "MySQL",
            Self::MariaDb => "MariaDB",
            Self::DuckDb => "DuckDB",
        }
    }

    #[must_use]
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mongo => 27017,
            Self::Redis => 6379,
            Self::Sqlite => 0,
            // The native TCP port (9000) speaks ClickHouse's own protocol; qdx uses HTTP.
            Self::ClickHouse => 8123,
            Self::Mysql | Self::MariaDb => 3306,
            // No port: a DuckDB database is a file, or `:memory:`.
            Self::DuckDb => 0,
        }
    }

    /// True for a driver whose "database" is a local file rather than a server: the profile
    /// holds a path instead of host, port, credentials and TLS settings.
    #[must_use]
    pub fn is_file_based(&self) -> bool {
        matches!(self, Self::Sqlite | Self::DuckDb)
    }
}

impl fmt::Display for DriverKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DriverKind {
    type Err = QdxError;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "postgres" | "postgresql" | "pg" => Ok(Self::Postgres),
            "mongo" | "mongodb" => Ok(Self::Mongo),
            "redis" | "valkey" | "dragonfly" => Ok(Self::Redis),
            "sqlite" | "sqlite3" => Ok(Self::Sqlite),
            "clickhouse" | "ch" => Ok(Self::ClickHouse),
            "mysql" => Ok(Self::Mysql),
            "mariadb" | "maria" => Ok(Self::MariaDb),
            "duckdb" | "duck" => Ok(Self::DuckDb),
            other => Err(QdxError::UnsupportedDriver(other.to_string())),
        }
    }
}

/// Catalog entry for the UI driver selector (including extensible v0.1+ slots).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverCatalogEntry {
    pub id: &'static str,
    pub label: &'static str,
    pub category: &'static str,
    pub default_port: Option<u16>,
    pub uri_scheme: &'static str,
    pub svg_asset_path: &'static str,
    pub driver_kind: Option<DriverKind>,
}

impl DriverCatalogEntry {
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.driver_kind.is_some()
    }
}

/// Returns the driver catalog matching `docs/DESIGN.md` (`PostgreSQL`, `MongoDB`, `Redis`,
/// `SQLite`, `MySQL`, `MariaDB`, `ClickHouse` and `DuckDB`, all active).
#[must_use]
pub fn driver_catalog() -> &'static [DriverCatalogEntry] {
    &[
        DriverCatalogEntry {
            id: "postgres",
            label: "PostgreSQL",
            category: "Relational",
            default_port: Some(5432),
            uri_scheme: "postgres://",
            svg_asset_path: "drivers/postgres.svg",
            driver_kind: Some(DriverKind::Postgres),
        },
        DriverCatalogEntry {
            id: "mongo",
            label: "MongoDB",
            category: "Document",
            default_port: Some(27017),
            uri_scheme: "mongodb://",
            svg_asset_path: "drivers/mongodb.svg",
            driver_kind: Some(DriverKind::Mongo),
        },
        DriverCatalogEntry {
            id: "sqlite",
            label: "SQLite",
            category: "Embedded",
            default_port: None,
            uri_scheme: "sqlite://",
            svg_asset_path: "drivers/sqlite.svg",
            driver_kind: Some(DriverKind::Sqlite),
        },
        DriverCatalogEntry {
            id: "mysql",
            label: "MySQL",
            category: "Relational",
            default_port: Some(3306),
            uri_scheme: "mysql://",
            svg_asset_path: "drivers/mysql.svg",
            driver_kind: Some(DriverKind::Mysql),
        },
        DriverCatalogEntry {
            id: "mariadb",
            label: "MariaDB",
            category: "Relational",
            default_port: Some(3306),
            uri_scheme: "mariadb://",
            svg_asset_path: "drivers/mariadb.svg",
            driver_kind: Some(DriverKind::MariaDb),
        },
        DriverCatalogEntry {
            id: "redis",
            label: "Redis",
            category: "Key-Value",
            default_port: Some(6379),
            uri_scheme: "redis://",
            svg_asset_path: "drivers/redis.svg",
            driver_kind: Some(DriverKind::Redis),
        },
        DriverCatalogEntry {
            id: "clickhouse",
            label: "ClickHouse",
            category: "Analytical",
            default_port: Some(8123),
            uri_scheme: "clickhouse://",
            svg_asset_path: "drivers/clickhouse.svg",
            driver_kind: Some(DriverKind::ClickHouse),
        },
        DriverCatalogEntry {
            id: "duckdb",
            label: "DuckDB",
            category: "Analytical",
            default_port: None,
            uri_scheme: "duckdb://",
            svg_asset_path: "drivers/duckdb.svg",
            driver_kind: Some(DriverKind::DuckDb),
        },
    ]
}

/// Environment classification for a connection profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EnvironmentTag {
    #[default]
    Local,
    #[serde(alias = "dev")]
    Development,
    Staging,
    #[serde(alias = "production")]
    Prod,
}

impl EnvironmentTag {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Development => "dev",
            Self::Staging => "staging",
            Self::Prod => "prod",
        }
    }

    #[must_use]
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Development => "Development",
            Self::Staging => "Staging",
            Self::Prod => "Production",
        }
    }
}

impl fmt::Display for EnvironmentTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EnvironmentTag {
    type Err = QdxError;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "dev" | "development" => Ok(Self::Development),
            "staging" | "stage" | "stg" => Ok(Self::Staging),
            "prod" | "production" => Ok(Self::Prod),
            other => Err(QdxError::Config(format!("unknown environment '{other}'"))),
        }
    }
}

/// TLS verification mode for database connections.
///
/// [`TlsMode::default`] is `Require`, so a profile saved without an explicit choice never
/// falls back to plaintext. `Prefer` (opportunistic TLS with a plaintext fallback) and
/// `Disable` are explicit opt-ins only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    Prefer,
    #[default]
    Require,
    Disable,
    /// Encrypts and additionally verifies the server certificate chain and host name.
    VerifyFull,
}

impl TlsMode {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::Require => "require",
            Self::Disable => "disable",
            Self::VerifyFull => "verify-full",
        }
    }

    /// Fail-closed TLS mode for a profile saved without an explicit TLS choice: production
    /// connections verify the server certificate and host name, every other environment at
    /// least requires encryption.
    #[must_use]
    pub fn default_for_env(env: EnvironmentTag) -> Self {
        match env {
            EnvironmentTag::Prod => Self::VerifyFull,
            _ => Self::default(),
        }
    }
}

impl fmt::Display for TlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TlsMode {
    type Err = QdxError;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "disable" => Ok(Self::Disable),
            "verify-full" | "verify_full" => Ok(Self::VerifyFull),
            other => Err(QdxError::Config(format!("unknown TLS mode '{other}'"))),
        }
    }
}

/// Origin metadata attached to federated profiles auto-discovered from a remote `qdx` host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteOrigin {
    pub remote_name: String,
    pub connection_name: String,
    pub base_url: String,
}

/// Non-secret connection profile metadata persisted in `profiles.toml`.
/// Passwords and full credential URIs are NEVER stored on this struct.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectionProfile {
    pub name: String,
    pub driver: DriverKind,
    pub env: EnvironmentTag,
    pub readonly: bool,
    #[serde(default)]
    pub show_all_databases: bool,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub tls_mode: TlsMode,
    pub secret_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteOrigin>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ConnectionProfile {
    #[must_use]
    pub fn is_remote(&self) -> bool {
        self.remote.is_some()
    }
}

/// Safe public summary returned to CLI JSON output and MCP clients.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SanitizedProfile {
    pub name: String,
    pub driver: DriverKind,
    pub env: EnvironmentTag,
    pub readonly: bool,
    #[serde(default)]
    pub show_all_databases: bool,
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub tls_mode: TlsMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<RemoteOrigin>,
}

impl From<&ConnectionProfile> for SanitizedProfile {
    fn from(profile: &ConnectionProfile) -> Self {
        Self {
            name: profile.name.clone(),
            driver: profile.driver,
            env: profile.env,
            readonly: profile.readonly,
            show_all_databases: profile.show_all_databases,
            host: profile.host.clone(),
            port: profile.port,
            database: profile.database.clone(),
            username: profile.username.clone(),
            tls_mode: profile.tls_mode,
            remote: profile.remote.clone(),
        }
    }
}

/// Non-secret metadata parsed from a raw database connection URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUriMetadata {
    pub host: String,
    pub port: Option<u16>,
    pub database: Option<String>,
    pub username: Option<String>,
    pub tls_mode: Option<TlsMode>,
}

/// Validates that a profile name is safe as a CLI argument, MCP parameter, and keychain key.
pub fn validate_profile_name(name: &str) -> Result<()> {
    let valid = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if valid {
        Ok(())
    } else {
        Err(QdxError::InvalidProfileName(name.to_string()))
    }
}

/// Splits a federated connection identifier (`"<remote>/<connection>"`) into `(remote_name, connection_name)`
/// when both segments are valid profile slugs.
#[must_use]
pub fn split_federated_name(name: &str) -> Option<(&str, &str)> {
    let (remote, conn) = name.split_once('/')?;
    if conn.contains('/') {
        return None;
    }
    if validate_profile_name(remote).is_ok() && validate_profile_name(conn).is_ok() {
        Some((remote, conn))
    } else {
        None
    }
}

/// Parses non-secret metadata from a PostgreSQL, MongoDB, Redis, ClickHouse, MySQL, or
/// MariaDB connection URI, or from the `sqlite://` or `duckdb://` form that names a database
/// file (see [`parse_file_uri`]).
///
/// A ClickHouse URI is `clickhouse://`, `clickhouses://` (TLS), `http://` or `https://` (TLS),
/// with an optional database path segment (`/analytics`). A MySQL URI is `mysql://`; a MariaDB
/// URI is `mariadb://`, or `mysql://` as the tools for it write it. Both name an optional
/// database in the path (`/shop`), and carry their TLS mode in `ssl-mode`, `sslmode`, or
/// `tls=true|false`.
pub fn parse_connection_uri(driver: DriverKind, raw_uri: &str) -> Result<ParsedUriMetadata> {
    if driver.is_file_based() {
        return parse_file_uri(driver, raw_uri);
    }
    let parsed = Url::parse(raw_uri.trim()).map_err(|err| QdxError::InvalidUri(err.to_string()))?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    match driver {
        DriverKind::Postgres => {
            if scheme != "postgres" && scheme != "postgresql" {
                return Err(QdxError::InvalidUri(format!(
                    "expected postgres:// or postgresql:// URI, got {scheme}://"
                )));
            }
        }
        DriverKind::Mongo => {
            if scheme != "mongodb" && scheme != "mongodb+srv" {
                return Err(QdxError::InvalidUri(format!(
                    "expected mongodb:// or mongodb+srv:// URI, got {scheme}://"
                )));
            }
        }
        DriverKind::Redis => {
            if !is_redis_scheme(&scheme) {
                return Err(QdxError::InvalidUri(format!(
                    "expected redis://, rediss://, valkey:// or valkeys:// URI, got {scheme}://"
                )));
            }
            validate_redis_uri(&parsed)?;
        }
        DriverKind::ClickHouse => {
            if !is_clickhouse_scheme(&scheme) {
                return Err(QdxError::InvalidUri(format!(
                    "expected clickhouse://, clickhouses://, http:// or https:// URI, got \
                     {scheme}://"
                )));
            }
        }
        DriverKind::Mysql | DriverKind::MariaDb => {
            if !is_mysql_scheme(driver, &scheme) {
                return Err(QdxError::InvalidUri(format!(
                    "expected {} URI, got {scheme}://",
                    mysql_uri_schemes(driver)
                )));
            }
        }
        // Kept exhaustive without `unreachable!`: the dispatch above already sent every
        // file-based driver to its own parser, and this arm reaches it again should that ever
        // change.
        DriverKind::Sqlite | DriverKind::DuckDb => return parse_file_uri(driver, raw_uri),
    }

    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| QdxError::InvalidUri("URI is missing a host".into()))?
        .to_string();

    let port = parsed.port();
    let database = match driver {
        // The path of a Redis URI is a numeric database index, not a name.
        DriverKind::Redis => redis_database_index(parsed.path())?,
        DriverKind::Postgres
        | DriverKind::Mongo
        | DriverKind::ClickHouse
        | DriverKind::Mysql
        | DriverKind::MariaDb => parsed
            .path()
            .trim_start_matches('/')
            .split('/')
            .next()
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        // Never reached: a file-based driver returned through `parse_file_uri` above.
        DriverKind::Sqlite | DriverKind::DuckDb => None,
    };

    let username = (!parsed.username().is_empty()).then(|| parsed.username().to_string());

    // `rediss://` and `valkeys://` turn TLS on, exactly like `mongodb+srv://`; so do
    // `clickhouses://` and `https://`.
    let scheme_tls_mode = match driver {
        DriverKind::Redis => redis_scheme_uses_tls(&scheme),
        DriverKind::ClickHouse => clickhouse_scheme_uses_tls(&scheme),
        _ => false,
    }
    .then_some(TlsMode::Require);
    let mut tls_mode = scheme_tls_mode;
    for (k, v) in parsed.query_pairs() {
        let key = k.to_ascii_lowercase();
        let val = v.to_ascii_lowercase();
        if key == "sslmode" || key == "ssl-mode" || key == "ssl_mode" {
            tls_mode = match val.as_str() {
                "disable" => Some(TlsMode::Disable),
                "prefer" | "allow" => Some(TlsMode::Prefer),
                "require" => Some(TlsMode::Require),
                // qdx has no CA-only level: never downgrade a verifying mode to the
                // unauthenticated `Require`, always take the stricter `VerifyFull`.
                "verify-ca" | "verify_ca" | "verify-full" | "verify_full" => {
                    Some(TlsMode::VerifyFull)
                }
                _ => None,
            };
        } else if (key == "tls" || key == "ssl") && val == "true" {
            tls_mode = Some(TlsMode::Require);
        } else if (key == "tls" || key == "ssl") && val == "false" {
            tls_mode = Some(TlsMode::Disable);
        }
    }
    // A Redis URI carries TLS in its scheme, so a query pair that says nothing usable
    // (`?sslmode=bogus`) must not turn the `rediss://` scheme back into plaintext.
    if scheme_tls_mode.is_some() && tls_mode.is_none() {
        tls_mode = scheme_tls_mode;
    }

    Ok(ParsedUriMetadata {
        host,
        port,
        database,
        username,
        tls_mode,
    })
}

/// Whether `scheme` is one a Redis profile connects with.
fn is_redis_scheme(scheme: &str) -> bool {
    matches!(scheme, "redis" | "rediss" | "valkey" | "valkeys")
}

/// Whether a Redis scheme encrypts the connection (`rediss://`, `valkeys://`).
fn redis_scheme_uses_tls(scheme: &str) -> bool {
    matches!(scheme, "rediss" | "valkeys")
}

/// Refuses the parts of a Redis URI qdx does not support, so nothing in it is silently
/// ignored: any fragment other than `#insecure` (the only one the client understands), a
/// fragment on a plaintext scheme, and `?protocol=resp3`, whose reply shapes (maps, sets,
/// doubles) differ from the RESP2 ones the driver decodes.
/// Whether `scheme` is one a ClickHouse profile connects with: its own `clickhouse(s)://`
/// forms or plain HTTP(S), which is the protocol the driver speaks either way.
fn is_clickhouse_scheme(scheme: &str) -> bool {
    matches!(scheme, "clickhouse" | "clickhouses" | "http" | "https")
}

/// Whether a ClickHouse scheme connects over TLS: `clickhouses://` and `https://`.
fn clickhouse_scheme_uses_tls(scheme: &str) -> bool {
    scheme == "clickhouses" || scheme == "https"
}

/// The schemes a MySQL or MariaDB profile connects with, for the errors that reject one.
fn mysql_uri_schemes(driver: DriverKind) -> &'static str {
    match driver {
        DriverKind::Mysql => "mysql://",
        _ => "mariadb:// or mysql://",
    }
}

/// Whether `scheme` is one a MySQL or MariaDB profile connects with. Both speak one protocol,
/// so a MariaDB profile accepts the `mysql://` URI every tool writes for it as well as its
/// own scheme; a MySQL profile keeps to `mysql://`, so a URI saved for MariaDB is not run
/// against a MySQL server by mistake.
fn is_mysql_scheme(driver: DriverKind, scheme: &str) -> bool {
    match driver {
        DriverKind::Mysql => scheme == "mysql",
        DriverKind::MariaDb => scheme == "mariadb" || scheme == "mysql",
        _ => false,
    }
}

fn validate_redis_uri(parsed: &Url) -> Result<()> {
    match (
        redis_scheme_uses_tls(&parsed.scheme().to_ascii_lowercase()),
        parsed.fragment(),
    ) {
        (true, None | Some("insecure")) => {}
        (true, Some(_)) => {
            return Err(QdxError::InvalidUri(
                "only '#insecure' is supported as a Redis URI fragment".into(),
            ));
        }
        (false, Some(_)) => {
            return Err(QdxError::InvalidUri(
                "'#insecure' requires a rediss:// or valkeys:// URI".into(),
            ));
        }
        (false, None) => {}
    }
    for (key, value) in parsed.query_pairs() {
        if key.eq_ignore_ascii_case("protocol")
            && !matches!(value.to_ascii_lowercase().as_str(), "2" | "resp2")
        {
            return Err(QdxError::InvalidUri(
                "Redis URI parameter 'protocol' must be resp2: RESP3 is not supported".into(),
            ));
        }
    }
    Ok(())
}

/// Database index named by the path of a Redis URI: `/0`, `/2`, ... (stored in canonical
/// decimal form), or `None` for no path at all, which connects to database 0.
fn redis_database_index(path: &str) -> Result<Option<String>> {
    let raw = path.strip_prefix('/').unwrap_or_default();
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(QdxError::InvalidUri(
            "Redis URI path must be a numeric database index such as /0 or /2".into(),
        ));
    }
    raw.parse::<u32>()
        .map(|index| Some(index.to_string()))
        .map_err(|_| QdxError::InvalidUri("Redis database index is out of range".into()))
}

/// In-memory database: it exists only for as long as a connection keeps it open.
const MEMORY_PATH: &str = ":memory:";

/// What a `sqlite://` URI may look like, for the errors that reject one.
const SQLITE_URI_HELP: &str =
    "expected sqlite:///path/to/database, sqlite://relative/path or sqlite://:memory:";

/// What a `duckdb://` URI may look like, for the errors that reject one.
const DUCKDB_URI_HELP: &str =
    "expected duckdb:///path/to/database.duckdb, duckdb://relative/path or duckdb://:memory:";

/// The scheme a file-based driver's URI is written with, the error listing what such a URI
/// may look like, and the engine's name for the errors that reject one.
fn file_uri_words(driver: DriverKind) -> (&'static str, &'static str, &'static str) {
    match driver {
        DriverKind::Sqlite => ("sqlite", SQLITE_URI_HELP, "SQLite"),
        DriverKind::DuckDb => ("duckdb", DUCKDB_URI_HELP, "DuckDB"),
        // A server driver has no file URI; it is named by its own scheme and refused as one.
        other => (other.as_str(), SQLITE_URI_HELP, "file-based"),
    }
}

/// Parses the URI of a file-based driver (`driver.is_file_based()`): a `sqlite://` or a
/// `duckdb://` URI, into the path of the database file it names.
///
/// Accepted forms: `scheme:///abs/path/db.sqlite`, `scheme://rel/path` (relative to the
/// working directory), `scheme://:memory:` and `scheme::memory:`. Nothing else about a URI is
/// honoured on purpose: credentials, a port, a query string and a fragment are refused rather
/// than silently dropped, and so is an engine's own `file:` URI syntax. The parameters of such
/// a URI (SQLite's `vfs`, `mode`, `cache`, `immutable`, ...) decide how a file is opened, and
/// DuckDB opens whatever file a path names, so none of them may reach an engine through a
/// profile.
///
/// The path comes back as `database`; `host` is the fixed placeholder `"local"`, and the TLS
/// mode is `Disable` because nothing travels over a network.
fn parse_file_uri(driver: DriverKind, raw_uri: &str) -> Result<ParsedUriMetadata> {
    let (scheme, help, engine) = file_uri_words(driver);
    let uri = raw_uri.trim();
    let (given, rest) = uri
        .split_once(':')
        .ok_or_else(|| QdxError::InvalidUri(help.into()))?;
    if !given.eq_ignore_ascii_case(scheme) {
        return Err(QdxError::InvalidUri(format!(
            "expected {scheme}:// URI for {engine}, got {given}://"
        )));
    }

    let path = if rest.eq_ignore_ascii_case(MEMORY_PATH) {
        MEMORY_PATH.to_string()
    } else if let Some(after_slashes) = rest.strip_prefix("//") {
        if after_slashes.eq_ignore_ascii_case(MEMORY_PATH) {
            MEMORY_PATH.to_string()
        } else {
            file_path_from_uri_tail(driver, after_slashes)?
        }
    } else {
        return Err(QdxError::InvalidUri(help.into()));
    };

    Ok(ParsedUriMetadata {
        host: "local".into(),
        port: None,
        database: Some(path),
        username: None,
        tls_mode: Some(TlsMode::Disable),
    })
}

/// The database file named by what follows the `//` of a file URI: an absolute path
/// (`scheme:///abs/path` keeps its leading slash), or a path relative to the working
/// directory (`scheme://rel/path`, `scheme://./rel.db`). The text is read as exactly that, a
/// file name, and never through the rules of a network URL: there a `?` or `#` would start a
/// query or a fragment, an `@` in the first segment credentials, and a `:` in it a port
/// (which would also drop the colon from the file name: `file:/tmp/x.db` reading back as
/// `file/tmp/x.db`). Each of those is refused in the position a URL would give it a meaning.
fn file_path_from_uri_tail(driver: DriverKind, tail: &str) -> Result<String> {
    let (_, _, engine) = file_uri_words(driver);
    let invalid = |detail: &str| QdxError::InvalidUri(format!("invalid {engine} URI: {detail}"));
    if tail.contains('?') {
        return Err(invalid(&format!(
            "{engine} URIs carry no query parameters: the engine's own URI and configuration \
             parameters are never passed through; give the plain path of the database file"
        )));
    }
    if tail.contains('#') {
        return Err(invalid(&format!("{engine} URIs carry no fragment")));
    }
    // Only the first segment of a relative path is where a URL would look for these; in an
    // absolute path, and after the first slash, both are ordinary bytes of a file name.
    let first_segment_end = tail.find('/').unwrap_or(tail.len());
    if !tail.starts_with('/') {
        let first_segment = &tail[..first_segment_end];
        if first_segment.contains('@') {
            return Err(invalid(&format!(
                "{engine} URIs carry no credentials (user:password@ is not supported)"
            )));
        }
        if first_segment.contains(':') {
            return Err(invalid(&format!("{engine} URIs carry no port")));
        }
    }

    // Spaces and non-ASCII bytes may arrive percent-encoded, as a URL would write them.
    let path = percent_decode_strict(tail).map_err(|detail| invalid(&detail))?;
    if path.is_empty() || path.ends_with('/') {
        return Err(invalid("the URI names no database file"));
    }
    if path.bytes().any(|byte| byte == 0) {
        return Err(invalid("the database path must not contain NUL bytes"));
    }
    if path
        .get(..5)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("file:"))
    {
        return Err(invalid(
            "URI filenames (`file:...`) are not supported; give the plain path of the database \
             file",
        ));
    }
    Ok(path)
}

/// Decodes the `%XX` escapes of `value`. A `%` that starts no escape is kept as written (the
/// URL parser already accepted it); bytes that do not decode to valid UTF-8 are refused, since
/// qdx could not carry such a file name in a profile.
fn percent_decode_strict(value: &str) -> std::result::Result<String, String> {
    if !value.contains('%') {
        return Ok(value.to_string());
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes.get(i..i + 3) {
            Some([b'%', hi, lo]) => match (sqlite_hex_digit(*hi), sqlite_hex_digit(*lo)) {
                (Some(hi), Some(lo)) => {
                    out.push(hi * 16 + lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            _ => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out)
        .map_err(|_| "the database path does not decode to valid UTF-8".to_string())
}

fn sqlite_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
/// The `sqlite://` URI naming the database file `path`; see [`build_file_uri`].
fn build_sqlite_uri(path: &str) -> Result<SecretString> {
    build_file_uri(DriverKind::Sqlite, path)
}

/// The URI of a file-based driver that names the database file `path`, whatever form it takes
/// (absolute, relative, or `:memory:`). The URI is parsed again before it is returned, so a
/// path that would not survive the round trip (`?`, `#`, a `:` or `@` in the first segment of
/// a relative path, a leading `file:` ...) is refused here instead of naming a different file
/// than the one asked for.
fn build_file_uri(driver: DriverKind, path: &str) -> Result<SecretString> {
    let (scheme, _, _) = file_uri_words(driver);
    let uri = format!("{scheme}://{path}");
    match parse_file_uri(driver, &uri) {
        Ok(parsed) if parsed.database.as_deref() == Some(path) => Ok(SecretString::new(uri)),
        _ => Err(QdxError::InvalidUri(format!(
            "the database path {path:?} cannot be written as a {scheme}:// URI: use an absolute \
             path, a plain relative path, or :memory:"
        ))),
    }
}

/// The name DuckDB gives the database a stored path names: `memory` for the in-memory
/// database, otherwise the file name without its last extension (`/data/probe.duckdb` is the
/// database `probe`), which is what `duckdb_databases()` lists it under.
fn duckdb_database_name(path: &str) -> String {
    if path.eq_ignore_ascii_case(MEMORY_PATH) {
        return "memory".to_string();
    }
    let file = path.rsplit('/').next().unwrap_or(path);
    match file.rsplit_once('.') {
        // A dot file (`.db`) or a bare dot has no extension to strip.
        Some((stem, _)) if !stem.is_empty() && !stem.starts_with('.') => stem.to_string(),
        _ => file.to_string(),
    }
}

/// Canonical query pair that makes a connection URI carry `tls_mode` for `driver`:
/// `sslmode=<mode>` for PostgreSQL, `ssl-mode=<mode>` for MySQL and MariaDB (the parameter
/// their own tools use), and `tls=true|false` for MongoDB. MongoDB `Prefer` has no canonical
/// pair (returns `None`), so existing `tls`/`ssl` pairs are kept as saved. A Redis or
/// ClickHouse URI carries the mode in its scheme instead, so it never gets a pair, and a
/// file-based driver has no transport to encrypt at all.
fn tls_query_pair(driver: DriverKind, tls_mode: TlsMode) -> Option<(&'static str, &'static str)> {
    match (driver, tls_mode) {
        (DriverKind::Postgres, mode) => Some(("sslmode", mode.as_str())),
        (DriverKind::Mysql | DriverKind::MariaDb, mode) => Some(("ssl-mode", mode.as_str())),
        (DriverKind::Mongo, TlsMode::Disable) => Some(("tls", "false")),
        (DriverKind::Mongo, TlsMode::Require | TlsMode::VerifyFull) => Some(("tls", "true")),
        (DriverKind::Mongo, TlsMode::Prefer)
        | (DriverKind::Redis | DriverKind::Sqlite | DriverKind::ClickHouse | DriverKind::DuckDb, _) => {
            None
        }
    }
}

/// Returns `true` for the query keys that select the TLS mode for `driver` and are therefore
/// owned by [`TlsMode`] instead of being preserved. Certificate parameters such as
/// `sslrootcert`, `sslcert`, `sslkey` or `tlsCAFile` are never matched.
fn is_tls_mode_query_key(driver: DriverKind, key: &str) -> bool {
    let libpq_hint = ["sslmode", "ssl-mode", "ssl_mode"]
        .iter()
        .any(|known| key.eq_ignore_ascii_case(known));
    let tls_hint = key.eq_ignore_ascii_case("tls") || key.eq_ignore_ascii_case("ssl");
    match driver {
        DriverKind::Postgres => libpq_hint,
        // A Redis URI is read with every hint; the mode is then written into its scheme and
        // fragment, so the hints themselves are always dropped rather than left to disagree.
        // A ClickHouse URI is read the same way: its mode is written into its scheme.
        DriverKind::Redis | DriverKind::ClickHouse => libpq_hint || tls_hint,
        // MySQL tools write `ssl-mode`, but `sslmode` and `tls` are read too, so all three
        // belong to `TlsMode` and are replaced by the canonical pair.
        DriverKind::Mysql | DriverKind::MariaDb => libpq_hint || tls_hint,
        DriverKind::Mongo => tls_hint,
        // A file-based URI has no query at all, so no key of one belongs to `TlsMode`.
        DriverKind::Sqlite | DriverKind::DuckDb => false,
    }
}

/// Makes a Redis URI carry `tls_mode` in its scheme and fragment: the scheme says whether the
/// connection is encrypted and `#insecure` says whether the server certificate is verified.
/// `Require` encrypts without authenticating the server (the usual self-signed deployment),
/// `VerifyFull` verifies the certificate chain and host name, `Disable` is plaintext, and
/// `valkey(s)://` is written back in its canonical `redis(s)://` form. `Prefer` keeps whatever
/// the URI already says, as it does for every other parameter.
fn rewrite_redis_tls(parsed: &mut Url, tls_mode: TlsMode) {
    let (encrypted, fragment) = match tls_mode {
        TlsMode::Prefer => return,
        TlsMode::Disable => (false, None),
        TlsMode::Require => (true, Some("insecure")),
        TlsMode::VerifyFull => (true, None),
    };
    let _ = parsed.set_scheme(if encrypted { "rediss" } else { "redis" });
    parsed.set_fragment(fragment);
}

/// Whether a Redis URI already carries `tls_mode` in its scheme and fragment, so that applying
/// the mode again would only re-serialize it. The other drivers carry it in a query pair, which
/// the caller looks for itself.
fn redis_uri_carries_tls_mode(driver: DriverKind, parsed: &Url, tls_mode: TlsMode) -> bool {
    if driver != DriverKind::Redis {
        return true;
    }
    let encrypted = redis_scheme_uses_tls(&parsed.scheme().to_ascii_lowercase());
    match tls_mode {
        TlsMode::Prefer => true,
        TlsMode::Disable => !encrypted && parsed.fragment().is_none(),
        TlsMode::Require => encrypted && parsed.fragment() == Some("insecure"),
        TlsMode::VerifyFull => encrypted && parsed.fragment().is_none(),
    }
}

/// Rewrites the query of `parsed` so the URI carries `tls_mode` for `driver`: every non-TLS
/// pair is kept in order, existing TLS mode pairs are dropped and the canonical pair from
/// [`tls_query_pair`] is appended. `(MongoDB, Prefer)` has no canonical pair, so its existing
/// `tls`/`ssl` pairs are kept rather than silently adding or removing TLS. A Redis URI has no
/// pair at all (its scheme and fragment are rewritten instead), and neither has a ClickHouse
/// URI (its scheme is rewritten instead). MySQL and MariaDB have a pair for every mode.
fn rewrite_tls_query(driver: DriverKind, parsed: &mut Url, tls_mode: TlsMode) {
    match driver {
        DriverKind::Redis => rewrite_redis_tls(parsed, tls_mode),
        DriverKind::ClickHouse => rewrite_clickhouse_tls(parsed, tls_mode),
        _ => {}
    }
    let keep_tls_pairs = matches!((driver, tls_mode), (DriverKind::Mongo, TlsMode::Prefer));
    let preserved_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| keep_tls_pairs || !is_tls_mode_query_key(driver, k))
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let tls_pair = tls_query_pair(driver, tls_mode);

    parsed.set_query(None);
    if preserved_pairs.is_empty() && tls_pair.is_none() {
        return;
    }

    let mut qp = parsed.query_pairs_mut();
    for (k, v) in preserved_pairs {
        qp.append_pair(&k, &v);
    }
    if let Some((key, value)) = tls_pair {
        qp.append_pair(key, value);
    }
}

/// Normalizes a connection URI so the driver's own URI parsing always agrees with `tls_mode`
/// (`sslmode=<mode>` for PostgreSQL, `tls=true|false` for MongoDB, the scheme and `#insecure`
/// fragment for Redis, the `clickhouse:` / `clickhouses:` scheme for ClickHouse,
/// `ssl-mode=<mode>` for MySQL and MariaDB) while every
/// other query parameter (certificate paths, `channel_binding`, `authSource`, `replicaSet`,
/// ...) is preserved. A URI that cannot be parsed is returned unchanged (trimmed).
fn apply_tls_mode_to_uri(driver: DriverKind, uri: &str, tls_mode: TlsMode) -> SecretString {
    let trimmed = uri.trim();
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return SecretString::new(trimmed.to_string());
    };

    // Nothing to append, no TLS pair present, and the scheme already right: the URI is
    // normalized, keep it verbatim.
    if tls_query_pair(driver, tls_mode).is_none()
        && !parsed
            .query_pairs()
            .any(|(k, _)| is_tls_mode_query_key(driver, &k))
        && redis_uri_carries_tls_mode(driver, &parsed, tls_mode)
        && clickhouse_uri_carries_tls_mode(driver, &parsed, tls_mode)
    {
        return SecretString::new(trimmed.to_string());
    }

    rewrite_tls_query(driver, &mut parsed, tls_mode);
    SecretString::new(parsed.to_string())
}

/// Makes a ClickHouse URI carry `tls_mode` in its scheme, within the family it is written
/// in: `Require` and `VerifyFull` encrypt (`clickhouses://`, or `https://` for a URI written
/// as HTTP(S)), `Disable` is plaintext (`clickhouse://` / `http://`), and `Prefer` keeps
/// whatever the URI already says. Whether the server certificate is verified is read from the
/// profile's mode by the driver, never from the URI.
fn rewrite_clickhouse_tls(parsed: &mut Url, tls_mode: TlsMode) {
    let encrypted = match tls_mode {
        TlsMode::Prefer => return,
        TlsMode::Disable => false,
        TlsMode::Require | TlsMode::VerifyFull => true,
    };
    let current = parsed.scheme().to_ascii_lowercase();
    let base = if current == "http" || current == "https" {
        "http"
    } else {
        "clickhouse"
    };
    let scheme = if encrypted {
        format!("{base}s")
    } else {
        base.to_string()
    };
    let _ = parsed.set_scheme(&scheme);
}

/// Whether a ClickHouse URI already carries `tls_mode` in its scheme, so that applying the
/// mode again would only re-serialize it (see [`rewrite_clickhouse_tls`]). The other drivers
/// carry it in a query pair, which the caller looks for itself.
fn clickhouse_uri_carries_tls_mode(driver: DriverKind, parsed: &Url, tls_mode: TlsMode) -> bool {
    if driver != DriverKind::ClickHouse {
        return true;
    }
    let encrypted = clickhouse_scheme_uses_tls(&parsed.scheme().to_ascii_lowercase());
    match tls_mode {
        TlsMode::Prefer => true,
        TlsMode::Disable => !encrypted,
        TlsMode::Require | TlsMode::VerifyFull => encrypted,
    }
}

/// Builds a connection URI from individual form fields for local testing or keychain storage.
///
/// A file-based driver needs nothing but the database path: it is read from `database`, or
/// from `host` when the form kept it there (`"local"` being the placeholder a parsed URI
/// stores, never a file name), and host, port, credentials and TLS play no part.
pub fn build_uri_from_fields(
    driver: DriverKind,
    host: &str,
    port: Option<u16>,
    database: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    tls_mode: TlsMode,
) -> Result<SecretString> {
    if driver.is_file_based() {
        let path = database
            .map(str::trim)
            .filter(|path| !path.is_empty())
            .or_else(|| Some(host.trim()))
            .filter(|path| !path.is_empty() && *path != "local")
            .ok_or_else(|| QdxError::InvalidUri("database path must not be empty".into()))?;
        return build_file_uri(driver, path);
    }

    let host = host.trim();
    if host.is_empty() {
        return Err(QdxError::InvalidUri("host must not be empty".into()));
    }

    // A Redis URI says nothing about TLS in a query pair: `rediss://` encrypts and `#insecure`
    // skips certificate verification, so both come straight from `tls_mode`.
    let (scheme, fragment) = match driver {
        DriverKind::Postgres => ("postgres", None),
        DriverKind::Mongo => ("mongodb", None),
        DriverKind::Redis => match tls_mode {
            TlsMode::Require => ("rediss", Some("insecure")),
            TlsMode::VerifyFull => ("rediss", None),
            TlsMode::Prefer | TlsMode::Disable => ("redis", None),
        },
        // A ClickHouse URI is built in its own scheme: `clickhouses://` encrypts, and the
        // profile's mode says whether the certificate is verified.
        DriverKind::ClickHouse => match tls_mode {
            TlsMode::Require | TlsMode::VerifyFull => ("clickhouses", None),
            TlsMode::Prefer | TlsMode::Disable => ("clickhouse", None),
        },
        // A MySQL URI is written in `mysql://`, a MariaDB URI in its own `mariadb://`. Both
        // keep their profile's TLS mode in a query pair, so the scheme never changes with it.
        DriverKind::Mysql => ("mysql", None),
        DriverKind::MariaDb => ("mariadb", None),
        // Never reached: a file-based driver built its URI from the path alone above.
        DriverKind::Sqlite | DriverKind::DuckDb => ("sqlite", None),
    };

    let mut url = Url::parse(&format!("{scheme}://{host}"))
        .map_err(|err| QdxError::InvalidUri(err.to_string()))?;

    if let Some(p) = port {
        url.set_port(Some(p))
            .map_err(|()| QdxError::InvalidUri(format!("invalid port {p}")))?;
    }

    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
        url.set_username(user)
            .map_err(|()| QdxError::InvalidUri("invalid username".into()))?;
    }
    // Redis authenticates with a password alone (`redis://:password@host`) more often than
    // with a username, so for it the password is kept even when the username is blank.
    if let Some(pass) = password.filter(|p| !p.is_empty())
        && (driver == DriverKind::Redis || !url.username().is_empty())
    {
        url.set_password(Some(pass))
            .map_err(|()| QdxError::InvalidUri("invalid password".into()))?;
    }

    if let Some(db) = database.map(str::trim).filter(|d| !d.is_empty()) {
        url.set_path(&format!("/{db}"));
    }

    if let Some(fragment) = fragment {
        url.set_fragment(Some(fragment));
    }

    if let Some((key, value)) = tls_query_pair(driver, tls_mode) {
        url.query_pairs_mut().append_pair(key, value);
    }

    Ok(SecretString::new(url.to_string()))
}

/// Rewrites the database path segment of a connection URI in memory while preserving
/// host, port, credentials, TLS parameters, and (for MongoDB) authentication database.
/// For Redis the segment is the numeric database index, and nothing but an index is accepted.
/// A file-based driver has one database per URI: the override is the path of another file.
/// `main` (the default schema every SQLite and DuckDB database has) names the database
/// already connected to, and so does the name DuckDB gives that database (see
/// [`duckdb_database_name`]), so that picking the one database a DuckDB file holds from a
/// list of its databases opens that file again instead of a new one of the same name.
pub fn with_uri_database(
    driver: DriverKind,
    raw_uri: &str,
    database: &str,
) -> Result<SecretString> {
    let db = database.trim();
    if db.is_empty() {
        return Err(QdxError::InvalidUri(
            "database name must not be empty".into(),
        ));
    }
    if driver.is_file_based() {
        let connected = parse_file_uri(driver, raw_uri)
            .ok()
            .and_then(|parsed| parsed.database)
            .is_some_and(|path| {
                db.eq_ignore_ascii_case("main")
                    || (driver == DriverKind::DuckDb
                        && db.eq_ignore_ascii_case(&duckdb_database_name(&path)))
            });
        if connected {
            return Ok(SecretString::new(raw_uri.trim().to_string()));
        }
        return build_file_uri(driver, db);
    }
    // The override names a database index (`0`, `2`), never a name; it is written in canonical
    // decimal form so `"0"` and `"007"` cannot pass as two different databases.
    let db = match driver {
        DriverKind::Redis => redis_database_index(&format!("/{db}"))?.unwrap_or_default(),
        // The file-based arm returned above; reaching this far, the override is a plain name.
        DriverKind::Postgres
        | DriverKind::Mongo
        | DriverKind::Sqlite
        | DriverKind::DuckDb
        | DriverKind::ClickHouse
        | DriverKind::Mysql
        | DriverKind::MariaDb => db.to_string(),
    };

    let mut parsed =
        Url::parse(raw_uri.trim()).map_err(|err| QdxError::InvalidUri(err.to_string()))?;

    if driver == DriverKind::Mongo && !parsed.username().is_empty() {
        let has_auth_source = parsed
            .query_pairs()
            .any(|(k, _)| k.eq_ignore_ascii_case("authsource"));
        if !has_auth_source {
            let orig_db = parsed
                .path()
                .trim_start_matches('/')
                .split('/')
                .next()
                .filter(|s| !s.is_empty())
                .map(ToString::to_string);
            let auth_db = orig_db.unwrap_or_else(|| "admin".to_string());
            if auth_db != db {
                parsed.query_pairs_mut().append_pair("authSource", &auth_db);
            }
        }
    }

    parsed
        .path_segments_mut()
        .map_err(|()| QdxError::InvalidUri("URI cannot carry a database path segment".into()))?
        .clear()
        .push(&db);

    Ok(SecretString::new(parsed.to_string()))
}

/// Rebuilds a connection URI from edited form fields by editing the saved URI in place, so
/// every non-TLS query parameter (certificate paths, `channel_binding`, MongoDB `authSource` /
/// `replicaSet`, ...) survives and `tls_mode` is re-applied. The saved password is kept when
/// `new_password` is omitted or blank. Only when no usable URI exists for `driver` is the
/// URI rebuilt from the fields alone.
#[expect(
    clippy::too_many_arguments,
    reason = "reconstructs connection URI from individual form fields while preserving saved secret"
)]
pub fn update_uri_preserving_password(
    driver: DriverKind,
    existing_uri: &str,
    host: &str,
    port: Option<u16>,
    database: Option<&str>,
    username: Option<&str>,
    new_password: Option<&str>,
    tls_mode: TlsMode,
) -> Result<SecretString> {
    if driver.is_file_based() {
        // There are no parameters to preserve: the URI is the path. An empty path keeps the
        // saved URI, as a blank password does for the other drivers.
        return match database.map(str::trim).filter(|path| !path.is_empty()) {
            Some(path) => build_file_uri(driver, path),
            None => {
                let trimmed = existing_uri.trim();
                if parse_file_uri(driver, trimmed).is_ok() {
                    Ok(SecretString::new(trimmed.to_string()))
                } else {
                    Err(QdxError::InvalidUri(
                        "database path must not be empty".into(),
                    ))
                }
            }
        };
    }

    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return Err(QdxError::InvalidUri("host must not be empty".into()));
    }
    let new_password = new_password.filter(|p| !p.is_empty());

    let scheme_matches = |scheme: &str| match driver {
        DriverKind::Postgres => scheme == "postgres" || scheme == "postgresql",
        DriverKind::Mongo => scheme == "mongodb" || scheme == "mongodb+srv",
        DriverKind::Redis => is_redis_scheme(scheme),
        DriverKind::ClickHouse => is_clickhouse_scheme(scheme),
        DriverKind::Mysql | DriverKind::MariaDb => is_mysql_scheme(driver, scheme),
        DriverKind::Sqlite | DriverKind::DuckDb => {
            scheme.eq_ignore_ascii_case(file_uri_words(driver).0)
        }
    };
    let Some(mut parsed) = Url::parse(existing_uri.trim())
        .ok()
        .filter(|parsed| scheme_matches(&parsed.scheme().to_ascii_lowercase()))
    else {
        return build_uri_from_fields(
            driver,
            trimmed_host,
            port,
            database,
            username,
            new_password,
            tls_mode,
        );
    };
    let scheme = parsed.scheme().to_ascii_lowercase();

    parsed
        .set_host(Some(trimmed_host))
        .map_err(|err| QdxError::InvalidUri(err.to_string()))?;

    if scheme != "mongodb+srv" {
        parsed
            .set_port(port)
            .map_err(|()| QdxError::InvalidUri("invalid port".into()))?;
    }

    match username.map(str::trim).filter(|u| !u.is_empty()) {
        Some(user) => {
            parsed
                .set_username(user)
                .map_err(|()| QdxError::InvalidUri("invalid username".into()))?;
            if let Some(pw) = new_password {
                parsed
                    .set_password(Some(pw))
                    .map_err(|()| QdxError::InvalidUri("invalid password".into()))?;
            }
        }
        None => {
            let _ = parsed.set_username("");
            // A Redis password stands on its own (`redis://:password@host`), so a blank
            // username keeps the saved one and a new one still replaces it.
            match (driver, new_password) {
                (DriverKind::Redis, Some(pw)) => {
                    parsed
                        .set_password(Some(pw))
                        .map_err(|()| QdxError::InvalidUri("invalid password".into()))?;
                }
                (DriverKind::Redis, None) => {}
                _ => {
                    let _ = parsed.set_password(None);
                }
            }
        }
    }

    if let Some(db) = database.map(str::trim).filter(|d| !d.is_empty()) {
        parsed
            .path_segments_mut()
            .map_err(|()| QdxError::InvalidUri("URI cannot carry a database path segment".into()))?
            .clear()
            .push(db);
    } else {
        parsed.set_path("");
    }

    rewrite_tls_query(driver, &mut parsed, tls_mode);

    Ok(SecretString::new(parsed.to_string()))
}

/// Request payload for adding a new connection profile.
#[derive(Debug, Clone)]
pub struct AddProfileRequest {
    pub name: String,
    pub driver: DriverKind,
    pub uri: SecretString,
    pub env: EnvironmentTag,
    /// When `None`, `Prod` automatically defaults to `readonly = true` and `Local`/`Staging`
    /// default to `readonly = false`.
    pub readonly: Option<bool>,
    pub show_all_databases: bool,
    pub tls_mode: Option<TlsMode>,
    pub replace: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProfileManifest {
    #[serde(default = "current_manifest_version")]
    version: u32,
    /// Schema version of the profile table. The field is absent (`0`) in every manifest written
    /// before the fail-closed TLS default existed, which marks the manifest for the one-time
    /// [`ProfileStore::migrate_legacy_tls_defaults`] upgrade on first load.
    #[serde(default)]
    pub manifest_version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, ConnectionProfile>,
}

impl Default for ProfileManifest {
    fn default() -> Self {
        Self {
            version: CURRENT_MANIFEST_VERSION,
            manifest_version: CURRENT_MANIFEST_VERSION,
            profiles: BTreeMap::new(),
        }
    }
}

/// Current schema version of `connections.toml`.
const CURRENT_MANIFEST_VERSION: u32 = 1;

fn current_manifest_version() -> u32 {
    CURRENT_MANIFEST_VERSION
}

/// Returns the local `qdx` config directory (`$QDX_CONFIG_DIR` or platform config dir + `qdx`).
pub fn default_config_dir() -> Result<PathBuf> {
    if let Ok(custom) = std::env::var("QDX_CONFIG_DIR")
        && !custom.trim().is_empty()
    {
        return Ok(PathBuf::from(custom));
    }
    let base = dirs::config_dir()
        .ok_or_else(|| QdxError::Config("could not determine platform config directory".into()))?;
    Ok(base.join("qdx"))
}

/// Persistent TOML profile store paired with an OS keychain [`SecretStore`].
pub struct ProfileStore {
    manifest_path: PathBuf,
    secrets: Arc<dyn SecretStore>,
    in_memory: Option<std::sync::RwLock<ProfileManifest>>,
}

impl ProfileStore {
    /// Creates a store rooted at `$QDX_CONFIG_DIR/connections.toml` (or
    /// `dirs::config_dir()/qdx/connections.toml`, reading legacy `profiles.toml` if present)
    /// backed by the OS keychain. A legacy manifest is upgraded to the fail-closed TLS default
    /// the first time it is loaded.
    pub fn default_store() -> Result<Self> {
        let dir = default_config_dir()?;
        let primary = dir.join("connections.toml");
        let legacy = dir.join("profiles.toml");
        let manifest_path = if !primary.exists() && legacy.exists() {
            // Migrate legacy profiles.toml on first save to connections.toml while reading it now.
            if let Ok(raw) = fs::read(&legacy) {
                let _ = write_private_file(&primary, &raw);
            }
            primary
        } else {
            primary
        };
        Ok(Self {
            manifest_path,
            secrets: Arc::new(VaultSecretStore::new(
                dir.join("vault.enc"),
                Arc::new(OsKeychainStore::new()),
            )),
            in_memory: None,
        })
    }

    /// Creates a store with an explicit manifest path and secret store (for tests or isolated runs).
    #[must_use]
    pub fn with_path_and_secrets(manifest_path: PathBuf, secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            manifest_path,
            secrets,
            in_memory: None,
        }
    }

    /// Creates a strictly in-memory profile store with no disk or OS keychain interaction.
    #[must_use]
    pub fn in_memory(secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            manifest_path: PathBuf::from("in-memory-connections.toml"),
            secrets,
            in_memory: Some(std::sync::RwLock::new(ProfileManifest::default())),
        }
    }

    /// Creates an in-memory profile store pre-populated with profiles (for headless YAML serving).
    #[must_use]
    pub fn from_in_memory_profiles(
        profiles: BTreeMap<String, ConnectionProfile>,
        secrets: Arc<dyn SecretStore>,
    ) -> Self {
        Self {
            manifest_path: PathBuf::from("in-memory-connections.toml"),
            secrets,
            in_memory: Some(std::sync::RwLock::new(ProfileManifest {
                profiles,
                ..ProfileManifest::default()
            })),
        }
    }

    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    /// Directory containing this store's `connections.toml` and companion local stores.
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        self.manifest_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
    }

    /// Exposes the underlying secret store so local MCP tokens can live strictly in the OS keychain.
    #[must_use]
    pub fn secret_store(&self) -> &Arc<dyn SecretStore> {
        &self.secrets
    }

    pub fn list_profiles(&self) -> Result<Vec<ConnectionProfile>> {
        let manifest = self.load_manifest()?;
        Ok(manifest.profiles.into_values().collect())
    }

    pub fn get_profile(&self, name: &str) -> Result<ConnectionProfile> {
        let manifest = self.load_manifest()?;
        manifest
            .profiles
            .get(name)
            .cloned()
            .ok_or_else(|| QdxError::ProfileNotFound(name.to_string()))
    }

    /// Adds (or replaces when `req.replace` is true) a connection profile.
    /// The secret URI is written to the OS keychain BEFORE the TOML manifest is updated.
    pub fn add_profile(&self, req: AddProfileRequest) -> Result<ConnectionProfile> {
        validate_profile_name(&req.name)?;
        let parsed = parse_connection_uri(req.driver, req.uri.expose())?;
        let mut manifest = self.load_manifest()?;

        if !req.replace && manifest.profiles.contains_key(&req.name) {
            return Err(QdxError::ProfileAlreadyExists(req.name));
        }

        let old_secret_key = manifest
            .profiles
            .get(&req.name)
            .map(|p| p.secret_key.clone());

        let secret_key = old_secret_key
            .clone()
            .unwrap_or_else(|| format!("profile:{}:{}", req.name, Uuid::new_v4()));

        let now = Utc::now();
        let created_at = manifest
            .profiles
            .get(&req.name)
            .map_or(now, |existing| existing.created_at);
        let readonly = req.readonly.unwrap_or(req.env == EnvironmentTag::Prod);
        // Explicit request flag > URI parameter > fail-closed environment default. A
        // file-based driver reads a local file: there is no transport to encrypt, so no flag
        // or environment can give it a TLS mode.
        let tls_mode = if req.driver.is_file_based() {
            TlsMode::Disable
        } else {
            req.tls_mode
                .or(parsed.tls_mode)
                .unwrap_or_else(|| TlsMode::default_for_env(req.env))
        };
        // The drivers take the TLS decision from the URI, so make it carry the effective mode.
        let secret_uri = apply_tls_mode_to_uri(req.driver, req.uri.expose(), tls_mode);

        // Store secret strictly in the keychain before persisting non-secret TOML metadata.
        self.secrets.set_secret(&secret_key, &secret_uri)?;

        let profile = ConnectionProfile {
            name: req.name.clone(),
            driver: req.driver,
            env: req.env,
            readonly,
            show_all_databases: req.show_all_databases,
            host: parsed.host,
            port: parsed.port,
            database: parsed.database,
            username: parsed.username,
            tls_mode,
            secret_key: secret_key.clone(),
            remote: None,
            created_at,
            updated_at: now,
        };

        manifest.profiles.insert(req.name, profile.clone());
        if let Err(err) = self.save_manifest(&manifest) {
            if old_secret_key.is_none() {
                let _ = self.secrets.delete_secret(&secret_key);
            }
            return Err(err);
        }

        Ok(profile)
    }

    pub fn remove_profile(&self, name: &str) -> Result<ConnectionProfile> {
        let mut manifest = self.load_manifest()?;
        let removed = manifest
            .profiles
            .remove(name)
            .ok_or_else(|| QdxError::ProfileNotFound(name.to_string()))?;
        self.secrets.delete_secret(&removed.secret_key)?;
        self.save_manifest(&manifest)?;
        Ok(removed)
    }

    /// Updates an existing connection profile (including optional rename), storing the updated
    /// secret in the vault before persisting non-secret TOML metadata.
    pub fn update_profile(
        &self,
        original_name: &str,
        req: AddProfileRequest,
    ) -> Result<ConnectionProfile> {
        validate_profile_name(&req.name)?;
        let parsed = parse_connection_uri(req.driver, req.uri.expose())?;
        let mut manifest = self.load_manifest()?;

        let existing = manifest
            .profiles
            .get(original_name)
            .cloned()
            .ok_or_else(|| QdxError::ProfileNotFound(original_name.to_string()))?;

        if req.name != original_name && manifest.profiles.contains_key(&req.name) {
            return Err(QdxError::ProfileAlreadyExists(req.name));
        }

        // Explicit request flag > URI parameter > fail-closed environment default, except
        // for a file-based driver, which never has a TLS mode.
        let tls_mode = if req.driver.is_file_based() {
            TlsMode::Disable
        } else {
            req.tls_mode
                .or(parsed.tls_mode)
                .unwrap_or_else(|| TlsMode::default_for_env(req.env))
        };
        // The drivers take the TLS decision from the URI, so make it carry the effective mode.
        let secret_uri = apply_tls_mode_to_uri(req.driver, req.uri.expose(), tls_mode);

        self.secrets.set_secret(&existing.secret_key, &secret_uri)?;

        let profile = ConnectionProfile {
            name: req.name.clone(),
            driver: req.driver,
            env: req.env,
            readonly: req.readonly.unwrap_or(existing.readonly),
            show_all_databases: req.show_all_databases,
            host: parsed.host,
            port: parsed.port,
            database: parsed.database,
            username: parsed.username,
            tls_mode,
            secret_key: existing.secret_key,
            remote: existing.remote,
            created_at: existing.created_at,
            updated_at: Utc::now(),
        };

        if req.name != original_name {
            manifest.profiles.remove(original_name);
        }
        manifest.profiles.insert(req.name, profile.clone());
        self.save_manifest(&manifest)?;
        Ok(profile)
    }

    /// Creates an independent duplicate of an existing profile (with its own vault secret entry).
    pub fn duplicate_profile(&self, source_name: &str) -> Result<ConnectionProfile> {
        let source = self.get_profile(source_name)?;
        let secret = self.resolve_secret(source_name)?;
        let manifest = self.load_manifest()?;
        let copy_name = next_copy_profile_name(&source.name, &manifest.profiles)?;

        self.add_profile(AddProfileRequest {
            name: copy_name,
            driver: source.driver,
            uri: secret,
            env: source.env,
            readonly: Some(source.readonly),
            show_all_databases: source.show_all_databases,
            tls_mode: Some(source.tls_mode),
            replace: false,
        })
    }

    pub fn set_readonly(&self, name: &str, readonly: bool) -> Result<ConnectionProfile> {
        let mut manifest = self.load_manifest()?;
        let profile = manifest
            .profiles
            .get_mut(name)
            .ok_or_else(|| QdxError::ProfileNotFound(name.to_string()))?;
        profile.readonly = readonly;
        profile.updated_at = Utc::now();
        let updated = profile.clone();
        self.save_manifest(&manifest)?;
        Ok(updated)
    }

    pub fn set_show_all_databases(
        &self,
        name: &str,
        show_all_databases: bool,
    ) -> Result<ConnectionProfile> {
        let mut manifest = self.load_manifest()?;
        let profile = manifest
            .profiles
            .get_mut(name)
            .ok_or_else(|| QdxError::ProfileNotFound(name.to_string()))?;
        profile.show_all_databases = show_all_databases;
        profile.updated_at = Utc::now();
        let updated = profile.clone();
        self.save_manifest(&manifest)?;
        Ok(updated)
    }

    pub fn resolve_secret(&self, name: &str) -> Result<SecretString> {
        let profile = self.get_profile(name)?;
        self.secrets
            .get_secret(&profile.secret_key)?
            .ok_or_else(|| {
                QdxError::Keychain(format!(
                    "no credential found in OS keychain for profile '{name}'"
                ))
            })
    }

    fn load_manifest(&self) -> Result<ProfileManifest> {
        if let Some(mem) = &self.in_memory {
            let guard = mem
                .read()
                .map_err(|_| QdxError::Config("in-memory profile store lock poisoned".into()))?;
            return Ok(ProfileManifest {
                version: guard.version,
                manifest_version: guard.manifest_version,
                profiles: guard.profiles.clone(),
            });
        }
        if !self.manifest_path.exists() {
            return Ok(ProfileManifest::default());
        }
        let raw = fs::read_to_string(&self.manifest_path)?;
        let mut manifest: ProfileManifest =
            toml::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))?;
        if manifest.manifest_version < CURRENT_MANIFEST_VERSION {
            self.migrate_legacy_tls_defaults(&mut manifest)?;
            // Persisted together with the upgrade, so it runs exactly once and an explicit
            // `prefer` chosen afterwards is left alone.
            manifest.manifest_version = CURRENT_MANIFEST_VERSION;
            self.save_manifest(&manifest)?;
        }
        Ok(manifest)
    }

    /// Moves every profile that still carries the old implicit `prefer` default to
    /// [`TlsMode::default_for_env`] and makes its vaulted URI carry that mode, so the
    /// fail-closed rule of `add_profile` also reaches profiles saved before it existed
    /// (including a `profiles.toml` copied verbatim by [`Self::default_store`]).
    ///
    /// A profile whose credential is missing from the secret store (it cannot connect anyway)
    /// only has its metadata moved; `update_profile` writes the mode into the URI once one is.
    fn migrate_legacy_tls_defaults(&self, manifest: &mut ProfileManifest) -> Result<()> {
        for profile in manifest.profiles.values_mut() {
            if profile.tls_mode != TlsMode::Prefer {
                continue;
            }
            let tls_mode = TlsMode::default_for_env(profile.env);
            if !profile.secret_key.is_empty()
                && let Some(uri) = self.secrets.get_secret(&profile.secret_key)?
            {
                let migrated = apply_tls_mode_to_uri(profile.driver, uri.expose(), tls_mode);
                self.secrets.set_secret(&profile.secret_key, &migrated)?;
            }
            profile.tls_mode = tls_mode;
        }
        Ok(())
    }

    fn save_manifest(&self, manifest: &ProfileManifest) -> Result<()> {
        if let Some(mem) = &self.in_memory {
            let mut guard = mem
                .write()
                .map_err(|_| QdxError::Config("in-memory profile store lock poisoned".into()))?;
            guard.version = manifest.version;
            guard.manifest_version = manifest.manifest_version;
            guard.profiles = manifest.profiles.clone();
            return Ok(());
        }
        let encoded =
            toml::to_string_pretty(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.manifest_path, encoded.as_bytes())
    }
}

/// Outcome of a [`transfer_profile`] call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileTransferReport {
    pub source_name: String,
    pub destination_name: String,
    /// Number of secret entries written into the destination's vault.
    pub secrets_migrated: usize,
    pub skipped: bool,
}

/// Transfers one local connection profile (and its vaulted credential) from
/// `src` to `dst`, minting a fresh `secret_key` in the destination's vault so
/// no vault reference ever crosses workspace boundaries.
///
/// # Errors
///
/// Returns [`QdxError::Config`] for a same-store `Move`, a remote connection,
/// or when no unique copy slug can be derived; [`QdxError::ProfileNotFound`]
/// when `profile_name` does not exist in `src`; [`QdxError::Keychain`] when
/// the source credential is missing; and storage/secret errors on failure (in
/// which case the destination secret is rolled back and the source stays
/// untouched).
pub fn transfer_profile(
    src: &ProfileStore,
    dst: &ProfileStore,
    profile_name: &str,
    mode: TransferMode,
    conflict: TransferConflict,
) -> Result<ProfileTransferReport> {
    let same_store = is_same_profile_store(src, dst);
    if same_store && mode == TransferMode::Move {
        return Err(QdxError::Config(
            "cannot move to the same workspace; duplicate it instead".into(),
        ));
    }

    let source = src.get_profile(profile_name)?;
    if source.is_remote() {
        return Err(QdxError::Config(format!(
            "connection '{}' is a remote connection and cannot be transferred across workspaces",
            source.name
        )));
    }
    let secret = src.resolve_secret(profile_name)?;
    let parsed = parse_connection_uri(source.driver, secret.expose())?;

    let mut dst_manifest = dst.load_manifest()?;
    let clash_exists = dst_manifest.profiles.contains_key(&source.name);

    let final_name = if same_store {
        next_copy_profile_name(&source.name, &dst_manifest.profiles)?
    } else {
        match conflict {
            TransferConflict::Skip => {
                if clash_exists {
                    return Ok(ProfileTransferReport {
                        source_name: source.name.clone(),
                        destination_name: source.name,
                        secrets_migrated: 0,
                        skipped: true,
                    });
                }
                source.name.clone()
            }
            TransferConflict::Rename => {
                if clash_exists {
                    next_copy_profile_name(&source.name, &dst_manifest.profiles)?
                } else {
                    source.name.clone()
                }
            }
            TransferConflict::Replace => source.name.clone(),
        }
    };
    validate_profile_name(&final_name)?;

    let replaced_secret_key = if !same_store && conflict == TransferConflict::Replace {
        dst_manifest
            .profiles
            .get(&final_name)
            .map(|p| p.secret_key.clone())
    } else {
        None
    };

    let new_secret_key = format!("profile:{final_name}:{}", Uuid::new_v4());
    let tls_mode = if source.driver.is_file_based() {
        TlsMode::Disable
    } else {
        source.tls_mode
    };
    let secret_uri = apply_tls_mode_to_uri(source.driver, secret.expose(), tls_mode);

    dst.secrets.set_secret(&new_secret_key, &secret_uri)?;

    let now = Utc::now();
    let profile = ConnectionProfile {
        name: final_name.clone(),
        driver: source.driver,
        env: source.env,
        readonly: source.readonly,
        show_all_databases: source.show_all_databases,
        host: parsed.host,
        port: parsed.port,
        database: parsed.database,
        username: parsed.username,
        tls_mode,
        secret_key: new_secret_key.clone(),
        remote: None,
        created_at: now,
        updated_at: now,
    };

    dst_manifest.profiles.insert(final_name.clone(), profile);
    if let Err(err) = dst.save_manifest(&dst_manifest) {
        let _ = dst.secrets.delete_secret(&new_secret_key);
        return Err(err);
    }

    if let Some(old_key) = replaced_secret_key
        && old_key != new_secret_key
    {
        let _ = dst.secrets.delete_secret(&old_key);
    }

    if mode == TransferMode::Move {
        src.remove_profile(&source.name)?;
    }

    Ok(ProfileTransferReport {
        source_name: source.name,
        destination_name: final_name,
        secrets_migrated: 1,
        skipped: false,
    })
}

/// `true` when `src` and `dst` refer to the same store instance or the same
/// on-disk manifest file. Two distinct in-memory stores share a dummy path,
/// so they are never treated as the same store.
fn is_same_profile_store(src: &ProfileStore, dst: &ProfileStore) -> bool {
    if std::ptr::eq(src, dst) {
        return true;
    }
    if src.in_memory.is_some() || dst.in_memory.is_some() {
        return false;
    }
    if src.manifest_path == dst.manifest_path {
        return true;
    }
    match (
        canonical_manifest_path(&src.manifest_path),
        canonical_manifest_path(&dst.manifest_path),
    ) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn canonical_manifest_path(path: &Path) -> Option<PathBuf> {
    if let Ok(canon) = path.canonicalize() {
        return Some(canon);
    }
    let parent = path.parent()?.canonicalize().ok()?;
    Some(parent.join(path.file_name()?))
}

/// Returns `"<prefix>-copy"`, `"<prefix>-copy-2"`, ... keeping the final slug
/// within the 64-byte profile name limit and avoiding every key in `taken`.
fn next_copy_profile_name(
    base_name: &str,
    taken: &BTreeMap<String, ConnectionProfile>,
) -> Result<String> {
    for n in 1..10_000u32 {
        let suffix = if n == 1 {
            "-copy".to_string()
        } else {
            format!("-copy-{n}")
        };
        let max_prefix = 64usize.saturating_sub(suffix.len());
        let mut prefix = base_name
            .chars()
            .take(max_prefix)
            .collect::<String>()
            .trim_end_matches(['-', '_'])
            .to_string();
        if prefix.is_empty() {
            prefix = "connection".to_string();
        }
        let candidate = format!("{prefix}{suffix}");
        if !taken.contains_key(&candidate) && validate_profile_name(&candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(QdxError::Config(format!(
        "could not derive a unique copy name for connection '{base_name}'"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::MemorySecretStore;
    use tempfile::TempDir;

    #[test]
    fn add_profile_stores_secret_only_in_secret_store_never_in_toml() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = ProfileStore::with_path_and_secrets(dir.path().join("profiles.toml"), secrets);

        let profile = store
            .add_profile(AddProfileRequest {
                name: "prod-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://readonly:super_secret_pw@db.internal:5432/app"),
                env: EnvironmentTag::Prod,
                readonly: None,
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();

        assert!(profile.readonly);
        assert_eq!(profile.host, "db.internal");
        assert_eq!(profile.port, Some(5432));
        assert_eq!(profile.database.as_deref(), Some("app"));

        let on_disk = fs::read_to_string(store.manifest_path()).unwrap();
        assert!(!on_disk.contains("super_secret_pw"));
        assert!(!on_disk.contains("postgres://"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.manifest_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let resolved = store.resolve_secret("prod-pg").unwrap();
        assert_eq!(profile.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            resolved.expose(),
            "postgres://readonly:super_secret_pw@db.internal:5432/app?sslmode=verify-full"
        );
    }

    #[test]
    fn rejects_invalid_profile_names() {
        assert!(validate_profile_name("prod-pg_1").is_ok());
        assert!(validate_profile_name("").is_err());
        assert!(validate_profile_name("ProdPG").is_err());
        assert!(validate_profile_name("../etc/passwd").is_err());
    }

    #[test]
    fn with_uri_database_rewrites_postgres_and_preserves_mongo_auth_source() {
        let pg = with_uri_database(
            DriverKind::Postgres,
            "postgres://appuser:pw@db.internal:5432/main_db?sslmode=require",
            "billing_db",
        )
        .unwrap();
        assert_eq!(
            pg.expose(),
            "postgres://appuser:pw@db.internal:5432/billing_db?sslmode=require"
        );

        let mongo_with_auth = with_uri_database(
            DriverKind::Mongo,
            "mongodb://root:secret@localhost:27017/app?authSource=admin",
            "analytics",
        )
        .unwrap();
        assert_eq!(
            mongo_with_auth.expose(),
            "mongodb://root:secret@localhost:27017/analytics?authSource=admin"
        );

        let mongo_implicit_auth = with_uri_database(
            DriverKind::Mongo,
            "mongodb://appuser:secret@localhost:27017/main_app",
            "analytics",
        )
        .unwrap();
        assert_eq!(
            mongo_implicit_auth.expose(),
            "mongodb://appuser:secret@localhost:27017/analytics?authSource=main_app"
        );
    }

    #[test]
    fn set_show_all_databases_persists_and_defaults_false_for_legacy_toml() {
        let dir = TempDir::new().unwrap();
        let manifest_path = dir.path().join("connections.toml");
        fs::write(
            &manifest_path,
            r#"
version = 1

[profiles.legacy-pg]
name = "legacy-pg"
driver = "postgres"
env = "local"
readonly = false
host = "localhost"
port = 5432
database = "postgres"
username = "postgres"
tls_mode = "prefer"
secret_key = "k1"
created_at = "2026-01-01T00:00:00Z"
updated_at = "2026-01-01T00:00:00Z"
"#,
        )
        .unwrap();

        let store =
            ProfileStore::with_path_and_secrets(manifest_path, Arc::new(MemorySecretStore::new()));
        let loaded = store.get_profile("legacy-pg").unwrap();
        assert!(!loaded.show_all_databases);
        // The legacy `prefer` moves to the fail-closed default even without a vaulted credential.
        assert_eq!(loaded.tls_mode, TlsMode::Require);

        let updated = store.set_show_all_databases("legacy-pg", true).unwrap();
        assert!(updated.show_all_databases);
        assert!(store.get_profile("legacy-pg").unwrap().show_all_databases);
    }

    #[test]
    fn update_uri_preserving_password_keeps_special_chars_and_auth_source() {
        let updated_pg = update_uri_preserving_password(
            DriverKind::Postgres,
            "postgres://dev:s3cr3t%40pw@old.internal:5432/app?sslmode=prefer",
            "new.internal",
            Some(5433),
            Some("app_v2"),
            Some("dev"),
            None,
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(
            updated_pg.expose(),
            "postgres://dev:s3cr3t%40pw@new.internal:5433/app_v2?sslmode=require"
        );

        let updated_mongo = update_uri_preserving_password(
            DriverKind::Mongo,
            "mongodb://root:p%40ss@127.0.0.1:27017/app?authSource=admin&tls=false",
            "127.0.0.1",
            Some(27018),
            Some("analytics"),
            Some("root"),
            Some(""),
            TlsMode::Prefer,
        )
        .unwrap();
        // `Prefer` owns no canonical MongoDB `tls` pair, so the saved `tls=false` is kept
        // instead of silently being stripped.
        assert_eq!(
            updated_mongo.expose(),
            "mongodb://root:p%40ss@127.0.0.1:27018/analytics?authSource=admin&tls=false"
        );
    }

    #[test]
    fn update_profile_and_duplicate_profile_preserve_independent_secrets() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store =
            ProfileStore::with_path_and_secrets(dir.path().join("connections.toml"), secrets);

        store
            .add_profile(AddProfileRequest {
                name: "dev-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://dev:secret_pw@localhost:5432/app"),
                env: EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: true,
                tls_mode: Some(TlsMode::Prefer),
                replace: false,
            })
            .unwrap();

        let copy = store.duplicate_profile("dev-pg").unwrap();
        assert_eq!(copy.name, "dev-pg-copy");
        assert_eq!(copy.tls_mode, TlsMode::Prefer);
        assert!(copy.show_all_databases);
        // Explicit `Prefer` stays an opt-in and is carried by the duplicated URI.
        assert_eq!(
            store.resolve_secret("dev-pg-copy").unwrap().expose(),
            "postgres://dev:secret_pw@localhost:5432/app?sslmode=prefer"
        );

        let edited = store
            .update_profile(
                "dev-pg-copy",
                AddProfileRequest {
                    name: "dev-pg-renamed".into(),
                    driver: DriverKind::Postgres,
                    uri: SecretString::new("postgres://dev:secret_pw@localhost:5433/app_v2"),
                    env: EnvironmentTag::Staging,
                    readonly: Some(true),
                    show_all_databases: false,
                    tls_mode: Some(TlsMode::Require),
                    replace: false,
                },
            )
            .unwrap();

        assert_eq!(edited.name, "dev-pg-renamed");
        assert_eq!(edited.port, Some(5433));
        assert_eq!(edited.database.as_deref(), Some("app_v2"));
        assert_eq!(edited.tls_mode, TlsMode::Require);
        assert!(edited.readonly);
        assert!(!edited.show_all_databases);
        assert!(store.get_profile("dev-pg-copy").is_err());
        assert_eq!(
            store.resolve_secret("dev-pg-renamed").unwrap().expose(),
            "postgres://dev:secret_pw@localhost:5433/app_v2?sslmode=require"
        );

        store.remove_profile("dev-pg-renamed").unwrap();
        assert_eq!(
            store.resolve_secret("dev-pg").unwrap().expose(),
            "postgres://dev:secret_pw@localhost:5432/app?sslmode=prefer"
        );
    }

    #[test]
    fn environment_tag_parses_displays_and_roundtrips() {
        assert_eq!(
            "local".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Local
        );
        assert_eq!(
            "dev".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Development
        );
        assert_eq!(
            "development".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Development
        );
        assert_eq!(
            "stg".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Staging
        );
        assert_eq!(
            "staging".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Staging
        );
        assert_eq!(
            "prod".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Prod
        );
        assert_eq!(
            "production".parse::<EnvironmentTag>().unwrap(),
            EnvironmentTag::Prod
        );

        assert_eq!(EnvironmentTag::Local.as_str(), "local");
        assert_eq!(EnvironmentTag::Development.as_str(), "dev");
        assert_eq!(EnvironmentTag::Staging.as_str(), "staging");
        assert_eq!(EnvironmentTag::Prod.as_str(), "prod");

        assert_eq!(EnvironmentTag::Local.display_name(), "Local");
        assert_eq!(EnvironmentTag::Development.display_name(), "Development");
        assert_eq!(EnvironmentTag::Staging.display_name(), "Staging");
        assert_eq!(EnvironmentTag::Prod.display_name(), "Production");

        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store =
            ProfileStore::with_path_and_secrets(dir.path().join("connections.toml"), secrets);
        let added = store
            .add_profile(AddProfileRequest {
                name: "app-dev".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://dev:pw@dev.db.internal:5432/app"),
                env: EnvironmentTag::Development,
                readonly: None,
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();
        assert_eq!(added.env, EnvironmentTag::Development);
        assert!(!added.readonly);
        assert_eq!(
            store.get_profile("app-dev").unwrap().env,
            EnvironmentTag::Development
        );

        #[derive(serde::Deserialize)]
        struct Wrap {
            env: EnvironmentTag,
        }
        let legacy: Wrap = toml::from_str("env = \"dev\"\n").unwrap();
        assert_eq!(legacy.env, EnvironmentTag::Development);
        let canonical: Wrap = toml::from_str("env = \"development\"\n").unwrap();
        assert_eq!(canonical.env, EnvironmentTag::Development);
    }

    fn memory_store() -> (TempDir, ProfileStore) {
        let dir = TempDir::new().unwrap();
        let store = ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        );
        (dir, store)
    }

    fn add_request(
        name: &str,
        driver: DriverKind,
        uri: &str,
        env: EnvironmentTag,
        tls_mode: Option<TlsMode>,
    ) -> AddProfileRequest {
        AddProfileRequest {
            name: name.into(),
            driver,
            uri: SecretString::new(uri),
            env,
            readonly: None,
            show_all_databases: false,
            tls_mode,
            replace: false,
        }
    }

    fn stored_uri(store: &ProfileStore, name: &str) -> String {
        store.resolve_secret(name).unwrap().expose().to_string()
    }

    #[test]
    fn tls_mode_defaults_fail_closed_require_or_verify_full_for_prod() {
        assert_eq!(TlsMode::default(), TlsMode::Require);
        assert_eq!(TlsMode::default_for_env(EnvironmentTag::Prod), TlsMode::VerifyFull);
        for env in [
            EnvironmentTag::Local,
            EnvironmentTag::Development,
            EnvironmentTag::Staging,
        ] {
            assert_eq!(TlsMode::default_for_env(env), TlsMode::Require);
        }

        let (_dir, store) = memory_store();

        // No flag and no URI parameter: PostgreSQL requires TLS, MongoDB gets `tls=true`.
        let local_pg = store
            .add_profile(add_request(
                "local-pg",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(local_pg.tls_mode, TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "local-pg"),
            "postgres://dev:pw@localhost:5432/app?sslmode=require"
        );

        let dev_mongo = store
            .add_profile(add_request(
                "dev-mongo",
                DriverKind::Mongo,
                "mongodb://dev:pw@127.0.0.1:27017/app",
                EnvironmentTag::Development,
                None,
            ))
            .unwrap();
        assert_eq!(dev_mongo.tls_mode, TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "dev-mongo"),
            "mongodb://dev:pw@127.0.0.1:27017/app?tls=true"
        );

        // Production profiles go straight to certificate + host name verification.
        let prod_pg = store
            .add_profile(add_request(
                "prod-pg",
                DriverKind::Postgres,
                "postgres://ro:pw@db.internal:5432/app",
                EnvironmentTag::Prod,
                None,
            ))
            .unwrap();
        assert_eq!(prod_pg.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "prod-pg"),
            "postgres://ro:pw@db.internal:5432/app?sslmode=verify-full"
        );

        let prod_mongo = store
            .add_profile(add_request(
                "prod-mongo",
                DriverKind::Mongo,
                "mongodb://ro:pw@mongo.internal:27017/app",
                EnvironmentTag::Prod,
                None,
            ))
            .unwrap();
        assert_eq!(prod_mongo.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "prod-mongo"),
            "mongodb://ro:pw@mongo.internal:27017/app?tls=true"
        );

        // `update_profile` applies the same environment default.
        let updated = store
            .update_profile(
                "local-pg",
                add_request(
                    "local-pg",
                    DriverKind::Postgres,
                    "postgres://dev:pw@localhost:5433/app_v2",
                    EnvironmentTag::Prod,
                    None,
                ),
            )
            .unwrap();
        assert_eq!(updated.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "local-pg"),
            "postgres://dev:pw@localhost:5433/app_v2?sslmode=verify-full"
        );

        // `prefer` and `disable` stay available as explicit opt-ins.
        let prefer = store
            .add_profile(add_request(
                "legacy-pg",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app",
                EnvironmentTag::Local,
                Some(TlsMode::Prefer),
            ))
            .unwrap();
        assert_eq!(prefer.tls_mode, TlsMode::Prefer);
        assert_eq!(
            stored_uri(&store, "legacy-pg"),
            "postgres://dev:pw@localhost:5432/app?sslmode=prefer"
        );

        let disabled = store
            .add_profile(add_request(
                "plain-mongo",
                DriverKind::Mongo,
                "mongodb://dev:pw@127.0.0.1:27017/app",
                EnvironmentTag::Local,
                Some(TlsMode::Disable),
            ))
            .unwrap();
        assert_eq!(disabled.tls_mode, TlsMode::Disable);
        assert_eq!(
            stored_uri(&store, "plain-mongo"),
            "mongodb://dev:pw@127.0.0.1:27017/app?tls=false"
        );

        // `build_uri_from_fields` still emits no `tls` pair for an explicit MongoDB `prefer`.
        let mongo_prefer = build_uri_from_fields(
            DriverKind::Mongo,
            "127.0.0.1",
            Some(27017),
            Some("app"),
            Some("dev"),
            Some("pw"),
            TlsMode::Prefer,
        )
        .unwrap();
        assert_eq!(mongo_prefer.expose(), "mongodb://dev:pw@127.0.0.1:27017/app");
    }

    #[test]
    fn parse_connection_uri_never_downgrades_verify_ca_to_require() {
        for uri in [
            "postgres://u@db.internal:5432/app?sslmode=verify-ca",
            "postgres://u@db.internal:5432/app?sslmode=verify_ca",
            "postgres://u@db.internal:5432/app?sslmode=VERIFY-CA",
            "postgres://u@db.internal:5432/app?ssl_mode=verify-ca",
            "postgres://u@db.internal:5432/app?sslmode=verify-full",
        ] {
            assert_eq!(
                parse_connection_uri(DriverKind::Postgres, uri)
                    .unwrap()
                    .tls_mode,
                Some(TlsMode::VerifyFull),
                "{uri}"
            );
        }
        assert_eq!(
            parse_connection_uri(DriverKind::Postgres, "postgres://u@h:5432/app?sslmode=require")
                .unwrap()
                .tls_mode,
            Some(TlsMode::Require)
        );
        assert_eq!(
            parse_connection_uri(DriverKind::Postgres, "postgres://u@h:5432/app?sslmode=disable")
                .unwrap()
                .tls_mode,
            Some(TlsMode::Disable)
        );
        assert_eq!(
            parse_connection_uri(DriverKind::Postgres, "postgres://u@h:5432/app?sslmode=bogus")
                .unwrap()
                .tls_mode,
            None
        );

        // `qdx connections add --uri '...?sslmode=verify-ca'` without `--tls` saves a
        // certificate-verifying profile whose URI carries the same mode.
        let (_dir, store) = memory_store();
        let profile = store
            .add_profile(add_request(
                "ca-pg",
                DriverKind::Postgres,
                "postgres://u:p@db.internal:5432/app?sslmode=verify-ca",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(profile.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "ca-pg"),
            "postgres://u:p@db.internal:5432/app?sslmode=verify-full"
        );
    }

    #[test]
    fn editing_mongo_prefer_profile_keeps_saved_tls_true() {
        let (_dir, store) = memory_store();

        // Mirrors the desktop form: URI mode saves the form default `Prefer` next to a pasted
        // `tls=true` URI.
        store
            .add_profile(add_request(
                "mongo-tls",
                DriverKind::Mongo,
                "mongodb://root:p%40ss@127.0.0.1:27017/app?authSource=admin&tls=true",
                EnvironmentTag::Local,
                Some(TlsMode::Prefer),
            ))
            .unwrap();
        assert_eq!(
            stored_uri(&store, "mongo-tls"),
            "mongodb://root:p%40ss@127.0.0.1:27017/app?authSource=admin&tls=true"
        );

        // Fields-mode edit with the password left blank must not strip `tls=true`.
        let edited_uri = update_uri_preserving_password(
            DriverKind::Mongo,
            &stored_uri(&store, "mongo-tls"),
            "127.0.0.1",
            Some(27018),
            Some("analytics"),
            Some("root"),
            Some(""),
            TlsMode::Prefer,
        )
        .unwrap();
        assert_eq!(
            edited_uri.expose(),
            "mongodb://root:p%40ss@127.0.0.1:27018/analytics?authSource=admin&tls=true"
        );

        store
            .update_profile(
                "mongo-tls",
                AddProfileRequest {
                    name: "mongo-tls".into(),
                    driver: DriverKind::Mongo,
                    uri: edited_uri,
                    env: EnvironmentTag::Local,
                    readonly: None,
                    show_all_databases: false,
                    tls_mode: Some(TlsMode::Prefer),
                    replace: false,
                },
            )
            .unwrap();
        assert_eq!(
            stored_uri(&store, "mongo-tls"),
            "mongodb://root:p%40ss@127.0.0.1:27018/analytics?authSource=admin&tls=true"
        );

        // `Prefer` never invents a `tls` pair either, and an explicit mode still wins.
        let untouched = apply_tls_mode_to_uri(
            DriverKind::Mongo,
            " mongodb://root:pw@127.0.0.1:27017/app?authSource=admin ",
            TlsMode::Prefer,
        );
        assert_eq!(untouched.expose(), "mongodb://root:pw@127.0.0.1:27017/app?authSource=admin");
        let forced = update_uri_preserving_password(
            DriverKind::Mongo,
            "mongodb://root:pw@127.0.0.1:27017/app?authSource=admin&tls=false",
            "127.0.0.1",
            Some(27017),
            Some("app"),
            Some("root"),
            None,
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(
            forced.expose(),
            "mongodb://root:pw@127.0.0.1:27017/app?authSource=admin&tls=true"
        );
    }

    #[test]
    fn stored_uri_always_carries_the_effective_tls_mode() {
        let (_dir, store) = memory_store();

        // `--tls` / server-YAML `tls_mode` is written into the vaulted URI instead of being
        // metadata only, so the driver's own URI parsing cannot weaken it.
        for (mode, expected) in [
            (TlsMode::Require, "postgres://dev:pw@localhost:5432/app?sslmode=require"),
            (
                TlsMode::VerifyFull,
                "postgres://dev:pw@localhost:5432/app?sslmode=verify-full",
            ),
            (TlsMode::Prefer, "postgres://dev:pw@localhost:5432/app?sslmode=prefer"),
            (TlsMode::Disable, "postgres://dev:pw@localhost:5432/app?sslmode=disable"),
        ] {
            let name = format!("pg-{}", mode.as_str());
            let profile = store
                .add_profile(add_request(
                    &name,
                    DriverKind::Postgres,
                    "postgres://dev:pw@localhost:5432/app",
                    EnvironmentTag::Local,
                    Some(mode),
                ))
                .unwrap();
            assert_eq!(profile.tls_mode, mode);
            assert_eq!(stored_uri(&store, &name), expected);
        }

        for (mode, expected) in [
            (TlsMode::Require, "mongodb://dev:pw@127.0.0.1:27017/app?tls=true"),
            (TlsMode::VerifyFull, "mongodb://dev:pw@127.0.0.1:27017/app?tls=true"),
            (TlsMode::Disable, "mongodb://dev:pw@127.0.0.1:27017/app?tls=false"),
        ] {
            let name = format!("mongo-{}", mode.as_str());
            let profile = store
                .add_profile(add_request(
                    &name,
                    DriverKind::Mongo,
                    "mongodb://dev:pw@127.0.0.1:27017/app",
                    EnvironmentTag::Local,
                    Some(mode),
                ))
                .unwrap();
            assert_eq!(profile.tls_mode, mode);
            assert_eq!(stored_uri(&store, &name), expected);
        }

        // The flag wins over a conflicting URI parameter and leaves exactly one mode pair,
        // while other security parameters survive.
        let overridden = store
            .add_profile(add_request(
                "pg-override",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app?sslmode=disable&sslrootcert=/etc/ssl/ca.pem&channel_binding=require",
                EnvironmentTag::Local,
                Some(TlsMode::Require),
            ))
            .unwrap();
        assert_eq!(overridden.tls_mode, TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "pg-override"),
            "postgres://dev:pw@localhost:5432/app?sslrootcert=%2Fetc%2Fssl%2Fca.pem&channel_binding=require&sslmode=require"
        );

        let mongo_overridden = store
            .add_profile(add_request(
                "mongo-override",
                DriverKind::Mongo,
                "mongodb://root:pw@127.0.0.1:27017/app?authSource=admin&replicaSet=rs0&tls=false",
                EnvironmentTag::Prod,
                Some(TlsMode::VerifyFull),
            ))
            .unwrap();
        assert_eq!(mongo_overridden.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "mongo-override"),
            "mongodb://root:pw@127.0.0.1:27017/app?authSource=admin&replicaSet=rs0&tls=true"
        );

        // `tls_mode: None` (qdx-remote / qdx-ui callers) lets the URI parameter win.
        let uri_pg = store
            .add_profile(add_request(
                "pg-uri-wins",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app?sslmode=disable",
                EnvironmentTag::Prod,
                None,
            ))
            .unwrap();
        assert_eq!(uri_pg.tls_mode, TlsMode::Disable);
        assert_eq!(
            stored_uri(&store, "pg-uri-wins"),
            "postgres://dev:pw@localhost:5432/app?sslmode=disable"
        );

        let uri_mongo = store
            .add_profile(add_request(
                "mongo-uri-wins",
                DriverKind::Mongo,
                "mongodb://dev:pw@127.0.0.1:27017/app?tls=true",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(uri_mongo.tls_mode, TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "mongo-uri-wins"),
            "mongodb://dev:pw@127.0.0.1:27017/app?tls=true"
        );

        let uri_prefer = store
            .add_profile(add_request(
                "pg-uri-prefer",
                DriverKind::Postgres,
                "postgres://dev:pw@localhost:5432/app?sslmode=prefer",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(uri_prefer.tls_mode, TlsMode::Prefer);
        assert_eq!(
            stored_uri(&store, "pg-uri-prefer"),
            "postgres://dev:pw@localhost:5432/app?sslmode=prefer"
        );

        // `update_profile` normalizes the same way (here to the environment default).
        let updated = store
            .update_profile(
                "pg-uri-wins",
                add_request(
                    "pg-uri-wins",
                    DriverKind::Postgres,
                    "postgres://dev:pw@localhost:5433/app_v2",
                    EnvironmentTag::Local,
                    None,
                ),
            )
            .unwrap();
        assert_eq!(updated.tls_mode, TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "pg-uri-wins"),
            "postgres://dev:pw@localhost:5433/app_v2?sslmode=require"
        );
    }

    #[test]
    fn new_password_edit_keeps_security_query_parameters() {
        // PostgreSQL: channel binding and client certificate parameters survive a password change.
        let pg = update_uri_preserving_password(
            DriverKind::Postgres,
            "postgres://dev:old_pw@db.internal:5432/app?sslmode=require&channel_binding=require&sslrootcert=/etc/ssl/ca.pem&sslcert=/etc/ssl/client.crt&sslkey=/etc/ssl/client.key",
            "db.internal",
            Some(5432),
            Some("app"),
            Some("dev"),
            Some("n3w@pw"),
            TlsMode::VerifyFull,
        )
        .unwrap();
        assert_eq!(
            pg.expose(),
            "postgres://dev:n3w%40pw@db.internal:5432/app?channel_binding=require&sslrootcert=%2Fetc%2Fssl%2Fca.pem&sslcert=%2Fetc%2Fssl%2Fclient.crt&sslkey=%2Fetc%2Fssl%2Fclient.key&sslmode=verify-full"
        );

        // MongoDB: authSource / replicaSet / CA file survive and TLS follows the selected mode.
        let mongo = update_uri_preserving_password(
            DriverKind::Mongo,
            "mongodb://root:old_pw@127.0.0.1:27017/app?authSource=admin&replicaSet=rs0&tlsCAFile=/etc/ssl/ca.pem&tls=false",
            "127.0.0.1",
            Some(27017),
            Some("app"),
            Some("root"),
            Some("n3w_pw"),
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(
            mongo.expose(),
            "mongodb://root:n3w_pw@127.0.0.1:27017/app?authSource=admin&replicaSet=rs0&tlsCAFile=%2Fetc%2Fssl%2Fca.pem&tls=true"
        );

        // SRV URIs keep their scheme (and carry no port) when the password is rotated.
        let srv = update_uri_preserving_password(
            DriverKind::Mongo,
            "mongodb+srv://root:old_pw@cluster.example.com/app?authSource=admin&replicaSet=rs0",
            "cluster.example.com",
            None,
            Some("app"),
            Some("root"),
            Some("n3w_pw"),
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(
            srv.expose(),
            "mongodb+srv://root:n3w_pw@cluster.example.com/app?authSource=admin&replicaSet=rs0&tls=true"
        );

        // A blank password keeps the saved one together with the parameters.
        let kept = update_uri_preserving_password(
            DriverKind::Postgres,
            "postgres://dev:old_pw@db.internal:5432/app?sslmode=require&channel_binding=require",
            "db.internal",
            Some(5432),
            Some("app_v2"),
            Some("dev"),
            None,
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(
            kept.expose(),
            "postgres://dev:old_pw@db.internal:5432/app_v2?channel_binding=require&sslmode=require"
        );

        // Without a usable URI for the driver the fields alone are used (nothing to preserve).
        let rebuilt = update_uri_preserving_password(
            DriverKind::Postgres,
            "mongodb://root:pw@h:27017/app?authSource=admin",
            "h",
            Some(5432),
            Some("app"),
            Some("root"),
            Some("n3w"),
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(rebuilt.expose(), "postgres://root:n3w@h:5432/app?sslmode=require");

        // An empty host is still rejected on every branch.
        assert!(
            update_uri_preserving_password(
                DriverKind::Postgres,
                "postgres://dev:pw@h/app",
                "  ",
                None,
                None,
                None,
                Some("n3w"),
                TlsMode::Require,
            )
            .is_err()
        );
    }

    /// A `[profiles.<name>]` table exactly as the previous version wrote it.
    fn legacy_profile_block(
        name: &str,
        driver: &str,
        env: &str,
        tls_mode: &str,
        secret_key: &str,
    ) -> String {
        format!(
            "[profiles.{name}]\n\
             name = \"{name}\"\n\
             driver = \"{driver}\"\n\
             env = \"{env}\"\n\
             readonly = false\n\
             host = \"db.internal\"\n\
             port = 5432\n\
             database = \"app\"\n\
             username = \"u\"\n\
             tls_mode = \"{tls_mode}\"\n\
             secret_key = \"{secret_key}\"\n\
             created_at = \"2026-01-01T00:00:00Z\"\n\
             updated_at = \"2026-01-01T00:00:00Z\"\n"
        )
    }

    #[test]
    fn legacy_manifest_migrates_prefer_to_the_fail_closed_default_exactly_once() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        for (key, uri) in [
            (
                "profile:dev-pg",
                "postgres://dev:dev_pw@dev.internal:5432/app?sslmode=prefer",
            ),
            (
                "profile:prod-pg",
                "postgres://ro:prod_pw@db.internal:5432/app?sslmode=prefer",
            ),
            (
                "profile:dev-mongo",
                "mongodb://dev:dev_pw@dev.internal:27017/app?authSource=admin",
            ),
            (
                "profile:prod-mongo",
                "mongodb://ro:prod_pw@mongo.internal:27017/app",
            ),
            (
                "profile:plain-pg",
                "postgres://u:pw@localhost:5432/app?sslmode=disable",
            ),
            (
                "profile:strict-pg",
                "postgres://u:pw@localhost:5432/app?sslmode=verify-full",
            ),
        ] {
            secrets
                .set_secret(key, &SecretString::new(uri))
                .unwrap();
        }

        // Written by the previous version: no `manifest_version`, and `prefer` wherever the
        // user made no choice.
        let mut legacy = String::from("version = 1\n");
        for (name, driver, env, tls_mode, secret_key) in [
            ("dev-pg", "postgres", "dev", "prefer", "profile:dev-pg"),
            ("prod-pg", "postgres", "prod", "prefer", "profile:prod-pg"),
            ("dev-mongo", "mongo", "dev", "prefer", "profile:dev-mongo"),
            ("prod-mongo", "mongo", "prod", "prefer", "profile:prod-mongo"),
            ("plain-pg", "postgres", "prod", "disable", "profile:plain-pg"),
            ("strict-pg", "postgres", "dev", "verify-full", "profile:strict-pg"),
        ] {
            legacy.push_str(&legacy_profile_block(name, driver, env, tls_mode, secret_key));
        }
        let manifest_path = dir.path().join("connections.toml");
        fs::write(&manifest_path, &legacy).unwrap();
        let store = ProfileStore::with_path_and_secrets(manifest_path.clone(), secrets);
        let tls_mode = |name: &str| store.get_profile(name).unwrap().tls_mode;

        // The mode follows the environment default and the vaulted URI is made to carry it.
        assert_eq!(tls_mode("prod-pg"), TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "prod-pg"),
            "postgres://ro:prod_pw@db.internal:5432/app?sslmode=verify-full"
        );
        assert_eq!(tls_mode("dev-pg"), TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "dev-pg"),
            "postgres://dev:dev_pw@dev.internal:5432/app?sslmode=require"
        );
        assert_eq!(tls_mode("prod-mongo"), TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "prod-mongo"),
            "mongodb://ro:prod_pw@mongo.internal:27017/app?tls=true"
        );
        assert_eq!(tls_mode("dev-mongo"), TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "dev-mongo"),
            "mongodb://dev:dev_pw@dev.internal:27017/app?authSource=admin&tls=true"
        );

        // Explicit opt-ins in either direction are left alone.
        assert_eq!(tls_mode("plain-pg"), TlsMode::Disable);
        assert_eq!(
            stored_uri(&store, "plain-pg"),
            "postgres://u:pw@localhost:5432/app?sslmode=disable"
        );
        assert_eq!(tls_mode("strict-pg"), TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "strict-pg"),
            "postgres://u:pw@localhost:5432/app?sslmode=verify-full"
        );

        // The upgraded manifest is saved with the current version (and still without secrets) ...
        let upgraded = fs::read_to_string(&manifest_path).unwrap();
        assert!(upgraded.contains("manifest_version = 1"));
        assert!(!upgraded.contains("prefer"));
        assert!(!upgraded.contains("dev_pw"));
        // ... so later reads do not run the migration again.
        store.list_profiles().unwrap();
        assert_eq!(fs::read_to_string(&manifest_path).unwrap(), upgraded);

        // An explicit `prefer` chosen after the upgrade is an opt-in that stays.
        store
            .update_profile(
                "dev-pg",
                add_request(
                    "dev-pg",
                    DriverKind::Postgres,
                    "postgres://dev:dev_pw@dev.internal:5432/app",
                    EnvironmentTag::Development,
                    Some(TlsMode::Prefer),
                ),
            )
            .unwrap();
        assert_eq!(tls_mode("dev-pg"), TlsMode::Prefer);
        assert_eq!(
            stored_uri(&store, "dev-pg"),
            "postgres://dev:dev_pw@dev.internal:5432/app?sslmode=prefer"
        );
    }

    #[test]
    fn redis_driver_kind_aliases_and_catalog_entry() {
        for alias in ["redis", "VALKEY", " dragonfly "] {
            assert_eq!(
                alias.parse::<DriverKind>().unwrap(),
                DriverKind::Redis,
                "{alias}"
            );
        }
        assert!("rediss".parse::<DriverKind>().is_err());
        assert_eq!(DriverKind::Redis.as_str(), "redis");
        assert_eq!(DriverKind::Redis.to_string(), "redis");
        assert_eq!(DriverKind::Redis.display_name(), "Redis");
        assert_eq!(DriverKind::Redis.default_port(), 6379);
        // The stored manifest and the remote API both use the lowercase name.
        #[derive(serde::Deserialize)]
        struct Manifest {
            driver: DriverKind,
        }
        assert_eq!(
            toml::from_str::<Manifest>("driver = \"redis\"")
                .unwrap()
                .driver,
            DriverKind::Redis
        );
        assert_eq!(
            serde_json::to_value(DriverKind::Redis).unwrap(),
            serde_json::json!("redis")
        );

        let redis = driver_catalog()
            .iter()
            .find(|d| d.id == "redis")
            .expect("redis catalog slot");
        assert_eq!(redis.driver_kind, Some(DriverKind::Redis));
        assert!(redis.is_active());
        assert_eq!(redis.svg_asset_path, "drivers/redis.svg");
    }

    #[test]
    fn duckdb_driver_kind_aliases_and_catalog_entry() {
        for alias in ["duckdb", "DUCK", " DuckDB "] {
            assert_eq!(
                alias.parse::<DriverKind>().unwrap(),
                DriverKind::DuckDb,
                "{alias}"
            );
        }
        assert!("duck".parse::<DriverKind>().is_ok());
        assert!("duckdbx".parse::<DriverKind>().is_err());
        assert_eq!(DriverKind::DuckDb.as_str(), "duckdb");
        assert_eq!(DriverKind::DuckDb.to_string(), "duckdb");
        assert_eq!(DriverKind::DuckDb.display_name(), "DuckDB");
        assert_eq!(DriverKind::DuckDb.default_port(), 0);
        // A file-based driver like SQLite; every server driver still answers false.
        assert!(DriverKind::DuckDb.is_file_based());
        for server in [
            DriverKind::Postgres,
            DriverKind::Mongo,
            DriverKind::Redis,
            DriverKind::ClickHouse,
            DriverKind::Mysql,
            DriverKind::MariaDb,
        ] {
            assert!(!server.is_file_based(), "{server}");
        }
        #[derive(serde::Deserialize)]
        struct Manifest {
            driver: DriverKind,
        }
        assert_eq!(
            toml::from_str::<Manifest>("driver = \"duckdb\"").unwrap().driver,
            DriverKind::DuckDb
        );
        assert_eq!(
            serde_json::to_value(DriverKind::DuckDb).unwrap(),
            serde_json::json!("duckdb")
        );
        let duckdb = driver_catalog()
            .iter()
            .find(|d| d.id == "duckdb")
            .expect("duckdb catalog slot");
        assert_eq!(duckdb.driver_kind, Some(DriverKind::DuckDb));
        assert!(duckdb.is_active());
        assert_eq!(duckdb.uri_scheme, "duckdb://");
        assert_eq!(duckdb.default_port, None);
        assert_eq!(duckdb.svg_asset_path, "drivers/duckdb.svg");
        // Every slot of the catalog is an active driver now.
        assert!(driver_catalog().iter().all(|entry| entry.is_active()));
    }

    #[test]
    fn a_duckdb_uri_is_read_like_a_sqlite_uri() {
        for (uri, path) in [
            ("duckdb:///abs/app.duckdb", "/abs/app.duckdb"),
            ("duckdb://rel/app.duckdb", "rel/app.duckdb"),
            ("duckdb://./app.duckdb", "./app.duckdb"),
            ("duckdb://:memory:", ":memory:"),
            ("duckdb::memory:", ":memory:"),
            (" duckdb:///My%20Folder/caf%C3%A9.db ", "/My Folder/café.db"),
            ("DUCKDB:///App.duckdb", "/App.duckdb"),
        ] {
            let parsed = parse_connection_uri(DriverKind::DuckDb, uri).unwrap();
            assert_eq!(parsed.database.as_deref(), Some(path), "{uri}");
            assert_eq!(parsed.host, "local", "{uri}");
            assert_eq!(parsed.port, None, "{uri}");
            assert_eq!(parsed.tls_mode, Some(TlsMode::Disable), "{uri}");
        }
        // The same strictness as a SQLite URI: no credentials, port, query or fragment, no
        // `file:` form, and no NUL; and it is read with its own scheme, never SQLite's.
        for (uri, refused_by) in [
            ("sqlite:///app.db", "expected duckdb:// URI for DuckDB"),
            ("duckdb://", "names no database file"),
            ("duckdb:", "expected duckdb:///path/to/database.duckdb, duckdb://relative/path"),
            ("duckdb://user:pw@host/p", "carry no credentials"),
            ("duckdb://host:123/x", "carry no port"),
            ("duckdb:///tmp/x.db?access_mode=read_write", "carry no query parameters"),
            ("duckdb:///tmp/x.db#frag", "carry no fragment"),
            ("duckdb:///tmp/%ff.db", "valid UTF-8"),
            ("duckdb:///tmp/x\0.db", "NUL"),
            ("duckdb://file:/tmp/x.db", "carry no port"),
            ("duckdb:///tmp/a\0b", "NUL"),
        ] {
            let err = parse_connection_uri(DriverKind::DuckDb, uri)
                .err()
                .unwrap_or_else(|| panic!("{uri} went through"));
            assert!(err.to_string().contains(refused_by), "{uri}: {err}");
        }
        for (path, uri) in [
            ("/abs/path/db.duckdb", "duckdb:///abs/path/db.duckdb"),
            ("./rel.duckdb", "duckdb://./rel.duckdb"),
            (":memory:", "duckdb://:memory:"),
        ] {
            assert_eq!(
                build_uri_from_fields(DriverKind::DuckDb, "local", None, Some(path), None, None, TlsMode::Require)
                    .unwrap()
                    .expose(),
                uri
            );
            // Host, port, credentials and TLS play no part for a file-based driver.
            assert_eq!(
                build_uri_from_fields(DriverKind::DuckDb, "db.internal", Some(9999), Some(path), Some("u"), Some("pw"), TlsMode::VerifyFull)
                    .unwrap()
                    .expose(),
                uri
            );
        }
        // A database override names the file already connected to, or another file.
        let original = "duckdb:///abs/path/probe.duckdb";
        for same in ["main", "MAIN", "probe", "Probe"] {
            assert_eq!(
                with_uri_database(DriverKind::DuckDb, original, same)
                    .unwrap()
                    .expose(),
                original,
                "{same}"
            );
        }
        assert_eq!(
            with_uri_database(DriverKind::DuckDb, original, "/other/x.duckdb")
                .unwrap()
                .expose(),
            "duckdb:///other/x.duckdb"
        );
        assert_eq!(
            with_uri_database(DriverKind::DuckDb, "duckdb://:memory:", "memory")
                .unwrap()
                .expose(),
            "duckdb://:memory:"
        );
        assert!(with_uri_database(DriverKind::DuckDb, original, "/other/x.db?vfs=1").is_err());
        assert_eq!(
            update_uri_preserving_password(DriverKind::DuckDb, original, "", None, None, None, None, TlsMode::Disable)
                .unwrap()
                .expose(),
            original
        );
        assert_eq!(
            update_uri_preserving_password(DriverKind::DuckDb, original, "", None, Some(":memory:"), None, None, TlsMode::Disable)
                .unwrap()
                .expose(),
            "duckdb://:memory:"
        );
        assert_eq!(duckdb_database_name("/data/probe.duckdb"), "probe");
        assert_eq!(duckdb_database_name("/data/archive.db"), "archive");
        assert_eq!(duckdb_database_name("x.y.duckdb"), "x.y");
        assert_eq!(duckdb_database_name(":memory:"), "memory");
    }

    #[test]
    fn sqlite_driver_kind_aliases_and_catalog_entry() {
        for alias in ["sqlite", "SQLITE3", " sqlite "] {
            assert_eq!(
                alias.parse::<DriverKind>().unwrap(),
                DriverKind::Sqlite,
                "{alias}"
            );
        }
        assert!("sqlitedb".parse::<DriverKind>().is_err());
        assert_eq!(DriverKind::Sqlite.as_str(), "sqlite");
        assert_eq!(DriverKind::Sqlite.to_string(), "sqlite");
        assert_eq!(DriverKind::Sqlite.display_name(), "SQLite");
        assert_eq!(DriverKind::Sqlite.default_port(), 0);
        // Only the file-based drivers answer true: the others still connect to a server.
        assert!(DriverKind::Sqlite.is_file_based());
        for server in [DriverKind::Postgres, DriverKind::Mongo, DriverKind::Redis] {
            assert!(!server.is_file_based(), "{server}");
        }
        // The stored manifest and the remote API both use the lowercase name.
        #[derive(serde::Deserialize)]
        struct Manifest {
            driver: DriverKind,
        }
        assert_eq!(
            toml::from_str::<Manifest>("driver = \"sqlite\"")
                .unwrap()
                .driver,
            DriverKind::Sqlite
        );
        assert_eq!(
            serde_json::to_value(DriverKind::Sqlite).unwrap(),
            serde_json::json!("sqlite")
        );

        let sqlite = driver_catalog()
            .iter()
            .find(|d| d.id == "sqlite")
            .expect("sqlite catalog slot");
        assert_eq!(sqlite.driver_kind, Some(DriverKind::Sqlite));
        assert!(sqlite.is_active());
        assert_eq!(sqlite.uri_scheme, "sqlite://");
        assert_eq!(sqlite.default_port, None);
        assert_eq!(sqlite.svg_asset_path, "drivers/sqlite.svg");
    }

    #[test]
    fn mysql_and_mariadb_driver_kinds_aliases_and_catalog_entries() {
        for alias in ["mysql", "MySQL ", " MYSQL"] {
            assert_eq!(
                alias.parse::<DriverKind>().unwrap(),
                DriverKind::Mysql,
                "{alias}"
            );
        }
        for alias in ["mariadb", "maria", " MariaDB "] {
            assert_eq!(
                alias.parse::<DriverKind>().unwrap(),
                DriverKind::MariaDb,
                "{alias}"
            );
        }
        assert!("maria2".parse::<DriverKind>().is_err());
        assert_eq!(DriverKind::Mysql.as_str(), "mysql");
        assert_eq!(DriverKind::Mysql.display_name(), "MySQL");
        assert_eq!(DriverKind::MariaDb.as_str(), "mariadb");
        assert_eq!(DriverKind::MariaDb.display_name(), "MariaDB");
        assert_eq!(DriverKind::Mysql.default_port(), 3306);
        assert_eq!(DriverKind::MariaDb.default_port(), 3306);
        assert!(!DriverKind::Mysql.is_file_based());
        assert!(!DriverKind::MariaDb.is_file_based());
        assert_eq!(
            serde_json::to_value(DriverKind::Mysql).unwrap(),
            serde_json::json!("mysql")
        );
        assert_eq!(
            serde_json::to_value(DriverKind::MariaDb).unwrap(),
            serde_json::json!("mariadb")
        );

        for (id, kind, scheme) in [
            ("mysql", DriverKind::Mysql, "mysql://"),
            ("mariadb", DriverKind::MariaDb, "mariadb://"),
        ] {
            let entry = driver_catalog()
                .iter()
                .find(|d| d.id == id)
                .unwrap_or_else(|| panic!("{id} catalog slot"));
            assert_eq!(entry.driver_kind, Some(kind));
            assert!(entry.is_active(), "{id}");
            assert_eq!(entry.uri_scheme, scheme);
            assert_eq!(entry.default_port, Some(3306));
            assert_eq!(entry.svg_asset_path, format!("drivers/{id}.svg"));
        }
    }

    #[test]
    fn parse_connection_uri_reads_mysql_and_mariadb_hosts_databases_and_schemes() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            let parsed = parse_connection_uri(driver, "mysql://db.internal:3307/shop").unwrap();
            assert_eq!(parsed.host, "db.internal");
            assert_eq!(parsed.port, Some(3307));
            assert_eq!(parsed.database.as_deref(), Some("shop"));
            assert_eq!(parsed.username, None);
            assert_eq!(parsed.tls_mode, None);
            // Percent-decoded credentials, and the TLS mode from any of the three spellings.
            let parsed = parse_connection_uri(
                driver,
                "mysql://root:p%40ss@db.internal/shop?ssl-mode=verify-full",
            )
            .unwrap();
            assert_eq!(parsed.username.as_deref(), Some("root"));
            assert_eq!(parsed.tls_mode, Some(TlsMode::VerifyFull));
            assert_eq!(
                parse_connection_uri(driver, "mysql://db.internal/shop?tls=unknown")
                    .unwrap()
                    .tls_mode,
                None
            );
            for (query, mode) in [
                ("sslmode=require", TlsMode::Require),
                ("ssl-mode=prefer", TlsMode::Prefer),
                ("ssl_mode=disable", TlsMode::Disable),
                ("ssl-mode=verify-ca", TlsMode::VerifyFull),
                ("ssl-mode=verify_full", TlsMode::VerifyFull),
                ("tls=true", TlsMode::Require),
                ("ssl=false", TlsMode::Disable),
            ] {
                let parsed =
                    parse_connection_uri(driver, &format!("mysql://db.internal/shop?{query}"))
                        .unwrap();
                assert_eq!(parsed.tls_mode, Some(mode), "{query}");
            }
            // What says nothing usable leaves the mode unset, as it does for the others.
            let parsed =
                parse_connection_uri(driver, "mysql://db.internal?ssl-mode=bogus").unwrap();
            assert_eq!(parsed.tls_mode, None);
            // Both name an optional database, and nothing but a host will do.
            assert_eq!(
                parse_connection_uri(driver, "mysql://db.internal")
                    .unwrap()
                    .database,
                None
            );
            assert!(parse_connection_uri(driver, "mysql:///shop").is_err());
            assert!(parse_connection_uri(driver, "postgresql://db.internal/shop").is_err());
        }
        // MariaDB speaks the MySQL protocol, so a MariaDB profile also takes the `mysql://`
        // URI every tool writes for it; a MySQL profile keeps to its own scheme.
        assert!(parse_connection_uri(DriverKind::MariaDb, "mariadb://db.internal/shop").is_ok());
        assert!(parse_connection_uri(DriverKind::MariaDb, "MARIADB://db.internal/shop").is_ok());
        let err =
            parse_connection_uri(DriverKind::Mysql, "mariadb://db.internal/shop").unwrap_err();
        assert!(err.to_string().contains("expected mysql:// URI"), "{err}");
        let err =
            parse_connection_uri(DriverKind::MariaDb, "mariadbs://db.internal/shop").unwrap_err();
        assert!(
            err.to_string()
                .contains("expected mariadb:// or mysql:// URI"),
            "{err}"
        );
    }

    #[test]
    fn mysql_tls_mode_is_carried_in_a_query_pair() {
        for driver in [DriverKind::Mysql, DriverKind::MariaDb] {
            let scheme = driver.as_str();
            for (uri, mode, expected) in [
                (None, TlsMode::Disable, "?ssl-mode=disable"),
                (None, TlsMode::Prefer, "?ssl-mode=prefer"),
                (None, TlsMode::Require, "?ssl-mode=require"),
                (None, TlsMode::VerifyFull, "?ssl-mode=verify-full"),
                // The other spellings of the mode belong to `TlsMode` too, and are replaced.
                (
                    Some("?sslmode=require"),
                    TlsMode::Disable,
                    "?ssl-mode=disable",
                ),
                (
                    Some("?ssl-mode=disable"),
                    TlsMode::VerifyFull,
                    "?ssl-mode=verify-full",
                ),
                (Some("?tls=true"), TlsMode::Disable, "?ssl-mode=disable"),
            ] {
                let full = format!("{scheme}://host/db{}", uri.unwrap_or_default());
                let normalized = apply_tls_mode_to_uri(driver, &full, mode)
                    .expose()
                    .to_string();
                assert_eq!(
                    normalized,
                    format!("{scheme}://host/db{expected}"),
                    "{full}"
                );
                // Applying the mode again leaves the normalized URI as it is.
                assert_eq!(
                    apply_tls_mode_to_uri(driver, &normalized, mode).expose(),
                    normalized
                );
            }
            // Every other parameter is preserved, in order, before the canonical pair.
            assert_eq!(
                apply_tls_mode_to_uri(
                    driver,
                    &format!(
                        "{scheme}://root:pw@host:3307/a?charset=utf8mb4&tls=true&connect_timeout=5"
                    ),
                    TlsMode::VerifyFull
                )
                .expose(),
                format!(
                    "{scheme}://root:pw@host:3307/a?charset=utf8mb4&connect_timeout=5&ssl-mode=verify-full"
                )
            );
        }
    }

    #[test]
    fn mysql_uris_are_built_and_rewritten_in_their_own_scheme() {
        for (driver, scheme) in [
            (DriverKind::Mysql, "mysql"),
            (DriverKind::MariaDb, "mariadb"),
        ] {
            assert_eq!(
                build_uri_from_fields(
                    driver,
                    " h ",
                    None,
                    Some("app"),
                    None,
                    None,
                    TlsMode::Require
                )
                .unwrap()
                .expose(),
                format!("{scheme}://h/app?ssl-mode=require")
            );
            assert_eq!(
                build_uri_from_fields(
                    driver,
                    "db.internal",
                    Some(3307),
                    Some("shop"),
                    Some("root"),
                    Some("p@ss"),
                    TlsMode::VerifyFull
                )
                .unwrap()
                .expose(),
                format!("{scheme}://root:p%40ss@db.internal:3307/shop?ssl-mode=verify-full")
            );
            assert!(
                build_uri_from_fields(driver, "  ", None, None, None, None, TlsMode::Prefer)
                    .is_err()
            );

            let stored =
                format!("{scheme}://root:pw@old.internal:3306/a?charset=utf8mb4&sslmode=require");
            // The database is swapped and everything else, the TLS pair included, survives.
            assert_eq!(
                with_uri_database(driver, &stored, " shop ")
                    .unwrap()
                    .expose(),
                format!(
                    "{scheme}://root:pw@old.internal:3306/shop?charset=utf8mb4&sslmode=require"
                )
            );
            assert!(with_uri_database(driver, &stored, "  ").is_err());

            // Edited fields are applied to the saved URI, the saved password is kept when no
            // new one is given, and the profile's TLS mode replaces whatever pair was there.
            assert_eq!(
                update_uri_preserving_password(
                    driver,
                    &stored,
                    "new.internal",
                    Some(3307),
                    Some("b"),
                    Some("root"),
                    None,
                    TlsMode::Disable,
                )
                .unwrap()
                .expose(),
                format!("{scheme}://root:pw@new.internal:3307/b?charset=utf8mb4&ssl-mode=disable")
            );
            assert_eq!(
                update_uri_preserving_password(
                    driver,
                    &stored,
                    "new.internal",
                    None,
                    Some("b"),
                    Some("root"),
                    Some("n3w"),
                    TlsMode::Require,
                )
                .unwrap()
                .expose(),
                // A blank port drops the port, as it does for every other driver.
                format!("{scheme}://root:n3w@new.internal/b?charset=utf8mb4&ssl-mode=require")
            );
            // A saved URI of the other kind is not edited: the URI is rebuilt from the fields.
            let other = format!(
                "{}://root:pw@old.internal:3306/a",
                if driver == DriverKind::Mysql {
                    "mariadb"
                } else {
                    "postgresql"
                }
            );
            assert_eq!(
                update_uri_preserving_password(
                    driver,
                    &other,
                    "new.internal",
                    None,
                    Some("b"),
                    Some("root"),
                    None,
                    TlsMode::Prefer,
                )
                .unwrap()
                .expose(),
                format!("{scheme}://root@new.internal/b?ssl-mode=prefer")
            );
        }
    }

    #[test]
    fn clickhouse_driver_kind_aliases_and_catalog_entry() {
        for alias in ["clickhouse", "CH", " ClickHouse "] {
            assert_eq!(
                alias.parse::<DriverKind>().unwrap(),
                DriverKind::ClickHouse,
                "{alias}"
            );
        }
        assert!("click".parse::<DriverKind>().is_err());
        assert_eq!(DriverKind::ClickHouse.as_str(), "clickhouse");
        assert_eq!(DriverKind::ClickHouse.display_name(), "ClickHouse");
        // The HTTP port, which is the one the driver speaks.
        assert_eq!(DriverKind::ClickHouse.default_port(), 8123);
        assert!(!DriverKind::ClickHouse.is_file_based());
        assert_eq!(
            serde_json::to_value(DriverKind::ClickHouse).unwrap(),
            serde_json::json!("clickhouse")
        );

        let clickhouse = driver_catalog()
            .iter()
            .find(|d| d.id == "clickhouse")
            .expect("clickhouse catalog slot");
        assert_eq!(clickhouse.driver_kind, Some(DriverKind::ClickHouse));
        assert!(clickhouse.is_active());
        assert_eq!(clickhouse.uri_scheme, "clickhouse://");
        assert_eq!(clickhouse.default_port, Some(8123));
        assert_eq!(clickhouse.svg_asset_path, "drivers/clickhouse.svg");
    }

    #[test]
    fn parse_connection_uri_reads_clickhouse_hosts_databases_and_schemes() {
        for (uri, host, port, database, username, tls_mode) in [
            (
                "clickhouse://ch.internal:8123/analytics",
                "ch.internal",
                Some(8123),
                Some("analytics"),
                None,
                None,
            ),
            // The `s` turns TLS on when nothing says otherwise.
            (
                "clickhouses://ch.internal/analytics",
                "ch.internal",
                None,
                Some("analytics"),
                None,
                Some(TlsMode::Require),
            ),
            (
                "https://alice:pw@ch.internal:8443/analytics?secure=true",
                "ch.internal",
                Some(8443),
                Some("analytics"),
                Some("alice"),
                Some(TlsMode::Require),
            ),
            ("http://ch.internal", "ch.internal", None, None, None, None),
            (
                "CLICKHOUSE://ch.internal/a/b",
                "ch.internal",
                None,
                Some("a"),
                None,
                None,
            ),
            // A hint that names a usable mode wins over the scheme.
            (
                "clickhouses://ch.internal/db?sslmode=disable",
                "ch.internal",
                None,
                Some("db"),
                None,
                Some(TlsMode::Disable),
            ),
            // One that does not must not turn an encrypted scheme back to plaintext.
            (
                "clickhouses://ch.internal/db?sslmode=bogus",
                "ch.internal",
                None,
                Some("db"),
                None,
                Some(TlsMode::Require),
            ),
        ] {
            let parsed = parse_connection_uri(DriverKind::ClickHouse, uri).unwrap();
            assert_eq!(parsed.host, host, "{uri}");
            assert_eq!(parsed.port, port, "{uri}");
            assert_eq!(parsed.database.as_deref(), database, "{uri}");
            assert_eq!(parsed.username.as_deref(), username, "{uri}");
            assert_eq!(parsed.tls_mode, tls_mode, "{uri}");
        }
        for other in [
            "postgres://localhost/app",
            "mongodb://localhost/db",
            "redis://localhost/0",
            "sqlite:///app.db",
            "clickhouse://",
            "ftp://ch.internal/db",
        ] {
            assert!(
                parse_connection_uri(DriverKind::ClickHouse, other).is_err(),
                "{other}"
            );
        }
    }

    #[test]
    fn clickhouse_tls_mode_is_carried_by_the_scheme() {
        for (uri, mode, expected) in [
            (
                "clickhouse://host/db",
                TlsMode::Disable,
                "clickhouse://host/db",
            ),
            (
                "clickhouse://host/db",
                TlsMode::Require,
                "clickhouses://host/db",
            ),
            (
                "clickhouse://host/db",
                TlsMode::VerifyFull,
                "clickhouses://host/db",
            ),
            // `Prefer` keeps the scheme, and so does a URI already saying the right thing.
            (
                "clickhouse://host/db",
                TlsMode::Prefer,
                "clickhouse://host/db",
            ),
            (
                "clickhouses://host/db",
                TlsMode::Prefer,
                "clickhouses://host/db",
            ),
            // A URI written as HTTP(S) stays in that family.
            (
                "http://host:8123/db",
                TlsMode::Require,
                "https://host:8123/db",
            ),
            ("https://host/db", TlsMode::Disable, "http://host/db"),
            // Hints are dropped rather than left to disagree with the scheme.
            (
                "clickhouse://u:p@host/db?sslmode=require&compression=1",
                TlsMode::Prefer,
                "clickhouse://u:p@host/db?compression=1",
            ),
        ] {
            assert_eq!(
                apply_tls_mode_to_uri(DriverKind::ClickHouse, uri, mode).expose(),
                expected,
                "{uri} under {mode:?}"
            );
        }

        assert_eq!(
            build_uri_from_fields(
                DriverKind::ClickHouse,
                "host",
                Some(8123),
                Some("analytics"),
                Some("default"),
                Some("pw"),
                TlsMode::VerifyFull
            )
            .unwrap()
            .expose(),
            "clickhouses://default:pw@host:8123/analytics"
        );
        assert_eq!(
            build_uri_from_fields(
                DriverKind::ClickHouse,
                "host",
                None,
                None,
                None,
                None,
                TlsMode::Disable
            )
            .unwrap()
            .expose(),
            "clickhouse://host"
        );
        // Host, port, credentials and every other parameter survive a change of database.
        assert_eq!(
            with_uri_database(
                DriverKind::ClickHouse,
                "clickhouses://default:pw@host:8443/a?compression=1",
                "b"
            )
            .unwrap()
            .expose(),
            "clickhouses://default:pw@host:8443/b?compression=1"
        );
        assert_eq!(
            update_uri_preserving_password(
                DriverKind::ClickHouse,
                "clickhouses://default:pw@host:8443/a?compression=1",
                "other",
                Some(9443),
                Some("b"),
                Some("default"),
                None,
                TlsMode::VerifyFull
            )
            .unwrap()
            .expose(),
            "clickhouses://default:pw@other:9443/b?compression=1"
        );
        // A URI of another driver is rebuilt from the fields instead.
        assert_eq!(
            update_uri_preserving_password(
                DriverKind::ClickHouse,
                "postgres://host/a",
                "host",
                Some(8123),
                Some("a"),
                Some("u"),
                Some("pw"),
                TlsMode::Disable
            )
            .unwrap()
            .expose(),
            "clickhouse://u:pw@host:8123/a"
        );
    }

    #[test]
    fn parse_connection_uri_reads_sqlite_paths_and_refuses_everything_else() {
        for (uri, path) in [
            ("sqlite:///abs/path/db.sqlite", "/abs/path/db.sqlite"),
            (" sqlite:///abs/path/db.sqlite ", "/abs/path/db.sqlite"),
            ("sqlite://./rel.db", "./rel.db"),
            ("sqlite://rel/path", "rel/path"),
            ("sqlite://rel.db", "rel.db"),
            ("sqlite://:memory:", ":memory:"),
            ("sqlite::memory:", ":memory:"),
            ("SQLITE:///tmp/X.db", "/tmp/X.db"),
            ("sqlite://my db/x.db", "my db/x.db"),
            ("sqlite:////tmp/x.db", "//tmp/x.db"),
            ("sqlite:///tmp/a:b@c", "/tmp/a:b@c"),
            // Spaces and non-ASCII bytes come back decoded, whatever the URL parser made of them.
            ("sqlite:///My%20Folder/caf%C3%A9.db", "/My Folder/café.db"),
            ("sqlite://r%C3%A9p/x.db", "rép/x.db"),
            ("sqlite:///tmp/a%2Fb", "/tmp/a/b"),
        ] {
            let parsed = parse_connection_uri(DriverKind::Sqlite, uri)
                .unwrap_or_else(|err| panic!("{uri}: {err}"));
            assert_eq!(
                parsed,
                ParsedUriMetadata {
                    host: "local".into(),
                    port: None,
                    database: Some(path.into()),
                    username: None,
                    tls_mode: Some(TlsMode::Disable),
                },
                "{uri}"
            );
        }

        // Refused rather than silently dropped: credentials, a port, parameters, a fragment,
        // SQLite's own URI syntax, and anything that is no database file at all.
        for (uri, fragment) in [
            ("postgres:///tmp/x.db", "expected sqlite:// URI"),
            ("sqlite3:///x", "expected sqlite:// URI"),
            ("sqlite://user:pw@host/p", "carry no credentials"),
            ("sqlite://user@host/p", "carry no credentials"),
            ("sqlite://:pw@host/p", "carry no credentials"),
            ("sqlite://host:123/x", "carry no port"),
            ("sqlite:///tmp/x.db?mode=ro", "carry no query parameters"),
            (
                "sqlite:///tmp/x.db?vfs=unix-none",
                "carry no query parameters",
            ),
            (
                "sqlite://file:/tmp/x.db?mode=memory",
                "carry no query parameters",
            ),
            ("sqlite:///tmp/x.db#frag", "carry no fragment"),
            ("sqlite://", "names no database file"),
            ("sqlite:///", "names no database file"),
            ("sqlite:", "expected sqlite:///path/to/database"),
            ("sqlite", "expected sqlite:///path/to/database"),
            ("sqlite:other", "expected sqlite:///path/to/database"),
            ("sqlite://host:123", "carry no port"),
            ("sqlite://host:/x.db", "carry no port"),
            ("sqlite://rel@host/x.db", "carry no credentials"),
            ("sqlite://rel/path#", "carry no fragment"),
            ("sqlite:///tmp/%ff.db", "valid UTF-8"),
            ("sqlite://file:/tmp/x.db", "carry no port"),
            (
                "sqlite://file/tmp/x.db?mode=memory",
                "carry no query parameters",
            ),
            ("sqlite://FILE:/tmp/x.db", "carry no port"),
        ] {
            let err = parse_connection_uri(DriverKind::Sqlite, uri)
                .err()
                .unwrap_or_else(|| panic!("{uri} must be refused"));
            assert!(err.to_string().contains(fragment), "{uri}: {err}");
        }
    }

    #[test]
    fn sqlite_uri_helpers_need_only_a_path() {
        // The path is all a file-based URI is built from; credentials, port and TLS are ignored.
        for (path, uri) in [
            ("/abs/path/db.sqlite", "sqlite:///abs/path/db.sqlite"),
            ("./rel.db", "sqlite://./rel.db"),
            ("rel/path", "sqlite://rel/path"),
            (":memory:", "sqlite://:memory:"),
        ] {
            assert_eq!(
                build_uri_from_fields(
                    DriverKind::Sqlite,
                    "ignored.internal",
                    Some(9999),
                    Some(path),
                    Some("user"),
                    Some("ignored-password"),
                    TlsMode::VerifyFull,
                )
                .unwrap()
                .expose(),
                uri,
                "{path}"
            );
            // A path kept in the `host` field is used when `database` names none, and the
            // placeholder a parsed URI stores there is not mistaken for a file name.
            assert_eq!(
                build_uri_from_fields(
                    DriverKind::Sqlite,
                    path,
                    None,
                    None,
                    None,
                    None,
                    TlsMode::Disable
                )
                .unwrap()
                .expose(),
                uri,
                "{path}"
            );
            assert_eq!(
                build_uri_from_fields(
                    DriverKind::Sqlite,
                    "  ",
                    None,
                    Some(&format!("  {path}  ")),
                    None,
                    None,
                    TlsMode::Disable
                )
                .unwrap()
                .expose(),
                uri,
                "{path}"
            );
            // The TLS modes are not written into the URI of a file-based driver.
            for mode in [
                TlsMode::Prefer,
                TlsMode::Require,
                TlsMode::Disable,
                TlsMode::VerifyFull,
            ] {
                assert_eq!(
                    apply_tls_mode_to_uri(DriverKind::Sqlite, uri, mode).expose(),
                    uri
                );
            }
        }
        for empty in ["", "  ", "local", " local "] {
            assert!(
                build_uri_from_fields(
                    DriverKind::Sqlite,
                    empty,
                    None,
                    Some(""),
                    None,
                    None,
                    TlsMode::Disable
                )
                .is_err(),
                "{empty:?}"
            );
        }

        // Spaces and punctuation an absolute path may hold are fine.
        for path in ["/tmp/my db/x.db", "/tmp/a:b@c"] {
            assert!(build_sqlite_uri(path).is_ok(), "{path}");
        }
        // A path that would not survive the round trip is refused instead of naming another file.
        for path in [
            "a?b",
            "a#b",
            "u@h",
            "h:1",
            "h:",
            "file:/tmp/x.db",
            "file:/tmp/x.db?mode=memory",
            // Decodes to another name, so it cannot round-trip.
            "/tmp/a%20b",
            "/tmp/a%2Fb",
            "dir/",
        ] {
            let err = build_uri_from_fields(
                DriverKind::Sqlite,
                "",
                None,
                Some(path),
                None,
                None,
                TlsMode::Disable,
            )
            .err()
            .unwrap_or_else(|| panic!("{path:?} must be refused"));
            assert!(
                err.to_string()
                    .contains("cannot be written as a sqlite:// URI"),
                "{path:?}: {err}"
            );
        }

        // `with_uri_database` keeps the URI for the schema every SQLite database has, and
        // replaces the path for any other file.
        let original = "sqlite:///abs/path/db.sqlite";
        for same in ["main", "MAIN", " main "] {
            assert_eq!(
                with_uri_database(DriverKind::Sqlite, original, same)
                    .unwrap()
                    .expose(),
                original
            );
        }
        assert_eq!(
            with_uri_database(DriverKind::Sqlite, original, "/other/x.db")
                .unwrap()
                .expose(),
            "sqlite:///other/x.db"
        );
        assert_eq!(
            with_uri_database(DriverKind::Sqlite, original, ":memory:")
                .unwrap()
                .expose(),
            "sqlite://:memory:"
        );
        assert_eq!(
            with_uri_database(
                DriverKind::Sqlite,
                "sqlite:///abs/path/db.sqlite",
                "./rel.db"
            )
            .unwrap()
            .expose(),
            "sqlite://./rel.db"
        );
        for bad in ["", "  ", "a?b", "file:/tmp/x.db"] {
            assert!(
                with_uri_database(DriverKind::Sqlite, original, bad).is_err(),
                "{bad:?}"
            );
        }

        // Fields-mode edits need only the path too; an empty one keeps the saved URI.
        let edited = update_uri_preserving_password(
            DriverKind::Sqlite,
            original,
            "",
            None,
            Some(":memory:"),
            None,
            Some("ignored"),
            TlsMode::VerifyFull,
        )
        .unwrap();
        assert_eq!(edited.expose(), "sqlite://:memory:");
        let kept = update_uri_preserving_password(
            DriverKind::Sqlite,
            " sqlite://rel/path ",
            "",
            None,
            Some("  "),
            None,
            None,
            TlsMode::Disable,
        )
        .unwrap();
        assert_eq!(kept.expose(), "sqlite://rel/path");
        assert!(
            update_uri_preserving_password(
                DriverKind::Sqlite,
                "postgres://u@h:5432/app",
                "",
                None,
                None,
                None,
                None,
                TlsMode::Disable
            )
            .is_err()
        );
    }

    #[test]
    fn sqlite_stored_uri_is_the_path_and_tls_is_disabled() {
        let (_dir, store) = memory_store();

        // The file path is not a secret: it lives in the TOML metadata, and the vaulted URI is
        // the same path, whichever TLS mode a caller asks for.
        let local = store
            .add_profile(add_request(
                "app-sqlite",
                DriverKind::Sqlite,
                "sqlite:///data/app/db.sqlite",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(local.driver, DriverKind::Sqlite);
        assert!(!local.readonly);
        assert_eq!(local.host, "local");
        assert_eq!(local.port, None);
        assert_eq!(local.database.as_deref(), Some("/data/app/db.sqlite"));
        assert_eq!(local.username, None);
        assert_eq!(local.tls_mode, TlsMode::Disable);
        assert_eq!(
            stored_uri(&store, "app-sqlite"),
            "sqlite:///data/app/db.sqlite"
        );
        let on_disk = fs::read_to_string(store.manifest_path()).unwrap();
        assert!(on_disk.contains("driver = \"sqlite\""));
        assert!(on_disk.contains("database = \"/data/app/db.sqlite\""));

        // A production file-based profile defaults to readonly like any other, and no
        // environment or flag can invent a TLS mode for it.
        let prod = store
            .add_profile(add_request(
                "prod-sqlite",
                DriverKind::Sqlite,
                "sqlite:///data/prod/db.sqlite",
                EnvironmentTag::Prod,
                None,
            ))
            .unwrap();
        assert!(prod.readonly);
        assert_eq!(prod.tls_mode, TlsMode::Disable);
        assert_eq!(
            stored_uri(&store, "prod-sqlite"),
            "sqlite:///data/prod/db.sqlite"
        );
        let forced = store
            .add_profile(add_request(
                "forced-sqlite",
                DriverKind::Sqlite,
                "sqlite://:memory:",
                EnvironmentTag::Prod,
                Some(TlsMode::VerifyFull),
            ))
            .unwrap();
        assert_eq!(forced.tls_mode, TlsMode::Disable);
        assert_eq!(forced.database.as_deref(), Some(":memory:"));
        assert_eq!(stored_uri(&store, "forced-sqlite"), "sqlite://:memory:");

        // Duplicating keeps the path as well.
        let copy = store.duplicate_profile("app-sqlite").unwrap();
        assert_eq!(copy.name, "app-sqlite-copy");
        assert_eq!(
            copy.database.as_deref(),
            Some("/data/app/db.sqlite"),
            "{copy:?}"
        );

        // Nothing that is not a plain path is stored.
        for uri in [
            "sqlite://u:pw@h/p",
            "sqlite:///tmp/x.db?mode=ro",
            "sqlite://file:/tmp/x.db",
            "postgres://u:pw@h:5432/app",
        ] {
            assert!(
                store
                    .add_profile(add_request(
                        "refused",
                        DriverKind::Sqlite,
                        uri,
                        EnvironmentTag::Local,
                        None
                    ))
                    .is_err(),
                "{uri}"
            );
            assert!(store.get_profile("refused").is_err(), "{uri}");
        }
    }

    #[test]
    fn parse_connection_uri_accepts_redis_schemes_and_numeric_db_index() {
        for (uri, database, username, tls_mode) in [
            ("redis://cache.internal:6379", None, None, None),
            ("valkey://cache.internal/", None, None, None),
            (" redis://cache.internal/0 ", Some("0"), None, None),
            // Stored in canonical decimal form, so `007` and `7` are one database.
            ("redis://cache.internal/007", Some("7"), None, None),
            (
                "valkey://app:pw@cache.internal:6380/15",
                Some("15"),
                Some("app"),
                None,
            ),
            ("redis://:pw@cache.internal/2", Some("2"), None, None),
            (
                "rediss://cache.internal",
                None,
                None,
                Some(TlsMode::Require),
            ),
            (
                "valkeys://cache.internal/#insecure",
                None,
                None,
                Some(TlsMode::Require),
            ),
            (
                "redis://cache.internal?sslmode=verify-full",
                None,
                None,
                Some(TlsMode::VerifyFull),
            ),
            (
                "redis://cache.internal/?tls=true",
                None,
                None,
                Some(TlsMode::Require),
            ),
            // An explicit hint wins over the scheme ...
            (
                "rediss://cache.internal?sslmode=disable",
                None,
                None,
                Some(TlsMode::Disable),
            ),
            (
                "redis://cache.internal?ssl=false",
                None,
                None,
                Some(TlsMode::Disable),
            ),
            // ... but one that says nothing usable never turns `rediss://` back into plaintext.
            (
                "rediss://cache.internal?sslmode=bogus",
                None,
                None,
                Some(TlsMode::Require),
            ),
            (
                "rediss://cache.internal?protocol=resp2",
                None,
                None,
                Some(TlsMode::Require),
            ),
        ] {
            let parsed = parse_connection_uri(DriverKind::Redis, uri)
                .unwrap_or_else(|err| panic!("{uri}: {err}"));
            assert_eq!(parsed.host, "cache.internal", "{uri}");
            assert_eq!(parsed.database.as_deref(), database, "{uri}");
            assert_eq!(parsed.username.as_deref(), username, "{uri}");
            assert_eq!(parsed.tls_mode, tls_mode, "{uri}");
        }

        for (uri, fragment) in [
            ("postgres://cache.internal:5432/app", "expected redis://"),
            ("mongodb://cache.internal:27017", "expected redis://"),
            // Unix sockets and RESP3 are not supported; refused rather than ignored.
            ("redis+unix:///tmp/redis.sock", "expected redis://"),
            ("unix:///tmp/redis.sock", "expected redis://"),
            ("redis://cache.internal/app", "numeric database index"),
            ("redis://cache.internal/-1", "numeric database index"),
            ("redis://cache.internal/1/extra", "numeric database index"),
            ("redis://cache.internal/999999999999", "out of range"),
            ("rediss://cache.internal#foo", "only '#insecure'"),
            ("redis://cache.internal#insecure", "requires a rediss://"),
            (
                "redis://cache.internal?protocol=resp3",
                "RESP3 is not supported",
            ),
            (
                "valkeys://cache.internal/?protocol=3",
                "RESP3 is not supported",
            ),
            ("redis://:pw@/2", "host"),
        ] {
            let err = parse_connection_uri(DriverKind::Redis, uri)
                .err()
                .unwrap_or_else(|| panic!("{uri} must be refused"));
            assert!(err.to_string().contains(fragment), "{uri}: {err}");
            assert!(!err.to_string().contains("pw"), "{uri}: {err}");
        }
    }

    #[test]
    fn redis_stored_uri_carries_the_tls_mode_in_its_scheme_and_fragment() {
        let (_dir, store) = memory_store();

        for (mode, expected) in [
            (
                TlsMode::Require,
                "rediss://dev:pw@localhost:6379/0#insecure",
            ),
            (TlsMode::VerifyFull, "rediss://dev:pw@localhost:6379/0"),
            (TlsMode::Disable, "redis://dev:pw@localhost:6379/0"),
            (TlsMode::Prefer, "redis://dev:pw@localhost:6379/0"),
        ] {
            let name = format!("cache-{}", mode.as_str());
            let profile = store
                .add_profile(add_request(
                    &name,
                    DriverKind::Redis,
                    "redis://dev:pw@localhost:6379/0",
                    EnvironmentTag::Local,
                    Some(mode),
                ))
                .unwrap();
            assert_eq!(profile.tls_mode, mode);
            assert_eq!(profile.database.as_deref(), Some("0"));
            assert_eq!(stored_uri(&store, &name), expected);
        }

        // Without a flag the scheme decides, as it does for `mongodb+srv://`: a TLS scheme is
        // `Require`, and is written back in its canonical `rediss://` form.
        let by_scheme = store
            .add_profile(add_request(
                "cache-tls",
                DriverKind::Redis,
                "valkeys://dev:pw@cache.internal:6380/2",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(by_scheme.tls_mode, TlsMode::Require);
        assert_eq!(by_scheme.port, Some(6380));
        assert_eq!(
            stored_uri(&store, "cache-tls"),
            "rediss://dev:pw@cache.internal:6380/2#insecure"
        );

        // A plaintext scheme with no flag takes the fail-closed environment default, and a
        // profile verifying the server drops the weakening fragment. (As for every driver, a
        // mode the URI already carries outranks the environment default, so `rediss://` on a
        // production profile stays `Require` until `verify-full` is asked for explicitly.)
        let local = store
            .add_profile(add_request(
                "cache-plain",
                DriverKind::Redis,
                "redis://dev:pw@localhost:6379/0",
                EnvironmentTag::Local,
                None,
            ))
            .unwrap();
        assert_eq!(local.tls_mode, TlsMode::Require);
        assert_eq!(
            stored_uri(&store, "cache-plain"),
            "rediss://dev:pw@localhost:6379/0#insecure"
        );
        let prod = store
            .add_profile(add_request(
                "prod-cache",
                DriverKind::Redis,
                "rediss://ro:pw@cache.internal:6379/0#insecure",
                EnvironmentTag::Prod,
                Some(TlsMode::VerifyFull),
            ))
            .unwrap();
        assert!(prod.readonly);
        assert_eq!(prod.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            stored_uri(&store, "prod-cache"),
            "rediss://ro:pw@cache.internal:6379/0"
        );

        // An explicit flag wins over a hint in the URI, and the stale hint does not survive
        // to disagree with the scheme.
        let overridden = store
            .add_profile(add_request(
                "cache-override",
                DriverKind::Redis,
                "redis://dev:pw@localhost:6379/0?sslmode=verify-full&protocol=resp2",
                EnvironmentTag::Local,
                Some(TlsMode::Disable),
            ))
            .unwrap();
        assert_eq!(overridden.tls_mode, TlsMode::Disable);
        assert_eq!(
            stored_uri(&store, "cache-override"),
            "redis://dev:pw@localhost:6379/0?protocol=resp2"
        );
    }

    #[test]
    fn redis_uri_helpers_build_and_rewrite_the_db_index() {
        // Redis says nothing about TLS in a query pair: the scheme and fragment carry it.
        for (mode, expected) in [
            (
                TlsMode::Require,
                "rediss://:s3cr3t@localhost:6379/2#insecure",
            ),
            (TlsMode::VerifyFull, "rediss://:s3cr3t@localhost:6379/2"),
            (TlsMode::Disable, "redis://:s3cr3t@localhost:6379/2"),
            (TlsMode::Prefer, "redis://:s3cr3t@localhost:6379/2"),
        ] {
            let uri = build_uri_from_fields(
                DriverKind::Redis,
                "localhost",
                Some(6379),
                Some("2"),
                None,
                Some("s3cr3t"),
                mode,
            )
            .unwrap();
            assert_eq!(uri.expose(), expected);
        }
        assert_eq!(
            build_uri_from_fields(
                DriverKind::Redis,
                "cache.internal",
                None,
                None,
                Some("default"),
                Some("pw"),
                TlsMode::VerifyFull
            )
            .unwrap()
            .expose(),
            "rediss://default:pw@cache.internal"
        );

        // The index is rewritten in place; credentials, query and fragment are kept.
        let rewritten = with_uri_database(
            DriverKind::Redis,
            "rediss://:pw@cache.internal:6380/0?protocol=resp2#insecure",
            " 3 ",
        )
        .unwrap();
        assert_eq!(
            rewritten.expose(),
            "rediss://:pw@cache.internal:6380/3?protocol=resp2#insecure"
        );
        assert_eq!(
            with_uri_database(DriverKind::Redis, "redis://cache.internal:6379", "0")
                .unwrap()
                .expose(),
            "redis://cache.internal:6379/0"
        );
        for name in ["app", "-1", "1/2", "", "  ", "1e3"] {
            assert!(
                with_uri_database(DriverKind::Redis, "redis://cache.internal:6379/0", name)
                    .is_err(),
                "{name:?}"
            );
        }

        // Fields-mode edits keep a password that stands without a username and re-apply TLS.
        let kept = update_uri_preserving_password(
            DriverKind::Redis,
            "redis://:s3cr3t@old.internal:6379/0",
            "new.internal",
            Some(6380),
            Some("4"),
            Some(""),
            None,
            TlsMode::VerifyFull,
        )
        .unwrap();
        assert_eq!(kept.expose(), "rediss://:s3cr3t@new.internal:6380/4");
        let rotated = update_uri_preserving_password(
            DriverKind::Redis,
            "valkey://app:s3cr3t@old.internal:6379/0",
            "new.internal",
            None,
            None,
            None,
            Some("n3w"),
            TlsMode::Require,
        )
        .unwrap();
        assert_eq!(rotated.expose(), "rediss://:n3w@new.internal#insecure");
        let prefer = update_uri_preserving_password(
            DriverKind::Redis,
            "valkeys://app:s3cr3t@old.internal:6379/0",
            "new.internal",
            Some(6379),
            Some("0"),
            Some("app"),
            None,
            TlsMode::Prefer,
        )
        .unwrap();
        // `Prefer` owns no setting: the URI's own scheme is kept exactly as it was.
        assert_eq!(prefer.expose(), "valkeys://app:s3cr3t@new.internal:6379/0");

        // The PostgreSQL and MongoDB rules are unchanged: without a username there is no password.
        assert_eq!(
            build_uri_from_fields(
                DriverKind::Postgres,
                "h",
                None,
                Some("app"),
                None,
                Some("pw"),
                TlsMode::Require
            )
            .unwrap()
            .expose(),
            "postgres://h/app?sslmode=require"
        );
    }

    fn scoped_store_pair(
        root: &Arc<MemorySecretStore>,
    ) -> (TempDir, ProfileStore, ProfileStore) {
        use crate::secret::ScopedSecretStore;
        let dir = TempDir::new().unwrap();
        let src_secrets: Arc<dyn SecretStore> =
            Arc::new(ScopedSecretStore::new(root.clone(), "ws-alpha").unwrap());
        let dst_secrets: Arc<dyn SecretStore> =
            Arc::new(ScopedSecretStore::new(root.clone(), "ws-beta").unwrap());
        let src = ProfileStore::with_path_and_secrets(
            dir.path().join("alpha/connections.toml"),
            src_secrets,
        );
        let dst = ProfileStore::with_path_and_secrets(
            dir.path().join("beta/connections.toml"),
            dst_secrets,
        );
        (dir, src, dst)
    }

    #[test]
    fn transfer_profile_move_and_duplicate_isolate_scoped_secrets() {
        let root = Arc::new(MemorySecretStore::new());
        let (_dir, src, dst) = scoped_store_pair(&root);

        let added = src
            .add_profile(AddProfileRequest {
                name: "prod-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://app:super-secret-pw@db.internal:5432/shop?sslmode=verify-full"),
                env: EnvironmentTag::Prod,
                readonly: Some(true),
                show_all_databases: true,
                tls_mode: Some(TlsMode::VerifyFull),
                replace: false,
            })
            .unwrap();

        // Duplicate keeps source intact and mints a fresh secret key in dst.
        let dup = transfer_profile(
            &src,
            &dst,
            "prod-pg",
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .unwrap();
        assert!(!dup.skipped);
        assert_eq!(dup.source_name, "prod-pg");
        assert_eq!(dup.destination_name, "prod-pg");
        assert_eq!(dup.secrets_migrated, 1);

        let dst_profile = dst.get_profile("prod-pg").unwrap();
        assert_ne!(dst_profile.secret_key, added.secret_key);
        assert_eq!(dst_profile.env, EnvironmentTag::Prod);
        assert!(dst_profile.readonly);
        assert!(dst_profile.show_all_databases);
        assert_eq!(dst_profile.tls_mode, TlsMode::VerifyFull);
        assert_eq!(
            dst.resolve_secret("prod-pg").unwrap().expose(),
            "postgres://app:super-secret-pw@db.internal:5432/shop?sslmode=verify-full"
        );
        assert!(src.get_profile("prod-pg").is_ok());

        let dst_toml = std::fs::read_to_string(dst.manifest_path()).unwrap();
        assert!(!dst_toml.contains("super-secret-pw"));

        // Move with Rename keeps both copies in dst and deletes source + secret.
        let moved = transfer_profile(
            &src,
            &dst,
            "prod-pg",
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .unwrap();
        assert!(!moved.skipped);
        assert_eq!(moved.destination_name, "prod-pg-copy");
        assert!(src.get_profile("prod-pg").is_err());
        assert!(
            root.get_secret(&format!("ws:ws-alpha:{}", added.secret_key))
                .unwrap()
                .is_none()
        );
        let moved_profile = dst.get_profile("prod-pg-copy").unwrap();
        assert!(
            root.get_secret(&format!("ws:ws-beta:{}", moved_profile.secret_key))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn transfer_profile_conflicts_skip_replace_and_same_store_rules() {
        let root = Arc::new(MemorySecretStore::new());
        let (_dir, src, dst) = scoped_store_pair(&root);

        src.add_profile(AddProfileRequest {
            name: "api-pg".into(),
            driver: DriverKind::Postgres,
            uri: SecretString::new("postgres://u:new-pw@new-host/db?sslmode=require"),
            env: EnvironmentTag::Development,
            readonly: Some(false),
            show_all_databases: false,
            tls_mode: Some(TlsMode::Require),
            replace: false,
        })
        .unwrap();
        let old_dst = dst
            .add_profile(AddProfileRequest {
                name: "api-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://u:old-pw@old-host/db?sslmode=require"),
                env: EnvironmentTag::Local,
                readonly: Some(true),
                show_all_databases: false,
                tls_mode: Some(TlsMode::Require),
                replace: false,
            })
            .unwrap();

        // Same-store move is refused; same-store duplicate disambiguates.
        assert!(
            transfer_profile(
                &src,
                &src,
                "api-pg",
                TransferMode::Move,
                TransferConflict::Rename,
            )
            .is_err()
        );
        let self_dup = transfer_profile(
            &src,
            &src,
            "api-pg",
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .unwrap();
        assert_eq!(self_dup.destination_name, "api-pg-copy");

        // Skip leaves both stores untouched.
        let skipped = transfer_profile(
            &src,
            &dst,
            "api-pg",
            TransferMode::Move,
            TransferConflict::Skip,
        )
        .unwrap();
        assert!(skipped.skipped);
        assert_eq!(skipped.secrets_migrated, 0);
        assert!(src.get_profile("api-pg").is_ok());
        assert_eq!(dst.get_profile("api-pg").unwrap().host, "old-host");

        // Replace writes new secret first, deletes old dst secret key, and moves src away.
        let replaced = transfer_profile(
            &src,
            &dst,
            "api-pg",
            TransferMode::Move,
            TransferConflict::Replace,
        )
        .unwrap();
        assert!(!replaced.skipped);
        assert_eq!(replaced.destination_name, "api-pg");
        assert!(src.get_profile("api-pg").is_err());
        let dst_after = dst.get_profile("api-pg").unwrap();
        assert_eq!(dst_after.host, "new-host");
        assert_ne!(dst_after.secret_key, old_dst.secret_key);
        assert!(
            root.get_secret(&format!("ws:ws-beta:{}", old_dst.secret_key))
                .unwrap()
                .is_none()
        );
        assert!(
            dst.resolve_secret("api-pg")
                .unwrap()
                .expose()
                .contains("new-pw")
        );
    }

    #[test]
    fn transfer_profile_rejects_remote_and_allows_distinct_in_memory_stores() {
        let s1 = Arc::new(MemorySecretStore::new());
        let s2 = Arc::new(MemorySecretStore::new());
        let mem_src = ProfileStore::in_memory(s1.clone());
        let mem_dst = ProfileStore::in_memory(s2.clone());

        mem_src
            .add_profile(AddProfileRequest {
                name: "scratch-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://u:pw@localhost/app?sslmode=disable"),
                env: EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: Some(TlsMode::Disable),
                replace: false,
            })
            .unwrap();

        // Two distinct in-memory stores share a dummy path; Move must succeed.
        let moved = transfer_profile(
            &mem_src,
            &mem_dst,
            "scratch-pg",
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .unwrap();
        assert_eq!(moved.destination_name, "scratch-pg");
        assert!(mem_src.get_profile("scratch-pg").is_err());
        assert!(mem_dst.get_profile("scratch-pg").is_ok());

        // Remote profiles are refused.
        let mut manifest = mem_dst.load_manifest().unwrap();
        manifest.profiles.get_mut("scratch-pg").unwrap().remote = Some(RemoteOrigin {
            remote_name: "prod".into(),
            connection_name: "scratch-pg".into(),
            base_url: "https://remote.example".into(),
        });
        mem_dst.save_manifest(&manifest).unwrap();
        let err = transfer_profile(
            &mem_dst,
            &mem_src,
            "scratch-pg",
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .unwrap_err();
        assert!(err.to_string().contains("remote connection"));
        assert!(mem_src.get_profile("scratch-pg").is_err());
    }
}
