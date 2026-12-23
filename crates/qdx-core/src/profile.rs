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

/// Supported database driver identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriverKind {
    Postgres,
    Mongo,
}

impl DriverKind {
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Postgres => "postgres",
            Self::Mongo => "mongo",
        }
    }

    #[must_use]
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::Postgres => "PostgreSQL",
            Self::Mongo => "MongoDB",
        }
    }

    #[must_use]
    pub fn default_port(&self) -> u16 {
        match self {
            Self::Postgres => 5432,
            Self::Mongo => 27017,
        }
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

/// Returns the driver catalog matching `docs/DESIGN.md` (`PostgreSQL` & `MongoDB` active in v0.1,
/// plus extensible slots for SQLite, MySQL, MariaDB, Redis, ClickHouse, DuckDB).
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
            driver_kind: None,
        },
        DriverCatalogEntry {
            id: "mysql",
            label: "MySQL",
            category: "Relational",
            default_port: Some(3306),
            uri_scheme: "mysql://",
            svg_asset_path: "drivers/mysql.svg",
            driver_kind: None,
        },
        DriverCatalogEntry {
            id: "mariadb",
            label: "MariaDB",
            category: "Relational",
            default_port: Some(3306),
            uri_scheme: "mariadb://",
            svg_asset_path: "drivers/mariadb.svg",
            driver_kind: None,
        },
        DriverCatalogEntry {
            id: "redis",
            label: "Redis",
            category: "Key-Value",
            default_port: Some(6379),
            uri_scheme: "redis://",
            svg_asset_path: "drivers/redis.svg",
            driver_kind: None,
        },
        DriverCatalogEntry {
            id: "clickhouse",
            label: "ClickHouse",
            category: "Analytical",
            default_port: Some(8123),
            uri_scheme: "clickhouse://",
            svg_asset_path: "drivers/clickhouse.svg",
            driver_kind: None,
        },
        DriverCatalogEntry {
            id: "duckdb",
            label: "DuckDB",
            category: "Analytical",
            default_port: None,
            uri_scheme: "duckdb://",
            svg_asset_path: "drivers/duckdb.svg",
            driver_kind: None,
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

/// Parses non-secret metadata from a PostgreSQL or MongoDB connection URI.
pub fn parse_connection_uri(driver: DriverKind, raw_uri: &str) -> Result<ParsedUriMetadata> {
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
    }

    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or_else(|| QdxError::InvalidUri("URI is missing a host".into()))?
        .to_string();

    let port = parsed.port();
    let database = parsed
        .path()
        .trim_start_matches('/')
        .split('/')
        .next()
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let username = (!parsed.username().is_empty()).then(|| parsed.username().to_string());

    let mut tls_mode = None;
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

    if scheme == "mongodb+srv" && tls_mode.is_none() {
        tls_mode = Some(TlsMode::Require);
    }

    Ok(ParsedUriMetadata {
        host,
        port,
        database,
        username,
        tls_mode,
    })
}

/// Canonical query pair that makes a connection URI carry `tls_mode` for `driver`:
/// `sslmode=<mode>` for PostgreSQL and `tls=true|false` for MongoDB. MongoDB `Prefer` has no
/// canonical pair (returns `None`), so existing `tls`/`ssl` pairs are kept as saved.
fn tls_query_pair(driver: DriverKind, tls_mode: TlsMode) -> Option<(&'static str, &'static str)> {
    match (driver, tls_mode) {
        (DriverKind::Postgres, mode) => Some(("sslmode", mode.as_str())),
        (DriverKind::Mongo, TlsMode::Disable) => Some(("tls", "false")),
        (DriverKind::Mongo, TlsMode::Require | TlsMode::VerifyFull) => Some(("tls", "true")),
        (DriverKind::Mongo, TlsMode::Prefer) => None,
    }
}

/// Returns `true` for the query keys that select the TLS mode for `driver` and are therefore
/// owned by [`TlsMode`] instead of being preserved. Certificate parameters such as
/// `sslrootcert`, `sslcert`, `sslkey` or `tlsCAFile` are never matched.
fn is_tls_mode_query_key(driver: DriverKind, key: &str) -> bool {
    match driver {
        DriverKind::Postgres => ["sslmode", "ssl-mode", "ssl_mode"]
            .iter()
            .any(|known| key.eq_ignore_ascii_case(known)),
        DriverKind::Mongo => key.eq_ignore_ascii_case("tls") || key.eq_ignore_ascii_case("ssl"),
    }
}

/// Rewrites the query of `parsed` so the URI carries `tls_mode` for `driver`: every non-TLS
/// pair is kept in order, existing TLS mode pairs are dropped and the canonical pair from
/// [`tls_query_pair`] is appended. `(MongoDB, Prefer)` has no canonical pair, so its existing
/// `tls`/`ssl` pairs are kept rather than silently adding or removing TLS.
fn rewrite_tls_query(driver: DriverKind, parsed: &mut Url, tls_mode: TlsMode) {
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
/// (`sslmode=<mode>` for PostgreSQL, `tls=true|false` for MongoDB) while every other query
/// parameter (certificate paths, `channel_binding`, `authSource`, `replicaSet`, ...) is
/// preserved. A URI that cannot be parsed is returned unchanged (trimmed).
fn apply_tls_mode_to_uri(driver: DriverKind, uri: &str, tls_mode: TlsMode) -> SecretString {
    let trimmed = uri.trim();
    let Ok(mut parsed) = Url::parse(trimmed) else {
        return SecretString::new(trimmed.to_string());
    };

    // Nothing to append and no TLS pair present: the URI is already normalized, keep it verbatim.
    if tls_query_pair(driver, tls_mode).is_none()
        && !parsed
            .query_pairs()
            .any(|(k, _)| is_tls_mode_query_key(driver, &k))
    {
        return SecretString::new(trimmed.to_string());
    }

    rewrite_tls_query(driver, &mut parsed, tls_mode);
    SecretString::new(parsed.to_string())
}

/// Builds a connection URI from individual form fields for local testing or keychain storage.
pub fn build_uri_from_fields(
    driver: DriverKind,
    host: &str,
    port: Option<u16>,
    database: Option<&str>,
    username: Option<&str>,
    password: Option<&str>,
    tls_mode: TlsMode,
) -> Result<SecretString> {
    let host = host.trim();
    if host.is_empty() {
        return Err(QdxError::InvalidUri("host must not be empty".into()));
    }

    let scheme = match driver {
        DriverKind::Postgres => "postgres",
        DriverKind::Mongo => "mongodb",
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
        if let Some(pass) = password.filter(|p| !p.is_empty()) {
            url.set_password(Some(pass))
                .map_err(|()| QdxError::InvalidUri("invalid password".into()))?;
        }
    }

    if let Some(db) = database.map(str::trim).filter(|d| !d.is_empty()) {
        url.set_path(&format!("/{db}"));
    }

    if let Some((key, value)) = tls_query_pair(driver, tls_mode) {
        url.query_pairs_mut().append_pair(key, value);
    }

    Ok(SecretString::new(url.to_string()))
}

/// Rewrites the database path segment of a connection URI in memory while preserving
/// host, port, credentials, TLS parameters, and (for MongoDB) authentication database.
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
        .push(db);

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
    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return Err(QdxError::InvalidUri("host must not be empty".into()));
    }
    let new_password = new_password.filter(|p| !p.is_empty());

    let scheme_matches = |scheme: &str| match driver {
        DriverKind::Postgres => scheme == "postgres" || scheme == "postgresql",
        DriverKind::Mongo => scheme == "mongodb" || scheme == "mongodb+srv",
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
            let _ = parsed.set_password(None);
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
        // Explicit request flag > URI parameter > fail-closed environment default.
        let tls_mode = req
            .tls_mode
            .or(parsed.tls_mode)
            .unwrap_or_else(|| TlsMode::default_for_env(req.env));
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

        // Explicit request flag > URI parameter > fail-closed environment default.
        let tls_mode = req
            .tls_mode
            .or(parsed.tls_mode)
            .unwrap_or_else(|| TlsMode::default_for_env(req.env));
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

        let mut prefix = source
            .name
            .chars()
            .take(55)
            .collect::<String>()
            .trim_end_matches(['-', '_'])
            .to_string();
        if prefix.is_empty() {
            prefix = "connection".to_string();
        }

        let mut copy_name = format!("{prefix}-copy");
        let mut suffix = 2u32;
        while manifest.profiles.contains_key(&copy_name)
            || validate_profile_name(&copy_name).is_err()
        {
            copy_name = format!("{prefix}-copy-{suffix}");
            suffix = suffix.saturating_add(1);
        }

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
}
