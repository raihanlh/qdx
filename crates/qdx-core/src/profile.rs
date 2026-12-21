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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TlsMode {
    #[default]
    Prefer,
    Require,
    Disable,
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
        if key == "sslmode" {
            tls_mode = match val.as_str() {
                "disable" => Some(TlsMode::Disable),
                "prefer" | "allow" => Some(TlsMode::Prefer),
                "require" | "verify-ca" => Some(TlsMode::Require),
                "verify-full" => Some(TlsMode::VerifyFull),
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

    match driver {
        DriverKind::Postgres => {
            url.query_pairs_mut()
                .append_pair("sslmode", tls_mode.as_str());
        }
        DriverKind::Mongo => match tls_mode {
            TlsMode::Disable => {
                url.query_pairs_mut().append_pair("tls", "false");
            }
            TlsMode::Require | TlsMode::VerifyFull => {
                url.query_pairs_mut().append_pair("tls", "true");
            }
            TlsMode::Prefer => {}
        },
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

/// Rebuilds a connection URI from edited form fields while preserving the existing saved
/// password (and extra query parameters such as MongoDB `authSource`) when `new_password`
/// is omitted or blank.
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
    if let Some(pw) = new_password.filter(|p| !p.is_empty()) {
        return build_uri_from_fields(driver, host, port, database, username, Some(pw), tls_mode);
    }

    let trimmed_host = host.trim();
    if trimmed_host.is_empty() {
        return Err(QdxError::InvalidUri("host must not be empty".into()));
    }

    let Ok(mut parsed) = Url::parse(existing_uri.trim()) else {
        return build_uri_from_fields(
            driver,
            trimmed_host,
            port,
            database,
            username,
            None,
            tls_mode,
        );
    };

    let scheme = parsed.scheme().to_ascii_lowercase();
    let scheme_matches = match driver {
        DriverKind::Postgres => scheme == "postgres" || scheme == "postgresql",
        DriverKind::Mongo => scheme == "mongodb" || scheme == "mongodb+srv",
    };
    if !scheme_matches {
        return build_uri_from_fields(
            driver,
            trimmed_host,
            port,
            database,
            username,
            None,
            tls_mode,
        );
    }

    parsed
        .set_host(Some(trimmed_host))
        .map_err(|err| QdxError::InvalidUri(err.to_string()))?;

    if scheme != "mongodb+srv" {
        parsed
            .set_port(port)
            .map_err(|()| QdxError::InvalidUri("invalid port".into()))?;
    }

    if let Some(user) = username.map(str::trim).filter(|u| !u.is_empty()) {
        parsed
            .set_username(user)
            .map_err(|()| QdxError::InvalidUri("invalid username".into()))?;
    } else {
        let _ = parsed.set_username("");
        let _ = parsed.set_password(None);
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

    let preserved_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| match driver {
            DriverKind::Postgres => !k.eq_ignore_ascii_case("sslmode"),
            DriverKind::Mongo => !k.eq_ignore_ascii_case("tls") && !k.eq_ignore_ascii_case("ssl"),
        })
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    parsed.set_query(None);
    let append_mongo_tls = match (driver, tls_mode) {
        (DriverKind::Mongo, TlsMode::Disable) => Some("false"),
        (DriverKind::Mongo, TlsMode::Require | TlsMode::VerifyFull) => Some("true"),
        _ => None,
    };

    if !preserved_pairs.is_empty() || driver == DriverKind::Postgres || append_mongo_tls.is_some() {
        let mut qp = parsed.query_pairs_mut();
        for (k, v) in preserved_pairs {
            qp.append_pair(&k, &v);
        }
        match driver {
            DriverKind::Postgres => {
                qp.append_pair("sslmode", tls_mode.as_str());
            }
            DriverKind::Mongo => {
                if let Some(flag) = append_mongo_tls {
                    qp.append_pair("tls", flag);
                }
            }
        }
    }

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

#[derive(Debug, Default, Serialize, Deserialize)]
struct ProfileManifest {
    #[serde(default = "manifest_version")]
    version: u32,
    #[serde(default)]
    profiles: BTreeMap<String, ConnectionProfile>,
}

fn manifest_version() -> u32 {
    1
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
    /// backed by the OS keychain.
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
                version: manifest_version(),
                profiles,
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

        // Store secret strictly in the keychain before persisting non-secret TOML metadata.
        self.secrets.set_secret(&secret_key, &req.uri)?;

        let now = Utc::now();
        let created_at = manifest
            .profiles
            .get(&req.name)
            .map_or(now, |existing| existing.created_at);
        let readonly = req.readonly.unwrap_or(req.env == EnvironmentTag::Prod);
        let tls_mode = req.tls_mode.or(parsed.tls_mode).unwrap_or(TlsMode::Prefer);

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

        self.secrets.set_secret(&existing.secret_key, &req.uri)?;

        let tls_mode = req.tls_mode.or(parsed.tls_mode).unwrap_or(TlsMode::Prefer);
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
                profiles: guard.profiles.clone(),
            });
        }
        if !self.manifest_path.exists() {
            return Ok(ProfileManifest::default());
        }
        let raw = fs::read_to_string(&self.manifest_path)?;
        toml::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &ProfileManifest) -> Result<()> {
        if let Some(mem) = &self.in_memory {
            let mut guard = mem
                .write()
                .map_err(|_| QdxError::Config("in-memory profile store lock poisoned".into()))?;
            guard.version = manifest.version;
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
        assert_eq!(
            resolved.expose(),
            "postgres://readonly:super_secret_pw@db.internal:5432/app"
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
        assert_eq!(
            updated_mongo.expose(),
            "mongodb://root:p%40ss@127.0.0.1:27018/analytics?authSource=admin"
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
        assert!(copy.show_all_databases);
        assert_eq!(
            store.resolve_secret("dev-pg-copy").unwrap().expose(),
            "postgres://dev:secret_pw@localhost:5432/app"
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
        assert!(edited.readonly);
        assert!(!edited.show_all_databases);
        assert!(store.get_profile("dev-pg-copy").is_err());

        store.remove_profile("dev-pg-renamed").unwrap();
        assert_eq!(
            store.resolve_secret("dev-pg").unwrap().expose(),
            "postgres://dev:secret_pw@localhost:5432/app"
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
}
