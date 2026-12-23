use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use qdx_core::{
    AddProfileRequest, ApiKeyRecord, ApiKeyStore, ConnectionManager, ConnectionProfile,
    DEFAULT_REMOTE_API_PORT, DriverKind, DriverRegistry, EnvironmentTag, MemorySecretStore,
    ProfileStore, QdxError, RemoteApiSettings, Result, SecretStore, SecretString, TlsMode,
    api_key_preview_prefix, default_config_dir, hash_api_key, validate_profile_name,
};
use serde::{Deserialize, Serialize};

use crate::server::RemoteServerConfig;
use crate::tls::TlsConfig;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerTlsYaml {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_path: Option<String>,
    #[serde(default)]
    pub sans: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerSection {
    pub bind: String,
    pub tls: ServerTlsYaml,
    pub allow_insecure_http: bool,
    pub allow_port_fallback: bool,
    pub include_local_profiles: bool,
    pub include_local_api_keys: bool,
    pub exposed_connections: Vec<String>,
    pub default_max_rows: usize,
    pub default_timeout_ms: u64,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            bind: format!("127.0.0.1:{DEFAULT_REMOTE_API_PORT}"),
            tls: ServerTlsYaml::default(),
            allow_insecure_http: false,
            allow_port_fallback: false,
            include_local_profiles: false,
            include_local_api_keys: false,
            exposed_connections: Vec::new(),
            default_max_rows: 10_000,
            default_timeout_ms: 30_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineConnectionYaml {
    pub driver: DriverKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uri_env: Option<String>,
    #[serde(default)]
    pub env: EnvironmentTag,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub readonly: Option<bool>,
    #[serde(default)]
    pub show_all_databases: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_mode: Option<TlsMode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeclarativeApiKeyYaml {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(default)]
    pub connections: Vec<String>,
    #[serde(default)]
    pub allow_write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerYamlConfig {
    pub version: u32,
    pub server: ServerSection,
    pub connections: BTreeMap<String, InlineConnectionYaml>,
    pub api_keys: Vec<DeclarativeApiKeyYaml>,
}

impl Default for ServerYamlConfig {
    fn default() -> Self {
        Self {
            version: 1,
            server: ServerSection::default(),
            connections: BTreeMap::new(),
            api_keys: Vec::new(),
        }
    }
}

/// Expands `${ENV_VAR}` and `${ENV_VAR:-default}` placeholders in a string.
pub fn expand_env_vars(input: &str) -> Result<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else {
            return Err(QdxError::Config(format!(
                "unterminated environment placeholder in '{input}'"
            )));
        };
        let expr = &after[..end];
        let (var_name, default_val) = match expr.split_once(":-") {
            Some((name, def)) => (name.trim(), Some(def)),
            None => (expr.trim(), None),
        };
        if var_name.is_empty() {
            return Err(QdxError::Config(format!(
                "empty environment placeholder in '{input}'"
            )));
        }
        match std::env::var(var_name) {
            Ok(val) if !val.is_empty() => out.push_str(&val),
            _ => {
                if let Some(def) = default_val {
                    out.push_str(def);
                } else {
                    return Err(QdxError::Config(format!(
                        "environment variable '{var_name}' is not set"
                    )));
                }
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

pub fn load_server_yaml(path: &Path) -> Result<ServerYamlConfig> {
    let raw = fs::read_to_string(path).map_err(|err| {
        QdxError::Config(format!(
            "failed reading server YAML '{}': {err}",
            path.display()
        ))
    })?;
    parse_server_yaml(&raw)
}

pub fn parse_server_yaml(raw: &str) -> Result<ServerYamlConfig> {
    let cfg: ServerYamlConfig =
        serde_yaml_ng::from_str(raw).map_err(|err| QdxError::Config(err.to_string()))?;
    if cfg.version != 1 {
        return Err(QdxError::Config(format!(
            "unsupported server YAML version {} (expected 1)",
            cfg.version
        )));
    }
    Ok(cfg)
}

pub struct PreparedServerRuntime {
    pub store: Arc<ProfileStore>,
    pub manager: Arc<ConnectionManager>,
    pub server_config: RemoteServerConfig,
    pub exposed_count: usize,
    pub static_key_count: usize,
}

/// Validates and builds an isolated or merged server runtime from [`ServerYamlConfig`].
/// When `include_local_profiles` and `include_local_api_keys` are false, this never touches
/// disk profiles or the OS keychain.
pub fn build_runtime_from_yaml(
    cfg: &ServerYamlConfig,
    registry: Arc<DriverRegistry>,
    local_config_dir: Option<&Path>,
) -> Result<PreparedServerRuntime> {
    let bind_raw = expand_env_vars(&cfg.server.bind)?;
    let bind: SocketAddr = bind_raw
        .parse()
        .map_err(|err| QdxError::Config(format!("invalid server.bind '{bind_raw}': {err}")))?;

    let mut tls_sans = Vec::new();
    for san in &cfg.server.tls.sans {
        let expanded = expand_env_vars(san)?;
        if !expanded.trim().is_empty() {
            tls_sans.push(expanded.trim().to_string());
        }
    }

    let tls = if !cfg.server.tls.enabled {
        TlsConfig::Disabled
    } else {
        match (&cfg.server.tls.cert_path, &cfg.server.tls.key_path) {
            (Some(c), Some(k)) => TlsConfig::CustomFiles {
                cert_path: PathBuf::from(expand_env_vars(c)?),
                key_path: PathBuf::from(expand_env_vars(k)?),
            },
            (None, None) => TlsConfig::AutoSelfSigned {
                extra_sans: tls_sans,
            },
            _ => {
                return Err(QdxError::Config(
                    "server.tls must specify both cert_path and key_path, or neither".into(),
                ));
            }
        }
    };

    if !bind.ip().is_loopback()
        && matches!(tls, TlsConfig::Disabled)
        && !cfg.server.allow_insecure_http
    {
        return Err(QdxError::Config(
            "non-loopback bind requires TLS (`server.tls.enabled: true`) or explicit `server.allow_insecure_http: true`".into(),
        ));
    }

    let secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
    let mem_store = ProfileStore::in_memory(secrets.clone());

    if cfg.server.include_local_profiles {
        let local_store = match local_config_dir {
            Some(dir) => ProfileStore::with_path_and_secrets(
                dir.join("connections.toml"),
                Arc::new(qdx_core::VaultSecretStore::new(
                    dir.join("vault.enc"),
                    Arc::new(qdx_core::OsKeychainStore::new()),
                )),
            ),
            None => ProfileStore::default_store()?,
        };
        for prof in local_store.list_profiles()? {
            if prof.is_remote() {
                continue;
            }
            let uri = local_store.resolve_secret(&prof.name)?;
            mem_store.add_profile(AddProfileRequest {
                name: prof.name,
                driver: prof.driver,
                uri,
                env: prof.env,
                readonly: Some(prof.readonly),
                show_all_databases: prof.show_all_databases,
                tls_mode: Some(prof.tls_mode),
                replace: true,
            })?;
        }
    }

    for (name, conn) in &cfg.connections {
        validate_profile_name(name)?;
        let raw_uri = match (&conn.uri, &conn.uri_env) {
            (Some(u), None) => expand_env_vars(u)?,
            (None, Some(env_name)) => std::env::var(env_name.trim()).map_err(|_| {
                QdxError::Config(format!(
                    "environment variable '{}' for connection '{name}' is not set",
                    env_name.trim()
                ))
            })?,
            (Some(_), Some(_)) => {
                return Err(QdxError::Config(format!(
                    "connection '{name}' cannot specify both uri and uri_env"
                )));
            }
            (None, None) => {
                return Err(QdxError::Config(format!(
                    "connection '{name}' must specify either uri or uri_env"
                )));
            }
        };

        mem_store.add_profile(AddProfileRequest {
            name: name.clone(),
            driver: conn.driver,
            uri: SecretString::new(raw_uri),
            env: conn.env,
            readonly: conn.readonly,
            show_all_databases: conn.show_all_databases,
            tls_mode: conn.tls_mode,
            replace: true,
        })?;
    }

    let mut exposed_connections = Vec::new();
    for conn in &cfg.server.exposed_connections {
        let trimmed = conn.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed != "*" && trimmed != "all" {
            validate_profile_name(trimmed)?;
        }
        exposed_connections.push(trimmed.to_string());
    }

    let mut static_api_keys = Vec::with_capacity(cfg.api_keys.len());
    let now = Utc::now();
    for key_cfg in &cfg.api_keys {
        validate_profile_name(&key_cfg.id)?;
        let mut conns = Vec::new();
        for c in &key_cfg.connections {
            let trimmed = c.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
                conns = vec!["*".to_string()];
                break;
            }
            validate_profile_name(trimmed)?;
            conns.push(trimmed.to_string());
        }
        if conns.is_empty() {
            conns.push("*".to_string());
        }

        let source_count = usize::from(key_cfg.key_sha256.is_some())
            + usize::from(key_cfg.key_env.is_some())
            + usize::from(key_cfg.key.is_some());
        if source_count != 1 {
            return Err(QdxError::Config(format!(
                "api_keys entry '{}' must specify exactly one of key_sha256, key_env, or key",
                key_cfg.id
            )));
        }

        let (key_prefix, key_sha256) = if let Some(ref sha) = key_cfg.key_sha256 {
            let expanded = expand_env_vars(sha)?.trim().to_ascii_lowercase();
            if expanded.len() != 64 || !expanded.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(QdxError::Config(format!(
                    "api_keys entry '{}' has invalid key_sha256 (expected 64 hex characters)",
                    key_cfg.id
                )));
            }
            (format!("sha256:{}", &expanded[..8]), expanded)
        } else if let Some(ref env_name) = key_cfg.key_env {
            let raw = std::env::var(env_name.trim()).map_err(|_| {
                QdxError::Config(format!(
                    "environment variable '{}' for API key '{}' is not set",
                    env_name.trim(),
                    key_cfg.id
                ))
            })?;
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(QdxError::Config(format!(
                    "environment variable '{}' for API key '{}' is empty",
                    env_name.trim(),
                    key_cfg.id
                )));
            }
            (api_key_preview_prefix(trimmed), hash_api_key(trimmed))
        } else if let Some(ref raw_key) = key_cfg.key {
            let expanded = expand_env_vars(raw_key)?;
            let trimmed = expanded.trim();
            if trimmed.is_empty() {
                return Err(QdxError::Config(format!(
                    "api_keys entry '{}' key must not be empty",
                    key_cfg.id
                )));
            }
            (api_key_preview_prefix(trimmed), hash_api_key(trimmed))
        } else {
            unreachable!()
        };

        static_api_keys.push(ApiKeyRecord {
            id: key_cfg.id.clone(),
            label: key_cfg.label.clone().unwrap_or_else(|| key_cfg.id.clone()),
            key_prefix,
            key_sha256,
            connections: conns,
            allow_write: key_cfg.allow_write,
            max_rows: key_cfg.max_rows.map(|v| v.max(1)),
            timeout_ms: key_cfg.timeout_ms.map(|v| v.max(100)),
            enabled: key_cfg.enabled,
            created_at: now,
            expires_at: key_cfg.expires_at,
            last_used_at: None,
        });
    }

    let config_dir = if cfg.server.include_local_api_keys
        || matches!(tls, TlsConfig::AutoSelfSigned { .. })
    {
        Some(match local_config_dir {
            Some(dir) => dir.to_path_buf(),
            None => default_config_dir()?,
        })
    } else {
        None
    };

    let dynamic_key_store = if cfg.server.include_local_api_keys {
        config_dir
            .as_deref()
            .map(|dir| Arc::new(ApiKeyStore::with_dir(dir)))
    } else {
        None
    };

    let store = Arc::new(mem_store);
    let exposed_count = store
        .list_profiles()?
        .into_iter()
        .filter(|p| {
            !p.is_remote()
                && (exposed_connections.is_empty()
                    || exposed_connections.iter().any(|c| c == "*" || c == &p.name))
        })
        .count();
    let static_key_count = static_api_keys.len();
    let manager = Arc::new(ConnectionManager::new(store.clone(), registry));

    Ok(PreparedServerRuntime {
        store,
        manager,
        server_config: RemoteServerConfig {
            bind,
            tls,
            allow_insecure_http: cfg.server.allow_insecure_http,
            allow_port_fallback: cfg.server.allow_port_fallback,
            exposed_connections,
            default_max_rows: cfg.server.default_max_rows.max(1),
            default_timeout_ms: cfg.server.default_timeout_ms.max(100),
            static_api_keys,
            dynamic_key_store,
            config_dir,
        },
        exposed_count,
        static_key_count,
    })
}

/// Generates a clean, commented starter `qdx-server.yaml` template for DevOps deployments.
#[must_use]
pub fn starter_server_yaml() -> String {
    format!(
        r#"version: 1

server:
  # Bind address (use 0.0.0.0:{DEFAULT_REMOTE_API_PORT} with TLS or behind a TLS reverse proxy)
  bind: "127.0.0.1:{DEFAULT_REMOTE_API_PORT}"
  tls:
    enabled: false
    # cert_path: /etc/qdx/tls/cert.pem
    # key_path: /etc/qdx/tls/key.pem
    # sans: ["qdx.internal", "10.0.1.25"]
  allow_insecure_http: false
  allow_port_fallback: false
  # Set true to also expose profiles saved in the local qdx config
  include_local_profiles: false
  # Set true to also accept keys created via `qdx api-keys create`
  include_local_api_keys: false
  # Empty exposes all configured connections; or list specific names
  exposed_connections: []
  default_max_rows: 10000
  default_timeout_ms: 30000

connections:
  # prod-pg:
  #   driver: postgres
  #   uri_env: QDX_PROD_PG_URI
  #   env: prod
  #   readonly: true
  #   show_all_databases: true
  # staging-mongo:
  #   driver: mongo
  #   uri_env: QDX_STAGING_MONGO_URI
  #   env: staging
  #   readonly: false

api_keys: []
  # - id: analytics-ro
  #   label: "Analytics Read-Only"
  #   # Generate hash with: printf '%s' "$KEY" | qdx api-keys hash
  #   key_sha256: "<64-char-sha256-hex>"
  #   connections: ["prod-pg"]
  #   allow_write: false
  #   max_rows: 5000
  # - id: ops-rw
  #   label: "Ops Engineer"
  #   key_env: QDX_OPS_API_KEY
  #   connections: ["*"]
  #   allow_write: true
"#
    )
}

/// Derives the `uri_env` variable name that carries a profile's connection URI on the server.
///
/// The mapping is injective for valid profile names (`[a-z0-9_-]`): `-` becomes `_` while `_`
/// becomes `__`, so `prod-pg` and `prod_pg` never resolve to the same variable (and database).
#[must_use]
fn uri_env_var_for(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 16);
    out.push_str("QDX_CONN_");
    for c in name.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_uppercase());
        } else if c == '_' {
            out.push_str("__");
        } else {
            out.push('_');
        }
    }
    out.push_str("_URI");
    out
}

/// Exports the current desktop/CLI settings, local profiles (via `uri_env` placeholders),
/// and existing hashed API keys as a deployable `qdx-server.yaml` file with zero plaintext secrets.
pub fn export_current_server_yaml(
    settings: &RemoteApiSettings,
    profiles: &[ConnectionProfile],
    keys: &[ApiKeyRecord],
) -> Result<String> {
    let bind_ip = if settings.allow_remote_tls || settings.allow_insecure_http {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let bind = SocketAddr::new(bind_ip, settings.preferred_port).to_string();

    let mut connections = BTreeMap::new();
    let mut env_vars: BTreeMap<String, &str> = BTreeMap::new();
    for p in profiles {
        if p.is_remote() {
            continue;
        }
        let uri_env = uri_env_var_for(&p.name);
        if let Some(other) = env_vars.insert(uri_env.clone(), p.name.as_str())
            && other != p.name
        {
            return Err(QdxError::Config(format!(
                "profiles '{other}' and '{}' would both read their URI from '{uri_env}'; rename one of them before exporting",
                p.name
            )));
        }
        // `tls_mode` is deliberately omitted: the server must derive TLS from the `sslmode` of
        // the URI it reads from the environment, not from a mode chosen for the local URI.
        connections.insert(
            p.name.clone(),
            InlineConnectionYaml {
                driver: p.driver,
                uri: None,
                uri_env: Some(uri_env),
                env: p.env,
                readonly: Some(p.readonly),
                show_all_databases: p.show_all_databases,
                tls_mode: None,
            },
        );
    }

    let api_keys = keys
        .iter()
        .map(|k| DeclarativeApiKeyYaml {
            id: k.id.clone(),
            label: Some(k.label.clone()),
            key_sha256: Some(k.key_sha256.clone()),
            key_env: None,
            key: None,
            connections: k.connections.clone(),
            allow_write: k.allow_write,
            max_rows: k.max_rows,
            timeout_ms: k.timeout_ms,
            expires_at: k.expires_at,
            enabled: k.enabled,
        })
        .collect();

    let cfg = ServerYamlConfig {
        version: 1,
        server: ServerSection {
            bind,
            tls: ServerTlsYaml {
                enabled: settings.allow_remote_tls,
                cert_path: None,
                key_path: None,
                sans: settings.tls_sans.clone(),
            },
            allow_insecure_http: settings.allow_insecure_http,
            allow_port_fallback: false,
            include_local_profiles: false,
            include_local_api_keys: false,
            exposed_connections: Vec::new(),
            default_max_rows: settings.default_max_rows,
            default_timeout_ms: settings.default_timeout_ms,
        },
        connections,
        api_keys,
    };

    serde_yaml_ng::to_string(&cfg).map_err(|err| QdxError::Config(err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_profile(name: &str, database: &str, tls_mode: TlsMode) -> ConnectionProfile {
        ProfileStore::in_memory(Arc::new(MemorySecretStore::new()))
            .add_profile(AddProfileRequest {
                name: name.into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new(format!(
                    "postgres://dev:pw@localhost:5432/{database}"
                )),
                env: EnvironmentTag::Prod,
                readonly: Some(true),
                show_all_databases: false,
                tls_mode: Some(tls_mode),
                replace: false,
            })
            .unwrap()
    }

    fn sample_key(id: &str) -> ApiKeyRecord {
        ApiKeyRecord {
            id: id.into(),
            label: "Analytics".into(),
            key_prefix: "qdx_ak_sample".into(),
            key_sha256: "0".repeat(64),
            connections: vec!["*".into()],
            allow_write: false,
            max_rows: None,
            timeout_ms: None,
            enabled: true,
            created_at: Utc::now(),
            expires_at: None,
            last_used_at: None,
        }
    }

    #[test]
    fn export_omits_tls_mode_so_the_server_uri_decides_tls() {
        // The desktop stores a hidden default (or a local choice) that was never made for the
        // server's `uri_env` URI; exporting it would override an explicit sslmode there.
        let yaml = export_current_server_yaml(
            &RemoteApiSettings::default(),
            &[local_profile("prod-pg", "app", TlsMode::Disable)],
            &[sample_key("ci-key")],
        )
        .unwrap();

        assert!(!yaml.contains("tls_mode"), "{yaml}");
        let cfg = parse_server_yaml(&yaml).unwrap();
        assert_eq!(cfg.connections["prod-pg"].tls_mode, None);
        assert_eq!(
            cfg.connections["prod-pg"].uri_env.as_deref(),
            Some("QDX_CONN_PROD_PG_URI")
        );
        assert_eq!(cfg.connections["prod-pg"].readonly, Some(true));
        assert_eq!(
            cfg.api_keys[0].key_sha256.as_deref(),
            Some("0".repeat(64).as_str())
        );
    }

    #[test]
    fn export_keeps_dash_and_underscore_profiles_apart() {
        let yaml = export_current_server_yaml(
            &RemoteApiSettings::default(),
            &[
                local_profile("prod-pg", "app", TlsMode::Require),
                local_profile("prod_pg", "other", TlsMode::Require),
                local_profile("prod__pg", "third", TlsMode::Require),
            ],
            &[],
        )
        .unwrap();
        let cfg = parse_server_yaml(&yaml).unwrap();

        assert_eq!(uri_env_var_for("prod-pg"), "QDX_CONN_PROD_PG_URI");
        assert_eq!(uri_env_var_for("prod_pg"), "QDX_CONN_PROD__PG_URI");
        assert_eq!(uri_env_var_for("prod__pg"), "QDX_CONN_PROD____PG_URI");

        let vars: Vec<String> = cfg
            .connections
            .values()
            .map(|conn| conn.uri_env.clone().unwrap())
            .collect();
        let mut distinct = vars.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), vars.len(), "every profile needs its own URI variable");
    }

    #[test]
    fn export_fails_when_two_profiles_still_collide_on_an_env_var() {
        // `a.b` is not a valid profile name, but the export must refuse to guess instead of
        // silently deploying two connections that read the same database URI.
        let mut dotted = local_profile("a-b", "app", TlsMode::Require);
        dotted.name = "a.b".into();

        let err = export_current_server_yaml(
            &RemoteApiSettings::default(),
            &[local_profile("a-b", "app", TlsMode::Require), dotted],
            &[],
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("'a-b'") && msg.contains("'a.b'") && msg.contains("QDX_CONN_A_B_URI"),
            "{msg}"
        );
    }
}
