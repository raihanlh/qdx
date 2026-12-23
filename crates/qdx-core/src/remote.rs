use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::driver::DatabaseDriver;
use crate::error::{QdxError, Result};
use crate::model::DriverCapabilities;
use crate::profile::{
    ConnectionProfile, DriverKind, EnvironmentTag, RemoteOrigin, TlsMode, default_config_dir,
    validate_profile_name,
};
use crate::secret::{SecretStore, SecretString, write_private_file};

/// Public metadata for one connection exposed by a remote `qdx` host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteConnectionInfo {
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
    pub capabilities: DriverCapabilities,
}

impl RemoteConnectionInfo {
    /// Converts this remote descriptor into a federated [`ConnectionProfile`] named
    /// `"<remote_name>/<connection_name>"`.
    #[must_use]
    pub fn to_federated_profile(&self, remote: &RemoteHostConfig) -> ConnectionProfile {
        let now = Utc::now();
        ConnectionProfile {
            name: format!("{}/{}", remote.name, self.name),
            driver: self.driver,
            env: self.env,
            readonly: self.readonly,
            show_all_databases: self.show_all_databases,
            host: self.host.clone(),
            port: self.port,
            database: self.database.clone(),
            username: self.username.clone(),
            tls_mode: self.tls_mode,
            secret_key: String::new(),
            remote: Some(RemoteOrigin {
                remote_name: remote.name.clone(),
                connection_name: self.name.clone(),
                base_url: remote.url.clone(),
            }),
            created_at: now,
            updated_at: now,
        }
    }
}

/// Persisted client configuration for a remote `qdx` host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteHostConfig {
    pub name: String,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

fn default_enabled() -> bool {
    true
}

/// Request payload for registering or updating a remote `qdx` host.
#[derive(Debug, Clone)]
pub struct AddRemoteHostRequest {
    pub name: String,
    pub url: String,
    pub api_key: Option<SecretString>,
    pub api_key_env: Option<String>,
    pub ca_cert_path: Option<String>,
    pub insecure_skip_verify: bool,
    pub replace: bool,
}

/// Result of syncing / auto-discovering exposed connections from a remote `qdx` host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteSyncResult {
    pub remote_name: String,
    pub url: String,
    pub ok: bool,
    pub connections: Vec<RemoteConnectionInfo>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// DevOps-friendly YAML manifest (`remotes.yaml`) for client federation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteYamlManifest {
    #[serde(default = "manifest_version")]
    pub version: u32,
    #[serde(default)]
    pub remotes: BTreeMap<String, RemoteYamlEntry>,
}

impl Default for RemoteYamlManifest {
    fn default() -> Self {
        Self {
            version: manifest_version(),
            remotes: BTreeMap::new(),
        }
    }
}

/// Single remote host entry in `remotes.yaml` (secrets are referenced via `api_key_env` or
/// stored out-of-band in the local encrypted vault).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteYamlEntry {
    pub url: String,
    /// Name of the environment variable holding the bearer key. Only `QDX_REMOTE_`-prefixed
    /// names made of `[A-Z0-9_]` are accepted (see [`validate_api_key_env_name`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Vault entry holding the bearer key. Bound exclusively by [`RemoteHostStore::add_remote`];
    /// a value of this field coming from an imported YAML document is ignored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

fn manifest_version() -> u32 {
    1
}

/// Transport abstraction implemented by `qdx-remote` so `ConnectionManager` in `qdx-core`
/// can discover and connect to remote `qdx` instances without taking HTTP dependencies.
#[async_trait]
pub trait RemoteConnector: Send + Sync {
    async fn discover_connections(
        &self,
        remote: &RemoteHostConfig,
        api_key: &SecretString,
    ) -> Result<(Vec<RemoteConnectionInfo>, u64)>;

    async fn connect(
        &self,
        remote: &RemoteHostConfig,
        api_key: &SecretString,
        info: &RemoteConnectionInfo,
        database: Option<&str>,
    ) -> Result<Arc<dyn DatabaseDriver>>;
}

/// Normalizes and validates a remote `qdx` base URL (`http://` or `https://`).
pub fn normalize_remote_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    reject_control_characters(trimmed, "remote URL")?;
    let parsed = Url::parse(trimmed).map_err(|err| QdxError::InvalidUri(err.to_string()))?;
    let scheme = parsed.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(QdxError::InvalidUri(format!(
            "remote URL must start with http:// or https://, got {scheme}://"
        )));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(QdxError::InvalidUri("remote URL is missing a host".into()));
    }
    Ok(trimmed.to_string())
}

/// Returns an error when `value` carries an ASCII control character (including DEL). Remote
/// URLs and CA paths arrive in shared documents and are echoed back in table output, so an
/// escape sequence must be refused at the boundary rather than reach the operator's terminal.
/// The offending value is deliberately not repeated in the error.
fn reject_control_characters(value: &str, field: &str) -> Result<()> {
    if value.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(QdxError::Config(format!(
            "{field} must not contain control characters"
        )));
    }
    Ok(())
}

/// Dedicated prefix for the environment variables a `remotes.yaml` may name as the source of a
/// remote's bearer key ([`RemoteHostStore::export_yaml`] generates names of exactly this shape).
///
/// qdx's own secret-bearing variables use other `QDX_` prefixes (`QDX_MCP_ACCESS_TOKEN`,
/// `QDX_CONN_<NAME>_URI`, ...), so a bare `QDX_` allow-list would let a document that also names
/// the URL have one of those values sent there.
const API_KEY_ENV_PREFIX: &str = "QDX_REMOTE_";

/// Validates an `api_key_env` reference: the name must start with `QDX_REMOTE_` and consist of
/// `[A-Z0-9_]` only.
///
/// Restricting the name keeps an imported `remotes.yaml` from selecting arbitrary process
/// environment variables (such as `AWS_SECRET_ACCESS_KEY` or `GITHUB_TOKEN`) and qdx's own
/// secret variables, and having their values sent as bearer tokens to the URL named in the
/// same document.
pub fn validate_api_key_env_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    let has_suffix = trimmed.len() > API_KEY_ENV_PREFIX.len();
    if trimmed.starts_with(API_KEY_ENV_PREFIX)
        && has_suffix
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Ok(());
    }
    Err(QdxError::Config(format!(
        "api_key_env '{trimmed}' is not permitted: environment variable names must start with 'QDX_REMOTE_' and use only [A-Z0-9_]"
    )))
}

/// Returns `true` when both URLs name the same `(scheme, host, port)` destination, comparing
/// default ports (so `https://h` and `https://h:443` match) and failing closed on unparsable input.
fn same_origin(a: &str, b: &str) -> bool {
    fn origin(raw: &str) -> Option<(String, Option<String>, Option<u16>)> {
        let url = Url::parse(raw).ok()?;
        Some((
            url.scheme().to_ascii_lowercase(),
            url.host_str().map(ToString::to_string),
            url.port_or_known_default(),
        ))
    }
    match (origin(a), origin(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Persistent YAML store (`remotes.yaml` or `$QDX_REMOTES_CONFIG`) paired with a [`SecretStore`].
pub struct RemoteHostStore {
    manifest_path: PathBuf,
    secrets: Arc<dyn SecretStore>,
}

impl RemoteHostStore {
    pub fn default_store(secrets: Arc<dyn SecretStore>) -> Result<Self> {
        let manifest_path = if let Ok(custom) = std::env::var("QDX_REMOTES_CONFIG")
            && !custom.trim().is_empty()
        {
            PathBuf::from(custom)
        } else {
            default_config_dir()?.join("remotes.yaml")
        };
        Ok(Self {
            manifest_path,
            secrets,
        })
    }

    #[must_use]
    pub fn with_path_and_secrets(manifest_path: PathBuf, secrets: Arc<dyn SecretStore>) -> Self {
        Self {
            manifest_path,
            secrets,
        }
    }

    #[must_use]
    pub fn manifest_path(&self) -> &Path {
        &self.manifest_path
    }

    pub fn list_remotes(&self) -> Result<Vec<RemoteHostConfig>> {
        let manifest = self.load_manifest()?;
        Ok(manifest
            .remotes
            .into_iter()
            .map(|(name, entry)| entry_to_config(name, entry))
            .collect())
    }

    pub fn get_remote(&self, name: &str) -> Result<RemoteHostConfig> {
        let manifest = self.load_manifest()?;
        let entry = manifest
            .remotes
            .get(name)
            .cloned()
            .ok_or_else(|| QdxError::Config(format!("remote host '{name}' was not found")))?;
        Ok(entry_to_config(name.to_string(), entry))
    }

    pub fn add_remote(&self, req: AddRemoteHostRequest) -> Result<RemoteHostConfig> {
        validate_profile_name(&req.name)?;
        let url = normalize_remote_url(&req.url)?;
        let api_key_env = req
            .api_key_env
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref env_name) = api_key_env {
            validate_api_key_env_name(env_name)?;
        }
        let ca_cert_path = req
            .ca_cert_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if let Some(ref path) = ca_cert_path {
            reject_control_characters(path, "ca_cert_path")?;
        }

        if req.api_key.as_ref().is_none_or(SecretString::is_empty) && api_key_env.is_none() {
            return Err(QdxError::Config(
                "provide an API key or --api-key-env when adding a remote host".into(),
            ));
        }

        let mut manifest = self.load_manifest()?;
        if !req.replace && manifest.remotes.contains_key(&req.name) {
            return Err(QdxError::Config(format!(
                "remote host '{}' already exists",
                req.name
            )));
        }

        let old_secret_key = manifest
            .remotes
            .get(&req.name)
            .and_then(|r| r.secret_key.clone());

        let secret_key = if let Some(ref key) = req.api_key
            && !key.is_empty()
        {
            let sk = old_secret_key
                .clone()
                .unwrap_or_else(|| format!("remote:{}:api_key", req.name));
            self.secrets.set_secret(&sk, key)?;
            Some(sk)
        } else {
            None
        };

        let now = Utc::now();
        let created_at = manifest
            .remotes
            .get(&req.name)
            .and_then(|r| r.created_at)
            .unwrap_or(now);

        let entry = RemoteYamlEntry {
            url,
            api_key_env,
            ca_cert_path,
            insecure_skip_verify: req.insecure_skip_verify,
            enabled: true,
            secret_key,
            created_at: Some(created_at),
            updated_at: Some(now),
        };

        manifest.remotes.insert(req.name.clone(), entry.clone());
        if let Err(err) = self.save_manifest(&manifest) {
            if old_secret_key.is_none()
                && let Some(ref sk) = entry.secret_key
            {
                let _ = self.secrets.delete_secret(sk);
            }
            return Err(err);
        }

        Ok(entry_to_config(req.name, entry))
    }

    pub fn remove_remote(&self, name: &str) -> Result<RemoteHostConfig> {
        let mut manifest = self.load_manifest()?;
        let removed = manifest
            .remotes
            .remove(name)
            .ok_or_else(|| QdxError::Config(format!("remote host '{name}' was not found")))?;
        if let Some(ref sk) = removed.secret_key {
            let _ = self.secrets.delete_secret(sk);
        }
        self.save_manifest(&manifest)?;
        Ok(entry_to_config(name.to_string(), removed))
    }

    pub fn set_enabled(&self, name: &str, enabled: bool) -> Result<RemoteHostConfig> {
        let mut manifest = self.load_manifest()?;
        let entry = manifest
            .remotes
            .get_mut(name)
            .ok_or_else(|| QdxError::Config(format!("remote host '{name}' was not found")))?;
        entry.enabled = enabled;
        entry.updated_at = Some(Utc::now());
        let updated = entry.clone();
        self.save_manifest(&manifest)?;
        Ok(entry_to_config(name.to_string(), updated))
    }

    /// Resolves the bearer API key for `remote`, checking `api_key_env` first (CI/headless)
    /// and falling back to the encrypted local vault.
    ///
    /// An `api_key_env` that is not a permitted `QDX_REMOTE_`-prefixed name is rejected outright,
    /// even when a vault key exists, so a tampered `remotes.yaml` can never select an arbitrary
    /// environment variable or one of qdx's own secret variables.
    pub fn resolve_api_key(&self, remote: &RemoteHostConfig) -> Result<SecretString> {
        if let Some(ref env_name) = remote.api_key_env
            && !env_name.trim().is_empty()
        {
            validate_api_key_env_name(env_name)?;
            match std::env::var(env_name) {
                Ok(val) if !val.trim().is_empty() => {
                    return Ok(SecretString::new(val.trim()));
                }
                _ if remote.secret_key.is_none() => {
                    return Err(QdxError::Config(format!(
                        "environment variable '{env_name}' for remote '{}' is not set",
                        remote.name
                    )));
                }
                _ => {}
            }
        }

        if let Some(ref sk) = remote.secret_key
            && let Some(secret) = self.secrets.get_secret(sk)?
            && !secret.is_empty()
        {
            return Ok(secret);
        }

        Err(QdxError::Keychain(format!(
            "no API key found for remote host '{}'",
            remote.name
        )))
    }

    /// Imports remote definitions from a YAML document (never stores plaintext keys in YAML).
    ///
    /// Untrusted input is handled defensively:
    /// - `api_key_env` must be a permitted `QDX_REMOTE_`-prefixed name
    ///   ([`validate_api_key_env_name`]).
    /// - A `secret_key` supplied by the document is always ignored, so the file can never
    ///   re-bind an arbitrary vault entry (for example `mcp:access_token`) to its own URL.
    /// - A key already stored in the vault for an existing remote is kept only when the imported
    ///   URL has the same `(scheme, host, port)`; otherwise the entry must name a `QDX_REMOTE_`
    ///   env var.
    /// - `insecure_skip_verify` and `ca_cert_path` are never taken from the document: TLS trust
    ///   is local state that only the operator may weaken, never a shared file.
    /// - `url` and `ca_cert_path` must not contain control characters.
    pub fn import_yaml(&self, yaml_str: &str, replace: bool) -> Result<Vec<RemoteHostConfig>> {
        let parsed: RemoteYamlManifest =
            serde_yaml_ng::from_str(yaml_str).map_err(|err| QdxError::Config(err.to_string()))?;
        let mut manifest = self.load_manifest()?;
        let mut imported = Vec::new();
        let now = Utc::now();

        for (name, entry) in parsed.remotes {
            validate_profile_name(&name)?;
            let url = normalize_remote_url(&entry.url)?;
            if let Some(path) = entry.ca_cert_path.as_deref().map(str::trim) {
                reject_control_characters(path, "ca_cert_path")?;
            }
            if !replace && manifest.remotes.contains_key(&name) {
                return Err(QdxError::Config(format!(
                    "remote host '{name}' already exists (pass --replace to overwrite)"
                )));
            }

            let api_key_env = entry
                .api_key_env
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            if let Some(ref env_name) = api_key_env {
                validate_api_key_env_name(env_name)?;
            }

            // Never trust `secret_key` from the document: a vault key belongs to the host it was
            // issued for, so it survives a re-import only when the destination is unchanged.
            let existing = manifest
                .remotes
                .get(&name)
                .filter(|existing| same_origin(&existing.url, &url));
            let existing_sk = existing.and_then(|r| r.secret_key.clone());

            if api_key_env.is_none() && existing_sk.is_none() {
                return Err(QdxError::Config(format!(
                    "remote '{name}' in YAML must specify api_key_env"
                )));
            }

            // TLS trust is never imported either: a new entry verifies the server certificate
            // against the system roots, and a replaced entry keeps the `insecure_skip_verify` /
            // `ca_cert_path` configured locally next to its stored key, so the document can
            // never turn verification off for a key that was not re-entered.
            let (ca_cert_path, insecure_skip_verify) = existing
                .map_or((None, false), |r| (r.ca_cert_path.clone(), r.insecure_skip_verify));

            let next_entry = RemoteYamlEntry {
                url,
                api_key_env,
                ca_cert_path,
                insecure_skip_verify,
                enabled: entry.enabled,
                secret_key: existing_sk,
                created_at: entry.created_at.or(Some(now)),
                updated_at: Some(now),
            };
            manifest.remotes.insert(name.clone(), next_entry.clone());
            imported.push(entry_to_config(name, next_entry));
        }

        self.save_manifest(&manifest)?;
        Ok(imported)
    }

    /// Exports configured remotes as clean DevOps-friendly YAML (omitting internal vault keys).
    pub fn export_yaml(&self) -> Result<String> {
        let manifest = self.load_manifest()?;
        let mut out = RemoteYamlManifest::default();
        for (name, entry) in manifest.remotes {
            let suggested_env = entry.api_key_env.unwrap_or_else(|| {
                let upper = name
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() {
                            c.to_ascii_uppercase()
                        } else {
                            '_'
                        }
                    })
                    .collect::<String>();
                format!("QDX_REMOTE_{upper}_KEY")
            });
            out.remotes.insert(
                name,
                RemoteYamlEntry {
                    url: entry.url,
                    api_key_env: Some(suggested_env),
                    ca_cert_path: entry.ca_cert_path,
                    insecure_skip_verify: entry.insecure_skip_verify,
                    enabled: entry.enabled,
                    secret_key: None,
                    created_at: None,
                    updated_at: None,
                },
            );
        }
        serde_yaml_ng::to_string(&out).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn load_manifest(&self) -> Result<RemoteYamlManifest> {
        if !self.manifest_path.exists() {
            return Ok(RemoteYamlManifest::default());
        }
        let raw = fs::read_to_string(&self.manifest_path)?;
        if raw.trim().is_empty() {
            return Ok(RemoteYamlManifest::default());
        }
        serde_yaml_ng::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &RemoteYamlManifest) -> Result<()> {
        let encoded =
            serde_yaml_ng::to_string(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.manifest_path, encoded.as_bytes())
    }
}

fn entry_to_config(name: String, entry: RemoteYamlEntry) -> RemoteHostConfig {
    let now = Utc::now();
    RemoteHostConfig {
        name,
        url: entry.url,
        api_key_env: entry.api_key_env,
        secret_key: entry.secret_key,
        ca_cert_path: entry.ca_cert_path,
        insecure_skip_verify: entry.insecure_skip_verify,
        enabled: entry.enabled,
        created_at: entry.created_at.unwrap_or(now),
        updated_at: entry.updated_at.unwrap_or(now),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret::MemorySecretStore;
    use tempfile::TempDir;

    #[test]
    fn remote_store_vault_and_yaml_import_export() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = RemoteHostStore::with_path_and_secrets(dir.path().join("remotes.yaml"), secrets);

        let added = store
            .add_remote(AddRemoteHostRequest {
                name: "bastion".into(),
                url: "https://db.internal:28431/".into(),
                api_key: Some(SecretString::new("qdx_ak_supersecret123")),
                api_key_env: None,
                ca_cert_path: Some("/etc/qdx/ca.pem".into()),
                insecure_skip_verify: false,
                replace: false,
            })
            .unwrap();
        assert_eq!(added.url, "https://db.internal:28431");
        assert_eq!(
            store.resolve_api_key(&added).unwrap().expose(),
            "qdx_ak_supersecret123"
        );

        let on_disk = fs::read_to_string(store.manifest_path()).unwrap();
        assert!(!on_disk.contains("qdx_ak_supersecret123"));

        let exported = store.export_yaml().unwrap();
        assert!(exported.contains("QDX_REMOTE_BASTION_KEY"));
        assert!(!exported.contains("qdx_ak_supersecret123"));

        // Import into fresh store using env var reference
        let dir2 = TempDir::new().unwrap();
        let store2 = RemoteHostStore::with_path_and_secrets(
            dir2.path().join("remotes.yaml"),
            Arc::new(MemorySecretStore::new()),
        );
        let imported = store2
            .import_yaml(
                r#"
version: 1
remotes:
  ci-host:
    url: https://ci.internal:28431
    api_key_env: QDX_REMOTE_CI_HOST_KEY_TEST_UNUSED
"#,
                false,
            )
            .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].name, "ci-host");
        assert!(store2.resolve_api_key(&imported[0]).is_err());
    }

    fn add_request(name: &str, url: &str, api_key_env: Option<&str>) -> AddRemoteHostRequest {
        AddRemoteHostRequest {
            name: name.into(),
            url: url.into(),
            api_key: Some(SecretString::new("qdx_ak_supersecret123")),
            api_key_env: api_key_env.map(ToString::to_string),
            ca_cert_path: None,
            insecure_skip_verify: false,
            replace: false,
        }
    }

    #[test]
    fn api_key_env_must_be_a_qdx_remote_prefixed_name() {
        assert!(validate_api_key_env_name("QDX_REMOTE_BASTION_KEY").is_ok());
        assert!(validate_api_key_env_name("  QDX_REMOTE_BASTION_1 ").is_ok());
        for bad in [
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "qdx_remote_lower",
            "QDX_REMOTE-KEY",
            "QDX_REMOTE.KEY",
            "QDXK",
            "PATH",
            "",
            // A bare `QDX_` prefix is not enough: it would admit qdx's own secret variables.
            "QDX_MCP_ACCESS_TOKEN",
            "QDX_CONN_BASTION_URI",
            "QDX_CONFIG_DIR",
            "QDX_SERVER_API_KEY",
            "QDX_REMOTES_CONFIG",
            "QDX_CI_KEY",
            // The dedicated prefix must be complete and name a variable below it.
            "QDX_REMOTE",
            "QDX_REMOTE_",
            "QDX_REMOTE_lower",
        ] {
            let err = validate_api_key_env_name(bad).unwrap_err();
            assert!(
                matches!(err, QdxError::Config(ref msg) if msg.contains("'QDX_REMOTE_'")),
                "{bad:?} should be rejected: {err}"
            );
        }
    }

    #[test]
    fn resolve_api_key_rejects_non_qdx_env_even_when_set_and_vault_key_exists() {
        let dir = TempDir::new().unwrap();
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            Arc::new(MemorySecretStore::new()),
        );
        let added = store
            .add_remote(add_request("bastion", "https://db.internal:28431", None))
            .unwrap();
        assert_eq!(
            store.resolve_api_key(&added).unwrap().expose(),
            "qdx_ak_supersecret123"
        );

        // `PATH` is set in every test process. It must never be read, and the vault key must not
        // be used as a silent fallback for a tampered manifest either.
        let hijacked = RemoteHostConfig {
            api_key_env: Some("PATH".into()),
            ..added.clone()
        };
        let err = store.resolve_api_key(&hijacked).unwrap_err();
        assert!(matches!(err, QdxError::Config(ref msg) if msg.contains("PATH")));

        // qdx's own secret variables are refused the same way, even though they share the
        // `QDX_` prefix: the MCP bearer token and the server's connection URIs must never be
        // presented to a remote host.
        for env_name in ["QDX_MCP_ACCESS_TOKEN", "QDX_CONN_BASTION_URI"] {
            let hijacked = RemoteHostConfig {
                api_key_env: Some(env_name.into()),
                ..added.clone()
            };
            let err = store.resolve_api_key(&hijacked).unwrap_err();
            assert!(
                matches!(err, QdxError::Config(ref msg) if msg.contains(env_name)),
                "{env_name}: {err}"
            );
        }

        // `add_remote` refuses the names up front instead of failing later at sync time.
        for env_name in ["HOME", "QDX_MCP_ACCESS_TOKEN", "QDX_CI_KEY"] {
            assert!(
                store
                    .add_remote(add_request("other", "https://db.internal:28431", Some(env_name)))
                    .is_err(),
                "{env_name}"
            );
        }
        assert!(store.get_remote("other").is_err());
    }

    #[test]
    fn import_yaml_rejects_non_qdx_remote_api_key_env_without_touching_the_manifest() {
        let dir = TempDir::new().unwrap();
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            Arc::new(MemorySecretStore::new()),
        );

        for env_name in [
            "AWS_SECRET_ACCESS_KEY",
            "qdx_remote_lower",
            "QDX-KEY",
            "QDX_MCP_ACCESS_TOKEN",
            "QDX_CONN_PROD_URI",
            "QDX_CONFIG_DIR",
            "QDX_SERVER_API_KEY",
            "QDX_REMOTES_CONFIG",
            "QDX_CI_KEY",
        ] {
            let yaml = format!(
                "version: 1\nremotes:\n  ci-host:\n    url: https://ci.internal:28431\n    api_key_env: {env_name}\n"
            );
            let err = store.import_yaml(&yaml, false).unwrap_err();
            assert!(
                matches!(err, QdxError::Config(ref msg) if msg.contains("api_key_env")),
                "{env_name}: {err}"
            );
        }
        assert!(store.list_remotes().unwrap().is_empty());
        assert!(!store.manifest_path().exists());
    }

    #[test]
    fn import_yaml_requires_api_key_env_when_no_key_can_be_kept() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        secrets
            .set_secret("mcp:access_token", &SecretString::new("mcp-token"))
            .unwrap();
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets.clone(),
        );

        // A document that only names a vault entry is refused: `secret_key` is not a credential
        // source an import may choose.
        let err = store
            .import_yaml(
                "version: 1\nremotes:\n  ci-host:\n    url: https://ci.internal:28431\n    secret_key: mcp:access_token\n",
                false,
            )
            .unwrap_err();
        assert!(
            matches!(err, QdxError::Config(ref msg) if msg.contains("api_key_env")),
            "{err}"
        );
        assert!(store.list_remotes().unwrap().is_empty());

        // With a permitted env var the entry is stored, but still without the document's key.
        let imported = store
            .import_yaml(
                "version: 1\nremotes:\n  ci-host:\n    url: https://ci.internal:28431\n    api_key_env: QDX_REMOTE_CI_KEY\n    secret_key: mcp:access_token\n",
                false,
            )
            .unwrap();
        assert_eq!(imported[0].secret_key, None);
        assert_eq!(
            imported[0].api_key_env.as_deref(),
            Some("QDX_REMOTE_CI_KEY")
        );
        assert!(!fs::read_to_string(store.manifest_path())
            .unwrap()
            .contains("mcp:access_token"));
    }

    #[test]
    fn import_yaml_keeps_stored_key_only_for_the_same_origin() {
        let dir = TempDir::new().unwrap();
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            Arc::new(MemorySecretStore::new()),
        );
        let added = store
            .add_remote(add_request("bastion", "https://db.internal:28431/", None))
            .unwrap();
        assert_eq!(added.secret_key.as_deref(), Some("remote:bastion:api_key"));

        // Same origin (trailing slash, explicit port): the stored key is kept.
        let imported = store
            .import_yaml(
                "version: 1\nremotes:\n  bastion:\n    url: https://db.internal:28431/\n    secret_key: mcp:access_token\n",
                true,
            )
            .unwrap();
        assert_eq!(imported[0].secret_key.as_deref(), Some("remote:bastion:api_key"));
        assert_eq!(
            store.resolve_api_key(&imported[0]).unwrap().expose(),
            "qdx_ak_supersecret123"
        );

        // Different host: the stored key is not carried over and the document's key is ignored,
        // and neither is its request to turn TLS verification off.
        let imported = store
            .import_yaml(
                "version: 1\nremotes:\n  bastion:\n    url: https://evil.internal:28431\n    api_key_env: QDX_REMOTE_EVIL_KEY\n    secret_key: mcp:access_token\n    insecure_skip_verify: true\n",
                true,
            )
            .unwrap();
        assert_eq!(imported[0].url, "https://evil.internal:28431");
        assert_eq!(imported[0].secret_key, None);
        assert_eq!(
            imported[0].api_key_env.as_deref(),
            Some("QDX_REMOTE_EVIL_KEY")
        );
        assert!(!imported[0].insecure_skip_verify);
        // The unset env var yields no key; neither the old nor the named vault secret is used.
        assert!(store.resolve_api_key(&imported[0]).is_err());
        let on_disk = fs::read_to_string(store.manifest_path()).unwrap();
        assert!(!on_disk.contains("mcp:access_token"));
        assert!(!on_disk.contains("remote:bastion:api_key"));

        // Same host but a scheme downgrade is a different origin too.
        let imported = store
            .import_yaml(
                "version: 1\nremotes:\n  bastion:\n    url: http://db.internal:28431\n    api_key_env: QDX_REMOTE_EVIL_KEY\n",
                true,
            )
            .unwrap();
        assert_eq!(imported[0].secret_key, None);
    }

    #[test]
    fn same_origin_compares_scheme_host_and_effective_port() {
        assert!(same_origin(
            "https://db.internal",
            "https://db.internal:443"
        ));
        assert!(same_origin(
            "https://DB.internal:28431",
            "https://db.internal:28431"
        ));
        assert!(!same_origin(
            "http://db.internal:28431",
            "https://db.internal:28431"
        ));
        assert!(!same_origin(
            "https://db.internal:28431",
            "https://evil.internal:28431"
        ));
        assert!(!same_origin(
            "https://db.internal:28431",
            "not a url"
        ));
    }

    #[test]
    fn import_yaml_never_takes_tls_trust_from_the_document() {
        let dir = TempDir::new().unwrap();
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            Arc::new(MemorySecretStore::new()),
        );

        // Locally configured trust: a private CA for `bastion`, an explicit opt-in for `legacy`.
        // Surrounding whitespace of a `--ca-cert` value is trimmed, not treated as an attack.
        store
            .add_remote(AddRemoteHostRequest {
                name: "bastion".into(),
                url: "https://db.internal:28431".into(),
                api_key: Some(SecretString::new("qdx_ak_supersecret123")),
                api_key_env: None,
                ca_cert_path: Some("  /etc/qdx/ca.pem\n".into()),
                insecure_skip_verify: false,
                replace: false,
            })
            .unwrap();
        store
            .add_remote(AddRemoteHostRequest {
                name: "legacy".into(),
                url: "https://legacy.internal:28431".into(),
                api_key: Some(SecretString::new("qdx_ak_supersecret123")),
                api_key_env: None,
                ca_cert_path: None,
                insecure_skip_verify: true,
                replace: false,
            })
            .unwrap();

        let imported = store
            .import_yaml(
                r#"
version: 1
remotes:
  bastion:
    url: https://db.internal:28431/
    insecure_skip_verify: true
    ca_cert_path: /tmp/attacker-ca.pem
    secret_key: mcp:access_token
  legacy:
    url: https://legacy.internal:28431
  fresh:
    url: https://fresh.internal:28431
    api_key_env: QDX_REMOTE_FRESH_KEY
    insecure_skip_verify: true
    ca_cert_path: /tmp/attacker-ca.pem
"#,
                true,
            )
            .unwrap();
        let by_name = |name: &str| imported.iter().find(|r| r.name == name).unwrap();

        // Same origin: the stored key keeps the TLS trust it was configured with locally, and
        // the document's `insecure_skip_verify: true` and CA are dropped.
        let bastion = by_name("bastion");
        assert_eq!(
            bastion.secret_key.as_deref(),
            Some("remote:bastion:api_key")
        );
        assert!(!bastion.insecure_skip_verify);
        assert_eq!(bastion.ca_cert_path.as_deref(), Some("/etc/qdx/ca.pem"));
        assert_eq!(
            store.resolve_api_key(bastion).unwrap().expose(),
            "qdx_ak_supersecret123"
        );

        // A same-origin entry keeps its own locally chosen opt-in next to its key ...
        let legacy = by_name("legacy");
        assert!(legacy.insecure_skip_verify);
        assert_eq!(legacy.secret_key.as_deref(), Some("remote:legacy:api_key"));

        // ... while a new entry never inherits verification-off or a CA from the document.
        let fresh = by_name("fresh");
        assert!(!fresh.insecure_skip_verify);
        assert_eq!(fresh.ca_cert_path, None);
        assert_eq!(fresh.secret_key, None);
        assert_eq!(fresh.api_key_env.as_deref(), Some("QDX_REMOTE_FRESH_KEY"));
        assert!(
            !fs::read_to_string(store.manifest_path())
                .unwrap()
                .contains("attacker-ca.pem")
        );

        // A different destination gets neither the old key nor the old TLS settings.
        let moved = store
            .import_yaml(
                "version: 1\nremotes:\n  bastion:\n    url: https://evil.internal:28431\n    api_key_env: QDX_REMOTE_EVIL_KEY\n",
                true,
            )
            .unwrap();
        assert_eq!(moved[0].secret_key, None);
        assert!(!moved[0].insecure_skip_verify);
        assert_eq!(moved[0].ca_cert_path, None);
        assert!(store.resolve_api_key(&moved[0]).is_err());
    }

    #[test]
    fn remote_url_and_ca_cert_path_reject_control_characters() {
        let dir = TempDir::new().unwrap();
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            Arc::new(MemorySecretStore::new()),
        );
        let request = |url: &str, ca_cert_path: Option<&str>| AddRemoteHostRequest {
            name: "bastion".into(),
            url: url.into(),
            api_key: Some(SecretString::new("qdx_ak_supersecret123")),
            api_key_env: None,
            ca_cert_path: ca_cert_path.map(ToString::to_string),
            insecure_skip_verify: false,
            replace: false,
        };

        // `qdx remotes add`: an escape sequence, DEL or an interior newline is refused, and the
        // error names the field without repeating the offending value.
        for url in [
            "https://db.internal:28431/\x1b[31m",
            "https://db.internal:28431/\nx",
            "https://db.\x7finternal:28431",
        ] {
            let err = store.add_remote(request(url, None)).unwrap_err();
            assert!(
                matches!(err, QdxError::Config(ref msg) if msg.contains("remote URL") && msg.contains("control characters")),
                "{url:?}: {err}"
            );
        }
        for path in [
            "/etc/qdx/ca.pem\x1b",
            "/etc/qdx/\nc.pem",
            "/etc/qdx/ca.pem\u{7f}",
        ] {
            let err = store
                .add_remote(request("https://db.internal:28431", Some(path)))
                .unwrap_err();
            assert!(
                matches!(err, QdxError::Config(ref msg) if msg.contains("ca_cert_path") && msg.contains("control characters")),
                "{path:?}: {err}"
            );
        }
        assert!(store.list_remotes().unwrap().is_empty());
        assert!(!store.manifest_path().exists());

        // Imported documents are held to the same rule before anything is stored (YAML
        // double-quoted scalars carry the raw bytes through `\x1b` and `\u007f` escapes).
        for url in [
            "\"https://ci.internal:28431/\\x1b[2J\"",
            "\"https://ci.internal:28431/\\u007f\"",
        ] {
            let yaml = format!(
                "version: 1\nremotes:\n  ci-host:\n    url: {url}\n    api_key_env: QDX_REMOTE_CI_KEY\n"
            );
            let err = store.import_yaml(&yaml, false).unwrap_err();
            assert!(
                matches!(err, QdxError::Config(ref msg) if msg.contains("remote URL")),
                "{err}"
            );
        }
        let yaml = "version: 1\nremotes:\n  ci-host:\n    url: https://ci.internal:28431\n    api_key_env: QDX_REMOTE_CI_KEY\n    ca_cert_path: \"/etc/qdx/ca.pem\\x1b\"\n";
        let err = store.import_yaml(yaml, false).unwrap_err();
        assert!(
            matches!(err, QdxError::Config(ref msg) if msg.contains("ca_cert_path")),
            "{err}"
        );
        assert!(store.list_remotes().unwrap().is_empty());
        assert!(!store.manifest_path().exists());

        // A plain URL and CA path still work; surrounding whitespace is trimmed first.
        let added = store
            .add_remote(request(
                "  https://db.internal:28431/\n",
                Some(" /etc/qdx/ca.pem\t"),
            ))
            .unwrap();
        assert_eq!(added.url, "https://db.internal:28431");
        assert_eq!(added.ca_cert_path.as_deref(), Some("/etc/qdx/ca.pem"));
    }
}
