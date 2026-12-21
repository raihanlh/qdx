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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub insecure_skip_verify: bool,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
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
            ca_cert_path: req
                .ca_cert_path
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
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
    pub fn resolve_api_key(&self, remote: &RemoteHostConfig) -> Result<SecretString> {
        if let Some(ref env_name) = remote.api_key_env
            && !env_name.trim().is_empty()
        {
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
    pub fn import_yaml(&self, yaml_str: &str, replace: bool) -> Result<Vec<RemoteHostConfig>> {
        let parsed: RemoteYamlManifest =
            serde_yaml_ng::from_str(yaml_str).map_err(|err| QdxError::Config(err.to_string()))?;
        let mut manifest = self.load_manifest()?;
        let mut imported = Vec::new();
        let now = Utc::now();

        for (name, entry) in parsed.remotes {
            validate_profile_name(&name)?;
            let url = normalize_remote_url(&entry.url)?;
            if !replace && manifest.remotes.contains_key(&name) {
                return Err(QdxError::Config(format!(
                    "remote host '{name}' already exists (pass --replace to overwrite)"
                )));
            }
            if entry
                .api_key_env
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
                && entry.secret_key.is_none()
            {
                return Err(QdxError::Config(format!(
                    "remote '{name}' in YAML must specify api_key_env"
                )));
            }

            let existing_sk = manifest.remotes.get(&name).and_then(|r| r.secret_key.clone());
            let next_entry = RemoteYamlEntry {
                url,
                api_key_env: entry.api_key_env.map(|s| s.trim().to_string()),
                ca_cert_path: entry.ca_cert_path,
                insecure_skip_verify: entry.insecure_skip_verify,
                enabled: entry.enabled,
                secret_key: entry.secret_key.or(existing_sk),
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
    api_key_env: QDX_CI_KEY_TEST_UNUSED
"#,
                false,
            )
            .unwrap();
        assert_eq!(imported.len(), 1);
        assert_eq!(imported[0].name, "ci-host");
        assert!(store2.resolve_api_key(&imported[0]).is_err());
    }
}
