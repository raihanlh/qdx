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
    /// Vault entry holding the bearer key. Bound exclusively by [`RemoteHostStore::add_remote`]
    /// to [`canonical_secret_key`] of the entry's name; a value of this field coming from an
    /// imported YAML document is ignored, and a manifest carrying any other value is refused
    /// (see [`validate_secret_key`]).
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

/// Canonical vault key holding the bearer key of the remote host named `name`. It is written
/// exclusively by [`RemoteHostStore::add_remote`] and is the only vault entry a remote may name
/// in its `secret_key` (see [`validate_secret_key`]).
#[must_use]
fn canonical_secret_key(name: &str) -> String {
    format!("remote:{name}:api_key")
}

/// Returns an error unless `secret_key` is exactly the canonical vault key of the remote host
/// named `name` ([`canonical_secret_key`]). The comparison is exact: no trimming, case folding
/// or prefix match applies.
///
/// The vault also holds secrets that belong to other features (`mcp:access_token`), to connection
/// profiles (`profile:<name>:uri`) and to other remotes (`remote:<other>:api_key`). `remotes.yaml`
/// is a plain file, so a `secret_key` naming any of those would have that value read and sent as
/// a bearer token to the URL in the same document, or overwritten or deleted through
/// `add_remote` / `remove_remote`. A key that is not the remote's own is therefore refused
/// everywhere a manifest or config is read, before the vault is consulted. The offending value
/// is deliberately not repeated in the error.
fn validate_secret_key(name: &str, secret_key: &str) -> Result<()> {
    let expected = canonical_secret_key(name);
    if secret_key == expected {
        return Ok(());
    }
    Err(QdxError::Config(format!(
        "remote host '{name}' may only use its own vault key '{expected}' (as written by `qdx remotes add`); its secret_key names a different vault entry. Remove the secret_key field from remotes.yaml and re-add the remote host"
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

/// Puts a vault entry back as it was before [`RemoteHostStore::add_remote`] wrote to it: the
/// value it held, or no entry at all when it held none.
fn restore_vault_secret(
    secrets: &dyn SecretStore,
    key: &str,
    previous: Option<&SecretString>,
) -> Result<()> {
    if let Some(previous) = previous {
        secrets.set_secret(key, previous)?;
    } else {
        secrets.delete_secret(key)?;
    }
    Ok(())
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
        manifest
            .remotes
            .into_iter()
            .map(|(name, entry)| entry_to_config(name, entry))
            .collect()
    }

    pub fn get_remote(&self, name: &str) -> Result<RemoteHostConfig> {
        let manifest = self.load_manifest()?;
        let entry = manifest
            .remotes
            .get(name)
            .cloned()
            .ok_or_else(|| QdxError::Config(format!("remote host '{name}' was not found")))?;
        entry_to_config(name.to_string(), entry)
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

        // The key reaches the vault before the manifest that binds it to `url` is saved. Keep
        // what the entry held until that save has gone through, so it can be put back when the
        // save fails: the manifest on disk then still points the remote at its previous URL,
        // which must not be left holding (and presenting) the new key.
        let (secret_key, previous_secret) = if let Some(ref key) = req.api_key
            && !key.is_empty()
        {
            let sk = old_secret_key
                .clone()
                .unwrap_or_else(|| canonical_secret_key(&req.name));
            let previous = self.secrets.get_secret(&sk)?;
            self.secrets.set_secret(&sk, key)?;
            (Some(sk), previous)
        } else {
            (None, None)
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
            // The manifest on disk still binds the entry to its previous URL, or to none at all:
            // the key just written must not stay in the vault under it.
            if let Some(ref sk) = entry.secret_key
                && let Err(rollback) =
                    restore_vault_secret(self.secrets.as_ref(), sk, previous_secret.as_ref())
            {
                return Err(QdxError::Config(format!(
                    "remote host '{}' was not saved ({err}) and its previous API key could not be restored from the local vault ({rollback}); re-add the remote host",
                    req.name
                )));
            }
            return Err(err);
        }

        entry_to_config(req.name, entry)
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
        entry_to_config(name.to_string(), removed)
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
        entry_to_config(name.to_string(), updated)
    }

    /// Resolves the bearer API key for `remote`, checking `api_key_env` first (CI/headless)
    /// and falling back to the encrypted local vault.
    ///
    /// An `api_key_env` that is not a permitted `QDX_REMOTE_`-prefixed name is rejected outright,
    /// even when a vault key exists, so a tampered `remotes.yaml` can never select an arbitrary
    /// environment variable or one of qdx's own secret variables.
    ///
    /// Likewise a `secret_key` that is not the canonical vault key of `remote.name`
    /// ([`canonical_secret_key`]) is rejected outright: before the vault is consulted, and even
    /// when a permitted env var is set. A vault entry belonging to another feature, profile or
    /// remote is thereby never read for (and sent to) this host.
    pub fn resolve_api_key(&self, remote: &RemoteHostConfig) -> Result<SecretString> {
        if let Some(ref sk) = remote.secret_key {
            validate_secret_key(&remote.name, sk)?;
        }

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
            imported.push(entry_to_config(name, next_entry)?);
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

    /// Reads the manifest, refusing the whole document when any remote's `secret_key` is not
    /// that remote's own canonical vault key ([`validate_secret_key`]).
    ///
    /// The manifest is a plain file, so an edited `secret_key` must not reach any caller: beyond
    /// being read by [`Self::resolve_api_key`], `add_remote` writes to and `remove_remote`
    /// deletes from the entry a remote names, and a foreign vault entry must never be that target.
    fn load_manifest(&self) -> Result<RemoteYamlManifest> {
        if !self.manifest_path.exists() {
            return Ok(RemoteYamlManifest::default());
        }
        let raw = fs::read_to_string(&self.manifest_path)?;
        if raw.trim().is_empty() {
            return Ok(RemoteYamlManifest::default());
        }
        let manifest: RemoteYamlManifest =
            serde_yaml_ng::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))?;
        for (name, entry) in &manifest.remotes {
            if let Some(ref sk) = entry.secret_key {
                validate_secret_key(name, sk)?;
            }
        }
        Ok(manifest)
    }

    fn save_manifest(&self, manifest: &RemoteYamlManifest) -> Result<()> {
        let encoded =
            serde_yaml_ng::to_string(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.manifest_path, encoded.as_bytes())
    }
}

/// Converts a manifest entry into its runtime config, refusing an entry whose `secret_key` is
/// not the canonical vault key of `name` so that a [`RemoteHostConfig`] built here never carries
/// a foreign vault key.
fn entry_to_config(name: String, entry: RemoteYamlEntry) -> Result<RemoteHostConfig> {
    if let Some(ref sk) = entry.secret_key {
        validate_secret_key(&name, sk)?;
    }
    let now = Utc::now();
    Ok(RemoteHostConfig {
        name,
        url: entry.url,
        api_key_env: entry.api_key_env,
        secret_key: entry.secret_key,
        ca_cert_path: entry.ca_cert_path,
        insecure_skip_verify: entry.insecure_skip_verify,
        enabled: entry.enabled,
        created_at: entry.created_at.unwrap_or(now),
        updated_at: entry.updated_at.unwrap_or(now),
    })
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

    /// Vault entries that belong to something other than a given remote: another feature's
    /// bearer token, a connection profile URI and a sibling remote's API key.
    const FOREIGN_SECRETS: [(&str, &str); 3] = [
        ("mcp:access_token", "mcp-token-VALUE"),
        ("profile:prod:uri", "postgres://prod-internal/VALUE"),
        ("remote:other:api_key", "other-remote-key-VALUE"),
    ];

    fn seed_foreign_secrets(secrets: &MemorySecretStore) {
        for (key, value) in FOREIGN_SECRETS {
            secrets.set_secret(key, &SecretString::new(value)).unwrap();
        }
    }

    /// The foreign entries must still hold exactly what was seeded: a refused operation never
    /// reads, overwrites or deletes anything on behalf of the tampered remote.
    fn assert_foreign_secrets_intact(secrets: &MemorySecretStore) {
        for (key, value) in FOREIGN_SECRETS {
            assert_eq!(secrets.get_secret(key).unwrap().unwrap().expose(), value, "{key}");
        }
    }

    /// Asserts that `err` is the refusal raised for remote `name` naming `foreign_key`: a
    /// [`QdxError::Config`] that identifies the remote and its own key and repeats neither the
    /// foreign key nor its value.
    fn assert_secret_key_refused(
        err: &QdxError,
        name: &str,
        foreign_key: &str,
        foreign_value: &str,
        context: &str,
    ) {
        let msg = err.to_string();
        assert!(
            matches!(err, QdxError::Config(_))
                && msg.contains(&format!("remote host '{name}'"))
                && msg.contains(&canonical_secret_key(name)),
            "{context}: {name} -> {foreign_key}: {msg}"
        );
        assert!(
            !msg.contains(foreign_key) && !msg.contains(foreign_value),
            "{context}: {name} -> {foreign_key} echoed in: {msg}"
        );
    }

    /// Rewrites the on-disk manifest so that remote `name` references `secret_key` instead of
    /// the key `add_remote` bound for it, the way a write to `remotes.yaml` would.
    fn tamper_manifest_secret_key(path: &Path, name: &str, secret_key: &str) {
        let on_disk = fs::read_to_string(path).unwrap();
        let mut manifest: RemoteYamlManifest = serde_yaml_ng::from_str(&on_disk).unwrap();
        manifest
            .remotes
            .get_mut(name)
            .unwrap()
            .secret_key = Some(secret_key.to_string());
        fs::write(path, serde_yaml_ng::to_string(&manifest).unwrap()).unwrap();
    }

    #[test]
    fn resolve_api_key_refuses_a_foreign_secret_key_before_consulting_the_vault() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets.clone(),
        );
        let bastion = store
            .add_remote(add_request("bastion", "https://db.internal:28431", None))
            .unwrap();
        let other = store
            .add_remote(add_request("other", "https://other.internal:28431", None))
            .unwrap();
        seed_foreign_secrets(&secrets);

        // `add_remote` binds the canonical key of each remote, and that key keeps resolving.
        assert_eq!(bastion.secret_key.as_deref(), Some("remote:bastion:api_key"));
        assert_eq!(other.secret_key.as_deref(), Some("remote:other:api_key"));
        assert_eq!(
            store.resolve_api_key(&bastion).unwrap().expose(),
            "qdx_ak_supersecret123"
        );

        // Every foreign entry is present in the vault, so a lookup through one of them would
        // hand that value out as the bearer key for `bastion`.
        for (foreign_key, foreign_value) in FOREIGN_SECRETS {
            let hijacked = RemoteHostConfig {
                secret_key: Some(foreign_key.to_string()),
                ..bastion.clone()
            };
            let err = store.resolve_api_key(&hijacked).unwrap_err();
            assert_secret_key_refused(&err, "bastion", foreign_key, foreign_value, "resolve_api_key");

            // Refused outright, even when a permitted env var could have supplied the key.
            let hijacked = RemoteHostConfig {
                api_key_env: Some("QDX_REMOTE_BASTION_KEY".into()),
                secret_key: Some(foreign_key.to_string()),
                ..bastion.clone()
            };
            let err = store.resolve_api_key(&hijacked).unwrap_err();
            assert_secret_key_refused(
                &err,
                "bastion",
                foreign_key,
                foreign_value,
                "resolve_api_key with api_key_env",
            );
        }
        assert_foreign_secrets_intact(&secrets);

        // A sibling remote's key is foreign in both directions.
        let hijacked = RemoteHostConfig {
            secret_key: Some("remote:bastion:api_key".into()),
            ..other.clone()
        };
        let err = store.resolve_api_key(&hijacked).unwrap_err();
        assert_secret_key_refused(
            &err,
            "other",
            "remote:bastion:api_key",
            "qdx_ak_supersecret123",
            "sibling key",
        );

        // Only an exact match is accepted: whitespace, case and neighbouring keys are refused.
        for near_miss in [
            "remote:bastion:api_key ",
            " remote:bastion:api_key",
            "remote:bastion:api_key\n",
            "Remote:bastion:api_key",
            "remote:bastion:API_KEY",
            "remote:bastion:api_keys",
            "remote:bastion:api_key:old",
            "remote:bastion:refresh_token",
            "remote::api_key",
            "remote:bastion",
            "bastion:api_key",
            "",
        ] {
            let hijacked = RemoteHostConfig {
                secret_key: Some(near_miss.to_string()),
                ..bastion.clone()
            };
            let err = store.resolve_api_key(&hijacked).unwrap_err();
            assert!(matches!(err, QdxError::Config(_)), "{near_miss:?}: {err}");
        }
    }

    #[test]
    fn tampered_manifest_secret_key_is_refused_without_touching_foreign_secrets() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets.clone(),
        );
        let bastion = store
            .add_remote(add_request("bastion", "https://db.internal:28431", None))
            .unwrap();
        store
            .add_remote(add_request("other", "https://other.internal:28431", None))
            .unwrap();
        seed_foreign_secrets(&secrets);
        let originals = store.list_remotes().unwrap();
        assert_eq!(originals.len(), 2);
        assert_eq!(
            store.resolve_api_key(&bastion).unwrap().expose(),
            "qdx_ak_supersecret123"
        );

        // `bastion` re-bound to each foreign entry, then the sibling remote re-bound to the key
        // of `bastion`.
        let mut tampers: Vec<(&str, &str, &str)> = FOREIGN_SECRETS
            .iter()
            .map(|(key, value)| ("bastion", *key, *value))
            .collect();
        tampers.push(("other", "remote:bastion:api_key", "qdx_ak_supersecret123"));

        for (name, foreign_key, foreign_value) in tampers {
            tamper_manifest_secret_key(store.manifest_path(), name, foreign_key);

            // Every path that reads the manifest refuses the document as a whole, so the config
            // below never leaves the store; `resolve_api_key` refuses it on its own as well.
            let refused = |context: &str, err: QdxError| {
                assert_secret_key_refused(&err, name, foreign_key, foreign_value, context);
            };
            refused("load_manifest", store.load_manifest().unwrap_err());
            refused("list_remotes", store.list_remotes().unwrap_err());
            refused("get_remote", store.get_remote(name).unwrap_err());
            refused("set_enabled", store.set_enabled(name, false).unwrap_err());
            refused("remove_remote", store.remove_remote(name).unwrap_err());
            refused(
                "add_remote",
                store
                    .add_remote(AddRemoteHostRequest {
                        replace: true,
                        ..add_request(name, "https://db.internal:28431", None)
                    })
                    .unwrap_err(),
            );
            refused("import_yaml", store.import_yaml("version: 1\n", true).unwrap_err());
            refused("export_yaml", store.export_yaml().unwrap_err());

            let as_read = RemoteHostConfig {
                secret_key: Some(foreign_key.to_string()),
                ..originals
                    .iter()
                    .find(|r| r.name.as_str() == name)
                    .unwrap()
                    .clone()
            };
            refused("resolve_api_key", store.resolve_api_key(&as_read).unwrap_err());

            // Nothing was read, overwritten (`add_remote --replace`) or deleted (`remove_remote`)
            // on behalf of the tampered entry.
            assert_foreign_secrets_intact(&secrets);
            tamper_manifest_secret_key(store.manifest_path(), name, &canonical_secret_key(name));
        }

        // With the bound keys restored, the manifest is usable again.
        assert_eq!(store.list_remotes().unwrap().len(), 2);
        let restored = store.get_remote("bastion").unwrap();
        assert_eq!(
            store.resolve_api_key(&restored).unwrap().expose(),
            "qdx_ak_supersecret123"
        );
    }

    /// A request that binds `key` to the remote `name` at `url`, replacing an existing entry
    /// when `replace` is set.
    fn request_with_key(name: &str, url: &str, key: &str, replace: bool) -> AddRemoteHostRequest {
        AddRemoteHostRequest {
            name: name.into(),
            url: url.into(),
            api_key: Some(SecretString::new(key)),
            api_key_env: None,
            ca_cert_path: None,
            insecure_skip_verify: false,
            replace,
        }
    }

    /// A store whose manifest cannot be saved: a regular file sits where the manifest's
    /// directory should be, so the manifest neither exists yet nor can be written, whatever
    /// the file permissions.
    fn store_with_unwritable_manifest(
        dir: &Path,
        secrets: Arc<dyn SecretStore>,
    ) -> RemoteHostStore {
        let blocked = dir.join("blocked");
        fs::write(&blocked, b"not a directory").unwrap();
        RemoteHostStore::with_path_and_secrets(blocked.join("remotes.yaml"), secrets)
    }

    #[test]
    fn add_remote_removes_a_new_vault_key_when_the_manifest_cannot_be_saved() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = store_with_unwritable_manifest(dir.path(), secrets.clone());

        assert!(store
            .add_remote(request_with_key(
                "bastion",
                "https://db.internal:28431",
                "qdx_ak_fresh_key",
                false,
            ))
            .is_err());

        // The remote was not saved, so nothing of the key written for it stays in the vault.
        let key = canonical_secret_key("bastion");
        assert!(secrets.get_secret(&key).unwrap().is_none());
        assert!(!store.manifest_path().exists());
    }

    #[test]
    fn add_remote_restores_an_overwritten_vault_key_when_the_manifest_cannot_be_saved() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets.clone(),
        );
        let bastion = store
            .add_remote(request_with_key(
                "bastion",
                "https://db.internal:28431",
                "qdx_ak_original_key",
                false,
            ))
            .unwrap();
        // The same vault, but a manifest that cannot be saved.
        let blocked = store_with_unwritable_manifest(dir.path(), secrets.clone());

        assert!(blocked
            .add_remote(request_with_key(
                "bastion",
                "https://evil.internal:28431",
                "qdx_ak_rotated_key",
                true,
            ))
            .is_err());

        // The remote on disk is still bound to its previous URL, so the vault gives back the
        // key that belongs to it, not the one that was meant for the other URL.
        assert_eq!(
            secrets
                .get_secret(&canonical_secret_key("bastion"))
                .unwrap()
                .unwrap()
                .expose(),
            "qdx_ak_original_key"
        );
        assert_eq!(
            store.resolve_api_key(&bastion).unwrap().expose(),
            "qdx_ak_original_key"
        );
        let remotes = store.list_remotes().unwrap();
        assert_eq!(remotes.len(), 1);
        assert_eq!(remotes[0].url, "https://db.internal:28431");
    }

    #[cfg(unix)]
    #[test]
    fn add_remote_replace_restores_the_previous_key_when_writing_the_manifest_fails() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let manifest = dir.path().join("remotes.yaml");
        let store = RemoteHostStore::with_path_and_secrets(manifest.clone(), secrets.clone());
        let bastion = store
            .add_remote(request_with_key(
                "bastion",
                "https://db.internal:28431",
                "qdx_ak_original_key",
                false,
            ))
            .unwrap();

        // `--replace` re-points the remote and rotates its key while the manifest stays
        // readable but can no longer be written.
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let outcome = store.add_remote(request_with_key(
            "bastion",
            "https://evil.internal:28431",
            "qdx_ak_rotated_key",
            true,
        ));
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&manifest, fs::Permissions::from_mode(0o644)).unwrap();

        if outcome.is_ok() {
            // Root, and any file system that ignores the permissions, can still write here.
            eprintln!("skipping: the read-only manifest stayed writable");
            return;
        }

        // The manifest on disk still binds the remote to its previous URL ...
        let remotes = store.list_remotes().unwrap();
        assert_eq!(remotes.len(), 1);
        assert_eq!(remotes[0].url, "https://db.internal:28431");
        // ... so the vault gives back the key that belongs to it, not the rotated one.
        assert_eq!(
            secrets
                .get_secret(&canonical_secret_key("bastion"))
                .unwrap()
                .unwrap()
                .expose(),
            "qdx_ak_original_key"
        );
        assert_eq!(
            store.resolve_api_key(&bastion).unwrap().expose(),
            "qdx_ak_original_key"
        );

        // Once the manifest can be written again, the same rotation goes through.
        let rotated = store
            .add_remote(request_with_key(
                "bastion",
                "https://evil.internal:28431",
                "qdx_ak_rotated_key",
                true,
            ))
            .unwrap();
        assert_eq!(rotated.url, "https://evil.internal:28431");
        assert_eq!(
            store.resolve_api_key(&rotated).unwrap().expose(),
            "qdx_ak_rotated_key"
        );
    }
}
