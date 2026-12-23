use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Duration, Utc};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::profile::{default_config_dir, validate_profile_name};
use crate::secret::{SecretString, write_private_file};

pub const API_KEY_PREFIX: &str = "qdx_ak_";

/// Minimum interval, in seconds, between `last_used_at` rewrites of the manifest for one key.
const TOUCH_LAST_USED_INTERVAL_SECS: i64 = 60;

/// Process-wide mutex serializing every `api_keys.yaml` load -> modify -> save cycle so that
/// concurrent request handlers in this process can never interleave with operator edits.
fn manifest_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// RAII guard holding both the process-wide mutex and an exclusive OS lock on the
/// `<manifest>.lock` file, so the critical section also spans other `qdx` processes
/// (for example `qdx api-keys revoke` running while `qdx serve` handles requests).
struct ManifestLock {
    _process: MutexGuard<'static, ()>,
    _file: File,
}

/// Generates a fresh cryptographically random API key prefixed with `qdx_ak_`.
pub fn generate_api_key() -> Result<SecretString> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| QdxError::Keychain("failed generating API key entropy".into()))?;
    Ok(SecretString::new(format!(
        "{API_KEY_PREFIX}{}",
        hex::encode(bytes)
    )))
}

/// Computes the lowercase hex SHA-256 digest of a raw API key.
#[must_use]
pub fn hash_api_key(raw: &str) -> String {
    let d = digest(&SHA256, raw.as_bytes());
    hex::encode(d.as_ref())
}

/// Returns a short non-secret display prefix (`qdx_ak_abcd12…`) for UI/CLI tables.
#[must_use]
pub fn api_key_preview_prefix(raw: &str) -> String {
    let prefix: String = raw.chars().take(14).collect();
    if raw.chars().count() > 14 {
        format!("{prefix}…")
    } else {
        prefix
    }
}

/// Constant-time byte slice comparison to prevent timing side-channels on bearer/API keys.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Stored host-side metadata + SHA-256 hash for a scoped remote API key.
/// Raw API keys are NEVER persisted on disk.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub id: String,
    pub label: String,
    pub key_prefix: String,
    pub key_sha256: String,
    /// Exposed connection names permitted for this key.
    /// Empty or containing `"*"` permits all host-exposed connections.
    #[serde(default)]
    pub connections: Vec<String>,
    #[serde(default)]
    pub allow_write: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_rows: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<DateTime<Utc>>,
}

fn default_enabled() -> bool {
    true
}

impl ApiKeyRecord {
    /// Returns `true` when this key grants access to all host-exposed connections.
    #[must_use]
    pub fn is_all_connections(&self) -> bool {
        self.connections.is_empty() || self.connections.iter().any(|c| c == "*")
    }

    /// Returns `true` when `connection` is within this key's allowlist.
    #[must_use]
    pub fn allows_connection(&self, connection: &str) -> bool {
        self.is_all_connections() || self.connections.iter().any(|c| c == connection)
    }

    /// Returns `true` if the key is enabled and has not expired as of `now`.
    #[must_use]
    pub fn is_active_at(&self, now: DateTime<Utc>) -> bool {
        self.enabled && self.expires_at.is_none_or(|exp| exp > now)
    }

    /// Verifies a raw bearer/API key against this record's SHA-256 digest in constant time.
    #[must_use]
    pub fn matches_raw_key(&self, raw: &str) -> bool {
        let candidate_hash = hash_api_key(raw);
        constant_time_eq(
            candidate_hash.as_bytes(),
            self.key_sha256.to_ascii_lowercase().as_bytes(),
        )
    }
}

/// Request payload for minting a new host API key.
#[derive(Debug, Clone)]
pub struct CreateApiKeyRequest {
    pub id: Option<String>,
    pub label: String,
    pub connections: Vec<String>,
    pub allow_write: bool,
    pub max_rows: Option<usize>,
    pub timeout_ms: Option<u64>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Request payload for updating an existing API key's scope, permissions, or enabled state.
#[derive(Debug, Clone, Default)]
pub struct UpdateApiKeyRequest {
    pub label: Option<String>,
    pub connections: Option<Vec<String>>,
    pub allow_write: Option<bool>,
    pub max_rows: Option<Option<usize>>,
    pub timeout_ms: Option<Option<u64>>,
    pub enabled: Option<bool>,
    pub expires_at: Option<Option<DateTime<Utc>>>,
}

/// Returned once when a key is created; `raw_key` is never stored or returned again.
#[derive(Debug, Clone)]
pub struct CreatedApiKey {
    pub record: ApiKeyRecord,
    pub raw_key: SecretString,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct ApiKeyManifest {
    #[serde(default = "manifest_version")]
    version: u32,
    #[serde(default)]
    keys: BTreeMap<String, ApiKeyRecord>,
}

fn manifest_version() -> u32 {
    1
}

fn normalize_connections(conns: Vec<String>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    for raw in conns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "*" || trimmed.eq_ignore_ascii_case("all") {
            return Ok(vec!["*".to_string()]);
        }
        validate_profile_name(trimmed)?;
        if !out.iter().any(|existing| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    if out.is_empty() {
        out.push("*".to_string());
    }
    Ok(out)
}

fn slugify_key_id(label: &str, existing: &BTreeMap<String, ApiKeyRecord>) -> String {
    let mut base: String = label
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() {
                c
            } else {
                '-'
            }
        })
        .collect();
    while base.contains("--") {
        base = base.replace("--", "-");
    }
    base = base.trim_matches(['-', '_']).chars().take(48).collect();
    if base.is_empty()
        || base
            .chars()
            .next()
            .is_none_or(|c| !c.is_ascii_lowercase() && !c.is_ascii_digit())
    {
        base = format!("key-{}", &Uuid::new_v4().simple().to_string()[..8]);
    }
    if !existing.contains_key(&base) && validate_profile_name(&base).is_ok() {
        return base;
    }
    let mut suffix = 2u32;
    loop {
        let candidate = format!("{base}-{suffix}");
        if !existing.contains_key(&candidate) && validate_profile_name(&candidate).is_ok() {
            return candidate;
        }
        suffix = suffix.saturating_add(1);
    }
}

/// Persistent YAML store (`api_keys.yaml`, `0o600` on Unix) holding hashed host API keys.
#[derive(Debug)]
pub struct ApiKeyStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl ApiKeyStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("api_keys.yaml"),
            lock_path: dir.join("api_keys.yaml.lock"),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn list(&self) -> Result<Vec<ApiKeyRecord>> {
        let manifest = self.load_manifest()?;
        Ok(manifest.keys.into_values().collect())
    }

    pub fn get(&self, id: &str) -> Result<ApiKeyRecord> {
        let manifest = self.load_manifest()?;
        manifest
            .keys
            .get(id)
            .cloned()
            .ok_or_else(|| QdxError::Config(format!("API key '{id}' was not found")))
    }

    pub fn create(&self, req: CreateApiKeyRequest) -> Result<CreatedApiKey> {
        let label = req.label.trim();
        if label.is_empty() {
            return Err(QdxError::Config("API key label must not be empty".into()));
        }
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        let id = match req.id {
            Some(explicit) => {
                validate_profile_name(&explicit)?;
                if manifest.keys.contains_key(&explicit) {
                    return Err(QdxError::Config(format!(
                        "API key '{explicit}' already exists"
                    )));
                }
                explicit
            }
            None => slugify_key_id(label, &manifest.keys),
        };

        let connections = normalize_connections(req.connections)?;
        let raw_key = generate_api_key()?;
        let record = ApiKeyRecord {
            id: id.clone(),
            label: label.to_string(),
            key_prefix: api_key_preview_prefix(raw_key.expose()),
            key_sha256: hash_api_key(raw_key.expose()),
            connections,
            allow_write: req.allow_write,
            max_rows: req.max_rows.map(|v| v.max(1)),
            timeout_ms: req.timeout_ms.map(|v| v.max(100)),
            enabled: true,
            created_at: Utc::now(),
            expires_at: req.expires_at,
            last_used_at: None,
        };

        manifest.keys.insert(id, record.clone());
        self.save_manifest(&manifest)?;
        Ok(CreatedApiKey { record, raw_key })
    }

    pub fn update(&self, id: &str, req: UpdateApiKeyRequest) -> Result<ApiKeyRecord> {
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        let record = manifest
            .keys
            .get_mut(id)
            .ok_or_else(|| QdxError::Config(format!("API key '{id}' was not found")))?;

        if let Some(label) = req.label {
            let trimmed = label.trim();
            if trimmed.is_empty() {
                return Err(QdxError::Config("API key label must not be empty".into()));
            }
            record.label = trimmed.to_string();
        }
        if let Some(connections) = req.connections {
            record.connections = normalize_connections(connections)?;
        }
        if let Some(allow_write) = req.allow_write {
            record.allow_write = allow_write;
        }
        if let Some(max_rows) = req.max_rows {
            record.max_rows = max_rows.map(|v| v.max(1));
        }
        if let Some(timeout_ms) = req.timeout_ms {
            record.timeout_ms = timeout_ms.map(|v| v.max(100));
        }
        if let Some(enabled) = req.enabled {
            record.enabled = enabled;
        }
        if let Some(expires_at) = req.expires_at {
            record.expires_at = expires_at;
        }

        let updated = record.clone();
        self.save_manifest(&manifest)?;
        Ok(updated)
    }

    pub fn revoke(&self, id: &str) -> Result<ApiKeyRecord> {
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        let removed = manifest
            .keys
            .remove(id)
            .ok_or_else(|| QdxError::Config(format!("API key '{id}' was not found")))?;
        self.save_manifest(&manifest)?;
        Ok(removed)
    }

    pub fn authenticate(&self, raw_key: &str) -> Result<Option<ApiKeyRecord>> {
        let trimmed = raw_key.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let now = Utc::now();
        let manifest = self.load_manifest()?;
        Ok(manifest
            .keys
            .into_values()
            .find(|rec| rec.is_active_at(now) && rec.matches_raw_key(trimmed)))
    }

    /// Records that the key `id` authenticated a request.
    ///
    /// The manifest is re-read under the manifest lock, so a concurrent `revoke` or `update`
    /// can never be undone by a stale in-memory copy: a key that no longer exists is skipped
    /// instead of being re-inserted, and every other field is left exactly as last written.
    /// Rewrites are throttled to at most one per `TOUCH_LAST_USED_INTERVAL_SECS` per key so
    /// the request path does not rewrite `api_keys.yaml` on every call.
    pub fn touch_last_used(&self, id: &str) -> Result<()> {
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        let Some(rec) = manifest.keys.get_mut(id) else {
            return Ok(());
        };
        let now = Utc::now();
        if rec
            .last_used_at
            .is_some_and(|last| now - last < Duration::seconds(TOUCH_LAST_USED_INTERVAL_SECS))
        {
            return Ok(());
        }
        rec.last_used_at = Some(now);
        self.save_manifest(&manifest)
    }

    /// Acquires the process-wide mutex and an exclusive OS lock on `<manifest>.lock`; both are
    /// released when the returned guard is dropped. Fails closed: without the cross-process lock
    /// a stale writer could silently re-insert a revoked key.
    fn lock_manifest(&self) -> Result<ManifestLock> {
        let process = manifest_mutex()
            .lock()
            .map_err(|_| QdxError::Config("API key manifest lock poisoned".into()))?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&self.lock_path)?;
        file.lock().map_err(|err| {
            QdxError::Config(format!(
                "failed to lock '{}': {err}",
                self.lock_path.display()
            ))
        })?;
        Ok(ManifestLock {
            _process: process,
            _file: file,
        })
    }

    fn load_manifest(&self) -> Result<ApiKeyManifest> {
        if !self.path.exists() {
            return Ok(ApiKeyManifest::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        if raw.trim().is_empty() {
            return Ok(ApiKeyManifest::default());
        }
        serde_yaml_ng::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &ApiKeyManifest) -> Result<()> {
        let encoded =
            serde_yaml_ng::to_string(manifest).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.path, encoded.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sample_request(allow_write: bool) -> CreateApiKeyRequest {
        CreateApiKeyRequest {
            id: None,
            label: "Integration".into(),
            connections: vec![],
            allow_write,
            max_rows: None,
            timeout_ms: None,
            expires_at: None,
        }
    }

    #[test]
    fn api_key_lifecycle_hashing_scope_and_yaml_persistence() {
        let dir = TempDir::new().unwrap();
        let store = ApiKeyStore::with_dir(dir.path());

        let created = store
            .create(CreateApiKeyRequest {
                id: None,
                label: "Laptop Dev".into(),
                connections: vec!["local-pg".into(), "staging-mongo".into()],
                allow_write: false,
                max_rows: Some(500),
                timeout_ms: Some(15_000),
                expires_at: None,
            })
            .unwrap();

        assert_eq!(created.record.id, "laptop-dev");
        assert!(created.raw_key.expose().starts_with(API_KEY_PREFIX));
        assert!(!created.record.allow_write);
        assert!(created.record.allows_connection("local-pg"));
        assert!(created.record.allows_connection("staging-mongo"));
        assert!(!created.record.allows_connection("prod-pg"));

        // Raw key is never stored on disk
        let yaml_on_disk = fs::read_to_string(store.path()).unwrap();
        assert!(!yaml_on_disk.contains(created.raw_key.expose()));
        assert!(yaml_on_disk.contains(&created.record.key_sha256));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(store.path()).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Authentication succeeds with valid key and fails with tampered key
        assert!(
            store
                .authenticate(created.raw_key.expose())
                .unwrap()
                .is_some()
        );
        assert!(store.authenticate("qdx_ak_wrong").unwrap().is_none());

        // Disabling prevents authentication
        store
            .update(
                "laptop-dev",
                UpdateApiKeyRequest {
                    enabled: Some(false),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(
            store
                .authenticate(created.raw_key.expose())
                .unwrap()
                .is_none()
        );

        // Re-enabling + wildcard scope + write toggle
        let updated = store
            .update(
                "laptop-dev",
                UpdateApiKeyRequest {
                    enabled: Some(true),
                    allow_write: Some(true),
                    connections: Some(vec!["*".into()]),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(updated.allow_write);
        assert!(updated.is_all_connections());
        assert!(updated.allows_connection("prod-pg"));

        // Revocation removes record
        store.revoke("laptop-dev").unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn expired_api_key_is_rejected() {
        let dir = TempDir::new().unwrap();
        let store = ApiKeyStore::with_dir(dir.path());
        let created = store
            .create(CreateApiKeyRequest {
                id: Some("short-lived".into()),
                label: "Short".into(),
                connections: vec![],
                allow_write: false,
                max_rows: None,
                timeout_ms: None,
                expires_at: Some(Utc::now() - Duration::minutes(1)),
            })
            .unwrap();

        assert!(created.record.is_all_connections());
        assert!(
            store
                .authenticate(created.raw_key.expose())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn manifest_lock_is_exclusive_while_held_and_released_on_drop() {
        let dir = TempDir::new().unwrap();
        let store = ApiKeyStore::with_dir(dir.path());

        let guard = store.lock_manifest().unwrap();
        assert!(store.lock_path.exists());

        // A second handle on the lock file (what another process would open) is blocked.
        let other = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&store.lock_path)
            .unwrap();
        assert!(other.try_lock().is_err());

        drop(guard);
        assert!(other.try_lock().is_ok());
    }

    #[test]
    fn touch_last_used_is_throttled_and_preserves_concurrent_edits() {
        let dir = TempDir::new().unwrap();
        let store = ApiKeyStore::with_dir(dir.path());
        let created = store.create(sample_request(true)).unwrap();
        let id = &created.record.id;
        assert!(created.record.allow_write);
        assert!(created.record.is_all_connections());

        // The first touch is persisted; a second one inside the throttle window is a no-op.
        store.touch_last_used(id).unwrap();
        let first_touch = store.get(id).unwrap().last_used_at;
        assert!(first_touch.is_some());
        std::thread::sleep(std::time::Duration::from_millis(5));
        store.touch_last_used(id).unwrap();
        assert_eq!(store.get(id).unwrap().last_used_at, first_touch);

        // A scope downgrade performed while the key is in use must survive a later touch,
        // because the manifest is re-read under the lock instead of from a stale copy.
        store
            .update(
                id,
                UpdateApiKeyRequest {
                    allow_write: Some(false),
                    connections: Some(vec!["only-this".into()]),
                    ..Default::default()
                },
            )
            .unwrap();
        let mut manifest = store.load_manifest().unwrap();
        manifest
            .keys
            .get_mut(id)
            .unwrap()
            .last_used_at = Some(Utc::now() - Duration::minutes(5));
        store.save_manifest(&manifest).unwrap();

        store.touch_last_used(id).unwrap();
        let after = store.get(id).unwrap();
        assert!(after.last_used_at.unwrap() > Utc::now() - Duration::minutes(1));
        assert!(!after.allow_write);
        assert_eq!(after.connections, vec!["only-this".to_string()]);
        assert!(!after.allows_connection("prod-pg"));

        // Revoking while the key is "in use" sticks: the later touch never re-inserts it.
        store.revoke(id).unwrap();
        store.touch_last_used(id).unwrap();
        assert!(store.list().unwrap().is_empty());
        assert!(
            store
                .authenticate(created.raw_key.expose())
                .unwrap()
                .is_none()
        );
        assert!(!fs::read_to_string(store.path()).unwrap().contains(&created.record.key_sha256));
    }

    #[test]
    fn mutators_wait_for_the_cross_process_lock() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path().to_path_buf();
        let store = ApiKeyStore::with_dir(&manifest_dir);
        assert!(!store.lock_path.exists());

        let created = store.create(sample_request(false)).unwrap();
        assert!(store.lock_path.exists());

        // Emulate another process holding `<manifest>.lock`: a mutator must block until the
        // lock is released instead of racing the external writer.
        let held = OpenOptions::new()
            .create(true)
            .write(true)
            .open(&store.lock_path)
            .unwrap();
        held.lock().unwrap();
        let key_id = created.record.id.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            tx.send(()).unwrap();
            ApiKeyStore::with_dir(&manifest_dir).revoke(&key_id)
        });
        rx.recv().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let finished_while_locked = handle.is_finished();
        drop(held);
        handle.join().unwrap().unwrap();

        assert!(!finished_while_locked);
        assert!(store.list().unwrap().is_empty());
    }
}
