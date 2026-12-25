use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::{QdxError, Result};
use crate::profile::DriverKind;

/// Service identifier used in the OS keychain for all `qdx` credentials.
pub const KEYCHAIN_SERVICE: &str = "com.qdx.credentials";
/// Single OS keychain account storing the hex-encoded 256-bit vault master key.
pub const VAULT_MASTER_KEY_ACCOUNT: &str = "vault-master-key-v1";

const VAULT_MAGIC: &[u8; 4] = b"QDXV";
const VAULT_VERSION: u8 = 1;
const VAULT_AAD: [u8; 5] = *b"QDXV\x01";

/// Sensitive string wrapper whose memory is zeroized on drop and whose `Debug`
/// representation never leaks plaintext secrets.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    /// Creates a new `SecretString`.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Exposes the underlying secret string slice at the boundary where it is needed.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Returns `true` when the secret is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Sanitized connection URI safe for display in logs, CLI stderr, UI status bars, and errors.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RedactedUri(String);

impl RedactedUri {
    #[must_use]
    pub fn from_raw(raw: &str) -> Self {
        Self(sanitize_uri(raw))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Display for RedactedUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Writes a private local config/state file atomically, ensuring directory `0o700` and file `0o600` on Unix.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| QdxError::Config(format!("invalid config path '{}'", path.display())))?;
    fs::create_dir_all(parent)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }

    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("qdx"),
        Uuid::new_v4()
    );
    let tmp_path = parent.join(tmp_name);

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
    }

    #[cfg(not(unix))]
    {
        fs::write(&tmp_path, bytes)?;
    }

    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// Local credential storage interface.
///
/// Production code uses [`OsKeychainStore`] backed by the platform keyring;
/// tests inject [`MemorySecretStore`].
pub trait SecretStore: Send + Sync {
    fn set_secret(&self, key: &str, value: &SecretString) -> Result<()>;
    fn get_secret(&self, key: &str) -> Result<Option<SecretString>>;
    fn delete_secret(&self, key: &str) -> Result<()>;
}

/// OS keychain-backed credential store using `keyring`.
#[derive(Debug, Default)]
pub struct OsKeychainStore;

impl OsKeychainStore {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl SecretStore for OsKeychainStore {
    fn set_secret(&self, key: &str, value: &SecretString) -> Result<()> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, key)
            .map_err(|err| QdxError::Keychain(err.to_string()))?;
        entry
            .set_password(value.expose())
            .map_err(|err| QdxError::Keychain(err.to_string()))
    }

    fn get_secret(&self, key: &str) -> Result<Option<SecretString>> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, key)
            .map_err(|err| QdxError::Keychain(err.to_string()))?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(SecretString::new(secret))),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(QdxError::Keychain(err.to_string())),
        }
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, key)
            .map_err(|err| QdxError::Keychain(err.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(QdxError::Keychain(err.to_string())),
        }
    }
}

/// Encrypted local vault (`vault.enc`, AES-256-GCM) unlocked by a single OS keychain master key.
///
/// Storing all profile URIs and MCP tokens in one authenticated encrypted file means the OS
/// keychain only needs a single item (`vault-master-key-v1`), avoiding per-connection keychain
/// prompts. Any legacy per-profile entries found in the backing keychain are migrated
/// transparently into the vault on first read.
pub struct VaultSecretStore {
    vault_path: PathBuf,
    keychain: Arc<dyn SecretStore>,
    cached_key: RwLock<Option<Zeroizing<[u8; 32]>>>,
    io_lock: Mutex<()>,
}

impl VaultSecretStore {
    /// Creates an encrypted local vault at `vault_path` protected by a single master key in `keychain`.
    #[must_use]
    pub fn new(vault_path: PathBuf, keychain: Arc<dyn SecretStore>) -> Self {
        Self {
            vault_path,
            keychain,
            cached_key: RwLock::new(None),
            io_lock: Mutex::new(()),
        }
    }

    #[must_use]
    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    fn get_or_init_master_key(
        &self,
        create_if_missing: bool,
    ) -> Result<Option<Zeroizing<[u8; 32]>>> {
        if let Some(cached) = self
            .cached_key
            .read()
            .map_err(|_| QdxError::Keychain("vault key cache lock poisoned".into()))?
            .as_ref()
        {
            return Ok(Some(cached.clone()));
        }

        if let Some(existing) = self.keychain.get_secret(VAULT_MASTER_KEY_ACCOUNT)? {
            let decoded =
                Zeroizing::new(hex::decode(existing.expose().trim()).map_err(|err| {
                    QdxError::Keychain(format!("corrupt vault master key: {err}"))
                })?);
            let arr: [u8; 32] = decoded.as_slice().try_into().map_err(|_| {
                QdxError::Keychain("corrupt vault master key length (expected 32 bytes)".into())
            })?;
            let wrapped = Zeroizing::new(arr);
            let mut guard = self
                .cached_key
                .write()
                .map_err(|_| QdxError::Keychain("vault key cache lock poisoned".into()))?;
            *guard = Some(wrapped.clone());
            return Ok(Some(wrapped));
        }

        if !create_if_missing {
            return Ok(None);
        }

        let mut raw = Zeroizing::new([0u8; 32]);
        SystemRandom::new()
            .fill(&mut *raw)
            .map_err(|_| QdxError::Keychain("failed generating vault master key".into()))?;
        let encoded = SecretString::new(hex::encode(*raw));
        self.keychain
            .set_secret(VAULT_MASTER_KEY_ACCOUNT, &encoded)?;

        let mut guard = self
            .cached_key
            .write()
            .map_err(|_| QdxError::Keychain("vault key cache lock poisoned".into()))?;
        *guard = Some(raw.clone());
        Ok(Some(raw))
    }

    fn load_entries(&self, key: &[u8; 32]) -> Result<BTreeMap<String, String>> {
        if !self.vault_path.exists() {
            return Ok(BTreeMap::new());
        }
        let blob = fs::read(&self.vault_path)?;
        decrypt_vault(&blob, key)
    }

    fn save_entries(&self, key: &[u8; 32], entries: &BTreeMap<String, String>) -> Result<()> {
        let blob = encrypt_vault(entries, key)?;
        write_private_file(&self.vault_path, &blob)
    }
}

impl SecretStore for VaultSecretStore {
    fn set_secret(&self, key: &str, value: &SecretString) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| QdxError::Keychain("vault I/O lock poisoned".into()))?;
        let master = self
            .get_or_init_master_key(true)?
            .ok_or_else(|| QdxError::Keychain("failed initializing vault master key".into()))?;
        let mut entries = self.load_entries(&master)?;
        entries.insert(key.to_string(), value.expose().to_string());
        self.save_entries(&master, &entries)
    }

    fn get_secret(&self, key: &str) -> Result<Option<SecretString>> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| QdxError::Keychain("vault I/O lock poisoned".into()))?;

        if self.vault_path.exists() {
            let master = self.get_or_init_master_key(false)?.ok_or_else(|| {
                QdxError::Keychain(format!(
                    "encrypted vault '{}' exists, but master key '{}' was not found in OS keychain",
                    self.vault_path.display(),
                    VAULT_MASTER_KEY_ACCOUNT
                ))
            })?;
            let entries = self.load_entries(&master)?;
            if let Some(val) = entries.get(key) {
                return Ok(Some(SecretString::new(val.clone())));
            }
        }

        // Migrate legacy per-profile OS keychain items transparently into the encrypted vault.
        if key != VAULT_MASTER_KEY_ACCOUNT
            && let Some(legacy_secret) = self.keychain.get_secret(key)?
        {
            let master = self
                .get_or_init_master_key(true)?
                .ok_or_else(|| QdxError::Keychain("failed initializing vault master key".into()))?;
            let mut entries = self.load_entries(&master)?;
            entries.insert(key.to_string(), legacy_secret.expose().to_string());
            self.save_entries(&master, &entries)?;
            let _ = self.keychain.delete_secret(key);
            return Ok(Some(legacy_secret));
        }

        Ok(None)
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let _guard = self
            .io_lock
            .lock()
            .map_err(|_| QdxError::Keychain("vault I/O lock poisoned".into()))?;

        // An existing vault can only be rewritten with its master key: without it the entry
        // cannot be removed, so fail loudly instead of reporting a deletion that never happened.
        if self.vault_path.exists() {
            let master = self.get_or_init_master_key(false)?.ok_or_else(|| {
                QdxError::Keychain(format!(
                    "encrypted vault '{}' exists, but master key '{}' was not found in OS keychain",
                    self.vault_path.display(),
                    VAULT_MASTER_KEY_ACCOUNT
                ))
            })?;
            let mut entries = self.load_entries(&master)?;
            if entries.remove(key).is_some() {
                self.save_entries(&master, &entries)?;
            }
        }

        if key != VAULT_MASTER_KEY_ACCOUNT {
            let _ = self.keychain.delete_secret(key);
        }
        Ok(())
    }
}

fn encrypt_vault(entries: &BTreeMap<String, String>, key: &[u8; 32]) -> Result<Vec<u8>> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| QdxError::Keychain("failed generating vault nonce".into()))?;

    let mut payload = Zeroizing::new(
        serde_json::to_vec(entries)
            .map_err(|err| QdxError::Config(format!("failed serializing vault: {err}")))?,
    );
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| QdxError::Keychain("invalid AES-256-GCM key".into()))?;
    let sealing_key = LessSafeKey::new(unbound);
    sealing_key
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(VAULT_AAD),
            &mut *payload,
        )
        .map_err(|_| QdxError::Keychain("failed encrypting vault".into()))?;

    let mut out = Vec::with_capacity(4 + 1 + NONCE_LEN + payload.len());
    out.extend_from_slice(VAULT_MAGIC);
    out.push(VAULT_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&payload);
    Ok(out)
}

fn decrypt_vault(blob: &[u8], key: &[u8; 32]) -> Result<BTreeMap<String, String>> {
    let header_len = 4 + 1 + NONCE_LEN;
    if blob.len() < header_len + AES_256_GCM.tag_len() {
        return Err(QdxError::Keychain("corrupt or truncated vault file".into()));
    }
    if &blob[..4] != VAULT_MAGIC {
        return Err(QdxError::Keychain("invalid vault magic header".into()));
    }
    if blob[4] != VAULT_VERSION {
        return Err(QdxError::Keychain(format!(
            "unsupported vault version {}",
            blob[4]
        )));
    }
    let mut nonce_bytes = [0u8; NONCE_LEN];
    nonce_bytes.copy_from_slice(&blob[5..header_len]);

    let mut buf = Zeroizing::new(blob[header_len..].to_vec());
    let unbound = UnboundKey::new(&AES_256_GCM, key)
        .map_err(|_| QdxError::Keychain("invalid AES-256-GCM key".into()))?;
    let opening_key = LessSafeKey::new(unbound);
    let plain = opening_key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(VAULT_AAD),
            &mut buf,
        )
        .map_err(|_| {
            QdxError::Keychain(
                "failed decrypting vault (master key mismatch or corrupted ciphertext)".into(),
            )
        })?;
    let entries: BTreeMap<String, String> = serde_json::from_slice(plain)
        .map_err(|err| QdxError::Config(format!("corrupt vault payload: {err}")))?;
    Ok(entries)
}

/// In-memory secret store for isolated unit and integration tests.
#[derive(Debug, Default)]
pub struct MemorySecretStore {
    entries: RwLock<HashMap<String, SecretString>>,
}

impl MemorySecretStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretStore for MemorySecretStore {
    fn set_secret(&self, key: &str, value: &SecretString) -> Result<()> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| QdxError::Keychain("in-memory secret lock poisoned".into()))?;
        guard.insert(key.to_string(), value.clone());
        Ok(())
    }

    fn get_secret(&self, key: &str) -> Result<Option<SecretString>> {
        let guard = self
            .entries
            .read()
            .map_err(|_| QdxError::Keychain("in-memory secret lock poisoned".into()))?;
        Ok(guard.get(key).cloned())
    }

    fn delete_secret(&self, key: &str) -> Result<()> {
        let mut guard = self
            .entries
            .write()
            .map_err(|_| QdxError::Keychain("in-memory secret lock poisoned".into()))?;
        guard.remove(key);
        Ok(())
    }
}

/// Exact query-parameter names, all lowercase, that carry secrets for the PostgreSQL (`libpq`),
/// MongoDB, MySQL, and MariaDB drivers. They are matched case-insensitively after the URI
/// parser has percent-decoded the key.
///
/// `authMechanismProperties` embeds credentials such as an AWS session token, and
/// `tlsCertificateKeyFile`, `sslkey`, `passfile` and `pgpassfile` point at private key material
/// or password files, so their values are redacted as well. The MySQL and MariaDB tools spell
/// their TLS key and certificate parameters with a dash, an underscore, or neither
/// (`ssl-key`, `ssl_key`, `sslkey`), so each spelling is listed; the certificates are redacted
/// with the keys they belong to.
///
/// Redis (and Valkey) credentials travel in the userinfo instead, most often with no username
/// at all (`redis://:password@host/0`); the password of that block is replaced like any other,
/// so nothing here is specific to the `redis://` and `rediss://` schemes.
const SENSITIVE_QUERY_KEYS: &[&str] = &[
    // PostgreSQL (libpq).
    "password",
    "pass",
    "passwd",
    "pwd",
    "passfile",
    "pgpassfile",
    "sslpassword",
    "sslkey",
    // MongoDB.
    "tlscertificatekeyfilepassword",
    "tlscertificatekeyfile",
    "authmechanismproperties",
    // ClickHouse (HTTP interface).
    "x-clickhouse-key",
    // MySQL and MariaDB.
    "sslkey",
    "ssl-key",
    "ssl_key",
    "sslpassword",
    "ssl-password",
    "ssl-cert",
    "ssl_cert",
    "ssl-ca",
    "server-key",
    "server-key-password",
    "server-cert",
    "client-key",
    "client-key-password",
    "client-cert",
    // Generic bearer credentials.
    "token",
    "authtoken",
    "access_token",
    "id_token",
    "refresh_token",
    "aws_session_token",
    "secret",
    "client_secret",
    "apikey",
    "api_key",
    "credential",
    "credentials",
    "authorization",
    "bearer",
    "key",
];

/// Lowercased substrings that mark a query parameter as secret-bearing regardless of any prefix
/// or suffix, e.g. `db_password`, `x-apikey`, `sessionToken` or `client-secret`. Matching on
/// substrings deliberately over-redacts (e.g. `bypass`) so that no driver-specific variant of a
/// secret parameter can slip through unredacted.
const SENSITIVE_QUERY_KEY_FRAGMENTS: &[&str] = &["pass", "secret", "token", "apikey"];

/// Returns `true` when the percent-decoded query-parameter `name` is secret-bearing.
#[must_use]
fn is_sensitive_query_key(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_QUERY_KEYS.contains(&lower.as_str())
        || SENSITIVE_QUERY_KEY_FRAGMENTS
            .iter()
            .any(|fragment| lower.contains(*fragment))
}

/// Strips passwords and sensitive query parameters from a database URI so it is
/// safe to display in UI, CLI output, logs, or error messages.
///
/// The password of the `user:password@` block and the value of every secret-bearing query
/// parameter (see `SENSITIVE_QUERY_KEYS` and `SENSITIVE_QUERY_KEY_FRAGMENTS`, matched
/// case-insensitively) are replaced with `***`; every other parameter is preserved.
///
/// A `sqlite:` or `duckdb:` URI is a file path behind a scheme, never a credential or a
/// query. It is shown as written when it is a valid one and withheld entirely when it is not:
/// one that carries a `user:password@` block or query parameters is never valid (nothing of it
/// is kept for a URL reading to miss), and the shortest form of the in-memory database,
/// `sqlite::memory:`, is valid where a URL reading cannot parse it.
#[must_use]
pub fn sanitize_uri(raw: &str) -> String {
    let trimmed = raw.trim_start();
    let file_driver = if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("sqlite:"))
    {
        Some(DriverKind::Sqlite)
    } else if trimmed
        .get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("duckdb:"))
    {
        Some(DriverKind::DuckDb)
    } else {
        None
    };
    if let Some(driver) = file_driver {
        return match crate::profile::parse_connection_uri(driver, raw) {
            Ok(_) => raw.trim().to_string(),
            Err(_) => "[INVALID_OR_REDACTED_URI]".to_string(),
        };
    }
    let Ok(mut parsed) = Url::parse(raw) else {
        return "[INVALID_OR_REDACTED_URI]".to_string();
    };

    if parsed.password().is_some() {
        let _ = parsed.set_password(Some("***"));
    }

    let filtered_pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            if is_sensitive_query_key(&k) {
                (k.into_owned(), "***".to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();

    if !filtered_pairs.is_empty() {
        parsed
            .query_pairs_mut()
            .clear()
            .extend_pairs(filtered_pairs);
    }

    parsed.to_string()
}

/// Replaces any known secret substrings inside driver error messages with `[REDACTED]`.
///
/// A secret that is a connection URI is additionally broken down: drivers quote the password on
/// its own (percent-encoded as stored, decoded, or inside a `user:password@` block) without the
/// full URI, so each of those forms is removed as well.
#[must_use]
pub fn redact_secrets(message: &str, secrets: &[&str]) -> String {
    let mut out = message.to_string();
    for secret in secrets {
        if secret.is_empty() {
            continue;
        }
        out = out.replace(secret, "[REDACTED]");
        let sanitized = sanitize_uri(secret);
        if sanitized != "[INVALID_OR_REDACTED_URI]" && sanitized != *secret {
            out = out.replace(&sanitized, "[REDACTED_URI]");
        }
        out = redact_uri_password(&out, secret);
    }
    out
}

/// Shortest decoded password that is replaced on its own. A shorter value would match unrelated
/// words of an error message, so it is only removed inside the `user:password@` block and in its
/// stored (percent-encoded) form.
const MIN_DECODED_PASSWORD_LEN: usize = 4;

/// Removes the password of the connection `uri` from `message` wherever a driver quoted it
/// without the full URI: as the `user:password@` block, as the percent-encoded value stored in
/// the URI and, when long enough to be unambiguous, as its decoded form.
fn redact_uri_password(message: &str, uri: &str) -> String {
    let Ok(parsed) = Url::parse(uri.trim()) else {
        return message.to_string();
    };
    let Some(encoded) = parsed.password().filter(|pw| !pw.is_empty()) else {
        return message.to_string();
    };

    let mut out = message.replace(
        &format!("{}:{}@", parsed.username(), encoded),
        &format!("{}:[REDACTED]@", parsed.username()),
    );
    if let Some(decoded) = percent_decode(encoded)
        && decoded.chars().count() >= MIN_DECODED_PASSWORD_LEN
    {
        out = out.replace(&decoded, "[REDACTED]");
    }
    out.replace(encoded, "[REDACTED]")
}

/// Percent-decodes the `%XX` byte escapes of `value`. Returns `None` when `value` carries no
/// escape (the decoded form equals the input) or does not decode to valid UTF-8, i.e. whenever
/// there is no distinct decoded form to look for. A malformed escape is kept verbatim.
fn percent_decode(value: &str) -> Option<String> {
    if !value.contains('%') {
        return None;
    }
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let escaped = bytes.get(i..i + 3).and_then(|seq| match seq {
            [b'%', hi, lo] => Some((hex_digit(*hi)?, hex_digit(*lo)?)),
            _ => None,
        });
        match escaped {
            Some((hi, lo)) => {
                out.push(hi * 16 + lo);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::TempDir;

    struct CountingSecretStore {
        inner: MemorySecretStore,
        get_calls: AtomicUsize,
    }

    impl CountingSecretStore {
        fn new() -> Self {
            Self {
                inner: MemorySecretStore::new(),
                get_calls: AtomicUsize::new(0),
            }
        }
    }

    impl SecretStore for CountingSecretStore {
        fn set_secret(&self, key: &str, value: &SecretString) -> Result<()> {
            self.inner.set_secret(key, value)
        }

        fn get_secret(&self, key: &str) -> Result<Option<SecretString>> {
            self.get_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.get_secret(key)
        }

        fn delete_secret(&self, key: &str) -> Result<()> {
            self.inner.delete_secret(key)
        }
    }

    #[test]
    fn vault_encrypts_secrets_with_single_master_key_and_caches_key_reads() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keychain = Arc::new(CountingSecretStore::new());
        let vault = VaultSecretStore::new(vault_path.clone(), keychain.clone());

        vault
            .set_secret("prof-a", &SecretString::new("postgres://u:pw_a@host/db"))
            .unwrap();
        vault
            .set_secret("prof-b", &SecretString::new("mongodb://u:pw_b@host/db"))
            .unwrap();

        // Master key fetched at most once when creating, then cached in-memory across all reads/writes.
        assert_eq!(keychain.get_calls.load(Ordering::SeqCst), 1);
        assert!(
            keychain
                .inner
                .get_secret(VAULT_MASTER_KEY_ACCOUNT)
                .unwrap()
                .is_some()
        );
        assert!(keychain.inner.get_secret("prof-a").unwrap().is_none());
        assert!(keychain.inner.get_secret("prof-b").unwrap().is_none());

        assert_eq!(
            vault.get_secret("prof-a").unwrap().unwrap().expose(),
            "postgres://u:pw_a@host/db"
        );
        assert_eq!(
            vault.get_secret("prof-b").unwrap().unwrap().expose(),
            "mongodb://u:pw_b@host/db"
        );
        assert_eq!(keychain.get_calls.load(Ordering::SeqCst), 1);

        let disk_bytes = fs::read(&vault_path).unwrap();
        assert!(disk_bytes.starts_with(VAULT_MAGIC));
        let disk_lossy = String::from_utf8_lossy(&disk_bytes);
        assert!(!disk_lossy.contains("pw_a"));
        assert!(!disk_lossy.contains("pw_b"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&vault_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Fresh VaultSecretStore instance reads master key once from keychain and decrypts everything.
        let vault2 = VaultSecretStore::new(vault_path, keychain.clone());
        assert_eq!(
            vault2.get_secret("prof-a").unwrap().unwrap().expose(),
            "postgres://u:pw_a@host/db"
        );
        assert_eq!(
            vault2.get_secret("prof-b").unwrap().unwrap().expose(),
            "mongodb://u:pw_b@host/db"
        );
        assert_eq!(keychain.get_calls.load(Ordering::SeqCst), 2);

        vault2.delete_secret("prof-a").unwrap();
        assert!(vault2.get_secret("prof-a").unwrap().is_none());
        assert!(vault2.get_secret("prof-b").unwrap().is_some());
    }

    #[test]
    fn vault_detects_tampered_ciphertext() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keychain = Arc::new(MemorySecretStore::new());
        let vault = VaultSecretStore::new(vault_path.clone(), keychain.clone());
        vault
            .set_secret("prof-a", &SecretString::new("secret-val"))
            .unwrap();

        let mut raw = fs::read(&vault_path).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xff;
        fs::write(&vault_path, &raw).unwrap();

        let vault2 = VaultSecretStore::new(vault_path, keychain);
        let err = vault2.get_secret("prof-a").unwrap_err();
        assert!(err.to_string().contains("failed decrypting vault"));
    }

    #[test]
    fn vault_delete_secret_fails_when_master_key_is_missing() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keychain = Arc::new(MemorySecretStore::new());
        let vault = VaultSecretStore::new(vault_path.clone(), keychain.clone());
        vault
            .set_secret("prof-a", &SecretString::new("secret-val"))
            .unwrap();
        let before = fs::read(&vault_path).unwrap();

        // A keychain without the master key must not silently report a successful deletion.
        let orphaned =
            VaultSecretStore::new(vault_path.clone(), Arc::new(MemorySecretStore::new()));
        let err = orphaned.delete_secret("prof-a").unwrap_err();
        assert!(
            err.to_string().contains("master key"),
            "unexpected error: {err}"
        );

        // The vault is left untouched, so the secret is still recoverable with the real key.
        assert_eq!(fs::read(&vault_path).unwrap(), before);
        assert_eq!(
            vault.get_secret("prof-a").unwrap().unwrap().expose(),
            "secret-val"
        );

        // Without a vault file there is nothing to decrypt, so deletion still succeeds.
        let empty = VaultSecretStore::new(
            dir.path().join("missing.enc"),
            Arc::new(MemorySecretStore::new()),
        );
        empty.delete_secret("prof-a").unwrap();
    }

    #[test]
    fn vault_migrates_legacy_keychain_entry_automatically() {
        let dir = TempDir::new().unwrap();
        let vault_path = dir.path().join("vault.enc");
        let keychain = Arc::new(MemorySecretStore::new());
        keychain
            .set_secret(
                "legacy-prof",
                &SecretString::new("postgres://u:legacy_pw@h/d"),
            )
            .unwrap();

        let vault = VaultSecretStore::new(vault_path.clone(), keychain.clone());
        let got = vault.get_secret("legacy-prof").unwrap().unwrap();
        assert_eq!(got.expose(), "postgres://u:legacy_pw@h/d");
        assert!(vault_path.exists());
        assert!(keychain.get_secret("legacy-prof").unwrap().is_none());
    }

    #[test]
    fn secret_string_debug_and_display_are_redacted() {
        let secret = SecretString::new("super-secret-password");
        assert_eq!(format!("{secret:?}"), "[REDACTED]");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose(), "super-secret-password");
    }

    #[test]
    fn redacted_uri_never_leaks_credentials() {
        let uri = RedactedUri::from_raw("postgres://alice:s3cr3t@db.internal:5432/app?token=abc");
        let dbg = format!("{uri:?}");
        assert!(!dbg.contains("s3cr3t"));
        assert!(!dbg.contains("abc"));
        assert!(uri.as_str().contains("alice:***@db.internal:5432/app"));
    }

    #[test]
    fn sanitize_uri_strips_password_and_sensitive_query_params() {
        let uri = "postgres://alice:s3cr3t@db.internal:5432/app?sslmode=require&password=foo";
        let sanitized = sanitize_uri(uri);
        assert!(!sanitized.contains("s3cr3t"));
        assert!(!sanitized.contains("foo"));
        assert!(sanitized.contains("alice:***@db.internal:5432/app"));
    }

    #[test]
    fn sanitize_uri_redacts_clickhouse_credentials_in_the_url_and_the_query() {
        let sanitized = sanitize_uri(
            "https://default:s3cr3t@ch.internal:8443/analytics?x-clickhouse-key=leak1&password=leak2&compression=1&user=default",
        );
        for leaked in ["s3cr3t", "leak1", "leak2"] {
            assert!(!sanitized.contains(leaked), "{sanitized}");
        }
        assert!(
            sanitized.contains("default:***@ch.internal:8443/analytics"),
            "{sanitized}"
        );
        assert!(
            sanitized.contains("compression=1") && sanitized.contains("user=default"),
            "{sanitized}"
        );
    }

    #[test]
    fn sanitize_uri_redacts_mysql_and_mariadb_secret_parameters() {
        for uri in [
            "mysql://root:s3cr3t@db.internal:3306/shop?ssl-mode=verify-full&ssl-key=/tmp/k.pem&ssl_key=/tmp/k2.pem&ssl-password=leak1&sslpassword=leak2&ssl-cert=/tmp/c.pem&token=leak3&secret=leak4&api_key=leak5&charset=utf8mb4",
            "mariadb://root:s3cr3t@db.internal:3306/shop?ssl-key=/tmp/k.pem&ssl-cert=/tmp/c.pem&ssl-password=leak1&sslpassword=leak2&token=leak3&secret=leak4&api_key=leak5&charset=utf8mb4",
        ] {
            let sanitized = sanitize_uri(uri);
            for leaked in [
                "s3cr3t", "/tmp/k", "leak1", "leak2", "leak3", "leak4", "leak5",
            ] {
                assert!(!sanitized.contains(leaked), "{sanitized}");
            }
            assert!(
                sanitized.contains("root:***@db.internal:3306/shop"),
                "{sanitized}"
            );
            assert!(sanitized.contains("charset=utf8mb4"), "{sanitized}");
            // The TLS mode is not a secret and stays readable; keys, passwords and the
            // certificates beside them do not.
            assert!(sanitized.contains("ssl-key=***"), "{sanitized}");
            assert!(sanitized.contains("ssl-cert=***"), "{sanitized}");
        }
        assert!(
            sanitize_uri("mysql://db.internal/shop?ssl-mode=verify-full")
                .contains("ssl-mode=verify-full")
        );
    }

    /// Secret-bearing driver query keys that must always be redacted.
    const REQUIRED_SENSITIVE_QUERY_KEYS: &[&str] = &[
        "password",
        "pass",
        "pwd",
        "passfile",
        "pgpassfile",
        "sslpassword",
        "sslkey",
        "tlscertificatekeyfilepassword",
        "tlscertificatekeyfile",
        "authmechanismproperties",
        "x-clickhouse-key",
        "sslkey",
        "ssl-key",
        "ssl_key",
        "sslpassword",
        "ssl-password",
        "ssl-cert",
        "ssl_cert",
        "server-key",
        "server-key-password",
        "client-key",
        "client-key-password",
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "aws_session_token",
        "secret",
        "client_secret",
        "apikey",
        "api_key",
        "credential",
        "credentials",
        "authorization",
        "bearer",
    ];

    #[test]
    fn sanitize_uri_redacts_every_required_secret_bearing_query_key() {
        for key in REQUIRED_SENSITIVE_QUERY_KEYS {
            let upper = key.to_ascii_uppercase();
            for variant in [*key, upper.as_str()] {
                let uri = format!(
                    "postgresql://db.internal:5432/app?keep=1&{variant}=leaked&also_keep=2"
                );
                let sanitized = sanitize_uri(&uri);
                assert!(!sanitized.contains("leaked"), "{variant}: {sanitized}");
                assert!(
                    sanitized.contains(format!("{variant}=***").as_str()),
                    "{variant}: {sanitized}"
                );
                assert!(sanitized.contains("keep=1"), "{sanitized}");
                assert!(sanitized.contains("also_keep=2"), "{sanitized}");
            }
        }
    }

    #[test]
    fn sanitize_uri_redacts_postgres_sslpassword_sslkey_and_passfile() {
        let uri = "postgres://alice:leaked-pw@db.internal:5432/app?sslmode=verify-full&sslrootcert=root.crt&sslcert=client.crt&sslkey=leaked-key&sslpassword=leaked-ssl-pw&passfile=leaked-pgpass&pgpassfile=leaked-pgpassfile";
        let sanitized = sanitize_uri(uri);
        assert!(!sanitized.contains("leaked"), "{sanitized}");
        assert!(sanitized.contains("alice:***@db.internal:5432/app"), "{sanitized}");
        // Non-secret TLS settings survive untouched.
        assert!(sanitized.contains("sslmode=verify-full"), "{sanitized}");
        assert!(sanitized.contains("sslrootcert=root.crt"), "{sanitized}");
        assert!(sanitized.contains("sslcert=client.crt"), "{sanitized}");
        assert!(sanitized.contains("sslkey=***"), "{sanitized}");
        assert!(sanitized.contains("sslpassword=***"), "{sanitized}");
        assert!(sanitized.contains("passfile=***"), "{sanitized}");
        assert!(sanitized.contains("pgpassfile=***"), "{sanitized}");
    }

    #[test]
    fn sanitize_uri_redacts_mongodb_tls_and_auth_mechanism_secrets() {
        let uri = "mongodb+srv://alice:leaked-pw@cluster0.abc123.mongodb.net/app?authSource=admin&authMechanism=MONGODB-AWS&authMechanismProperties=AWS_SESSION_TOKEN:leaked-session-token&tls=true&tlsCAFile=ca.pem&tlsCertificateKeyFile=leaked-client.pem&tlsCertificateKeyFilePassword=leaked-tls-pw&retryWrites=true";
        let sanitized = sanitize_uri(uri);
        assert!(!sanitized.contains("leaked"), "{sanitized}");
        assert!(
            sanitized.contains("alice:***@cluster0.abc123.mongodb.net/app"),
            "{sanitized}"
        );
        assert!(sanitized.contains("authSource=admin"), "{sanitized}");
        assert!(sanitized.contains("authMechanism=MONGODB-AWS"), "{sanitized}");
        // `authMechanismProperties` embeds the AWS session token, so its whole value goes.
        assert!(sanitized.contains("authMechanismProperties=***"), "{sanitized}");
        assert!(sanitized.contains("tls=true"), "{sanitized}");
        assert!(sanitized.contains("tlsCAFile=ca.pem"), "{sanitized}");
        assert!(sanitized.contains("tlsCertificateKeyFile=***"), "{sanitized}");
        assert!(
            sanitized.contains("tlsCertificateKeyFilePassword=***"),
            "{sanitized}"
        );
        assert!(sanitized.contains("retryWrites=true"), "{sanitized}");
    }

    #[test]
    fn sanitize_uri_redacts_keys_containing_secret_like_fragments() {
        let uri = "postgresql://db.internal/app?db_password=leaked1&x-apikey=leaked2&sessionToken=leaked3&client-secret=leaked4&bypass=leaked5&reconnect_timeout=10";
        let sanitized = sanitize_uri(uri);
        assert!(!sanitized.contains("leaked"), "{sanitized}");
        assert!(sanitized.contains("db_password=***"), "{sanitized}");
        assert!(sanitized.contains("x-apikey=***"), "{sanitized}");
        assert!(sanitized.contains("sessionToken=***"), "{sanitized}");
        assert!(sanitized.contains("client-secret=***"), "{sanitized}");
        // Substring matching over-redacts on purpose: fail-safe beats leaking a variant.
        assert!(sanitized.contains("bypass=***"), "{sanitized}");
        assert!(sanitized.contains("reconnect_timeout=10"), "{sanitized}");
    }

    #[test]
    fn sanitize_uri_redacts_percent_encoded_query_keys() {
        let sanitized = sanitize_uri(
            "postgresql://db.internal/app?%70assfile=leaked&ssl%50assword=leaked&%73slmode=require",
        );
        assert!(!sanitized.contains("leaked"), "{sanitized}");
        assert!(sanitized.contains("passfile=***"), "{sanitized}");
        assert!(sanitized.contains("sslPassword=***"), "{sanitized}");
        assert!(sanitized.contains("sslmode=require"), "{sanitized}");
    }

    #[test]
    fn sanitize_uri_keeps_non_secret_query_params() {
        let uri = "postgresql://db.internal:5432/app?sslmode=require&connect_timeout=10&application_name=qdx&target_session_attrs=read-write&options=-c%20search_path%3Dqdx";
        let sanitized = sanitize_uri(uri);
        assert!(!sanitized.contains("***"), "{sanitized}");
        assert!(sanitized.contains("sslmode=require"), "{sanitized}");
        assert!(sanitized.contains("connect_timeout=10"), "{sanitized}");
        assert!(sanitized.contains("application_name=qdx"), "{sanitized}");
        assert!(sanitized.contains("target_session_attrs=read-write"), "{sanitized}");
        assert!(sanitized.contains("options=-c+search_path%3Dqdx"), "{sanitized}");
    }

    #[test]
    fn sanitize_uri_redacts_redis_valkey_and_dragonfly_uris() {
        // A Redis credential usually stands without a username (`redis://:password@host`).
        for scheme in ["redis", "rediss", "valkey", "valkeys"] {
            let uri =
                format!("{scheme}://:leaked-pw@cache.internal:6379/2?protocol=resp2#insecure");
            let sanitized = sanitize_uri(&uri);
            assert!(!sanitized.contains("leaked"), "{sanitized}");
            assert!(
                sanitized.contains("://:***@cache.internal:6379/2"),
                "{sanitized}"
            );
            // The database index, query and TLS fragment are not secret and stay readable.
            assert!(
                sanitized.ends_with("/2?protocol=resp2#insecure"),
                "{sanitized}"
            );
            assert_eq!(
                sanitize_uri(&format!("{scheme}://default:leaked-pw@cache.internal/0")),
                format!("{scheme}://default:***@cache.internal/0")
            );
        }

        // Secret-bearing query parameters are redacted on these schemes like on any other.
        let sanitized = sanitize_uri(
            "rediss://cache.internal:6379/0?password=leaked1&token=leaked2&pass=leaked3&protocol=resp2",
        );
        assert!(!sanitized.contains("leaked"), "{sanitized}");
        assert!(sanitized.contains("password=***"), "{sanitized}");
        assert!(sanitized.contains("token=***"), "{sanitized}");
        assert!(sanitized.contains("pass=***"), "{sanitized}");
        assert!(sanitized.contains("protocol=resp2"), "{sanitized}");

        // A percent-encoded password goes the same way, and a URI that does not parse is
        // never echoed back.
        assert_eq!(
            sanitize_uri("redis://:leaked%40pw@cache.internal:6379/0"),
            "redis://:***@cache.internal:6379/0"
        );
        assert_eq!(
            sanitize_uri("redis://:leaked-pw@"),
            "[INVALID_OR_REDACTED_URI]"
        );
        assert_eq!(
            RedactedUri::from_raw("rediss://:leaked-pw@cache.internal#insecure").as_str(),
            "rediss://:***@cache.internal#insecure"
        );
    }

    #[test]
    fn sanitize_uri_shows_a_valid_sqlite_path_and_withholds_anything_else() {
        // A file path is no credential and carries no query: a valid URI is shown as written.
        for uri in [
            "sqlite:///Users/me/app/db.sqlite3",
            " SQLITE:///tmp/app.db ",
            "sqlite://relative/app.db",
            "sqlite://:memory:",
            "sqlite::memory:",
        ] {
            assert_eq!(sanitize_uri(uri), uri.trim(), "{uri}");
        }
        // What a SQLite URI may never hold is not redacted piece by piece, where a reading
        // could miss one: the whole URI is withheld.
        for uri in [
            "sqlite:///app.db?password=leaked&mode=rw",
            "sqlite:///app.db#leaked",
            "sqlite://user:leaked@/app.db",
            "sqlite:pass:leaked@/app.db",
            "sqlite://",
        ] {
            assert_eq!(sanitize_uri(uri), "[INVALID_OR_REDACTED_URI]", "{uri}");
            assert!(!sanitize_uri(uri).contains("leaked"), "{uri}");
        }
        // A `file:` URL is not a qdx SQLite URI; its secret parameters are redacted like any
        // other URL's.
        assert_eq!(
            sanitize_uri("file:///app.db?password=leaked&cache=shared"),
            "file:///app.db?password=***&cache=shared"
        );
    }

    #[test]
    fn sanitize_uri_shows_a_valid_duckdb_path_and_withholds_anything_else() {
        for uri in [
            "duckdb:///Users/me/app/db.duckdb",
            " DUCKDB:///tmp/app.db ",
            "duckdb://relative/app.duckdb",
            "duckdb://:memory:",
            "duckdb::memory:",
        ] {
            assert_eq!(sanitize_uri(uri), uri.trim(), "{uri}");
        }
        // Same as a SQLite URI: what it may never hold is withheld whole, never redacted in
        // pieces a reading could miss.
        for uri in [
            "duckdb:///app.duckdb?access_mode=read_write&password=leaked",
            "duckdb:///app.duckdb#leaked",
            "duckdb://user:leaked@/app.duckdb",
            "duckdb:pass:leaked@/app.duckdb",
            "duckdb://",
        ] {
            assert_eq!(sanitize_uri(uri), "[INVALID_OR_REDACTED_URI]", "{uri}");
            assert!(!sanitize_uri(uri).contains("leaked"), "{uri}");
        }
    }

    #[test]
    fn redact_secrets_removes_raw_secret() {
        let msg = "failed connecting to postgres://alice:topsecret@localhost:5432/db";
        let redacted = redact_secrets(msg, &["topsecret"]);
        assert!(!redacted.contains("topsecret"));
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redact_secrets_removes_password_quoted_alone_from_uri_secret() {
        let uri = "postgres://alice:p%40ssw0rd@db.internal:5432/app?sslmode=require";

        // The password alone, in both encodings and inside a `user:password@` block, without
        // the full URI (e.g. a driver naming a different host or port).
        let msg = "auth failed for alice:p%40ssw0rd@replica.internal:5432: password 'p@ssw0rd' rejected for p%40ssw0rd";
        let redacted = redact_secrets(msg, &[uri]);
        assert!(!redacted.contains("p%40ssw0rd"), "{redacted}");
        assert!(!redacted.contains("p@ssw0rd"), "{redacted}");
        assert!(
            redacted.contains("alice:[REDACTED]@replica.internal:5432"),
            "{redacted}"
        );
        assert!(redacted.contains("auth failed for"), "{redacted}");

        // The full URI and its password-masked form are still replaced as a whole.
        let masked = redact_secrets(
            "at postgres://alice:***@db.internal:5432/app?sslmode=require",
            &[uri],
        );
        assert!(masked.contains("[REDACTED_URI]"), "{masked}");
        assert!(!masked.contains("alice"), "{masked}");
        assert_eq!(redact_secrets(&format!("at {uri}"), &[uri]), "at [REDACTED]");

        // A short decoded password is removed only in its stored form and inside the block, never
        // as a bare three-character word.
        let short = redact_secrets(
            "alice:p%40w@h and p@w alone",
            &["postgres://alice:p%40w@h/db"],
        );
        assert!(!short.contains("p%40w"), "{short}");
        assert!(
            short.contains("alice:[REDACTED]@h and p@w alone"),
            "{short}"
        );

        // A URI without a password and a non-URI secret keep the whole-value behaviour.
        assert_eq!(
            redact_secrets("connect postgres://u@h/db", &["postgres://u@h/db"]),
            "connect [REDACTED]"
        );
        assert_eq!(
            redact_secrets("token abc123", &["abc123"]),
            "token [REDACTED]"
        );
    }

    #[test]
    fn percent_decode_handles_escapes_and_malformed_input() {
        assert_eq!(percent_decode("p%40ss%3Aw").as_deref(), Some("p@ss:w"));
        assert_eq!(percent_decode("caf%C3%A9").as_deref(), Some("café"));
        // No escape: the decoded form equals the input and must not be reported.
        assert_eq!(percent_decode("plain"), None);
        // A malformed escape is kept verbatim; undecodable bytes yield no distinct form.
        assert_eq!(percent_decode("bad%zz").as_deref(), Some("bad%zz"));
        assert_eq!(percent_decode("%ff"), None);
    }
}
