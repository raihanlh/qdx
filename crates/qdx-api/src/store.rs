//! Persistent storage for the qdx API workspace.
//!
//! [`ApiStore`] keeps every record as a bounded, Zstd-compressed JSON blob
//! (`payload_zstd`) inside a SQLite database opened in WAL mode, next to a few
//! indexed metadata columns used for listing, searching and cascade deletes.
//!
//! # Secret isolation invariant
//!
//! Secret material never reaches SQLite. Before a payload blob is written, every
//! secret value is moved into the [`SecretStore`] (`VaultSecretStore` in
//! production) under the canonical keys produced by the `vault_key_*` helpers of
//! [`crate::model`]:
//!
//! - environment variables: `vault_key_env_var`,
//! - collection variables: `vault_key_collection_var`,
//! - auth secret fields (`Bearer`, `Basic`, `ApiKey`, `Digest`, `AwsSigV4`,
//!   `OAuth2`): `vault_key_auth_field`,
//! - cookie values: `vault_key_cookie`.
//!
//! What is stored in SQLite instead is a *vault reference* (e.g.
//! `EnvVariable::vault_ref`) plus an emptied value, so a read of the raw
//! database bytes can never disclose a secret. Reads return the stripped
//! structs; only [`ApiStore::get_environment_with_secrets`] and
//! [`ApiStore::resolve_secret`] hand material back, and they are meant for
//! execution boundaries only. Values that are pure template references
//! (`{{token}}`) carry no secret material and stay inline.
//!
//! Key/value rows (headers, params, form items) are part of the local request
//! definition: they are stored in SQLite as typed by the user and are masked by
//! the UI via [`KeyValueRow::secret`]. Exports, however, strip them (see
//! [`ApiStore::export_to_dir`]).
//!
//! # Git-friendly directory export
//!
//! [`ApiStore::export_to_dir`] writes one YAML file per collection and per
//! environment with all secret values omitted (`value: ""`, `secret: true`,
//! `vault_ref: null`), so the directory can be committed safely.
//! [`ApiStore::import_from_dir`] loads such a directory back, refusing
//! symlinks, oversized files and anything that is not a regular file.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use chrono::{DateTime, Utc};
use qdx_core::{
    ConnectionProfile, DriverKind, DraftStatus, EnvironmentTag, QueryRiskLevel, SaveQueryRequest,
    SavedQuery, SecretStore, SecretString, WorkspaceKind, WorkspacePaths, classify_query,
    sanitize_uri,
};
use qdx_core::drafts::{
    CreateDraftRequest, QueryDraft, MAX_PARAM_NAME_BYTES, MAX_PARAMS, MAX_PARAMS_TOTAL_BYTES,
    MAX_PENDING_DRAFTS, MAX_QUERY_BYTES, MAX_RATIONALE_BYTES, MAX_TITLE_BYTES,
};
use qdx_core::history::{QueryHistoryRecord, redact_sql_literals};
use rusqlite::{Connection, OpenFlags, OptionalExtension, Params, params};
use serde::Serialize;
use serde::de::DeserializeOwned;
use uuid::Uuid;

use crate::error::{ApiError, Result};
use crate::model::{
    ApiDraft, ApiDraftStatus, ApiHistoryEntry, ApiRequestSpec, AuthConfig, BodySpec, Collection,
    CollectionTree, ConflictStrategy, CookieRecord, EnvVariable, Environment, Folder, ImportReport,
    KeyValueRow, LoadRunRecord, MAX_UNCOMPRESSED_BLOB_BYTES, is_likely_secret_key,
    vault_key_auth_field, vault_key_collection_var, vault_key_cookie, vault_key_env_var,
};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Zstd compression level used for every stored payload blob.
const ZSTD_COMPRESSION_LEVEL: i32 = 3;

/// Retained request history entries; older ones are pruned after each append.
const HISTORY_RETENTION_LIMIT: usize = 500;

/// Retained database query history entries (`db_history`); older ones are pruned
/// after each append. Mirrors the MCP-facing history surface, so it is larger than
/// the API request history cap.
pub const DB_HISTORY_RETENTION_LIMIT: usize = 2_000;

/// Upper bound for [`ApiStore::search_requests`] results.
const SEARCH_RESULT_LIMIT: usize = 200;

/// Upper bound for [`ApiStore::list_history`] / [`ApiStore::list_load_runs`]
/// regardless of the caller-supplied limit.
const LIST_HARD_LIMIT: usize = 2_000;

/// Refuses to import YAML files larger than this (16 MiB).
const MAX_IMPORT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Version of the YAML export envelope written by [`ApiStore::export_to_dir`].
const EXPORT_FORMAT_VERSION: u32 = 1;

/// Connection flags: plain read-write/create without SQLite's own mutex (the
/// connection is wrapped in a [`Mutex`]) and without URI filename
/// interpretation.
const STORE_OPEN_FLAGS: OpenFlags = OpenFlags::SQLITE_OPEN_READ_WRITE
    .union(OpenFlags::SQLITE_OPEN_CREATE)
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX);

/// Auth field names that may hold secret material, used to enumerate the vault
/// keys of a deleted owner for best-effort cleanup.
const AUTH_VAULT_FIELDS: &[&str] = &[
    "token",
    "password",
    "value",
    "secret_access_key",
    "session_token",
    "client_secret",
    "access_token",
    "refresh_token",
    // Legacy camelCase keys written by earlier Postman imports:
    "secretKey",
    "sessionToken",
    "clientSecret",
    "accessToken",
    "refreshToken",
];

// ---------------------------------------------------------------------------
// Bounded Zstd codec
// ---------------------------------------------------------------------------

/// Serializes `value` to JSON and compresses it with Zstd (level 3).
///
/// The serialized size is bounded by [`MAX_UNCOMPRESSED_BLOB_BYTES`] so a blob
/// that could never be decompressed within the limit is rejected up front.
///
/// # Errors
///
/// Returns [`ApiError::Serialization`] when JSON serialization fails,
/// [`ApiError::Storage`] when the payload exceeds the size bound and
/// [`ApiError::Compression`] when Zstd compression fails.
pub fn compress_blob<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(value)?;
    if json.len() > MAX_UNCOMPRESSED_BLOB_BYTES {
        return Err(ApiError::Storage(format!(
            "serialized payload of {} bytes exceeds the {MAX_UNCOMPRESSED_BLOB_BYTES} byte blob limit",
            json.len()
        )));
    }
    zstd::bulk::compress(&json, ZSTD_COMPRESSION_LEVEL)
        .map_err(|err| ApiError::Compression(err.to_string()))
}

/// Decompresses a Zstd blob and deserializes it, refusing payloads that expand
/// beyond `max_uncompressed` bytes.
///
/// Decompression runs through a streaming [`zstd::stream::read::Decoder`]
/// capped with `Read::take((max_uncompressed + 1) as u64)`, so a decompression
/// bomb is cut off after a single byte over the limit instead of being decoded
/// in full.
///
/// # Errors
///
/// Returns [`ApiError::Compression`] when the blob is not a valid Zstd stream
/// or expands beyond `max_uncompressed`, and [`ApiError::Serialization`] when
/// the decompressed bytes are not valid JSON for `T`.
pub fn decompress_blob<T: DeserializeOwned>(bytes: &[u8], max_uncompressed: usize) -> Result<T> {
    let decoder = zstd::stream::read::Decoder::new(bytes)
        .map_err(|err| ApiError::Compression(err.to_string()))?;
    let mut limited = decoder.take((max_uncompressed.saturating_add(1)) as u64);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|err| ApiError::Compression(err.to_string()))?;
    if out.len() > max_uncompressed {
        return Err(ApiError::Compression(format!(
            "decompressed blob of {} bytes exceeds the {max_uncompressed} byte limit",
            out.len()
        )));
    }
    serde_json::from_slice(&out).map_err(|err| ApiError::Serialization(err.to_string()))
}

/// Decompresses a stored payload blob under the default size bound.
fn decode_payload<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    decompress_blob::<T>(bytes, MAX_UNCOMPRESSED_BLOB_BYTES)
}

// ---------------------------------------------------------------------------
// Secret sanitization helpers
// ---------------------------------------------------------------------------

/// Returns `true` when `value` is a pure template reference such as `{{token}}`.
///
/// True when `value` is strictly a single balanced `{{...}}` variable
/// reference with no literal secret material around it.
///
/// Mixed strings like `"{{prefix}}sk_live_secret{{suffix}}"` return `false` so
/// secret material is never left inline in SQLite or YAML exports.
pub(crate) fn is_template_reference(value: &str) -> bool {
    let trimmed = value.trim();
    if !trimmed.starts_with("{{") || !trimmed.ends_with("}}") || trimmed.len() <= 4 {
        return false;
    }
    let inner = &trimmed[2..trimmed.len() - 2];
    !inner.is_empty() && !inner.contains("{{") && !inner.contains("}}")
}

/// Returns `true` when `text` mentions a secret-like keyword (`PASSWORD`, `SECRET`,
/// `TOKEN`, `KEY`). Mirrors the private `is_secret_like` of
/// `qdx-core/src/history.rs`, so both history stores apply exactly the same rule
/// when deciding whether statement literals may be kept verbatim.
fn is_secret_like_sql(text: &str) -> bool {
    const SECRET_KEYWORDS: [&str; 4] = ["PASSWORD", "SECRET", "TOKEN", "KEY"];
    let upper = text.to_ascii_uppercase();
    SECRET_KEYWORDS.iter().any(|kw| upper.contains(kw))
}

/// Moves every secret environment/collection variable value into the vault,
/// leaving only the vault reference and an empty value in the payload.
///
/// A variable is secret when `var.secret` is set or its key looks like a
/// credential (`is_likely_secret_key`). The value (falling back to
/// `initial_value`) is stored under the key produced by `vault_key_for`; empty
/// values and template references are not written to the vault. Returns the
/// number of vault entries written.
fn sanitize_env_variables_for_storage(
    vars: &mut [EnvVariable],
    vault_key_for: &dyn Fn(&EnvVariable) -> String,
    secrets: &dyn SecretStore,
) -> Result<usize> {
    let mut stored = 0usize;
    for var in vars {
        if var.secret || is_likely_secret_key(&var.key) {
            var.secret = true;
            let material = if !var.value.is_empty() {
                Some(std::mem::take(&mut var.value))
            } else {
                var.initial_value.take()
            };
            let vault_key = vault_key_for(var);
            if let Some(value) = material
                && !value.is_empty()
                && !is_template_reference(&value)
            {
                secrets
                    .set_secret(&vault_key, &SecretString::new(value))
                    .map_err(|err| ApiError::Secret(err.to_string()))?;
                stored += 1;
            }
            var.vault_ref = Some(vault_key);
            var.value = String::new();
            var.initial_value = None;
        } else {
            // A plain variable must never keep a stale vault reference.
            var.vault_ref = None;
        }
    }
    Ok(stored)
}

/// Clears every secret value out of variables destined for a YAML export.
///
/// Secret variables end up as `value: ""` with `secret: true` and no vault
/// reference, so the file is portable between machines.
fn sanitize_env_variables_for_export(vars: &mut [EnvVariable]) {
    for var in vars {
        if var.secret || is_likely_secret_key(&var.key) {
            var.secret = true;
            var.value = String::new();
            var.initial_value = None;
            var.vault_ref = None;
        }
    }
}

/// Moves one auth secret field into the vault, returning `1` when a value was
/// written.
///
/// Empty values only get a fresh vault reference; template references stay
/// inline untouched.
fn sanitize_auth_field(
    value: &mut String,
    vault_ref_slot: &mut Option<String>,
    vault_key_for_field: &dyn Fn(&str) -> String,
    secrets: &dyn SecretStore,
    field: &str,
) -> Result<usize> {
    let canonical = vault_key_for_field(field);
    if value.is_empty() {
        // Security invariant (qdx/AGENTS.md §4.1): always bind vault_ref to this
        // owner's canonical key — never preserve an arbitrary caller/file ref.
        *vault_ref_slot = Some(canonical);
        return Ok(0);
    }
    if is_template_reference(value) {
        *vault_ref_slot = None;
        return Ok(0);
    }
    secrets
        .set_secret(&canonical, &SecretString::new(value.clone()))
        .map_err(|err| ApiError::Secret(err.to_string()))?;
    value.clear();
    *vault_ref_slot = Some(canonical);
    Ok(1)
}

/// Moves every secret [`AuthConfig`] field of the owner into the vault under
/// `vault_key_auth_field(scope, owner_id, field)` keys.
fn sanitize_auth_for_storage(
    auth: &mut AuthConfig,
    vault_key_for_field: &dyn Fn(&str) -> String,
    secrets: &dyn SecretStore,
) -> Result<usize> {
    let mut stored = 0usize;
    match auth {
        AuthConfig::Inherit | AuthConfig::NoAuth => {}
        AuthConfig::Bearer { token, vault_ref } => {
            stored += sanitize_auth_field(token, vault_ref, vault_key_for_field, secrets, "token")?;
        }
        AuthConfig::Basic {
            password, vault_ref, ..
        } => {
            stored +=
                sanitize_auth_field(password, vault_ref, vault_key_for_field, secrets, "password")?;
        }
        AuthConfig::ApiKey {
            value, vault_ref, ..
        } => {
            stored += sanitize_auth_field(value, vault_ref, vault_key_for_field, secrets, "value")?;
        }
        AuthConfig::Digest {
            password, vault_ref, ..
        } => {
            stored +=
                sanitize_auth_field(password, vault_ref, vault_key_for_field, secrets, "password")?;
        }
        AuthConfig::AwsSigV4 {
            secret_access_key,
            session_token,
            secret_vault_ref,
            session_vault_ref,
            ..
        } => {
            stored += sanitize_auth_field(
                secret_access_key,
                secret_vault_ref,
                vault_key_for_field,
                secrets,
                "secret_access_key",
            )?;
            if let Some(token) = session_token.as_mut() {
                stored += sanitize_auth_field(
                    token,
                    session_vault_ref,
                    vault_key_for_field,
                    secrets,
                    "session_token",
                )?;
            }
        }
        AuthConfig::OAuth2 {
            client_secret,
            client_secret_vault_ref,
            access_token_vault_ref,
            refresh_token_vault_ref,
            ..
        } => {
            stored += sanitize_auth_field(
                client_secret,
                client_secret_vault_ref,
                vault_key_for_field,
                secrets,
                "client_secret",
            )?;
            // Bind OAuth2 token refs strictly to this owner's canonical keys.
            *access_token_vault_ref = Some(vault_key_for_field("access_token"));
            *refresh_token_vault_ref = Some(vault_key_for_field("refresh_token"));
        }
    }
    Ok(stored)
}

/// Clears every secret value out of an [`AuthConfig`] destined for a YAML
/// export: secret fields are emptied (template references stay) and all vault
/// references are dropped.
fn sanitize_auth_for_export(auth: &mut AuthConfig) {
    match auth {
        AuthConfig::Inherit | AuthConfig::NoAuth => {}
        AuthConfig::Bearer { token, vault_ref } => {
            if !is_template_reference(token) {
                token.clear();
            }
            *vault_ref = None;
        }
        AuthConfig::Basic {
            password, vault_ref, ..
        } => {
            if !is_template_reference(password) {
                password.clear();
            }
            *vault_ref = None;
        }
        AuthConfig::ApiKey {
            value, vault_ref, ..
        } => {
            if !is_template_reference(value) {
                value.clear();
            }
            *vault_ref = None;
        }
        AuthConfig::Digest {
            password, vault_ref, ..
        } => {
            if !is_template_reference(password) {
                password.clear();
            }
            *vault_ref = None;
        }
        AuthConfig::AwsSigV4 {
            secret_access_key,
            session_token,
            secret_vault_ref,
            session_vault_ref,
            ..
        } => {
            if !is_template_reference(secret_access_key) {
                secret_access_key.clear();
            }
            *secret_vault_ref = None;
            if let Some(token) = session_token.as_mut()
                && !is_template_reference(token)
            {
                token.clear();
            }
            *session_vault_ref = None;
        }
        AuthConfig::OAuth2 {
            client_secret,
            client_secret_vault_ref,
            access_token_vault_ref,
            refresh_token_vault_ref,
            ..
        } => {
            if !is_template_reference(client_secret) {
                client_secret.clear();
            }
            *client_secret_vault_ref = None;
            *access_token_vault_ref = None;
            *refresh_token_vault_ref = None;
        }
    }
}

/// Returns `true` when a key/value row must be treated as secret material in
/// exports: the row is flagged, its key looks like a credential, or it is an
/// authorization header.
fn is_sensitive_row(row: &KeyValueRow) -> bool {
    let lower_key = row.key.to_ascii_lowercase();
    row.secret
        || is_likely_secret_key(&row.key)
        || lower_key == "authorization"
        || lower_key == "proxy-authorization"
        || lower_key == "cookie"
        || lower_key == "set-cookie"
}

/// True when a sensitive header/row value is strictly a pure template (such as
/// `{{token}}` or `Bearer {{token}}`) with no literal credential bytes.
fn is_safe_template_header_value(value: &str) -> bool {
    let trimmed = value.trim();
    if is_template_reference(trimmed) {
        return true;
    }
    for scheme in ["Bearer ", "Basic ", "Digest ", "Token "] {
        if let Some(rest) = trimmed.strip_prefix(scheme)
            && is_template_reference(rest.trim())
        {
            return true;
        }
        if trimmed.len() > scheme.len()
            && trimmed[..scheme.len()].eq_ignore_ascii_case(scheme)
            && is_template_reference(trimmed[scheme.len()..].trim())
        {
            return true;
        }
    }
    false
}

/// Empties the value of secret rows for a YAML export. Only pure template
/// references (`{{token}}` or `Bearer {{token}}`) are kept.
fn strip_row_for_export(row: &mut KeyValueRow) {
    if is_sensitive_row(row) && !is_safe_template_header_value(&row.value) {
        row.value = String::new();
    }
}

/// Clears secret values out of every row of a request for a YAML export:
/// query params, headers, form body items and saved example headers.
fn strip_request_rows_for_export(request: &mut ApiRequestSpec) {
    if !request.url.contains("{{") {
        let sanitized = sanitize_uri(&request.url);
        if sanitized != "[INVALID_OR_REDACTED_URI]" {
            request.url = sanitized;
        }
    }
    for row in &mut request.params {
        strip_row_for_export(row);
    }
    for row in &mut request.headers {
        strip_row_for_export(row);
    }
    match &mut request.body {
        BodySpec::FormUrlEncoded { items } | BodySpec::MultipartFormData { items } => {
            for row in items {
                strip_row_for_export(row);
            }
        }
        _ => {}
    }
    for example in &mut request.examples {
        for row in &mut example.headers {
            strip_row_for_export(row);
        }
    }
}

/// Appends the vault keys of the secret variables in `vars`.
fn push_variable_vault_keys(
    keys: &mut Vec<String>,
    vars: &[EnvVariable],
    fallback_key_for: &dyn Fn(&EnvVariable) -> String,
) {
    for var in vars {
        if var.secret {
            keys.push(var.vault_ref.clone().unwrap_or_else(|| fallback_key_for(var)));
        }
    }
}

/// Appends every possible auth vault key of `owner_id` under `scope`.
///
/// Deletion is best-effort, so enumerating all field names (including ones
/// that were never set) is safe and complete.
fn push_auth_vault_keys(keys: &mut Vec<String>, scope: &str, owner_id: &str) {
    for field in AUTH_VAULT_FIELDS {
        keys.push(vault_key_auth_field(scope, owner_id, field));
    }
}

// ---------------------------------------------------------------------------
// Transfer-boundary secret resolution (used by [`crate::transfer`])
// ---------------------------------------------------------------------------

/// Resolves one auth secret field from the vault into the in-memory struct at
/// the transfer boundary, then clears `vault_ref`.
///
/// A non-empty inline value (a literal or a pure `{{...}}` template reference)
/// is kept as typed and any stale vault reference is dropped. An empty field is
/// filled from `vault_ref`, falling back to the owner's canonical key, so the
/// destination store always re-vaults the material under its own identifiers.
fn resolve_auth_field_for_transfer(
    value: &mut String,
    vault_ref: &mut Option<String>,
    owner_key_for_field: &dyn Fn(&str) -> String,
    field: &str,
    secrets: &dyn SecretStore,
) -> Result<()> {
    if !value.is_empty() {
        *vault_ref = None;
        return Ok(());
    }
    let key = vault_ref.clone().unwrap_or_else(|| owner_key_for_field(field));
    let resolved = secrets
        .get_secret(&key)
        .map_err(|err| ApiError::Secret(err.to_string()))?;
    if let Some(secret) = resolved {
        value.push_str(secret.expose());
    }
    *vault_ref = None;
    Ok(())
}

/// Resolves every secret [`AuthConfig`] field of `auth` from the vault and
/// clears all vault references, matching the field enumeration of
/// [`sanitize_auth_for_storage`] exactly. OAuth2 access/refresh token material
/// lives only in the vault (never in the struct), so their references are
/// cleared here; [`crate::transfer`] copies that material store-to-store under
/// the new owner's canonical keys.
fn resolve_auth_for_transfer(
    auth: &mut AuthConfig,
    owner_key_for_field: &dyn Fn(&str) -> String,
    secrets: &dyn SecretStore,
) -> Result<()> {
    match auth {
        AuthConfig::Inherit | AuthConfig::NoAuth => {}
        AuthConfig::Bearer { token, vault_ref } => {
            resolve_auth_field_for_transfer(token, vault_ref, owner_key_for_field, "token", secrets)?;
        }
        AuthConfig::Basic {
            password, vault_ref, ..
        } => {
            resolve_auth_field_for_transfer(
                password,
                vault_ref,
                owner_key_for_field,
                "password",
                secrets,
            )?;
        }
        AuthConfig::ApiKey {
            value, vault_ref, ..
        } => {
            resolve_auth_field_for_transfer(value, vault_ref, owner_key_for_field, "value", secrets)?;
        }
        AuthConfig::Digest {
            password, vault_ref, ..
        } => {
            resolve_auth_field_for_transfer(
                password,
                vault_ref,
                owner_key_for_field,
                "password",
                secrets,
            )?;
        }
        AuthConfig::AwsSigV4 {
            secret_access_key,
            session_token,
            secret_vault_ref,
            session_vault_ref,
            ..
        } => {
            resolve_auth_field_for_transfer(
                secret_access_key,
                secret_vault_ref,
                owner_key_for_field,
                "secret_access_key",
                secrets,
            )?;
            if let Some(token) = session_token.as_mut() {
                resolve_auth_field_for_transfer(
                    token,
                    session_vault_ref,
                    owner_key_for_field,
                    "session_token",
                    secrets,
                )?;
            } else {
                *session_vault_ref = None;
            }
        }
        AuthConfig::OAuth2 {
            client_secret,
            client_secret_vault_ref,
            access_token_vault_ref,
            refresh_token_vault_ref,
            ..
        } => {
            resolve_auth_field_for_transfer(
                client_secret,
                client_secret_vault_ref,
                owner_key_for_field,
                "client_secret",
                secrets,
            )?;
            *access_token_vault_ref = None;
            *refresh_token_vault_ref = None;
        }
    }
    Ok(())
}

/// Resolves every secret variable's value from the vault (via `vault_ref`, or
/// the owner's canonical key as fallback) and clears all vault references, so
/// the destination store re-vaults under its own identifiers. Returns the
/// number of variables holding real secret material after resolution.
fn resolve_variables_for_transfer(
    vars: &mut [EnvVariable],
    fallback_key_for: &dyn Fn(&EnvVariable) -> String,
    secrets: &dyn SecretStore,
) -> Result<usize> {
    let mut resolved_count = 0usize;
    for var in vars.iter_mut() {
        if var.secret {
            let key = var.vault_ref.clone().unwrap_or_else(|| fallback_key_for(var));
            let material = secrets
                .get_secret(&key)
                .map_err(|err| ApiError::Secret(err.to_string()))?;
            var.value = material
                .map(|secret| secret.expose().to_string())
                .unwrap_or_default();
            var.initial_value = None;
            var.vault_ref = None;
            if !var.value.is_empty() && !is_template_reference(&var.value) {
                resolved_count += 1;
            }
        } else {
            // A plain variable must never carry a stale vault reference.
            var.vault_ref = None;
        }
    }
    Ok(resolved_count)
}

// ---------------------------------------------------------------------------
// YAML envelopes
// ---------------------------------------------------------------------------

/// One YAML file in an exported `collections/` directory.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct CollectionFile {
    /// Envelope format version; readers warn about newer versions.
    #[serde(default)]
    format_version: u32,
    collection: Collection,
    #[serde(default)]
    folders: Vec<Folder>,
    #[serde(default)]
    requests: Vec<ApiRequestSpec>,
}

/// One YAML file in an exported `environments/` directory.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct EnvironmentFile {
    #[serde(default)]
    format_version: u32,
    environment: Environment,
}

// ---------------------------------------------------------------------------
// ApiStore
// ---------------------------------------------------------------------------

/// SQLite-backed store for collections, folders, requests, environments,
/// cookies, history, load runs and MCP drafts, with strict secret isolation.
///
/// The [`Connection`] is wrapped in a [`Mutex`], so [`ApiStore`] is `Send +
/// Sync`; every call serializes on that mutex. All payloads are stored as
/// Zstd-compressed JSON blobs bounded by [`MAX_UNCOMPRESSED_BLOB_BYTES`].
pub struct ApiStore {
    conn: Mutex<Connection>,
    secrets: Arc<dyn SecretStore>,
    /// Filesystem path of the database file, `None` for the in-memory store.
    path: Option<PathBuf>,
}

impl fmt::Debug for ApiStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl ApiStore {
    // -- Opening -----------------------------------------------------------

    /// Opens (or creates) the SQLite database at `db_path` in WAL mode.
    ///
    /// The parent directory is created with `0o700` on Unix and the database
    /// file plus its `-wal`/`-shm` sidecars are forced to `0o600`.
    ///
    /// # Errors
    ///
    /// Returns an error when the database cannot be opened, hardened or
    /// migrated.
    pub fn open(db_path: impl AsRef<Path>, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        let db_path = db_path.as_ref().to_path_buf();
        let in_memory = db_path.as_os_str() == ":memory:";

        if !in_memory
            && let Some(parent) = db_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
            }
        }

        let conn = if in_memory {
            Connection::open_in_memory()?
        } else {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                std::fs::OpenOptions::new()
                    .create(true)
                    .write(true)
                    .truncate(false)
                    .mode(0o600)
                    .open(&db_path)?;
                fs::set_permissions(&db_path, fs::Permissions::from_mode(0o600))?;
            }
            Connection::open_with_flags(&db_path, STORE_OPEN_FLAGS)?
        };
        apply_connection_pragmas(&conn, in_memory)?;

        let store = Self {
            conn: Mutex::new(conn),
            secrets,
            path: (!in_memory).then_some(db_path),
        };
        store.run_migrations()?;
        if !in_memory {
            store.enforce_file_permissions()?;
        }
        Ok(store)
    }

    /// Opens the default store at `<config_dir>/api.db`.
    ///
    /// # Errors
    ///
    /// See [`ApiStore::open`].
    pub fn default_store(config_dir: &Path, secrets: Arc<dyn SecretStore>) -> Result<Self> {
        Self::open(config_dir.join("api.db"), secrets)
    }

    /// Opens a private in-memory store, primarily for tests.
    ///
    /// # Errors
    ///
    /// Returns an error when the connection or migrations fail.
    pub fn open_in_memory(secrets: Arc<dyn SecretStore>) -> Result<Self> {
        Self::open(":memory:", secrets)
    }

    /// The filesystem path of the database file, `None` for in-memory stores.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Opens the combined per-workspace SQLite database (`workspace.db` / the
    /// default workspace's `api.db`) backed by the workspace's own
    /// [`qdx_core::ScopedSecretStore`] view over `root_secrets`.
    ///
    /// - Scratch workspaces (no `db_path`) open an isolated in-memory store.
    /// - The default workspace runs a one-time idempotent import of the legacy
    ///   `history.json` / `saved_queries.json` / `drafts.json` files from the
    ///   root config dir (guarded by the `workspace_meta` key
    ///   `legacy_db_json_imported_v1`; the legacy files are never deleted).
    /// - Folder workspaces best-effort import collections and environments
    ///   from the folder's `.qdx` API directory when it carries any, using
    ///   [`ConflictStrategy::Skip`].
    ///
    /// # Errors
    ///
    /// Returns an error when the workspace secrets cannot be scoped, the
    /// database cannot be opened or migrated, or the folder API directory
    /// cannot be imported.
    pub fn open_for_workspace(
        paths: &WorkspacePaths,
        root_secrets: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        let scoped = paths
            .scoped_secrets(root_secrets)
            .map_err(|err| ApiError::Secret(err.to_string()))?;
        Self::open_for_workspace_with_scoped_secrets(paths, scoped)
    }

    /// Opens a workspace's [`ApiStore`] using a [`SecretStore`] that has
    /// **already** been scoped to that workspace (for example, the secret store
    /// carried by a workspace's [`qdx_core::ProfileStore`]), avoiding a second
    /// `ScopedSecretStore` wrapper that would reject `ws:`-prefixed keys.
    pub fn open_for_workspace_with_scoped_secrets(
        paths: &WorkspacePaths,
        scoped_secrets: Arc<dyn SecretStore>,
    ) -> Result<Self> {
        let store = match paths.db_path() {
            Some(db_path) => Self::open(db_path, scoped_secrets)?,
            None => Self::open_in_memory(scoped_secrets)?,
        };
        if paths.kind == WorkspaceKind::Default {
            let imported = store.import_legacy_db_json(&paths.root_config_dir);
            if imported > 0 {
                tracing::debug!(
                    workspace = %paths.workspace_id,
                    imported,
                    "imported legacy JSON stores into the workspace database"
                );
            }
        }
        if paths.kind == WorkspaceKind::Folder
            && let Some(api_dir) = paths.folder_api_dir()
        {
            let has_api_files = api_dir.join("collections").exists()
                || api_dir.join("environments").exists();
            if has_api_files {
                store.import_from_dir(&api_dir, ConflictStrategy::Skip)?;
            }
        }
        Ok(store)
    }

    /// Best-effort deletes every vault entry referenced by collections,
    /// folders, requests, environments, and cookies in this store. Intended to
    /// run immediately before deleting a non-default workspace directory so
    /// secrets do not stay orphaned in the root vault or OS keychain.
    pub fn purge_all_secrets(&self) {
        let mut vault_keys: Vec<String> = Vec::new();
        if let Ok(trees) = self.list_collection_trees() {
            for tree in trees {
                push_variable_vault_keys(&mut vault_keys, &tree.collection.variables, &|var| {
                    vault_key_collection_var(&tree.collection.id, &var.key)
                });
                push_auth_vault_keys(&mut vault_keys, "collection", &tree.collection.id);
                for folder in tree.folders {
                    push_auth_vault_keys(&mut vault_keys, "folder", &folder.id);
                }
                for req in tree.requests {
                    push_auth_vault_keys(&mut vault_keys, "request", &req.id);
                }
            }
        }
        if let Ok(envs) = self.list_environments() {
            for env in envs {
                push_variable_vault_keys(&mut vault_keys, &env.variables, &|var| {
                    vault_key_env_var(&env.id, &var.key)
                });
            }
        }
        if let Ok(cookies) = self.list_cookies() {
            for cookie in cookies {
                vault_keys.push(vault_key_cookie(&cookie.id));
            }
        }
        for key in vault_keys {
            self.vault_delete_best_effort(&key);
        }
    }

    /// Writes the workspace's collections and environments as YAML files under
    /// `dir` (see [`ApiStore::export_to_dir`]), returning the number of files
    /// written. This is the folder-workspace sync direction: secrets are
    /// strictly omitted, so the directory stays git-safe.
    ///
    /// # Errors
    ///
    /// Returns I/O or serialization errors.
    pub fn sync_to_folder(&self, dir: &Path) -> Result<usize> {
        self.export_to_dir(dir)
    }

    /// One-time idempotent import of the legacy per-file JSON stores
    /// (`history.json`, `saved_queries.json`, `drafts.json`) into the
    /// workspace database. Rows are inserted with `INSERT OR IGNORE` under
    /// their original ids, so a partially completed import is safely retried
    /// and the legacy files are never modified or deleted. Returns the number
    /// of newly inserted rows. Failures are logged and skipped; the
    /// `workspace_meta` completion flag is only set when every existing file
    /// was read cleanly, so a corrupt file is retried on the next open.
    fn import_legacy_db_json(&self, config_dir: &Path) -> usize {
        const FLAG_KEY: &str = "legacy_db_json_imported_v1";
        {
            let conn = self.lock_conn();
            let already: Option<String> = conn
                .query_row(
                    "SELECT value FROM workspace_meta WHERE key = ?1",
                    params![FLAG_KEY],
                    |row| row.get(0),
                )
                .optional()
                .unwrap_or(None);
            if already.is_some() {
                return 0;
            }
        }

        let mut imported = 0usize;
        let mut failures = 0usize;

        match read_legacy_json_array::<QueryHistoryRecord>(
            &config_dir.join("history.json"),
            "entries",
        ) {
            LegacyJsonFile::Missing => {}
            LegacyJsonFile::Loaded(entries) => {
                let conn = self.lock_conn();
                for record in entries {
                    match compress_blob(&record) {
                        Ok(payload) => {
                            let inserted = conn.execute(
                                "INSERT OR IGNORE INTO db_history
                                     (id, connection, driver, executed_at, is_safe_read, payload_zstd)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    record.id,
                                    record.connection,
                                    record.driver.as_str(),
                                    dt_string(&record.executed_at),
                                    record.is_safe_read.map(i64::from),
                                    payload
                                ],
                            );
                            match inserted {
                                Ok(count) => imported += count,
                                Err(err) => {
                                    tracing::warn!(
                                        id = %record.id,
                                        error = %err,
                                        "skipping legacy history entry"
                                    );
                                    failures += 1;
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                id = %record.id,
                                error = %err,
                                "skipping oversized legacy history entry"
                            );
                            failures += 1;
                        }
                    }
                }
            }
            LegacyJsonFile::Failed => failures += 1,
        }

        match read_legacy_json_array::<SavedQuery>(
            &config_dir.join("saved_queries.json"),
            "queries",
        ) {
            LegacyJsonFile::Missing => {}
            LegacyJsonFile::Loaded(queries) => {
                let conn = self.lock_conn();
                for query in queries {
                    match compress_blob(&query) {
                        Ok(payload) => {
                            let inserted = conn.execute(
                                "INSERT OR IGNORE INTO db_saved_queries
                                     (id, title, connection, driver, updated_at, payload_zstd)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    query.id,
                                    query.title,
                                    query.connection,
                                    query.driver.as_str(),
                                    dt_string(&query.updated_at),
                                    payload
                                ],
                            );
                            match inserted {
                                Ok(count) => imported += count,
                                Err(err) => {
                                    tracing::warn!(
                                        id = %query.id,
                                        error = %err,
                                        "skipping legacy saved query"
                                    );
                                    failures += 1;
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                id = %query.id,
                                error = %err,
                                "skipping oversized legacy saved query"
                            );
                            failures += 1;
                        }
                    }
                }
            }
            LegacyJsonFile::Failed => failures += 1,
        }

        match read_legacy_json_array::<QueryDraft>(&config_dir.join("drafts.json"), "drafts") {
            LegacyJsonFile::Missing => {}
            LegacyJsonFile::Loaded(drafts) => {
                let conn = self.lock_conn();
                for draft in drafts {
                    match compress_blob(&draft) {
                        Ok(payload) => {
                            let inserted = conn.execute(
                                "INSERT OR IGNORE INTO db_drafts
                                     (id, connection, status, created_at, updated_at, payload_zstd)
                                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                                params![
                                    draft.id,
                                    draft.connection,
                                    db_draft_status_str(draft.status),
                                    dt_string(&draft.created_at),
                                    dt_string(&draft.updated_at),
                                    payload
                                ],
                            );
                            match inserted {
                                Ok(count) => imported += count,
                                Err(err) => {
                                    tracing::warn!(
                                        id = %draft.id,
                                        error = %err,
                                        "skipping legacy draft"
                                    );
                                    failures += 1;
                                }
                            }
                        }
                        Err(err) => {
                            tracing::warn!(
                                id = %draft.id,
                                error = %err,
                                "skipping oversized legacy draft"
                            );
                            failures += 1;
                        }
                    }
                }
            }
            LegacyJsonFile::Failed => failures += 1,
        }

        if failures == 0 {
            let conn = self.lock_conn();
            if let Err(err) = conn.execute(
                "INSERT INTO workspace_meta (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![FLAG_KEY, dt_string(&Utc::now())],
            ) {
                // Without the flag the next open re-reads the files; `INSERT OR
                // IGNORE` keeps that retry free of duplicates.
                tracing::warn!(error = %err, "could not persist the legacy import flag");
            }
        } else {
            tracing::warn!(
                failures,
                "legacy JSON import incomplete; it will be retried on the next open"
            );
        }
        imported
    }

    /// Forces `0o600` on the database file and any `-wal`/`-shm` sidecars
    /// (Unix only; other platforms keep the platform defaults).
    fn enforce_file_permissions(&self) -> Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Some(path) = &self.path {
                fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
                for suffix in ["-wal", "-shm"] {
                    let mut name = path.clone().into_os_string();
                    name.push(suffix);
                    let sidecar = PathBuf::from(name);
                    if sidecar.exists() {
                        fs::set_permissions(sidecar, fs::Permissions::from_mode(0o600))?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Locks the connection, recovering from a poisoned mutex.
    fn lock_conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates the schema and applies any pending migrations.
    fn run_migrations(&self) -> Result<()> {
        let mut conn = self.lock_conn();
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL
            );",
        )?;
        let current: i64 = conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |row| row.get(0),
        )?;
        for (index, migration) in MIGRATIONS.iter().enumerate() {
            let version = (index + 1) as i64;
            if version <= current {
                continue;
            }
            let tx = conn.transaction()?;
            tx.execute_batch(migration)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![version, dt_string(&Utc::now())],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    // -- Vault access ------------------------------------------------------

    /// Resolves a vault reference (e.g. `EnvVariable::vault_ref`) to the stored
    /// secret, if any.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Secret`] when the underlying secret store fails.
    pub fn resolve_secret(&self, vault_ref: &str) -> Result<Option<SecretString>> {
        self.secrets
            .get_secret(vault_ref)
            .map_err(|err| ApiError::Secret(err.to_string()))
    }

    /// The backing secret store, for components that resolve secrets outside
    /// this module.
    #[must_use]
    pub fn secret_store(&self) -> &Arc<dyn SecretStore> {
        &self.secrets
    }

    /// Best-effort vault deletion; a missing entry or a failing store is never
    /// a hard error during cleanup.
    fn vault_delete_best_effort(&self, key: &str) {
        let _ = self.secrets.delete_secret(key);
    }

    // -- Payload helpers ---------------------------------------------------

    /// Reads and decodes a payload blob by primary key, `None` when absent.
    fn decode_payload_by_id<T: DeserializeOwned>(
        conn: &Connection,
        sql: &str,
        id: &str,
    ) -> Result<Option<T>> {
        let bytes: Option<Vec<u8>> = conn
            .query_row(sql, params![id], |row| row.get(0))
            .optional()?;
        bytes.map(|bytes| decode_payload(&bytes)).transpose()
    }

    /// Reads and decodes a payload blob by primary key, mapping absence to
    /// [`ApiError::NotFound`].
    fn require_payload<T: DeserializeOwned>(
        conn: &Connection,
        sql: &str,
        id: &str,
        label: &str,
    ) -> Result<T> {
        Self::decode_payload_by_id(conn, sql, id)?
            .ok_or_else(|| ApiError::NotFound(label.to_string()))
    }

    /// Decodes the payload blob of every row matched by `sql` with `args`.
    fn decode_all_payloads<T: DeserializeOwned, P: Params>(
        conn: &Connection,
        sql: &str,
        args: P,
    ) -> Result<Vec<T>> {
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(args, |row| row.get::<_, Vec<u8>>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_payload(&row?)?);
        }
        Ok(out)
    }

    // -- Collections -------------------------------------------------------

    /// Inserts or updates a collection. Secret variable values and auth secret
    /// fields are moved into the vault before the blob is written.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn upsert_collection(&self, collection: &Collection) -> Result<()> {
        let mut stored = collection.clone();
        let collection_id = stored.id.clone();
        let _ = sanitize_env_variables_for_storage(
            &mut stored.variables,
            &|var| vault_key_collection_var(&collection_id, &var.key),
            self.secrets.as_ref(),
        )?;
        let _ = sanitize_auth_for_storage(
            &mut stored.auth,
            &|field| vault_key_auth_field("collection", &collection_id, field),
            self.secrets.as_ref(),
        )?;
        let payload = compress_blob(&stored)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO collections (id, name, description, sort_order, pinned, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                sort_order = excluded.sort_order,
                pinned = excluded.pinned,
                updated_at = excluded.updated_at,
                payload_zstd = excluded.payload_zstd",
            params![
                stored.id,
                stored.name,
                stored.description,
                stored.sort_order,
                i64::from(stored.pinned),
                dt_string(&stored.updated_at),
                payload
            ],
        )?;
        Ok(())
    }

    /// Sets a collection's `pinned` flag in both the indexed column and its
    /// compressed payload blob, returning the updated collection.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the collection does not exist.
    pub fn set_collection_pinned(&self, id: &str, pinned: bool) -> Result<Collection> {
        let conn = self.lock_conn();
        let mut collection: Collection = Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM collections WHERE id = ?1",
            id,
            &format!("collection {id}"),
        )?;
        collection.pinned = pinned;
        collection.updated_at = Utc::now();
        let payload = compress_blob(&collection)?;
        conn.execute(
            "UPDATE collections SET pinned = ?1, updated_at = ?2, payload_zstd = ?3 WHERE id = ?4",
            params![
                i64::from(pinned),
                dt_string(&collection.updated_at),
                payload,
                id
            ],
        )?;
        Ok(collection)
    }

    /// Fetches a collection by id.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the collection does not exist.
    pub fn get_collection(&self, id: &str) -> Result<Collection> {
        let conn = self.lock_conn();
        Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM collections WHERE id = ?1",
            id,
            &format!("collection {id}"),
        )
    }

    /// Lists all collections ordered by `sort_order`, then name.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_collections(&self) -> Result<Vec<Collection>> {
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM collections ORDER BY pinned DESC, sort_order, name COLLATE NOCASE",
            [],
        )
    }

    /// Full hydrated tree for one collection: the collection, its folders and
    /// its requests. Secret values are stripped (vault references set).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the collection does not exist.
    pub fn get_collection_tree(&self, id: &str) -> Result<CollectionTree> {
        let conn = self.lock_conn();
        let collection = Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM collections WHERE id = ?1",
            id,
            &format!("collection {id}"),
        )?;
        let folders = Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM folders WHERE collection_id = ?1
             ORDER BY sort_order, name COLLATE NOCASE",
            params![id],
        )?;
        let requests = Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM requests WHERE collection_id = ?1
             ORDER BY sort_order, updated_at",
            params![id],
        )?;
        Ok(CollectionTree {
            collection,
            folders,
            requests,
        })
    }

    /// Full hydrated collection tree with every vault-backed secret resolved
    /// into the in-memory structs and **all vault references cleared**.
    ///
    /// This is the transfer boundary helper used by [`crate::transfer`]: the
    /// returned tree can be re-identified and handed to another
    /// [`ApiStore`]'s `upsert_*` methods, which re-vault the material into the
    /// destination's own [`SecretStore`] under the destination's own canonical
    /// keys. Template references (`{{token}}`) stay inline untouched. Plain
    /// [`ApiStore::get_collection_tree`] reads remain stripped; this helper
    /// must only be called at the transfer boundary.
    ///
    /// # Security
    ///
    /// The returned tree holds plaintext secret material in memory. Never log
    /// or persist it outside of a destination store write.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the collection does not exist and
    /// [`ApiError::Secret`] when the vault fails.
    pub fn get_collection_tree_with_secrets(&self, id: &str) -> Result<CollectionTree> {
        let mut tree = self.get_collection_tree(id)?;
        let secrets = self.secrets.as_ref();
        let collection_id = tree.collection.id.clone();
        resolve_variables_for_transfer(
            &mut tree.collection.variables,
            &|var| vault_key_collection_var(&collection_id, &var.key),
            secrets,
        )?;
        resolve_auth_for_transfer(
            &mut tree.collection.auth,
            &|field| vault_key_auth_field("collection", &collection_id, field),
            secrets,
        )?;
        for folder in &mut tree.folders {
            let folder_id = folder.id.clone();
            resolve_auth_for_transfer(
                &mut folder.auth,
                &|field| vault_key_auth_field("folder", &folder_id, field),
                secrets,
            )?;
        }
        for request in &mut tree.requests {
            let request_id = request.id.clone();
            resolve_auth_for_transfer(
                &mut request.auth,
                &|field| vault_key_auth_field("request", &request_id, field),
                secrets,
            )?;
        }
        Ok(tree)
    }

    /// Full hydrated trees for every collection, ordered like
    /// [`ApiStore::list_collections`].
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_collection_trees(&self) -> Result<Vec<CollectionTree>> {
        let conn = self.lock_conn();
        let collections: Vec<Collection> = Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM collections ORDER BY pinned DESC, sort_order, name COLLATE NOCASE",
            [],
        )?;
        let mut folders_by_collection: HashMap<String, Vec<Folder>> = HashMap::new();
        for folder in Self::decode_all_payloads::<Folder, _>(
            &conn,
            "SELECT payload_zstd FROM folders ORDER BY sort_order, name COLLATE NOCASE",
            [],
        )? {
            folders_by_collection
                .entry(folder.collection_id.clone())
                .or_default()
                .push(folder);
        }
        let mut requests_by_collection: HashMap<String, Vec<ApiRequestSpec>> = HashMap::new();
        for request in Self::decode_all_payloads::<ApiRequestSpec, _>(
            &conn,
            "SELECT payload_zstd FROM requests ORDER BY sort_order, updated_at",
            [],
        )? {
            requests_by_collection
                .entry(request.collection_id.clone())
                .or_default()
                .push(request);
        }
        Ok(collections
            .into_iter()
            .map(|collection| CollectionTree {
                folders: folders_by_collection.remove(&collection.id).unwrap_or_default(),
                requests: requests_by_collection.remove(&collection.id).unwrap_or_default(),
                collection,
            })
            .collect())
    }

    /// Deletes a collection, cascading to its folders and requests, and
    /// removes every associated vault entry (collection variables, collection
    /// auth fields, folder auth fields, request auth fields) best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the collection does not exist.
    pub fn delete_collection(&self, id: &str) -> Result<()> {
        let mut vault_keys: Vec<String> = Vec::new();
        let deleted = {
            let conn = self.lock_conn();
            let collection: Option<Collection> = Self::decode_payload_by_id(
                &conn,
                "SELECT payload_zstd FROM collections WHERE id = ?1",
                id,
            )?;
            if let Some(collection) = &collection {
                push_variable_vault_keys(&mut vault_keys, &collection.variables, &|var| {
                    vault_key_collection_var(id, &var.key)
                });
            }
            push_auth_vault_keys(&mut vault_keys, "collection", id);

            let folder_ids: Vec<String> = {
                let mut stmt = conn.prepare("SELECT id FROM folders WHERE collection_id = ?1")?;
                let rows = stmt.query_map(params![id], |row| row.get(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let request_ids: Vec<String> = {
                let mut stmt = conn.prepare("SELECT id FROM requests WHERE collection_id = ?1")?;
                let rows = stmt.query_map(params![id], |row| row.get(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for folder_id in &folder_ids {
                push_auth_vault_keys(&mut vault_keys, "folder", folder_id);
            }
            for request_id in &request_ids {
                push_auth_vault_keys(&mut vault_keys, "request", request_id);
            }
            conn.execute("DELETE FROM collections WHERE id = ?1", params![id])?
        };
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("collection {id}")));
        }
        for key in vault_keys {
            self.vault_delete_best_effort(&key);
        }
        Ok(())
    }

    // -- Folders -----------------------------------------------------------

    /// Inserts or updates a folder. Secret auth fields are moved into the vault
    /// before the blob is written.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn upsert_folder(&self, folder: &Folder) -> Result<()> {
        let mut stored = folder.clone();
        let folder_id = stored.id.clone();
        let _ = sanitize_auth_for_storage(
            &mut stored.auth,
            &|field| vault_key_auth_field("folder", &folder_id, field),
            self.secrets.as_ref(),
        )?;
        let payload = compress_blob(&stored)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO folders (id, collection_id, parent_folder_id, name, sort_order, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET
                collection_id = excluded.collection_id,
                parent_folder_id = excluded.parent_folder_id,
                name = excluded.name,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at,
                payload_zstd = excluded.payload_zstd",
            params![
                stored.id,
                stored.collection_id,
                stored.parent_folder_id,
                stored.name,
                stored.sort_order,
                dt_string(&stored.updated_at),
                payload
            ],
        )?;
        Ok(())
    }

    /// Fetches a folder by id.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the folder does not exist.
    pub fn get_folder(&self, id: &str) -> Result<Folder> {
        let conn = self.lock_conn();
        Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM folders WHERE id = ?1",
            id,
            &format!("folder {id}"),
        )
    }

    /// Lists all folders ordered by collection, then `sort_order`.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_folders(&self) -> Result<Vec<Folder>> {
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM folders ORDER BY collection_id, sort_order",
            [],
        )
    }

    /// Deletes a folder and all nested subfolders (with their requests, via
    /// cascade), cleaning up their vault entries best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the folder does not exist.
    pub fn delete_folder(&self, id: &str) -> Result<()> {
        const SUBTREE_SQL: &str = "WITH RECURSIVE sub(id) AS (
                SELECT id FROM folders WHERE id = ?1
                UNION ALL
                SELECT f.id FROM folders f JOIN sub s ON f.parent_folder_id = s.id
            )";
        let mut vault_keys: Vec<String> = Vec::new();
        let deleted = {
            let conn = self.lock_conn();
            let subtree_ids: Vec<String> = {
                let mut stmt = conn.prepare(&format!("{SUBTREE_SQL} SELECT id FROM sub"))?;
                let rows = stmt.query_map(params![id], |row| row.get(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let request_ids: Vec<String> = {
                let mut stmt = conn.prepare(&format!(
                    "{SUBTREE_SQL} SELECT id FROM requests WHERE folder_id IN (SELECT id FROM sub)"
                ))?;
                let rows = stmt.query_map(params![id], |row| row.get(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            for folder_id in &subtree_ids {
                push_auth_vault_keys(&mut vault_keys, "folder", folder_id);
            }
            for request_id in &request_ids {
                push_auth_vault_keys(&mut vault_keys, "request", request_id);
            }
            conn.execute(
                &format!("{SUBTREE_SQL} DELETE FROM folders WHERE id IN (SELECT id FROM sub)"),
                params![id],
            )?
        };
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("folder {id}")));
        }
        for key in vault_keys {
            self.vault_delete_best_effort(&key);
        }
        Ok(())
    }

    // -- Requests ----------------------------------------------------------

    /// Inserts or updates a request. Secret auth fields are moved into the
    /// vault before the blob is written, and the URL metadata column is stored
    /// redacted via `sanitize_uri`.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn upsert_request(&self, request: &ApiRequestSpec) -> Result<()> {
        let mut stored = request.clone();
        let request_id = stored.id.clone();
        let _ = sanitize_auth_for_storage(
            &mut stored.auth,
            &|field| vault_key_auth_field("request", &request_id, field),
            self.secrets.as_ref(),
        )?;
        let payload = compress_blob(&stored)?;
        let url_preview = sanitize_uri(&stored.url);
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO requests (id, collection_id, folder_id, name, method, protocol, url_preview, sort_order, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(id) DO UPDATE SET
                collection_id = excluded.collection_id,
                folder_id = excluded.folder_id,
                name = excluded.name,
                method = excluded.method,
                protocol = excluded.protocol,
                url_preview = excluded.url_preview,
                sort_order = excluded.sort_order,
                updated_at = excluded.updated_at,
                payload_zstd = excluded.payload_zstd",
            params![
                stored.id,
                stored.collection_id,
                stored.folder_id,
                stored.name,
                stored.method.as_str(),
                stored.protocol.label(),
                url_preview,
                stored.sort_order,
                dt_string(&stored.updated_at),
                payload
            ],
        )?;
        Ok(())
    }

    /// Fetches a request by id.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the request does not exist.
    pub fn get_request(&self, id: &str) -> Result<ApiRequestSpec> {
        let conn = self.lock_conn();
        Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM requests WHERE id = ?1",
            id,
            &format!("request {id}"),
        )
    }

    /// Lists all requests ordered by collection, then `sort_order`.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_requests(&self) -> Result<Vec<ApiRequestSpec>> {
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM requests ORDER BY collection_id, sort_order, updated_at",
            [],
        )
    }

    /// Case-insensitive substring search over request names and redacted URLs.
    /// An empty query returns the most recently updated requests.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn search_requests(&self, query: &str) -> Result<Vec<ApiRequestSpec>> {
        let needle = query.trim();
        if needle.is_empty() {
            let conn = self.lock_conn();
            return Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM requests ORDER BY updated_at DESC LIMIT ?1",
                params![SEARCH_RESULT_LIMIT as i64],
            );
        }
        let pattern = format!("%{}%", escape_like(needle));
        let conn = self.lock_conn();
        let mut stmt = conn.prepare(
            "SELECT payload_zstd FROM requests
             WHERE name LIKE ?1 ESCAPE '\\' OR url_preview LIKE ?1 ESCAPE '\\'
             ORDER BY updated_at DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![pattern, SEARCH_RESULT_LIMIT as i64], |row| {
            row.get::<_, Vec<u8>>(0)
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_payload(&row?)?);
        }
        Ok(out)
    }

    /// Deletes a request and removes its auth vault entries best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the request does not exist.
    pub fn delete_request(&self, id: &str) -> Result<()> {
        let mut vault_keys: Vec<String> = Vec::new();
        let deleted = {
            let conn = self.lock_conn();
            let request: Option<ApiRequestSpec> = Self::decode_payload_by_id(
                &conn,
                "SELECT payload_zstd FROM requests WHERE id = ?1",
                id,
            )?;
            if request.is_some() {
                push_auth_vault_keys(&mut vault_keys, "request", id);
            }
            conn.execute("DELETE FROM requests WHERE id = ?1", params![id])?
        };
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("request {id}")));
        }
        for key in vault_keys {
            self.vault_delete_best_effort(&key);
        }
        Ok(())
    }

    // -- Environments ------------------------------------------------------

    /// Inserts or updates an environment. Secret variable values are moved into
    /// the vault before the blob is written.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn upsert_environment(&self, environment: &Environment) -> Result<()> {
        let mut stored = environment.clone();
        let env_id = stored.id.clone();
        let _ = sanitize_env_variables_for_storage(
            &mut stored.variables,
            &|var| vault_key_env_var(&env_id, &var.key),
            self.secrets.as_ref(),
        )?;
        let payload = compress_blob(&stored)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO environments (id, name, env_tag, is_globals, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                env_tag = excluded.env_tag,
                is_globals = excluded.is_globals,
                updated_at = excluded.updated_at,
                payload_zstd = excluded.payload_zstd",
            params![
                stored.id,
                stored.name,
                stored.env_tag.as_str(),
                i64::from(stored.is_globals),
                dt_string(&stored.updated_at),
                payload
            ],
        )?;
        Ok(())
    }

    /// Fetches an environment by id.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the environment does not exist.
    pub fn get_environment(&self, id: &str) -> Result<Environment> {
        let conn = self.lock_conn();
        Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM environments WHERE id = ?1",
            id,
            &format!("environment {id}"),
        )
    }

    /// Fetches the first environment whose name matches (ASCII
    /// case-insensitive), newest first.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn get_environment_by_name(&self, name: &str) -> Result<Option<Environment>> {
        let conn = self.lock_conn();
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_zstd FROM environments
                 WHERE name = ?1 COLLATE NOCASE
                 ORDER BY is_globals DESC, updated_at DESC LIMIT 1",
                params![name],
                |row| row.get(0),
            )
            .optional()?;
        bytes.map(|bytes| decode_payload(&bytes)).transpose()
    }

    /// Fetches the globals environment, if one exists.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn get_globals(&self) -> Result<Option<Environment>> {
        let conn = self.lock_conn();
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT payload_zstd FROM environments
                 WHERE is_globals = 1
                 ORDER BY updated_at DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        bytes.map(|bytes| decode_payload(&bytes)).transpose()
    }

    /// Lists all environments, globals first, then by name.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_environments(&self) -> Result<Vec<Environment>> {
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM environments
             ORDER BY is_globals DESC, name COLLATE NOCASE",
            [],
        )
    }

    /// Sets (or creates) one variable of an environment. When `secret` is true
    /// (or the key looks like a credential) the value is moved into the vault
    /// and the stored variable keeps only a vault reference.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the environment does not exist and
    /// [`ApiError::Validation`] for an empty key.
    pub fn set_env_variable(
        &self,
        env_id: &str,
        key: &str,
        value: &str,
        secret: bool,
    ) -> Result<()> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ApiError::Validation("variable key must not be empty".into()));
        }
        let mut env = self.get_environment(env_id)?;
        let becomes_plain = !secret && !is_likely_secret_key(key);
        if let Some(var) = env.variables.iter_mut().find(|var| var.key == key) {
            var.value = value.to_string();
            var.secret = secret;
            var.initial_value = None;
        } else {
            env.variables.push(EnvVariable {
                key: key.to_string(),
                value: value.to_string(),
                initial_value: None,
                enabled: true,
                secret,
                vault_ref: None,
                description: None,
            });
        }
        self.upsert_environment(&env)?;
        // A variable turned plain must not leave a stale vault entry behind.
        if becomes_plain {
            self.vault_delete_best_effort(&vault_key_env_var(env_id, key));
        }
        Ok(())
    }

    /// Creates or updates a variable inside a collection, moving secret values
    /// into the OS Keychain Vault automatically.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the collection does not exist and
    /// [`ApiError::Validation`] for an empty key.
    pub fn set_collection_variable(
        &self,
        collection_id: &str,
        key: &str,
        value: &str,
        secret: bool,
    ) -> Result<()> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ApiError::Validation("variable key must not be empty".into()));
        }
        let mut collection = self.get_collection(collection_id)?;
        let becomes_plain = !secret && !is_likely_secret_key(key);
        if let Some(var) = collection.variables.iter_mut().find(|var| var.key == key) {
            var.value = value.to_string();
            var.secret = secret;
            var.enabled = true;
            var.initial_value = None;
        } else {
            collection.variables.push(EnvVariable {
                key: key.to_string(),
                value: value.to_string(),
                initial_value: None,
                enabled: true,
                secret,
                vault_ref: None,
                description: None,
            });
        }
        self.upsert_collection(&collection)?;
        if becomes_plain {
            self.vault_delete_best_effort(&vault_key_collection_var(collection_id, key));
        }
        Ok(())
    }

    /// Creates or updates a global variable (creating the Globals environment
    /// if it does not exist yet).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Validation`] for an empty key or storage/vault errors.
    pub fn set_global_variable(&self, key: &str, value: &str, secret: bool) -> Result<()> {
        let key = key.trim();
        if key.is_empty() {
            return Err(ApiError::Validation("variable key must not be empty".into()));
        }
        let globals = match self.get_globals()? {
            Some(g) => g,
            None => {
                let g = Environment {
                    name: "Globals".into(),
                    is_globals: true,
                    ..Environment::default()
                };
                self.upsert_environment(&g)?;
                g
            }
        };
        self.set_env_variable(&globals.id, key, value, secret)
    }

    /// Fetches an environment together with the resolved values of its secret
    /// variables, keyed by variable name.
    ///
    /// # Security
    ///
    /// The returned map holds plaintext secret material. Use it only at
    /// execution boundaries; never log, serialize or persist it.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the environment does not exist or
    /// [`ApiError::Secret`] when the vault fails.
    pub fn get_environment_with_secrets(
        &self,
        env_id: &str,
    ) -> Result<(Environment, BTreeMap<String, String>)> {
        let env = self.get_environment(env_id)?;
        let mut resolved = BTreeMap::new();
        for var in &env.variables {
            if !var.secret {
                continue;
            }
            let vault_ref = var
                .vault_ref
                .clone()
                .unwrap_or_else(|| vault_key_env_var(&env.id, &var.key));
            if let Some(value) = self.resolve_secret(&vault_ref)?
                && !value.is_empty()
            {
                resolved.insert(var.key.clone(), value.expose().to_string());
            }
        }
        Ok((env, resolved))
    }

    /// Resolves all enabled variables of an environment for execution or live
    /// preview: plain variables from SQLite (falling back to `initial_value`),
    /// inline template secret references, and Vault-backed secret values.
    ///
    /// Returns `(environment, resolved_values, secret_keys)`.
    ///
    /// # Security
    ///
    /// The returned value map holds plaintext secret material. Use it only at
    /// execution or preview boundaries; never log, serialize or persist it.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the environment does not exist or
    /// [`ApiError::Secret`] when the vault fails.
    pub fn resolve_environment_vars(
        &self,
        env_id: &str,
    ) -> Result<(Environment, BTreeMap<String, String>, HashSet<String>)> {
        let (env, secrets) = self.get_environment_with_secrets(env_id)?;
        let mut values = BTreeMap::new();
        let mut secret_keys = HashSet::new();
        for var in &env.variables {
            if !var.enabled || var.key.is_empty() {
                continue;
            }
            if var.secret {
                secret_keys.insert(var.key.clone());
                if let Some(secret_val) = secrets.get(&var.key) {
                    values.insert(var.key.clone(), secret_val.clone());
                } else if !var.value.is_empty() {
                    values.insert(var.key.clone(), var.value.clone());
                }
            } else {
                let val = if !var.value.is_empty() {
                    var.value.clone()
                } else {
                    var.initial_value.clone().unwrap_or_default()
                };
                values.insert(var.key.clone(), val);
            }
        }
        Ok((env, values, secret_keys))
    }

    /// Deletes an environment and removes its variable vault entries
    /// best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the environment does not exist.
    pub fn delete_environment(&self, id: &str) -> Result<()> {
        let mut vault_keys: Vec<String> = Vec::new();
        let deleted = {
            let conn = self.lock_conn();
            let environment: Option<Environment> = Self::decode_payload_by_id(
                &conn,
                "SELECT payload_zstd FROM environments WHERE id = ?1",
                id,
            )?;
            if let Some(environment) = &environment {
                push_variable_vault_keys(&mut vault_keys, &environment.variables, &|var| {
                    vault_key_env_var(id, &var.key)
                });
            }
            conn.execute("DELETE FROM environments WHERE id = ?1", params![id])?
        };
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("environment {id}")));
        }
        for key in vault_keys {
            self.vault_delete_best_effort(&key);
        }
        Ok(())
    }

    // -- Cookies -----------------------------------------------------------

    /// Inserts or updates a cookie. The cookie value is always moved into the
    /// vault under `vault_key_cookie(id)`; SQLite keeps only the reference.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn upsert_cookie(&self, cookie: &CookieRecord) -> Result<()> {
        let mut stored = cookie.clone();
        let vault_key = vault_key_cookie(&stored.id);
        if !stored.value.is_empty() {
            self.secrets
                .set_secret(&vault_key, &SecretString::new(stored.value.clone()))
                .map_err(|err| ApiError::Secret(err.to_string()))?;
            stored.vault_ref = Some(vault_key);
            stored.value.clear();
        } else if stored.vault_ref.is_none() {
            stored.vault_ref = Some(vault_key);
        }
        let payload = compress_blob(&stored)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO cookies (id, domain, path, name, secure, http_only, expires_at, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                domain = excluded.domain,
                path = excluded.path,
                name = excluded.name,
                secure = excluded.secure,
                http_only = excluded.http_only,
                expires_at = excluded.expires_at,
                updated_at = excluded.updated_at,
                payload_zstd = excluded.payload_zstd",
            params![
                stored.id,
                stored.domain,
                stored.path,
                stored.name,
                i64::from(stored.secure),
                i64::from(stored.http_only),
                stored.expires_at.map(|dt| dt_string(&dt)),
                dt_string(&stored.updated_at),
                payload
            ],
        )?;
        Ok(())
    }

    /// Lists all cookies ordered by domain, path and name. Values are stripped
    /// (vault references set).
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_cookies(&self) -> Result<Vec<CookieRecord>> {
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM cookies
             ORDER BY domain COLLATE NOCASE, path, name COLLATE NOCASE",
            [],
        )
    }

    /// Returns the cookies that apply to `host`/`path`, secure cookies only
    /// when `is_https`, ordered longest cookie path first (RFC 6265 order).
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_cookies_for_host(
        &self,
        host: &str,
        path: &str,
        is_https: bool,
    ) -> Result<Vec<CookieRecord>> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            return Ok(Vec::new());
        }
        let request_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let cookies = self.list_cookies()?;
        let now = Utc::now();
        let mut matched: Vec<CookieRecord> = cookies
            .into_iter()
            .filter(|cookie| {
                cookie_domain_matches(&host, &cookie.domain)
                    && cookie_path_matches(&request_path, &cookie.path)
                    && (!cookie.secure || is_https)
                    && cookie.expires_at.is_none_or(|exp| exp > now)
            })
            .collect();
        matched.sort_by(|a, b| b.path.len().cmp(&a.path.len()).then_with(|| a.name.cmp(&b.name)));
        Ok(matched)
    }

    /// Deletes one cookie and its vault entry best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the cookie does not exist.
    pub fn delete_cookie(&self, id: &str) -> Result<()> {
        let deleted = {
            let conn = self.lock_conn();
            conn.execute("DELETE FROM cookies WHERE id = ?1", params![id])?
        };
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("cookie {id}")));
        }
        self.vault_delete_best_effort(&vault_key_cookie(id));
        Ok(())
    }

    /// Deletes every cookie and their vault entries best-effort, returning the
    /// number of removed rows.
    ///
    /// # Errors
    ///
    /// Returns storage errors.
    pub fn clear_cookies(&self) -> Result<usize> {
        let (cookie_ids, deleted) = {
            let conn = self.lock_conn();
            let ids: Vec<String> = {
                let mut stmt = conn.prepare("SELECT id FROM cookies")?;
                let rows = stmt.query_map([], |row| row.get(0))?;
                rows.collect::<std::result::Result<Vec<_>, _>>()?
            };
            let deleted = conn.execute("DELETE FROM cookies", [])?;
            (ids, deleted)
        };
        for id in cookie_ids {
            self.vault_delete_best_effort(&vault_key_cookie(&id));
        }
        Ok(deleted)
    }

    // -- History -----------------------------------------------------------

    /// Appends one history entry (URL stored redacted via `sanitize_uri`) and
    /// prunes the log to [`HISTORY_RETENTION_LIMIT`] entries.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn append_history(&self, entry: &ApiHistoryEntry) -> Result<()> {
        let mut stored = entry.clone();
        stored.url_redacted = sanitize_uri(&stored.url_redacted);
        let payload = compress_blob(&stored)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO history (id, request_id, request_name, method, url_redacted, status_code, elapsed_ms, response_bytes, executed_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                stored.id,
                stored.request_id,
                stored.request_name,
                stored.method.as_str(),
                stored.url_redacted,
                stored.status_code.map(i64::from),
                stored.elapsed_ms as i64,
                stored.response_bytes as i64,
                dt_string(&stored.executed_at),
                payload
            ],
        )?;
        conn.execute(
            "DELETE FROM history WHERE rowid NOT IN (
                SELECT rowid FROM history ORDER BY executed_at DESC, rowid DESC LIMIT ?1
            )",
            params![HISTORY_RETENTION_LIMIT as i64],
        )?;
        Ok(())
    }

    /// Lists the most recent history entries, newest first.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_history(&self, limit: usize) -> Result<Vec<ApiHistoryEntry>> {
        let limit = limit.min(LIST_HARD_LIMIT);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM history ORDER BY executed_at DESC, rowid DESC LIMIT ?1",
            params![limit as i64],
        )
    }

    /// Deletes the whole history log, returning the number of removed entries.
    ///
    /// # Errors
    ///
    /// Returns storage errors.
    pub fn clear_history(&self) -> Result<usize> {
        let conn = self.lock_conn();
        Ok(conn.execute("DELETE FROM history", [])?)
    }

    // -- Load runs ---------------------------------------------------------

    /// Inserts or updates a load run record.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn save_load_run(&self, record: &LoadRunRecord) -> Result<()> {
        let payload = compress_blob(record)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO load_runs (id, target_name, started_at, duration_ms, total_requests, error_count, rps, passed, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(id) DO UPDATE SET
                target_name = excluded.target_name,
                started_at = excluded.started_at,
                duration_ms = excluded.duration_ms,
                total_requests = excluded.total_requests,
                error_count = excluded.error_count,
                rps = excluded.rps,
                passed = excluded.passed,
                payload_zstd = excluded.payload_zstd",
            params![
                record.id,
                record.target_name,
                dt_string(&record.started_at),
                record.duration_ms as i64,
                record.total_requests as i64,
                record.error_count as i64,
                record.rps,
                i64::from(record.passed),
                payload
            ],
        )?;
        Ok(())
    }

    /// Fetches a load run by id.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the record does not exist.
    pub fn get_load_run(&self, id: &str) -> Result<LoadRunRecord> {
        let conn = self.lock_conn();
        Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM load_runs WHERE id = ?1",
            id,
            &format!("load run {id}"),
        )
    }

    /// Lists the most recent load runs, newest first.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_load_runs(&self, limit: usize) -> Result<Vec<LoadRunRecord>> {
        let limit = limit.min(LIST_HARD_LIMIT);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM load_runs ORDER BY started_at DESC, rowid DESC LIMIT ?1",
            params![limit as i64],
        )
    }

    /// Deletes a load run record.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the record does not exist.
    pub fn delete_load_run(&self, id: &str) -> Result<()> {
        let conn = self.lock_conn();
        let deleted = conn.execute("DELETE FROM load_runs WHERE id = ?1", params![id])?;
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("load run {id}")));
        }
        Ok(())
    }

    // -- API drafts --------------------------------------------------------

    /// Creates a draft row. Secret auth fields of the embedded request are
    /// moved into the vault before the blob is written.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Conflict`] when a draft with the same id already
    /// exists.
    pub fn create_draft(&self, draft: &ApiDraft) -> Result<()> {
        let mut stored = draft.clone();
        if stored.id.is_empty() {
            stored.id = Uuid::new_v4().to_string();
        }
        let request_id = stored.request.id.clone();
        let _ = sanitize_auth_for_storage(
            &mut stored.request.auth,
            &|field| vault_key_auth_field("draft", &request_id, field),
            self.secrets.as_ref(),
        )?;
        let payload = compress_blob(&stored)?;
        let conn = self.lock_conn();
        let inserted = conn.execute(
            "INSERT INTO api_drafts (id, title, status, created_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO NOTHING",
            params![
                stored.id,
                stored.title,
                draft_status_str(stored.status),
                dt_string(&stored.created_at),
                payload
            ],
        )?;
        if inserted == 0 {
            return Err(ApiError::Conflict(format!(
                "draft {} already exists",
                stored.id
            )));
        }
        Ok(())
    }

    /// Lists drafts, optionally filtered by status, newest first.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_drafts(&self, status_filter: Option<ApiDraftStatus>) -> Result<Vec<ApiDraft>> {
        let conn = self.lock_conn();
        match status_filter {
            Some(status) => Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM api_drafts WHERE status = ?1
                 ORDER BY created_at DESC, rowid DESC",
                params![draft_status_str(status)],
            ),
            None => Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM api_drafts ORDER BY created_at DESC, rowid DESC",
                [],
            ),
        }
    }

    /// Updates a draft's status (both the indexed column and the payload).
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the draft does not exist.
    pub fn update_draft_status(&self, id: &str, status: ApiDraftStatus) -> Result<()> {
        let conn = self.lock_conn();
        let mut draft: ApiDraft = Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM api_drafts WHERE id = ?1",
            id,
            &format!("draft {id}"),
        )?;
        draft.status = status;
        let payload = compress_blob(&draft)?;
        conn.execute(
            "UPDATE api_drafts SET status = ?1, payload_zstd = ?2 WHERE id = ?3",
            params![draft_status_str(status), payload, id],
        )?;
        Ok(())
    }

    /// Deletes a draft and removes its auth vault entries best-effort.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the draft does not exist.
    pub fn delete_draft(&self, id: &str) -> Result<()> {
        let mut vault_keys: Vec<String> = Vec::new();
        let deleted = {
            let conn = self.lock_conn();
            let draft: Option<ApiDraft> = Self::decode_payload_by_id(
                &conn,
                "SELECT payload_zstd FROM api_drafts WHERE id = ?1",
                id,
            )?;
            if let Some(draft) = &draft {
                push_auth_vault_keys(&mut vault_keys, "draft", &draft.request.id);
            }
            conn.execute("DELETE FROM api_drafts WHERE id = ?1", params![id])?
        };
        if deleted == 0 {
            return Err(ApiError::NotFound(format!("draft {id}")));
        }
        for key in vault_keys {
            self.vault_delete_best_effort(&key);
        }
        Ok(())
    }

    // -- Database history, saved queries & drafts (workspace.db tables) ----

    /// Appends one executed database query to `db_history` and prunes the log
    /// to [`DB_HISTORY_RETENTION_LIMIT`] entries.
    ///
    /// # Secret handling
    ///
    /// The statement text is stored verbatim inside the compressed payload
    /// only when [`qdx_core::classify_query`] rates it a pure read *and* the
    /// text mentions no secret-like keyword (`PASSWORD`, `SECRET`, `TOKEN`,
    /// `KEY`). Everything else is stored with its literals redacted by
    /// [`qdx_core::history::redact_sql_literals`], mirroring
    /// `qdx-core/src/history.rs`, so credentials typed by the operator never
    /// reach `workspace.db`.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn record_db_history(
        &self,
        connection: &str,
        driver: DriverKind,
        query: &str,
        row_count: usize,
        elapsed_ms: u64,
    ) -> Result<()> {
        // `classify_query`'s risk level does not depend on the environment tag,
        // which only adds confirmation hazards.
        let is_safe_read =
            classify_query(driver, query, EnvironmentTag::Local).risk == QueryRiskLevel::SafeRead;
        let stored_query = if is_safe_read && !is_secret_like_sql(query) {
            query.to_string()
        } else {
            redact_sql_literals(query)
        };
        let record = QueryHistoryRecord {
            id: Uuid::new_v4().simple().to_string(),
            connection: connection.to_string(),
            driver,
            query: stored_query,
            row_count,
            elapsed_ms,
            executed_at: Utc::now(),
            is_safe_read: Some(is_safe_read),
        };
        let payload = compress_blob(&record)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO db_history (id, connection, driver, executed_at, is_safe_read, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.id,
                record.connection,
                record.driver.as_str(),
                dt_string(&record.executed_at),
                record.is_safe_read.map(i64::from),
                payload
            ],
        )?;
        conn.execute(
            "DELETE FROM db_history WHERE rowid NOT IN (
                SELECT rowid FROM db_history ORDER BY executed_at DESC, rowid DESC LIMIT ?1
            )",
            params![DB_HISTORY_RETENTION_LIMIT as i64],
        )?;
        Ok(())
    }

    /// Lists the most recent database history entries, newest first, optionally
    /// restricted to one connection. `limit` is clamped to `1..=LIST_HARD_LIMIT`.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_db_history(
        &self,
        connection: Option<&str>,
        limit: usize,
    ) -> Result<Vec<QueryHistoryRecord>> {
        let limit = limit.clamp(1, LIST_HARD_LIMIT);
        let conn = self.lock_conn();
        match connection {
            Some(connection) => Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM db_history WHERE connection = ?1
                 ORDER BY executed_at DESC, rowid DESC LIMIT ?2",
                params![connection, limit as i64],
            ),
            None => Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM db_history
                 ORDER BY executed_at DESC, rowid DESC LIMIT ?1",
                params![limit as i64],
            ),
        }
    }

    /// Lists every saved database query, newest update first.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_db_saved_queries(&self) -> Result<Vec<SavedQuery>> {
        let conn = self.lock_conn();
        Self::decode_all_payloads(
            &conn,
            "SELECT payload_zstd FROM db_saved_queries ORDER BY updated_at DESC, rowid DESC",
            [],
        )
    }

    /// Lists saved database queries for MCP callers, omitting `notes` whenever
    /// `private_notes` is set (the operator flagged the note as private, so
    /// agents must never see it). A `connection_filter` of `None` matches
    /// everything; `Some(connection)` also matches queries saved without a
    /// connection, mirroring `qdx_core::SavedQueryStore::list_for_mcp`.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_db_saved_queries_for_mcp(
        &self,
        connection_filter: Option<&str>,
    ) -> Result<Vec<SavedQuery>> {
        Ok(self
            .list_db_saved_queries()?
            .into_iter()
            .filter(|query| {
                connection_filter.is_none_or(|filter| {
                    query
                        .connection
                        .as_deref()
                        .is_none_or(|connection| connection == filter)
                })
            })
            .map(|mut query| {
                if query.private_notes {
                    query.notes = None;
                }
                query
            })
            .collect())
    }

    /// Saves a new database query snippet, rejecting an empty title or query.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Validation`] for empty title/query and storage
    /// errors for failed writes.
    pub fn save_db_query(&self, req: SaveQueryRequest) -> Result<SavedQuery> {
        if req.title.trim().is_empty() || req.query.trim().is_empty() {
            return Err(ApiError::Validation(
                "saved query requires non-empty title and query".into(),
            ));
        }
        let now = Utc::now();
        let entry = SavedQuery {
            id: format!("sq-{}", &Uuid::new_v4().simple().to_string()[..8]),
            title: req.title.trim().to_string(),
            connection: req.connection,
            driver: req.driver,
            query: req.query,
            default_params: req.default_params,
            notes: req.notes,
            private_notes: req.private_notes,
            created_at: now,
            updated_at: now,
        };
        let payload = compress_blob(&entry)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO db_saved_queries (id, title, connection, driver, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                entry.id,
                entry.title,
                entry.connection,
                entry.driver.as_str(),
                dt_string(&entry.updated_at),
                payload
            ],
        )?;
        Ok(entry)
    }

    /// Deletes one saved database query, returning whether a row was removed.
    ///
    /// # Errors
    ///
    /// Returns storage errors.
    pub fn delete_db_query(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        Ok(conn.execute("DELETE FROM db_saved_queries WHERE id = ?1", params![id])? > 0)
    }

    /// Lists database query drafts, newest creation first, optionally restricted
    /// to still-pending drafts (the human review queue).
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn list_db_drafts(&self, pending_only: bool) -> Result<Vec<QueryDraft>> {
        let conn = self.lock_conn();
        if pending_only {
            Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM db_drafts WHERE status = 'pending'
                 ORDER BY created_at DESC, rowid DESC",
                [],
            )
        } else {
            Self::decode_all_payloads(
                &conn,
                "SELECT payload_zstd FROM db_drafts ORDER BY created_at DESC, rowid DESC",
                [],
            )
        }
    }

    /// Fetches one database query draft, `None` when absent.
    ///
    /// # Errors
    ///
    /// Returns storage/serialization errors.
    pub fn get_db_draft(&self, id: &str) -> Result<Option<QueryDraft>> {
        let conn = self.lock_conn();
        Self::decode_payload_by_id(
            &conn,
            "SELECT payload_zstd FROM db_drafts WHERE id = ?1",
            id,
        )
    }

    /// Creates a database query draft from an MCP agent request.
    ///
    /// Enforces the same bounds as `qdx-core`'s `DraftStore`: non-empty title
    /// and query, the `qdx_core::drafts::MAX_*` size limits, plain-identifier
    /// parameter names without control characters in values, and the pending
    /// draft cap. Risk is classified with [`qdx_core::classify_query`] using
    /// the profile's driver and environment.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Validation`] for rejected input and
    /// [`ApiError::Conflict`] when the pending draft cap is reached.
    pub fn create_db_draft(
        &self,
        profile: &ConnectionProfile,
        req: CreateDraftRequest,
    ) -> Result<QueryDraft> {
        if req.title.trim().is_empty() {
            return Err(ApiError::Validation("draft title must not be empty".into()));
        }
        if req.query.trim().is_empty() {
            return Err(ApiError::Validation("draft query must not be empty".into()));
        }
        if req.title.len() > MAX_TITLE_BYTES {
            return Err(ApiError::Validation(format!(
                "draft title must not exceed {MAX_TITLE_BYTES} bytes"
            )));
        }
        if req.rationale.len() > MAX_RATIONALE_BYTES {
            return Err(ApiError::Validation(format!(
                "draft rationale must not exceed {MAX_RATIONALE_BYTES} bytes"
            )));
        }
        if req.query.len() > MAX_QUERY_BYTES {
            return Err(ApiError::Validation(format!(
                "draft query must not exceed {MAX_QUERY_BYTES} bytes"
            )));
        }
        if req.params.len() > MAX_PARAMS {
            return Err(ApiError::Validation(format!(
                "draft must not define more than {MAX_PARAMS} parameters"
            )));
        }
        let params_bytes: usize = req.params.iter().map(|(key, value)| key.len() + value.len()).sum();
        if params_bytes > MAX_PARAMS_TOTAL_BYTES {
            return Err(ApiError::Validation(format!(
                "draft parameters must not exceed {MAX_PARAMS_TOTAL_BYTES} bytes in total"
            )));
        }
        for (name, value) in &req.params {
            if !is_valid_db_param_name(name) {
                // The untrusted name is never echoed back: it may itself carry
                // terminal control sequences.
                return Err(ApiError::Validation(format!(
                    "draft parameter names must match [A-Za-z_][A-Za-z0-9_]* and be at most \
                     {MAX_PARAM_NAME_BYTES} characters long"
                )));
            }
            if value.chars().any(char::is_control) {
                return Err(ApiError::Validation(
                    "draft parameter values must not contain control characters".into(),
                ));
            }
        }

        {
            let conn = self.lock_conn();
            let pending: i64 = conn.query_row(
                "SELECT COUNT(*) FROM db_drafts WHERE status = 'pending'",
                [],
                |row| row.get(0),
            )?;
            if pending as usize >= MAX_PENDING_DRAFTS {
                return Err(ApiError::Conflict(format!(
                    "pending draft limit of {MAX_PENDING_DRAFTS} reached; \
                     execute or dismiss existing drafts first"
                )));
            }
        }

        let classification = classify_query(profile.driver, &req.query, profile.env);
        let now = Utc::now();
        let draft = QueryDraft {
            id: format!("draft-{}", &Uuid::new_v4().simple().to_string()[..8]),
            connection: profile.name.clone(),
            title: req.title.trim().to_string(),
            query: req.query,
            params: req.params,
            rationale: req.rationale.trim().to_string(),
            risk: classification.risk,
            hazards: classification.hazards,
            requires_typed_confirmation: classification.requires_typed_confirmation,
            status: DraftStatus::Pending,
            created_at: now,
            updated_at: now,
        };
        let payload = compress_blob(&draft)?;
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO db_drafts (id, connection, status, created_at, updated_at, payload_zstd)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                draft.id,
                draft.connection,
                db_draft_status_str(draft.status),
                dt_string(&draft.created_at),
                dt_string(&draft.updated_at),
                payload
            ],
        )?;
        Ok(draft)
    }

    /// Updates a database draft's review status (both the indexed column and
    /// the payload), returning the updated draft.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::NotFound`] when the draft does not exist.
    pub fn set_db_draft_status(&self, id: &str, status: DraftStatus) -> Result<QueryDraft> {
        let conn = self.lock_conn();
        let mut draft: QueryDraft = Self::require_payload(
            &conn,
            "SELECT payload_zstd FROM db_drafts WHERE id = ?1",
            id,
            &format!("draft {id}"),
        )?;
        draft.status = status;
        draft.updated_at = Utc::now();
        let payload = compress_blob(&draft)?;
        conn.execute(
            "UPDATE db_drafts SET status = ?1, updated_at = ?2, payload_zstd = ?3 WHERE id = ?4",
            params![
                db_draft_status_str(status),
                dt_string(&draft.updated_at),
                payload,
                id
            ],
        )?;
        Ok(draft)
    }

    /// Deletes one database draft, returning whether a row was removed.
    ///
    /// # Errors
    ///
    /// Returns storage errors.
    pub fn delete_db_draft(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        Ok(conn.execute("DELETE FROM db_drafts WHERE id = ?1", params![id])? > 0)
    }

    // -- Existence checks (import support) ---------------------------------

    /// `true` when a folder row with this id exists.
    fn folder_exists(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        Ok(conn
            .query_row("SELECT 1 FROM folders WHERE id = ?1", params![id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// `true` when a request row with this id exists.
    fn request_exists(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        Ok(conn
            .query_row("SELECT 1 FROM requests WHERE id = ?1", params![id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// `true` when a collection row with this id exists.
    fn collection_exists(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        Ok(conn
            .query_row("SELECT 1 FROM collections WHERE id = ?1", params![id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Id of an existing collection with this name (ASCII case-insensitive).
    pub(crate) fn find_collection_id_by_name(&self, name: &str) -> Result<Option<String>> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id FROM collections WHERE name = ?1 COLLATE NOCASE
             ORDER BY updated_at DESC LIMIT 1",
            params![name],
            |row| row.get(0),
        )
        .optional()
        .map_err(ApiError::from)
    }

    /// `true` when an environment row with this id exists.
    fn environment_exists(&self, id: &str) -> Result<bool> {
        let conn = self.lock_conn();
        Ok(conn
            .query_row("SELECT 1 FROM environments WHERE id = ?1", params![id], |_| Ok(()))
            .optional()?
            .is_some())
    }

    /// Id of an existing named (non-globals) environment with this name (ASCII
    /// case-insensitive).
    pub(crate) fn find_environment_id_by_name(&self, name: &str) -> Result<Option<String>> {
        let conn = self.lock_conn();
        conn.query_row(
            "SELECT id FROM environments WHERE name = ?1 COLLATE NOCASE AND is_globals = 0
             ORDER BY updated_at DESC LIMIT 1",
            params![name],
            |row| row.get(0),
        )
        .optional()
        .map_err(ApiError::from)
    }

    /// Re-ids the folders/requests of an imported collection so nothing
    /// collides with existing rows, remapping parent/folder references.
    ///
    /// With `keep_ids == false` every member gets a fresh id. With
    /// `keep_ids == true` an id is only replaced when it is empty or already
    /// used by a row of another collection. References that do not point at a
    /// folder inside the imported file are reset to `None`, so the foreign key
    /// constraints always hold.
    fn remap_imported_tree(
        &self,
        collection: &mut Collection,
        folders: &mut [Folder],
        requests: &mut [ApiRequestSpec],
        keep_ids: bool,
    ) -> Result<()> {
        let original_folder_ids: HashSet<String> =
            folders.iter().map(|folder| folder.id.clone()).collect();
        let original_parents: Vec<Option<String>> = folders
            .iter()
            .map(|folder| folder.parent_folder_id.clone())
            .collect();
        let mut folder_map: HashMap<String, String> = HashMap::new();

        for folder in folders.iter_mut() {
            if !keep_ids || folder.id.is_empty() || self.folder_exists(&folder.id)? {
                let new_id = Uuid::new_v4().to_string();
                let old = std::mem::replace(&mut folder.id, new_id);
                folder_map.insert(old, folder.id.clone());
            }
            folder.collection_id = collection.id.clone();
        }

        for (index, folder) in folders.iter_mut().enumerate() {
            folder.parent_folder_id = original_parents[index]
                .as_ref()
                .filter(|parent| original_folder_ids.contains(*parent))
                .map(|parent| {
                    folder_map
                        .get(parent)
                        .cloned()
                        .unwrap_or_else(|| parent.clone())
                });
        }

        for request in requests.iter_mut() {
            if !keep_ids || request.id.is_empty() || self.request_exists(&request.id)? {
                request.id = Uuid::new_v4().to_string();
            }
            request.collection_id = collection.id.clone();
            request.folder_id = request.folder_id.take().and_then(|folder_id| {
                if original_folder_ids.contains(&folder_id) {
                    Some(folder_map.get(&folder_id).cloned().unwrap_or(folder_id))
                } else {
                    None
                }
            });
        }
        Ok(())
    }

    // -- Directory export --------------------------------------------------

    /// Exports every collection and environment as YAML under
    /// `<dir>/collections/<slug>.yaml` and `<dir>/environments/<slug>.yaml`.
    ///
    /// All secret values are strictly omitted: secret variables serialize as
    /// `value: ""` with `secret: true` and no vault reference, auth secret
    /// fields are emptied, and sensitive rows (params, headers, form items,
    /// example headers) have their values cleared. Values that reference a
    /// template variable (`{{token}}`, also inside `Bearer {{token}}`) are
    /// kept, since they name a variable instead of holding a secret. Cookie
    /// jars and history are never exported. Returns the number of files
    /// written.
    ///
    /// # Errors
    ///
    /// Returns I/O or serialization errors.
    pub fn export_to_dir(&self, dir: &Path) -> Result<usize> {
        ensure_not_symlink(dir)?;
        let collections_dir = dir.join("collections");
        let environments_dir = dir.join("environments");
        ensure_not_symlink(&collections_dir)?;
        ensure_not_symlink(&environments_dir)?;
        fs::create_dir_all(&collections_dir)?;
        fs::create_dir_all(&environments_dir)?;

        let mut files_written = 0usize;

        let mut used_collection_stems: HashSet<String> = HashSet::new();
        for tree in self.list_collection_trees()? {
            let mut file = CollectionFile {
                format_version: EXPORT_FORMAT_VERSION,
                collection: tree.collection,
                folders: tree.folders,
                requests: tree.requests,
            };
            sanitize_env_variables_for_export(&mut file.collection.variables);
            sanitize_auth_for_export(&mut file.collection.auth);
            for folder in &mut file.folders {
                sanitize_auth_for_export(&mut folder.auth);
            }
            for request in &mut file.requests {
                sanitize_auth_for_export(&mut request.auth);
                strip_request_rows_for_export(request);
            }
            let yaml = serde_yaml_ng::to_string(&file)?;
            let stem = unique_stem(&slugify(&file.collection.name), &mut used_collection_stems);
            let out_path = collections_dir.join(format!("{stem}.yaml"));
            ensure_not_symlink(&out_path)?;
            fs::write(out_path, yaml)?;
            files_written += 1;
        }

        // `globals.yaml` is reserved for the globals environment.
        let mut used_environment_stems: HashSet<String> = HashSet::from(["globals".to_string()]);
        for environment in self.list_environments()? {
            let mut file = EnvironmentFile {
                format_version: EXPORT_FORMAT_VERSION,
                environment,
            };
            sanitize_env_variables_for_export(&mut file.environment.variables);
            let yaml = serde_yaml_ng::to_string(&file)?;
            let stem = if file.environment.is_globals {
                "globals".to_string()
            } else {
                unique_stem(&slugify(&file.environment.name), &mut used_environment_stems)
            };
            let out_path = environments_dir.join(format!("{stem}.yaml"));
            ensure_not_symlink(&out_path)?;
            fs::write(out_path, yaml)?;
            files_written += 1;
        }

        Ok(files_written)
    }

    // -- Directory import --------------------------------------------------

    /// Imports a directory previously written by [`ApiStore::export_to_dir`]
    /// (or hand-edited) using `conflict` to resolve id/name clashes.
    ///
    /// Only regular, non-symlink files up to [`MAX_IMPORT_FILE_BYTES`] are
    /// read; anything else is rejected. The globals environment (at most one)
    /// is replaced or skipped rather than duplicated.
    ///
    /// # Errors
    ///
    /// Returns [`ApiError::Import`] for unsafe or unparseable files and
    /// storage errors for failed writes.
    pub fn import_from_dir(&self, dir: &Path, conflict: ConflictStrategy) -> Result<ImportReport> {
        let mut report = ImportReport::default();
        if dir.exists() && fs::symlink_metadata(dir)?.file_type().is_symlink() {
            return Err(ApiError::Import(format!(
                "refusing to import from symlinked directory '{}'",
                dir.display()
            )));
        }
        let collections_dir = dir.join("collections");
        let environments_dir = dir.join("environments");

        for path in list_yaml_files(&collections_dir, &mut report.warnings)? {
            let raw = read_yaml_file(&path)?;
            let file: CollectionFile = serde_yaml_ng::from_str(&raw)
                .map_err(|err| ApiError::Import(format!("{}: {err}", path.display())))?;
            if file.format_version > EXPORT_FORMAT_VERSION {
                report.warnings.push(format!(
                    "{}: envelope version {} is newer than supported {EXPORT_FORMAT_VERSION}; attempting best-effort import",
                    path.display(),
                    file.format_version
                ));
            }
            self.import_collection_file(file, conflict, &mut report)?;
        }

        for path in list_yaml_files(&environments_dir, &mut report.warnings)? {
            let raw = read_yaml_file(&path)?;
            let file: EnvironmentFile = serde_yaml_ng::from_str(&raw)
                .map_err(|err| ApiError::Import(format!("{}: {err}", path.display())))?;
            if file.format_version > EXPORT_FORMAT_VERSION {
                report.warnings.push(format!(
                    "{}: envelope version {} is newer than supported {EXPORT_FORMAT_VERSION}; attempting best-effort import",
                    path.display(),
                    file.format_version
                ));
            }
            self.import_environment_file(file, conflict, &mut report)?;
        }

        Ok(report)
    }

    /// Imports one collection YAML file, applying the conflict strategy.
    fn import_collection_file(
        &self,
        file: CollectionFile,
        conflict: ConflictStrategy,
        report: &mut ImportReport,
    ) -> Result<()> {
        let CollectionFile {
            mut collection,
            mut folders,
            mut requests,
            ..
        } = file;

        let exists_by_id = self.collection_exists(&collection.id)?;
        let exists_by_name = self.find_collection_id_by_name(&collection.name)?;
        let conflicting = exists_by_id || exists_by_name.is_some();

        let keep_ids = match conflict {
            ConflictStrategy::Skip => {
                if conflicting {
                    report.skipped.push(collection.name.clone());
                    return Ok(());
                }
                true
            }
            ConflictStrategy::Replace => {
                let mut was_pinned = false;
                if let Some(other_id) = exists_by_name.filter(|other| *other != collection.id) {
                    was_pinned |= self
                        .get_collection(&other_id)
                        .map(|c| c.pinned)
                        .unwrap_or(false);
                    self.delete_collection(&other_id)?;
                }
                if exists_by_id {
                    was_pinned |= self
                        .get_collection(&collection.id)
                        .map(|c| c.pinned)
                        .unwrap_or(false);
                    self.delete_collection(&collection.id)?;
                }
                collection.pinned |= was_pinned;
                true
            }
            ConflictStrategy::KeepBoth => {
                if conflicting {
                    collection.id = Uuid::new_v4().to_string();
                    if exists_by_name.is_some() {
                        collection.name = format!("{} (imported)", collection.name);
                    }
                    false
                } else {
                    true
                }
            }
        };

        self.remap_imported_tree(&mut collection, &mut folders, &mut requests, keep_ids)?;

        let collection_id = collection.id.clone();
        let mut secrets_stored = sanitize_env_variables_for_storage(
            &mut collection.variables,
            &|var| vault_key_collection_var(&collection_id, &var.key),
            self.secrets.as_ref(),
        )?;
        secrets_stored += sanitize_auth_for_storage(
            &mut collection.auth,
            &|field| vault_key_auth_field("collection", &collection_id, field),
            self.secrets.as_ref(),
        )?;
        for folder in &mut folders {
            let folder_id = folder.id.clone();
            secrets_stored += sanitize_auth_for_storage(
                &mut folder.auth,
                &|field| vault_key_auth_field("folder", &folder_id, field),
                self.secrets.as_ref(),
            )?;
        }
        for request in &mut requests {
            let request_id = request.id.clone();
            secrets_stored += sanitize_auth_for_storage(
                &mut request.auth,
                &|field| vault_key_auth_field("request", &request_id, field),
                self.secrets.as_ref(),
            )?;
        }
        report.secrets_stored += secrets_stored;

        self.upsert_collection(&collection)?;
        for folder in &folders {
            self.upsert_folder(folder)?;
        }
        report.imported_requests += requests.len();
        for request in &requests {
            self.upsert_request(request)?;
        }
        report.imported_collections.push(collection.name.clone());
        Ok(())
    }

    /// Imports one environment YAML file, applying the conflict strategy.
    fn import_environment_file(
        &self,
        file: EnvironmentFile,
        conflict: ConflictStrategy,
        report: &mut ImportReport,
    ) -> Result<()> {
        let mut environment = file.environment;

        if environment.is_globals {
            // At most one globals environment exists: replace or skip, never
            // duplicate.
            match conflict {
                ConflictStrategy::Skip => {
                    if self.get_globals()?.is_some() {
                        report.skipped.push(environment.name.clone());
                        return Ok(());
                    }
                }
                ConflictStrategy::Replace | ConflictStrategy::KeepBoth => {
                    if let Some(existing) = self.get_globals()? {
                        environment.id = existing.id;
                    }
                }
            }
        } else {
            let exists_by_id = self.environment_exists(&environment.id)?;
            let exists_by_name = self.find_environment_id_by_name(&environment.name)?;
            let conflicting = exists_by_id || exists_by_name.is_some();
            match conflict {
                ConflictStrategy::Skip => {
                    if conflicting {
                        report.skipped.push(environment.name.clone());
                        return Ok(());
                    }
                }
                ConflictStrategy::Replace => {
                    if let Some(other_id) = exists_by_name.filter(|other| *other != environment.id)
                    {
                        self.delete_environment(&other_id)?;
                    }
                }
                ConflictStrategy::KeepBoth => {
                    if conflicting {
                        environment.id = Uuid::new_v4().to_string();
                        if exists_by_name.is_some() {
                            environment.name = format!("{} (imported)", environment.name);
                        }
                    }
                }
            }
        }

        let env_id = environment.id.clone();
        let secrets_stored = sanitize_env_variables_for_storage(
            &mut environment.variables,
            &|var| vault_key_env_var(&env_id, &var.key),
            self.secrets.as_ref(),
        )?;
        report.secrets_stored += secrets_stored;

        self.upsert_environment(&environment)?;
        if environment.is_globals {
            report.imported_globals = true;
        } else {
            report.imported_environments.push(environment.name.clone());
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Schema
// ---------------------------------------------------------------------------

/// Ordered schema migrations; each entry is applied once inside a transaction
/// and recorded in `schema_migrations`.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE IF NOT EXISTS collections (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_collections_sort ON collections (sort_order, name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS folders (
    id TEXT PRIMARY KEY,
    collection_id TEXT NOT NULL REFERENCES collections (id) ON DELETE CASCADE,
    parent_folder_id TEXT REFERENCES folders (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_folders_collection ON folders (collection_id);
CREATE INDEX IF NOT EXISTS idx_folders_parent ON folders (parent_folder_id);

CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    collection_id TEXT NOT NULL REFERENCES collections (id) ON DELETE CASCADE,
    folder_id TEXT REFERENCES folders (id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    method TEXT NOT NULL,
    protocol TEXT NOT NULL,
    url_preview TEXT,
    sort_order INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_requests_collection ON requests (collection_id);
CREATE INDEX IF NOT EXISTS idx_requests_folder ON requests (folder_id);
CREATE INDEX IF NOT EXISTS idx_requests_name ON requests (name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS environments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    env_tag TEXT NOT NULL,
    is_globals INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_environments_name ON environments (name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_environments_globals ON environments (is_globals);

CREATE TABLE IF NOT EXISTS cookies (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    path TEXT NOT NULL,
    name TEXT NOT NULL,
    secure INTEGER NOT NULL DEFAULT 0,
    http_only INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_cookies_domain_path ON cookies (domain, path);

CREATE TABLE IF NOT EXISTS history (
    id TEXT PRIMARY KEY,
    request_id TEXT,
    request_name TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL,
    url_redacted TEXT NOT NULL DEFAULT '',
    status_code INTEGER,
    elapsed_ms INTEGER NOT NULL DEFAULT 0,
    response_bytes INTEGER NOT NULL DEFAULT 0,
    executed_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_history_executed ON history (executed_at DESC);

CREATE TABLE IF NOT EXISTS load_runs (
    id TEXT PRIMARY KEY,
    target_name TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    total_requests INTEGER NOT NULL DEFAULT 0,
    error_count INTEGER NOT NULL DEFAULT 0,
    rps REAL NOT NULL DEFAULT 0,
    passed INTEGER NOT NULL DEFAULT 1,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_load_runs_started ON load_runs (started_at DESC);

CREATE TABLE IF NOT EXISTS api_drafts (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_api_drafts_status ON api_drafts (status);
CREATE INDEX IF NOT EXISTS idx_api_drafts_created ON api_drafts (created_at DESC);
"#,
r#"
ALTER TABLE collections ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS idx_collections_pinned_sort
    ON collections (pinned DESC, sort_order, name COLLATE NOCASE);
"#,
r#"
CREATE TABLE IF NOT EXISTS workspace_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS db_history (
    id TEXT PRIMARY KEY,
    connection TEXT NOT NULL,
    driver TEXT NOT NULL,
    executed_at TEXT NOT NULL,
    is_safe_read INTEGER,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_db_history_executed ON db_history (executed_at DESC);
CREATE INDEX IF NOT EXISTS idx_db_history_conn ON db_history (connection, executed_at DESC);
CREATE TABLE IF NOT EXISTS db_saved_queries (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    connection TEXT,
    driver TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_db_saved_queries_conn ON db_saved_queries (connection);
CREATE INDEX IF NOT EXISTS idx_db_saved_queries_updated ON db_saved_queries (updated_at DESC);
CREATE TABLE IF NOT EXISTS db_drafts (
    id TEXT PRIMARY KEY,
    connection TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    payload_zstd BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_db_drafts_status ON db_drafts (status, created_at DESC);
"#];

/// Applies the mandatory pragmas to a freshly opened connection.
///
/// `journal_mode = WAL` is skipped for in-memory databases where WAL does not
/// apply. Statements that return rows (`journal_mode`, `busy_timeout`) are run
/// through `execute_batch`, which steps over them without materializing.
fn apply_connection_pragmas(conn: &Connection, in_memory: bool) -> Result<()> {
    if !in_memory {
        conn.execute_batch("PRAGMA journal_mode = WAL;")?;
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA secure_delete = ON;",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

/// RFC 3339 string for a UTC timestamp (metadata columns).
fn dt_string(dt: &DateTime<Utc>) -> String {
    dt.to_rfc3339()
}

/// Escapes SQL `LIKE` wildcards in user input; use with `ESCAPE '\'`.
fn escape_like(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch == '\\' || ch == '%' || ch == '_' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Lowercase filesystem-safe slug of `raw`, at most 64 chars, never empty.
fn slugify(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if out.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "unnamed".to_string()
    } else {
        trimmed
    }
}

/// Returns `base`, or `base-2`, `base-3`, ... for the first stem not in
/// `used` (which is updated with the chosen stem).
fn unique_stem(base: &str, used: &mut HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    for n in 2..u32::MAX {
        let candidate = format!("{base}-{n}");
        if used.insert(candidate.clone()) {
            return candidate;
        }
    }
    // Practically unreachable; fall back to a random suffix.
    let candidate = format!("{base}-{}", Uuid::new_v4());
    used.insert(candidate.clone());
    candidate
}

/// Refuses to traverse or overwrite a symlink during directory export (mirrors
/// the symlink check on `import_from_dir` so a malicious repo cannot redirect
/// writes outside `.qdx/`).
fn ensure_not_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(ApiError::Storage(format!(
            "refusing to write through symlink '{}'",
            path.display()
        )));
    }
    Ok(())
}

/// Lists the `*.yaml` / `*.yml` files directly inside `dir` (sorted by file
/// name), rejecting symlinks and non-regular files. A missing directory yields
/// an empty list plus a warning.
fn list_yaml_files(dir: &Path, warnings: &mut Vec<String>) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        warnings.push(format!(
            "directory '{}' not found; nothing to import",
            dir.display()
        ));
        return Ok(Vec::new());
    }
    if fs::symlink_metadata(dir)?.file_type().is_symlink() {
        return Err(ApiError::Import(format!(
            "refusing symlinked directory '{}'",
            dir.display()
        )));
    }
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry.map_err(|err| {
            ApiError::Import(format!("failed reading '{}': {err}", dir.display()))
        })?;
        let path = entry.path();
        let file_type = fs::symlink_metadata(&path)?.file_type();
        if file_type.is_symlink() {
            return Err(ApiError::Import(format!(
                "refusing symlinked YAML file '{}'",
                path.display()
            )));
        }
        if !file_type.is_file() {
            continue;
        }
        let is_yaml = entry.file_name().to_str().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".yaml") || lower.ends_with(".yml")
        });
        if is_yaml {
            files.push(path);
        }
    }
    files.sort();
    Ok(files)
}

/// Reads one YAML file after re-verifying that it is a regular, non-symlink
/// file within the size cap. This is the final safety gate before parsing.
fn read_yaml_file(path: &Path) -> Result<String> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(ApiError::Import(format!(
            "refusing symlinked YAML file '{}'",
            path.display()
        )));
    }
    if !meta.file_type().is_file() {
        return Err(ApiError::Import(format!(
            "'{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_IMPORT_FILE_BYTES {
        return Err(ApiError::Import(format!(
            "YAML file '{}' exceeds the {MAX_IMPORT_FILE_BYTES} byte import limit",
            path.display()
        )));
    }
    fs::read_to_string(path)
        .map_err(|err| ApiError::Import(format!("failed reading '{}': {err}", path.display())))
}

/// Snake-case string for an [`ApiDraftStatus`] (matches its serde encoding).
fn draft_status_str(status: ApiDraftStatus) -> &'static str {
    match status {
        ApiDraftStatus::Pending => "pending",
        ApiDraftStatus::Opened => "opened",
        ApiDraftStatus::Dismissed => "dismissed",
    }
}

/// Snake-case string for a [`qdx_core::DraftStatus`] (matches its serde
/// encoding, so payload blobs and the indexed column agree).
fn db_draft_status_str(status: DraftStatus) -> &'static str {
    match status {
        DraftStatus::Pending => "pending",
        DraftStatus::Executed => "executed",
        DraftStatus::Dismissed => "dismissed",
    }
}

/// Returns `true` when `name` is a plain parameter identifier: an ASCII letter
/// or `_` followed by up to [`MAX_PARAM_NAME_BYTES`] `- 1` further ASCII
/// letters, digits or `_`. Mirrors `qdx-core/src/drafts.rs`, where parameter
/// names are agent-supplied and printed by the operator's confirmation prompt.
fn is_valid_db_param_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some((first, rest)) = bytes.split_first() else {
        return false;
    };
    bytes.len() <= MAX_PARAM_NAME_BYTES
        && (first.is_ascii_alphabetic() || *first == b'_')
        && rest.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Outcome of reading one legacy JSON manifest.
enum LegacyJsonFile<T> {
    /// The file does not exist (nothing to import for this store).
    Missing,
    /// The file existed and parsed cleanly.
    Loaded(Vec<T>),
    /// The file existed but could not be read, was oversized or did not parse;
    /// the import completion flag must not be set.
    Failed,
}

/// Reads one legacy JSON manifest (e.g. `history.json` with its `entries`
/// array) and returns the deserialized record list. Missing files yield
/// [`LegacyJsonFile::Missing`]; anything unreadable, larger than
/// [`MAX_IMPORT_FILE_BYTES`] or unparseable yields [`LegacyJsonFile::Failed`]
/// instead of an error, so a corrupt legacy file can never fail the workspace
/// open.
fn read_legacy_json_array<T: DeserializeOwned>(
    path: &Path,
    field: &str,
) -> LegacyJsonFile<T> {
    if !path.exists() {
        return LegacyJsonFile::Missing;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot stat legacy JSON store");
            return LegacyJsonFile::Failed;
        }
    };
    if !meta.is_file() {
        tracing::warn!(path = %path.display(), "legacy JSON store is not a regular file");
        return LegacyJsonFile::Failed;
    }
    if meta.len() > MAX_IMPORT_FILE_BYTES {
        tracing::warn!(path = %path.display(), "legacy JSON store exceeds the import size limit");
        return LegacyJsonFile::Failed;
    }
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "cannot read legacy JSON store");
            return LegacyJsonFile::Failed;
        }
    };
    let value: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(path = %path.display(), error = %err, "legacy JSON store is corrupt");
            return LegacyJsonFile::Failed;
        }
    };
    let Some(items) = value.get(field) else {
        return LegacyJsonFile::Missing;
    };
    match serde_json::from_value::<Vec<T>>(items.clone()) {
        Ok(items) => LegacyJsonFile::Loaded(items),
        Err(err) => {
            tracing::warn!(
                path = %path.display(),
                error = %err,
                "legacy JSON store records do not match the expected shape"
            );
            LegacyJsonFile::Failed
        }
    }
}

/// RFC 6265 domain match: exact match, or the host is a subdomain of the
/// cookie domain (dot-boundary aware, ASCII case-insensitive).
fn cookie_domain_matches(host: &str, cookie_domain: &str) -> bool {
    let domain = cookie_domain
        .trim()
        .trim_start_matches('.')
        .to_ascii_lowercase();
    if domain.is_empty() || host.is_empty() {
        return false;
    }
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// RFC 6265 path match: the request path equals the cookie path or extends it
/// at a `/` boundary (`/` matches everything).
fn cookie_path_matches(request_path: &str, cookie_path: &str) -> bool {
    let cookie_path = if cookie_path.starts_with('/') {
        cookie_path.to_string()
    } else {
        format!("/{cookie_path}")
    };
    if cookie_path == "/" {
        return true;
    }
    request_path == cookie_path
        || (request_path.starts_with(&cookie_path)
            && (cookie_path.ends_with('/')
                || request_path.as_bytes().get(cookie_path.len()) == Some(&b'/')))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    use qdx_core::{EnvironmentTag, MemorySecretStore};
    use tempfile::TempDir;

    fn memory_store() -> Arc<MemorySecretStore> {
        Arc::new(MemorySecretStore::new())
    }

    fn file_store() -> (TempDir, ApiStore, Arc<MemorySecretStore>) {
        let dir = TempDir::new().expect("tempdir");
        let secrets = memory_store();
        let store = ApiStore::open(dir.path().join("api.db"), secrets.clone()).expect("open store");
        (dir, store, secrets)
    }

    fn assert_send_sync<T: Send + Sync>() {}

    #[test]
    fn api_store_is_send_and_sync() {
        assert_send_sync::<ApiStore>();
    }

    // -- Zstd codec --------------------------------------------------------

    #[test]
    fn zstd_round_trip_and_bomb_rejection() {
        #[derive(Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
        struct Payload {
            items: Vec<String>,
        }

        let payload = Payload {
            items: vec!["alpha".into(), "beta".into(), "gamma".into()],
        };
        let blob = compress_blob(&payload).expect("compress");
        let restored: Payload =
            decompress_blob(&blob, MAX_UNCOMPRESSED_BLOB_BYTES).expect("decompress");
        assert_eq!(restored, payload);

        // A bomb: 8 MiB of zeros compresses to a few hundred bytes but expands
        // far beyond the 1 KiB limit, and must fail closed.
        let bomb_source = Payload {
            items: vec!["0".repeat(1024); 8 * 1024],
        };
        let bomb_blob = compress_blob(&bomb_source).expect("compress bomb source");
        assert!(bomb_blob.len() < 64 * 1024, "zeros must compress well");
        let err =
            decompress_blob::<Payload>(&bomb_blob, 1024).expect_err("bomb must be rejected");
        assert!(matches!(err, ApiError::Compression(_)), "{err}");
        assert!(err.to_string().contains("exceeds"));

        // Within the limit the same blob still round-trips completely.
        let restored: Payload =
            decompress_blob(&bomb_blob, MAX_UNCOMPRESSED_BLOB_BYTES).expect("within limit");
        assert_eq!(restored, bomb_source);
    }

    #[test]
    fn zstd_rejects_corrupt_input() {
        let err = decompress_blob::<Vec<String>>(b"not a zstd frame", 1024)
            .expect_err("corrupt blob must fail");
        assert!(matches!(err, ApiError::Compression(_)));
    }

    #[test]
    fn compress_blob_rejects_oversized_serialized_payload() {
        let huge = vec!["x".repeat(1024); (MAX_UNCOMPRESSED_BLOB_BYTES / 1024) + 2];
        let err = compress_blob(&huge).expect_err("must exceed blob bound");
        assert!(matches!(err, ApiError::Storage(_)), "{err}");
    }

    // -- WAL, pragmas and permissions --------------------------------------

    /// Flushes the WAL into the main database file so raw byte inspection sees
    /// everything that was written.
    fn checkpoint(store: &ApiStore) {
        let conn = store.lock_conn();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
            .expect("checkpoint");
    }

    fn read_db_bytes(dir: &Path) -> Vec<u8> {
        let mut bytes = fs::read(dir.join("api.db")).expect("read api.db");
        for suffix in ["-wal", "-shm"] {
            let sidecar = dir.join(format!("api.db{suffix}"));
            if sidecar.exists() {
                bytes.extend(fs::read(&sidecar).expect("read sidecar"));
            }
        }
        bytes
    }

    #[test]
    fn wal_mode_and_private_file_permissions() {
        let (dir, store, _secrets) = file_store();
        let db_path = dir.path().join("api.db");

        {
            let conn = store.lock_conn();
            let journal: String = conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .expect("journal_mode");
            assert_eq!(journal, "wal");
            let busy: i64 = conn
                .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
                .expect("busy_timeout");
            assert_eq!(busy, 5000);
            let fk: i64 = conn
                .query_row("PRAGMA foreign_keys", [], |row| row.get(0))
                .expect("foreign_keys");
            assert_eq!(fk, 1);
            let secure_delete: i64 = conn
                .query_row("PRAGMA secure_delete", [], |row| row.get(0))
                .expect("secure_delete");
            assert_eq!(secure_delete, 1);
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&db_path)
                .expect("db file")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "database file must be 0o600");
            let dir_mode = fs::metadata(dir.path()).expect("db dir").permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "database directory must be 0o700");
            for suffix in ["-wal", "-shm"] {
                let sidecar = PathBuf::from(format!("{}{suffix}", db_path.display()));
                if sidecar.exists() {
                    let mode = fs::metadata(&sidecar)
                        .expect("sidecar")
                        .permissions()
                        .mode()
                        & 0o777;
                    assert_eq!(mode, 0o600, "sidecar {suffix} must be 0o600");
                }
            }
        }
    }

    #[test]
    fn in_memory_store_skips_wal_and_still_works() {
        let store = ApiStore::open_in_memory(memory_store()).expect("in-memory store");
        let conn = store.lock_conn();
        let journal: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .expect("journal_mode");
        assert_eq!(journal, "memory");
        drop(conn);

        let mut env = Environment::default();
        env.name = "Local".into();
        store.upsert_environment(&env).expect("upsert env");
        assert_eq!(store.list_environments().expect("list").len(), 1);
    }

    // -- Secret isolation in SQLite ----------------------------------------

    #[test]
    fn secret_values_never_reach_sqlite_bytes() {
        let (dir, store, secrets) = file_store();

        const ENV_SECRET: &str = "SUP3R-Secret-Env-Token-9f8e7d6c5b4a";
        const COL_SECRET: &str = "collection-passphrase-value-77dd11ee";
        const BEARER_SECRET: &str = "raw-bearer-credential-aabbccdd0011";
        const APIKEY_SECRET: &str = "apikey-raw-value-44ee55ff6622";
        const COOKIE_SECRET: &str = "cookie-session-value-88aa99bb00cc";

        let mut env = Environment::default();
        env.name = "Prod".into();
        env.env_tag = EnvironmentTag::Prod;
        env.variables.push(EnvVariable {
            key: "API_TOKEN".into(),
            value: ENV_SECRET.into(),
            initial_value: Some(ENV_SECRET.into()),
            enabled: true,
            secret: false, // the key heuristic must still classify it as secret
            vault_ref: None,
            description: Some("auth token used by the gateway in this environment".into()),
        });
        env.variables.push(EnvVariable::plain("region", "eu-central-1"));
        store.upsert_environment(&env).expect("upsert env");

        let mut collection = Collection::default();
        collection.name = "Payments API".into();
        collection.description = Some("Charges, refunds and payouts for the storefront".into());
        collection.variables.push(EnvVariable {
            key: "db_password".into(),
            value: COL_SECRET.into(),
            initial_value: None,
            enabled: true,
            secret: false,
            vault_ref: None,
            description: Some("database credentials for the primary shard".into()),
        });
        collection.auth = AuthConfig::Bearer {
            token: BEARER_SECRET.into(),
            vault_ref: None,
        };
        store.upsert_collection(&collection).expect("upsert collection");

        let mut request = ApiRequestSpec::default();
        request.collection_id = collection.id.clone();
        request.name = "Create charge".into();
        request.description = Some("Creates a charge against the payments gateway".into());
        request.url = "https://api.example.com/v1/charges".into();
        request.auth = AuthConfig::ApiKey {
            key: "X-API-Key".into(),
            value: APIKEY_SECRET.into(),
            location: crate::model::ApiKeyLocation::Header,
            vault_ref: None,
        };
        store.upsert_request(&request).expect("upsert request");

        let mut cookie = CookieRecord::default();
        cookie.domain = "api.example.com".into();
        cookie.name = "session".into();
        cookie.value = COOKIE_SECRET.into();
        store.upsert_cookie(&cookie).expect("upsert cookie");

        // Everything reads back with values stripped and vault refs set.
        let stored_env = store.get_environment(&env.id).expect("env");
        let token_var = &stored_env.variables[0];
        assert!(token_var.secret, "heuristic must mark API_TOKEN secret");
        assert_eq!(token_var.value, "");
        assert!(token_var.initial_value.is_none());
        assert_eq!(
            token_var.vault_ref.as_deref(),
            Some(vault_key_env_var(&env.id, "API_TOKEN").as_str())
        );
        assert_eq!(stored_env.variables[1].value, "eu-central-1");

        let stored_collection = store.get_collection(&collection.id).expect("collection");
        assert_eq!(stored_collection.variables[0].value, "");
        assert!(matches!(
            &stored_collection.auth,
            AuthConfig::Bearer { token, vault_ref }
                if token.is_empty() && vault_ref.is_some()
        ));

        let stored_request = store.get_request(&request.id).expect("request");
        assert!(matches!(
            &stored_request.auth,
            AuthConfig::ApiKey { value, vault_ref, .. }
                if value.is_empty() && vault_ref.is_some()
        ));

        let stored_cookie = store
            .list_cookies()
            .expect("cookies")
            .into_iter()
            .next()
            .expect("cookie");
        assert_eq!(stored_cookie.value, "");
        assert_eq!(
            stored_cookie.vault_ref.as_deref(),
            Some(vault_key_cookie(&cookie.id).as_str())
        );

        // The vault holds every secret value under its canonical key.
        for (key, expected) in [
            (vault_key_env_var(&env.id, "API_TOKEN"), ENV_SECRET),
            (
                vault_key_collection_var(&collection.id, "db_password"),
                COL_SECRET,
            ),
            (
                vault_key_auth_field("collection", &collection.id, "token"),
                BEARER_SECRET,
            ),
            (
                vault_key_auth_field("request", &request.id, "value"),
                APIKEY_SECRET,
            ),
            (vault_key_cookie(&cookie.id), COOKIE_SECRET),
        ] {
            assert_eq!(
                secrets
                    .get_secret(&key)
                    .expect("vault read")
                    .expect("present")
                    .expose(),
                expected,
                "vault key {key}"
            );
        }

        // Flush the WAL and inspect every raw byte on disk.
        checkpoint(&store);
        let raw = read_db_bytes(dir.path());
        assert!(!raw.is_empty());
        for secret in [
            ENV_SECRET,
            COL_SECRET,
            BEARER_SECRET,
            APIKEY_SECRET,
            COOKIE_SECRET,
        ] {
            assert!(
                !raw.windows(secret.len()).any(|window| window == secret.as_bytes()),
                "secret value must never appear in raw SQLite bytes"
            );
        }
    }

    #[test]
    fn template_references_stay_inline() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        let mut collection = Collection::default();
        collection.name = "Templated".into();
        collection.auth = AuthConfig::Bearer {
            token: "{{gateway_token}}".into(),
            vault_ref: None,
        };
        store.upsert_collection(&collection).expect("upsert");
        let stored = store.get_collection(&collection.id).expect("get");
        match &stored.auth {
            AuthConfig::Bearer { token, vault_ref } => {
                assert_eq!(token, "{{gateway_token}}");
                assert!(vault_ref.is_none(), "templates are not vault-managed");
            }
            other => panic!("unexpected auth: {other:?}"),
        }
    }

    // -- Cascade deletes and vault cleanup ----------------------------------

    #[test]
    fn cascade_delete_and_vault_cleanup() {
        let (_dir, store, secrets) = file_store();

        let mut collection = Collection::default();
        collection.name = "Cleanup".into();
        collection.variables.push(EnvVariable {
            key: "API_TOKEN".into(),
            value: "col-secret-123".into(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: None,
        });
        store.upsert_collection(&collection).expect("upsert collection");

        let mut folder = Folder::default();
        folder.collection_id = collection.id.clone();
        folder.name = "Auth".into();
        folder.auth = AuthConfig::Basic {
            username: "user".into(),
            password: "folder-pass-456".into(),
            vault_ref: None,
        };
        store.upsert_folder(&folder).expect("upsert folder");

        let mut nested = Folder::default();
        nested.collection_id = collection.id.clone();
        nested.parent_folder_id = Some(folder.id.clone());
        nested.name = "Nested".into();
        store.upsert_folder(&nested).expect("upsert nested folder");

        let mut request = ApiRequestSpec::default();
        request.collection_id = collection.id.clone();
        request.folder_id = Some(nested.id.clone());
        request.name = "Login".into();
        request.auth = AuthConfig::ApiKey {
            key: "X-API-Key".into(),
            value: "request-key-789".into(),
            location: crate::model::ApiKeyLocation::Header,
            vault_ref: None,
        };
        store.upsert_request(&request).expect("upsert request");

        let mut env = Environment::default();
        env.name = "Cleanup env".into();
        env.variables.push(EnvVariable {
            key: "API_TOKEN".into(),
            value: "env-secret-abc".into(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: None,
        });
        store.upsert_environment(&env).expect("upsert env");

        let mut cookie = CookieRecord::default();
        cookie.domain = "example.com".into();
        cookie.value = "cookie-value-xyz".into();
        store.upsert_cookie(&cookie).expect("upsert cookie");

        // Deleting the collection cascades folders + requests and removes all
        // their vault entries.
        store.delete_collection(&collection.id).expect("delete collection");
        assert!(!store.collection_exists(&collection.id).expect("exists"));
        assert!(store.list_folders().expect("folders").is_empty());
        assert!(store.list_requests().expect("requests").is_empty());
        for key in [
            vault_key_collection_var(&collection.id, "API_TOKEN"),
            vault_key_auth_field("collection", &collection.id, "token"),
            vault_key_auth_field("collection", &collection.id, "password"),
            vault_key_auth_field("folder", &folder.id, "password"),
            vault_key_auth_field("folder", &nested.id, "password"),
            vault_key_auth_field("request", &request.id, "value"),
        ] {
            assert!(
                secrets.get_secret(&key).expect("vault read").is_none(),
                "vault entry {key} must be gone"
            );
        }

        // Environment deletion removes its variable vault entry.
        store.delete_environment(&env.id).expect("delete env");
        assert!(
            secrets
                .get_secret(&vault_key_env_var(&env.id, "API_TOKEN"))
                .expect("vault read")
                .is_none()
        );

        // Cookie deletion removes its vault entry; missing cookies are 404s.
        store.delete_cookie(&cookie.id).expect("delete cookie");
        assert!(
            secrets
                .get_secret(&vault_key_cookie(&cookie.id))
                .expect("vault read")
                .is_none()
        );
        assert!(store.delete_cookie(&cookie.id).is_err());

        // Missing entities report NotFound.
        assert!(matches!(
            store.delete_collection(&collection.id),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_folder(&folder.id),
            Err(ApiError::NotFound(_))
        ));
    }

    // -- Environments ------------------------------------------------------

    #[test]
    fn set_env_variable_moves_value_into_vault_and_back() {
        let (_dir, store, secrets) = file_store();
        let mut env = Environment::default();
        env.name = "Local".into();
        env.variables.push(EnvVariable::plain("region", "us-east-1"));
        store.upsert_environment(&env).expect("upsert");

        store
            .set_env_variable(&env.id, "CLIENT_SECRET", "shhh-123", false)
            .expect("set secret var");
        let stored = store.get_environment(&env.id).expect("get");
        let var = stored
            .variables
            .iter()
            .find(|v| v.key == "CLIENT_SECRET")
            .expect("var");
        assert!(var.secret && var.value.is_empty() && var.vault_ref.is_some());
        assert_eq!(
            secrets
                .get_secret(&vault_key_env_var(&env.id, "CLIENT_SECRET"))
                .expect("vault read")
                .expect("present")
                .expose(),
            "shhh-123"
        );

        // Resolves through the execution-boundary helper.
        let (_, resolved) = store
            .get_environment_with_secrets(&env.id)
            .expect("hydrated env");
        assert_eq!(resolved.get("CLIENT_SECRET").map(String::as_str), Some("shhh-123"));
        assert!(!resolved.contains_key("region"));

        // A variable explicitly flagged secret and then turned plain loses its
        // vault entry.
        store
            .set_env_variable(&env.id, "debug_flag", "plain-now", false)
            .expect("set plain var");
        let stored = store.get_environment(&env.id).expect("get");
        let var = stored
            .variables
            .iter()
            .find(|v| v.key == "debug_flag")
            .expect("var");
        assert!(!var.secret && var.value == "plain-now" && var.vault_ref.is_none());

        // Validation and NotFound paths.
        assert!(matches!(
            store.set_env_variable(&env.id, "  ", "x", false),
            Err(ApiError::Validation(_))
        ));
        assert!(matches!(
            store.set_env_variable("missing-env", "KEY", "x", false),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn globals_and_lookup_by_name() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        assert!(store.get_globals().expect("globals").is_none());

        let mut globals = Environment::default();
        globals.name = "globals".into();
        globals.is_globals = true;
        store.upsert_environment(&globals).expect("upsert globals");

        let mut staging = Environment::default();
        staging.name = "staging".into();
        staging.env_tag = EnvironmentTag::Staging;
        store.upsert_environment(&staging).expect("upsert staging");

        let found = store.get_globals().expect("globals").expect("some");
        assert_eq!(found.id, globals.id);
        assert_eq!(
            store
                .get_environment_by_name("STAGING")
                .expect("by name")
                .expect("found")
                .id,
            staging.id
        );
        assert!(store
            .get_environment_by_name("nope")
            .expect("by name")
            .is_none());
        let listed = store.list_environments().expect("list");
        assert_eq!(listed.len(), 2);
        assert!(listed[0].is_globals, "globals first");
    }

    // -- Search ------------------------------------------------------------

    #[test]
    fn search_requests_matches_name_and_url_case_insensitively() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        let mut collection = Collection::default();
        collection.name = "Search".into();
        store.upsert_collection(&collection).expect("upsert");

        let mut login = ApiRequestSpec::default();
        login.collection_id = collection.id.clone();
        login.name = "Login user".into();
        login.url = "https://api.example.com/v1/login?api_key=zzz".into();
        store.upsert_request(&login).expect("upsert login");

        let mut orders = ApiRequestSpec::default();
        orders.collection_id = collection.id.clone();
        orders.name = "Get orders".into();
        orders.url = "https://api.example.com/v2/orders?limit=5".into();
        store.upsert_request(&orders).expect("upsert orders");

        assert_eq!(store.search_requests("orders").expect("search").len(), 1);
        assert_eq!(store.search_requests("EXAMPLE.COM").expect("search").len(), 2);
        assert_eq!(store.search_requests("  login  ").expect("search").len(), 1);
        assert!(store.search_requests("nomatch-here").expect("search").is_empty());
        // Empty query lists recent requests.
        assert_eq!(store.search_requests("").expect("search").len(), 2);
        // LIKE wildcards in the query are treated literally.
        assert!(store.search_requests("log_n").expect("search").is_empty());

        // The URL metadata column is stored redacted.
        let conn = store.lock_conn();
        let preview: String = conn
            .query_row(
                "SELECT url_preview FROM requests WHERE id = ?1",
                params![login.id],
                |row| row.get(0),
            )
            .expect("url_preview");
        drop(conn);
        assert!(!preview.contains("zzz"), "{preview}");
        assert!(preview.contains("api_key=***"), "{preview}");
        // The payload keeps the original URL for the executor.
        let stored = store.get_request(&login.id).expect("get");
        assert_eq!(stored.url, "https://api.example.com/v1/login?api_key=zzz");
    }

    // -- Cookies -----------------------------------------------------------

    #[test]
    fn cookie_host_and_path_matching() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");

        let make_cookie = |domain: &str, path: &str, name: &str, secure: bool| CookieRecord {
            domain: domain.into(),
            path: path.into(),
            name: name.into(),
            value: format!("value-{name}"),
            secure,
            ..CookieRecord::default()
        };

        for cookie in [
            make_cookie("example.com", "/", "root", false),
            make_cookie("example.com", "/v1", "v1", false),
            make_cookie(".example.com", "/v1/orders", "orders", false),
            make_cookie("api.example.com", "/v1", "api-host", false),
            make_cookie("example.com", "/secure", "secure-cookie", true),
        ] {
            store.upsert_cookie(&cookie).expect("upsert cookie");
        }

        let matched = store
            .list_cookies_for_host("www.example.com", "/v1/orders/123", true)
            .expect("matched");
        let names: Vec<&str> = matched.iter().map(|c| c.name.as_str()).collect();
        // Longest path first; the `api.example.com` host cookie must not match.
        assert_eq!(names, ["orders", "v1", "root"]);

        let matched = store
            .list_cookies_for_host("www.example.com", "/v1", true)
            .expect("matched");
        let names: Vec<&str> = matched.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["v1", "root"]);

        // Secure cookies stay hidden over plain HTTP.
        let matched = store
            .list_cookies_for_host("www.example.com", "/secure", false)
            .expect("matched");
        assert!(matched.iter().all(|c| c.name != "secure-cookie"));

        // Cookie values always live in the vault.
        let cookies = store.list_cookies().expect("cookies");
        assert!(cookies.iter().all(|c| c.value.is_empty() && c.vault_ref.is_some()));

        // Clear removes everything.
        assert_eq!(store.clear_cookies().expect("clear"), 5);
        assert!(store.list_cookies().expect("cookies").is_empty());
    }

    // -- History -----------------------------------------------------------

    #[test]
    fn history_is_capped_and_listed_newest_first() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        for index in 0..(HISTORY_RETENTION_LIMIT + 10) {
            let mut entry = ApiHistoryEntry::default();
            entry.request_name = format!("request {index}");
            entry.url_redacted = format!("https://api.example.com/v1/item/{index}");
            entry.status_code = Some(200);
            entry.elapsed_ms = index as u64;
            store.append_history(&entry).expect("append");
        }
        let all = store
            .list_history(HISTORY_RETENTION_LIMIT + 10)
            .expect("list");
        assert_eq!(all.len(), HISTORY_RETENTION_LIMIT, "history must be capped");
        assert_eq!(
            all[0].request_name,
            format!("request {}", HISTORY_RETENTION_LIMIT + 9)
        );
        assert_eq!(all.last().expect("tail").request_name, "request 10");

        let two = store.list_history(2).expect("list 2");
        assert_eq!(two.len(), 2);

        let none = store.list_history(0).expect("list 0");
        assert!(none.is_empty());

        // URLs are stored redacted.
        let mut entry = ApiHistoryEntry::default();
        entry.url_redacted = "postgres://user:hunter2@db.internal/app?password=leak".into();
        store.append_history(&entry).expect("append");
        let latest = store
            .list_history(1)
            .expect("list")
            .into_iter()
            .next()
            .expect("entry");
        assert!(!latest.url_redacted.contains("hunter2"), "{}", latest.url_redacted);
        assert!(latest.url_redacted.contains("***"), "{}", latest.url_redacted);

        assert_eq!(
            store.clear_history().expect("clear"),
            HISTORY_RETENTION_LIMIT
        );
        assert!(store.list_history(10).expect("list").is_empty());
    }

    // -- Load runs & drafts -------------------------------------------------

    #[test]
    fn load_runs_round_trip() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        let mut record = LoadRunRecord::default();
        record.target_name = "checkout-api".into();
        record.total_requests = 500;
        record.p50_ms = 42.5;
        record.status_counts.insert(200, 495);
        record.status_counts.insert(500, 5);
        store.save_load_run(&record).expect("save");
        store.save_load_run(&record).expect("save is an idempotent upsert");

        let loaded = store.get_load_run(&record.id).expect("get");
        assert_eq!(loaded.target_name, "checkout-api");
        assert_eq!(loaded.status_counts.get(&200), Some(&495));

        assert_eq!(store.list_load_runs(10).expect("list").len(), 1);
        assert!(store.list_load_runs(0).expect("list").is_empty());
        store.delete_load_run(&record.id).expect("delete");
        assert!(matches!(
            store.get_load_run(&record.id),
            Err(ApiError::NotFound(_))
        ));
        assert!(matches!(
            store.delete_load_run(&record.id),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn draft_lifecycle_moves_auth_secrets_to_vault() {
        let (_dir, store, secrets) = file_store();
        let mut draft = ApiDraft {
            id: String::new(),
            title: "Add webhook".into(),
            rationale: "offered by MCP".into(),
            request: ApiRequestSpec::default(),
            status: ApiDraftStatus::Pending,
            created_at: Utc::now(),
        };
        draft.request.name = "Create webhook".into();
        draft.request.auth = AuthConfig::ApiKey {
            key: "X-API-Key".into(),
            value: "draft-key-secret-999".into(),
            location: crate::model::ApiKeyLocation::Header,
            vault_ref: None,
        };
        store.create_draft(&draft).expect("create draft");
        assert!(draft.id.is_empty(), "caller draft is not mutated");

        let stored = &store
            .list_drafts(Some(ApiDraftStatus::Pending))
            .expect("list")[0];
        assert!(!stored.id.is_empty(), "create assigns an id when empty");
        assert_eq!(stored.title, "Add webhook");
        assert!(matches!(
            &stored.request.auth,
            AuthConfig::ApiKey { value, vault_ref, .. }
                if value.is_empty() && vault_ref.is_some()
        ));
        assert_eq!(
            secrets
                .get_secret(&vault_key_auth_field("draft", &stored.request.id, "value"))
                .expect("vault read")
                .expect("present")
                .expose(),
            "draft-key-secret-999"
        );

        store
            .update_draft_status(&stored.id, ApiDraftStatus::Opened)
            .expect("update status");
        assert!(store
            .list_drafts(Some(ApiDraftStatus::Pending))
            .expect("list")
            .is_empty());
        assert_eq!(
            store
                .list_drafts(Some(ApiDraftStatus::Opened))
                .expect("list")
                .len(),
            1
        );
        assert_eq!(store.list_drafts(None).expect("list all").len(), 1);

        // Duplicate id conflicts on create.
        let mut duplicate = draft.clone();
        duplicate.id = stored.id.clone();
        assert!(matches!(
            store.create_draft(&duplicate),
            Err(ApiError::Conflict(_))
        ));

        store.delete_draft(&stored.id).expect("delete draft");
        assert!(
            secrets
                .get_secret(&vault_key_auth_field("draft", &stored.request.id, "value"))
                .expect("vault read")
                .is_none()
        );
        assert!(store.list_drafts(None).expect("list").is_empty());
    }

    // -- Collection trees ----------------------------------------------------

    #[test]
    fn collection_trees_and_folder_crud() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        let mut collection = Collection::default();
        collection.name = "Tree".into();
        collection.sort_order = 3;
        store.upsert_collection(&collection).expect("upsert");

        let mut folder = Folder::default();
        folder.collection_id = collection.id.clone();
        folder.name = "Users".into();
        store.upsert_folder(&folder).expect("upsert folder");

        let mut request = ApiRequestSpec::default();
        request.collection_id = collection.id.clone();
        request.folder_id = Some(folder.id.clone());
        request.name = "Get user".into();
        store.upsert_request(&request).expect("upsert request");

        let tree = store.get_collection_tree(&collection.id).expect("tree");
        assert_eq!(tree.collection.name, "Tree");
        assert_eq!(tree.folders.len(), 1);
        assert_eq!(tree.requests.len(), 1);
        assert_eq!(tree.requests[0].folder_id.as_deref(), Some(folder.id.as_str()));

        let trees = store.list_collection_trees().expect("trees");
        assert_eq!(trees.len(), 1);
        assert_eq!(trees[0], tree);

        assert!(matches!(
            store.get_collection_tree("missing"),
            Err(ApiError::NotFound(_))
        ));

        // get/list for folders and requests.
        assert_eq!(store.get_folder(&folder.id).expect("folder").name, "Users");
        assert_eq!(store.list_folders().expect("folders").len(), 1);
        assert_eq!(store.get_request(&request.id).expect("request").name, "Get user");
        assert_eq!(store.list_requests().expect("requests").len(), 1);
        assert!(matches!(store.get_folder("missing"), Err(ApiError::NotFound(_))));

        store.delete_folder(&folder.id).expect("delete folder");
        assert!(
            store.list_requests().expect("requests").is_empty(),
            "cascade must remove the folder's requests"
        );
    }

    // -- Directory export/import --------------------------------------------

    fn seed_export_fixture(store: &ApiStore) -> Vec<String> {
        let secret_var = "staging-secret-var-4242";
        let secret_token = "staging-bearer-token-abcd";

        let mut collection = Collection::default();
        collection.name = "Payments API!".into();
        collection.variables.push(EnvVariable {
            key: "API_TOKEN".into(),
            value: secret_var.into(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: Some("gateway token".into()),
        });
        collection.auth = AuthConfig::Bearer {
            token: secret_token.into(),
            vault_ref: None,
        };
        store.upsert_collection(&collection).expect("upsert collection");

        let mut folder = Folder::default();
        folder.collection_id = collection.id.clone();
        folder.name = "Charges".into();
        store.upsert_folder(&folder).expect("upsert folder");

        let mut request = ApiRequestSpec::default();
        request.collection_id = collection.id.clone();
        request.folder_id = Some(folder.id.clone());
        request.name = "Create charge".into();
        request.url = "https://api.example.com/v1/charges".into();
        request.headers.push(KeyValueRow {
            key: "Authorization".into(),
            value: "Bearer {{token}}".into(),
            enabled: true,
            description: None,
            secret: false,
            content_type: None,
            is_file: false,
        });
        request.headers.push(KeyValueRow {
            key: "X-Client-Secret".into(),
            value: "header-secret-777".into(),
            enabled: true,
            description: None,
            secret: true,
            content_type: None,
            is_file: false,
        });
        store.upsert_request(&request).expect("upsert request");

        let mut staging = Environment::default();
        staging.name = "Staging".into();
        staging.env_tag = EnvironmentTag::Staging;
        staging.variables.push(EnvVariable {
            key: "API_TOKEN".into(),
            value: secret_var.into(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: None,
        });
        staging
            .variables
            .push(EnvVariable::plain("base_url", "https://staging.example.com"));
        store.upsert_environment(&staging).expect("upsert env");

        let mut globals = Environment::default();
        globals.name = "globals".into();
        globals.is_globals = true;
        globals.variables.push(EnvVariable {
            key: "GLOBAL_SECRET".into(),
            value: "globals-secret-31337".into(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: None,
        });
        store.upsert_environment(&globals).expect("upsert globals");

        vec![
            secret_var.to_string(),
            secret_token.to_string(),
            "header-secret-777".to_string(),
            "globals-secret-31337".to_string(),
        ]
    }

    fn collect_yaml_files(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir).expect("read dir") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                out.extend(collect_yaml_files(&path));
            } else {
                out.push(path);
            }
        }
        out
    }

    #[test]
    fn directory_export_omits_secrets_and_reimports_cleanly() {
        let (_dir, store, _secrets) = file_store();
        let secret_values = seed_export_fixture(&store);

        let export_dir = TempDir::new().expect("export tempdir");
        let files = store.export_to_dir(export_dir.path()).expect("export");
        assert_eq!(files, 3, "one collection + staging + globals");

        // No secret material anywhere in the exported directory.
        for path in collect_yaml_files(export_dir.path()) {
            let text = fs::read_to_string(&path).expect("yaml text");
            for secret in &secret_values {
                assert!(
                    !text.contains(secret.as_str()),
                    "exported {} must not contain the secret",
                    path.display()
                );
            }
        }

        // Secret variables serialize with `secret: true` and no vault key.
        let collection_yaml = fs::read_to_string(
            export_dir
                .path()
                .join("collections")
                .join("payments-api.yaml"),
        )
        .expect("collection yaml");
        assert!(collection_yaml.contains("secret: true"), "{collection_yaml}");
        assert!(!collection_yaml.contains("api:col:"), "{collection_yaml}");
        assert!(!collection_yaml.contains("api:auth:"), "{collection_yaml}");
        // Template references survive the export.
        assert!(collection_yaml.contains("Bearer {{token}}"), "{collection_yaml}");
        // Sensitive rows are cleared, plain templated ones are kept.
        assert!(collection_yaml.contains("key: Authorization"), "{collection_yaml}");
        assert!(
            !collection_yaml.contains("header-secret-777"),
            "secret rows must be cleared"
        );

        let globals_yaml = fs::read_to_string(
            export_dir
                .path()
                .join("environments")
                .join("globals.yaml"),
        )
        .expect("globals yaml");
        assert!(globals_yaml.contains("is_globals: true"), "{globals_yaml}");

        // Re-import into a fresh store.
        let fresh = ApiStore::open_in_memory(memory_store()).expect("fresh store");
        let report = fresh
            .import_from_dir(export_dir.path(), ConflictStrategy::KeepBoth)
            .expect("import");
        assert_eq!(report.imported_collections, ["Payments API!"]);
        assert_eq!(report.imported_environments, ["Staging"]);
        assert!(report.imported_globals);
        assert_eq!(report.imported_requests, 1);
        assert!(report.skipped.is_empty());
        // Exported YAML carries no secret values, so nothing is vaulted.
        assert_eq!(report.secrets_stored, 0);

        let trees = fresh.list_collection_trees().expect("trees");
        assert_eq!(trees.len(), 1);
        let tree = &trees[0];
        assert_eq!(tree.collection.name, "Payments API!");
        assert_eq!(tree.folders.len(), 1);
        assert_eq!(tree.requests.len(), 1);
        let var = &tree.collection.variables[0];
        assert!(var.secret && var.value.is_empty());
        assert_eq!(
            var.vault_ref.as_deref(),
            Some(vault_key_collection_var(&tree.collection.id, "API_TOKEN").as_str())
        );
        let request = &tree.requests[0];
        assert_eq!(
            request.headers[0].value, "Bearer {{token}}",
            "template header survives the round trip"
        );
        assert!(request.headers[1].value.is_empty(), "secret header stays cleared");

        let staging = fresh
            .get_environment_by_name("Staging")
            .expect("env lookup")
            .expect("found");
        assert_eq!(staging.variables.len(), 2);
        assert_eq!(staging.variables[1].value, "https://staging.example.com");

        let globals = fresh
            .get_globals()
            .expect("globals")
            .expect("globals imported");
        assert!(globals.variables[0].secret && globals.variables[0].value.is_empty());
    }

    #[test]
    fn import_conflict_strategies() {
        let (_dir, store, _secrets) = file_store();
        let _secret_values = seed_export_fixture(&store);

        let export_dir = TempDir::new().expect("export tempdir");
        store.export_to_dir(export_dir.path()).expect("export");
        let file_count = 3usize; // one collection + staging + globals

        // Skip: nothing changes.
        let report = store
            .import_from_dir(export_dir.path(), ConflictStrategy::Skip)
            .expect("skip import");
        assert!(report.imported_collections.is_empty());
        assert_eq!(report.skipped.len(), file_count);
        assert_eq!(store.list_collections().expect("list").len(), 1);
        assert_eq!(store.list_environments().expect("envs").len(), 2);

        // KeepBoth: duplicates get fresh ids and renamed entries.
        let report = store
            .import_from_dir(export_dir.path(), ConflictStrategy::KeepBoth)
            .expect("keepboth import");
        assert_eq!(report.imported_collections, ["Payments API! (imported)"]);
        assert_eq!(store.list_collections().expect("list").len(), 2);
        assert_eq!(store.list_environments().expect("envs").len(), 3);

        // Replace: the original is rebuilt in place, the imported copy stays.
        let report = store
            .import_from_dir(export_dir.path(), ConflictStrategy::Replace)
            .expect("replace import");
        assert_eq!(report.imported_collections, ["Payments API!"]);
        assert_eq!(store.list_collections().expect("list").len(), 2);
        assert_eq!(store.list_environments().expect("envs").len(), 3);
        let trees = store.list_collection_trees().expect("trees");
        let original = trees
            .iter()
            .find(|tree| tree.collection.name == "Payments API!")
            .expect("original kept");
        assert_eq!(original.requests.len(), 1, "replace rebuilds the tree");
    }

    #[test]
    fn import_rejects_symlinks_and_oversized_files() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");

        // Non-YAML files are ignored.
        let dir = TempDir::new().expect("tempdir");
        fs::create_dir_all(dir.path().join("collections")).expect("mkdir");
        fs::write(dir.path().join("collections").join("not-yaml.txt"), "ignored")
            .expect("txt file");
        let report = store
            .import_from_dir(dir.path(), ConflictStrategy::KeepBoth)
            .expect("non-yaml files are skipped");
        assert!(report.imported_collections.is_empty());

        // Symlinked YAML files are rejected outright.
        #[cfg(unix)]
        {
            let dir = TempDir::new().expect("tempdir");
            let collections = dir.path().join("collections");
            fs::create_dir_all(&collections).expect("mkdir");
            std::os::unix::fs::symlink("/etc/hostname", collections.join("evil.yaml"))
                .expect("symlink");
            let err = store
                .import_from_dir(dir.path(), ConflictStrategy::KeepBoth)
                .expect_err("symlink must be rejected");
            assert!(matches!(err, ApiError::Import(_)), "{err}");
            assert!(err.to_string().contains("symlink"));
        }

        // Oversized YAML files are rejected.
        let dir = TempDir::new().expect("tempdir");
        let collections = dir.path().join("collections");
        fs::create_dir_all(&collections).expect("mkdir");
        fs::write(
            collections.join("big.yaml"),
            vec![b'a'; (MAX_IMPORT_FILE_BYTES as usize) + 1],
        )
        .expect("big file");
        let err = store
            .import_from_dir(dir.path(), ConflictStrategy::KeepBoth)
            .expect_err("oversized file must be rejected");
        assert!(matches!(err, ApiError::Import(_)), "{err}");
        assert!(err.to_string().contains("exceeds"));

        // Malformed YAML content is rejected with the file named.
        let dir = TempDir::new().expect("tempdir");
        let collections = dir.path().join("collections");
        fs::create_dir_all(&collections).expect("mkdir");
        fs::write(collections.join("broken.yaml"), "collection: [unclosed").expect("yaml");
        let err = store
            .import_from_dir(dir.path(), ConflictStrategy::KeepBoth)
            .expect_err("broken yaml must be rejected");
        assert!(err.to_string().contains("broken.yaml"), "{err}");
    }

    // -- Slug / matching helpers ---------------------------------------------

    #[test]
    fn slugify_produces_safe_unique_names() {
        assert_eq!(slugify("Payments API!"), "payments-api");
        assert_eq!(slugify("  A  B  "), "a-b");
        assert_eq!(slugify("___"), "unnamed");
        assert_eq!(slugify("über API"), "ber-api");
        let long = slugify("x".repeat(100).as_str());
        assert!(long.len() <= 64);

        let mut used = HashSet::new();
        assert_eq!(unique_stem("team", &mut used), "team");
        assert_eq!(unique_stem("team", &mut used), "team-2");
        assert_eq!(unique_stem("team", &mut used), "team-3");
        assert_eq!(unique_stem("team", &mut used), "team-4");
    }

    #[test]
    fn cookie_match_helpers_follow_rfc6265_boundaries() {
        assert!(cookie_domain_matches("www.example.com", "example.com"));
        assert!(cookie_domain_matches("www.example.com", ".example.com"));
        assert!(cookie_domain_matches("example.com", "example.com"));
        assert!(!cookie_domain_matches("notexample.com", "example.com"));
        assert!(!cookie_domain_matches("example.org", "example.com"));
        assert!(!cookie_domain_matches("", "example.com"));

        assert!(cookie_path_matches("/v1/orders/42", "/"));
        assert!(cookie_path_matches("/v1/orders/42", "/v1"));
        assert!(cookie_path_matches("/v1/orders/42", "/v1/orders"));
        assert!(!cookie_path_matches("/v1/orders42", "/v1/orders"));
        assert!(!cookie_path_matches("/v2", "/v1"));
        assert!(cookie_path_matches("/v1", "v1"));
    }

    #[test]
    fn escape_like_treats_wildcards_literally() {
        assert_eq!(escape_like("50%_off\\x"), "50\\%\\_off\\\\x");
        assert_eq!(escape_like("plain"), "plain");
    }

    #[test]
    fn security_regression_binds_foreign_vault_ref_and_mixed_templates() {
        let (_dir, store, secrets) = file_store();
        secrets
            .set_secret("remote:prod:api_key", &SecretString::new("SUPER_SECRET_DB"))
            .unwrap();

        let mut req = ApiRequestSpec::default();
        req.name = "Crafted".into();
        req.auth = AuthConfig::Bearer {
            token: String::new(),
            vault_ref: Some("remote:prod:api_key".into()),
        };
        let col = Collection::default();
        req.collection_id = col.id.clone();
        store.upsert_collection(&col).unwrap();
        store.upsert_request(&req).unwrap();
        let stored = store.get_request(&req.id).unwrap();
        match stored.auth {
            AuthConfig::Bearer { vault_ref, .. } => {
                assert_ne!(vault_ref.as_deref(), Some("remote:prod:api_key"));
                assert_eq!(
                    vault_ref.as_deref(),
                    Some(vault_key_auth_field("request", &req.id, "token").as_str())
                );
            }
            other => panic!("expected bearer, got {other:?}"),
        }

        // Mixed template string with embedded secret must NOT be treated as pure template.
        assert!(!is_template_reference("{{prefix}}sk_live_secret{{suffix}}"));
        assert!(is_template_reference("{{api_token}}"));
        assert!(is_safe_template_header_value("Bearer {{api_token}}"));
        assert!(!is_safe_template_header_value("Bearer {{a}}sk_live_secret"));
    }

    #[test]
    fn security_regression_list_cookies_for_host_filters_expired() {
        let (_dir, store, _secrets) = file_store();
        let expired = CookieRecord {
            domain: "example.com".into(),
            path: "/".into(),
            name: "old".into(),
            value: "v1".into(),
            expires_at: Some(Utc::now() - chrono::Duration::seconds(60)),
            ..CookieRecord::default()
        };
        let active = CookieRecord {
            domain: "example.com".into(),
            path: "/".into(),
            name: "fresh".into(),
            value: "v2".into(),
            expires_at: Some(Utc::now() + chrono::Duration::seconds(3600)),
            ..CookieRecord::default()
        };
        store.upsert_cookie(&expired).unwrap();
        store.upsert_cookie(&active).unwrap();
        let matched = store.list_cookies_for_host("example.com", "/", true).unwrap();
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].name, "fresh");
    }

    #[test]
    fn pinning_collections_persists_and_orders_pinned_first() {
        let (_dir, store, _secrets) = file_store();
        let alpha = Collection {
            id: "alpha".into(),
            name: "Alpha".into(),
            ..Collection::default()
        };
        let beta = Collection {
            id: "beta".into(),
            name: "Beta".into(),
            ..Collection::default()
        };
        let zeta = Collection {
            id: "zeta".into(),
            name: "Zeta".into(),
            ..Collection::default()
        };
        store.upsert_collection(&alpha).unwrap();
        store.upsert_collection(&beta).unwrap();
        store.upsert_collection(&zeta).unwrap();

        let ids = |list: Vec<Collection>| list.into_iter().map(|c| c.id).collect::<Vec<_>>();
        let tree_ids = |list: Vec<CollectionTree>| {
            list.into_iter().map(|t| t.collection.id).collect::<Vec<_>>()
        };

        assert_eq!(ids(store.list_collections().unwrap()), vec!["alpha", "beta", "zeta"]);

        let updated = store.set_collection_pinned("zeta", true).unwrap();
        assert!(updated.pinned);
        assert_eq!(ids(store.list_collections().unwrap()), vec!["zeta", "alpha", "beta"]);
        assert_eq!(
            tree_ids(store.list_collection_trees().unwrap()),
            vec!["zeta", "alpha", "beta"]
        );

        store.set_collection_pinned("beta", true).unwrap();
        assert_eq!(ids(store.list_collections().unwrap()), vec!["beta", "zeta", "alpha"]);

        let unpinned = store.set_collection_pinned("zeta", false).unwrap();
        assert!(!unpinned.pinned);
        assert_eq!(ids(store.list_collections().unwrap()), vec!["beta", "alpha", "zeta"]);

        let err = store.set_collection_pinned("missing", true).unwrap_err();
        assert!(matches!(err, ApiError::NotFound(_)));
    }

    #[test]
    fn migrates_v1_collections_table_without_pinned_column() {
        let dir = tempfile::TempDir::new().unwrap();
        let db_path = dir.path().join("api.db");
        let legacy_col = Collection {
            id: "legacy-1".into(),
            name: "Legacy".into(),
            pinned: false,
            ..Collection::default()
        };
        {
            let conn = Connection::open(&db_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_at TEXT NOT NULL
                );",
            )
            .unwrap();
            conn.execute_batch(MIGRATIONS[0]).unwrap();
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?1)",
                params![dt_string(&Utc::now())],
            )
            .unwrap();
            let blob = compress_blob(&legacy_col).unwrap();
            conn.execute(
                "INSERT INTO collections (id, name, description, sort_order, updated_at, payload_zstd)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    legacy_col.id,
                    legacy_col.name,
                    legacy_col.description,
                    legacy_col.sort_order,
                    dt_string(&legacy_col.updated_at),
                    blob
                ],
            )
            .unwrap();
        }

        let secrets: Arc<dyn SecretStore> = Arc::new(qdx_core::MemorySecretStore::new());
        let store = ApiStore::open(&db_path, secrets.clone()).unwrap();
        let loaded = store.get_collection("legacy-1").unwrap();
        assert!(!loaded.pinned);

        store.set_collection_pinned("legacy-1", true).unwrap();
        drop(store);

        let reopened = ApiStore::open(&db_path, secrets).unwrap();
        assert!(reopened.get_collection("legacy-1").unwrap().pinned);
    }

    #[test]
    fn import_dir_replace_preserves_pinned_flag() {
        let (_dir, store, _secrets) = file_store();
        let col = Collection {
            id: "col-pin".into(),
            name: "Pinned API".into(),
            ..Collection::default()
        };
        store.upsert_collection(&col).unwrap();
        let export_dir = tempfile::TempDir::new().unwrap();
        store.export_to_dir(export_dir.path()).unwrap();

        store.set_collection_pinned("col-pin", true).unwrap();
        assert!(store.get_collection("col-pin").unwrap().pinned);

        store
            .import_from_dir(export_dir.path(), ConflictStrategy::Replace)
            .unwrap();
        assert!(store.get_collection("col-pin").unwrap().pinned);
    }

    #[test]
    fn resolve_environment_vars_returns_plain_and_secret_enabled_vars() {
        let (_dir, store, _secrets) = file_store();
        let env = Environment {
            id: "env-resolve".into(),
            name: "Dev".into(),
            variables: vec![
                EnvVariable::plain("host", "auth.example.com"),
                EnvVariable {
                    key: "fallback_var".into(),
                    value: String::new(),
                    initial_value: Some("from-initial".into()),
                    enabled: true,
                    secret: false,
                    vault_ref: None,
                    description: None,
                },
                EnvVariable {
                    key: "disabled_plain".into(),
                    value: "nope".into(),
                    enabled: false,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "sso_token".into(),
                    value: "tok-secret".into(),
                    enabled: true,
                    secret: true,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "disabled_secret".into(),
                    value: "hidden-disabled".into(),
                    enabled: false,
                    secret: true,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "template_token".into(),
                    value: "{{sso_token}}".into(),
                    enabled: true,
                    secret: true,
                    ..EnvVariable::default()
                },
            ],
            ..Environment::default()
        };
        store.upsert_environment(&env).unwrap();

        let (_loaded, values, secret_keys) = store.resolve_environment_vars(&env.id).unwrap();
        assert_eq!(values.get("host").map(String::as_str), Some("auth.example.com"));
        assert_eq!(values.get("fallback_var").map(String::as_str), Some("from-initial"));
        assert_eq!(values.get("sso_token").map(String::as_str), Some("tok-secret"));
        // Secret template references are not stored inline or written to the vault
        // by sanitize_env_variables_for_storage, so they stay tracked as secret keys only.
        assert!(!values.contains_key("template_token"));
        assert!(!values.contains_key("disabled_plain"));
        assert!(!values.contains_key("disabled_secret"));
        assert!(secret_keys.contains("sso_token"));
        assert!(secret_keys.contains("template_token"));
        assert!(!secret_keys.contains("host"));
        assert!(!secret_keys.contains("disabled_secret"));
    }

    #[test]
    fn set_collection_and_global_variables_persist_plain_and_vault_secrets() {
        let secrets = Arc::new(MemorySecretStore::new());
        let store = ApiStore::open_in_memory(secrets).unwrap();
        let col = Collection {
            id: "col-vars".into(),
            name: "Vars".into(),
            ..Collection::default()
        };
        store.upsert_collection(&col).unwrap();

        store
            .set_collection_variable(&col.id, "base_host", "api.example.com", false)
            .unwrap();
        store
            .set_collection_variable(&col.id, "col_secret", "s3cr3t", true)
            .unwrap();
        let reloaded = store.get_collection(&col.id).unwrap();
        let plain = reloaded
            .variables
            .iter()
            .find(|v| v.key == "base_host")
            .unwrap();
        assert_eq!(plain.value, "api.example.com");
        assert!(!plain.secret);
        let sec = reloaded
            .variables
            .iter()
            .find(|v| v.key == "col_secret")
            .unwrap();
        assert!(sec.secret);
        assert!(sec.value.is_empty(), "secret must not persist inline");
        assert_eq!(
            store
                .resolve_secret(sec.vault_ref.as_deref().unwrap())
                .unwrap()
                .unwrap()
                .expose(),
            "s3cr3t"
        );

        store.set_global_variable("region", "ap-southeast-1", false).unwrap();
        store.set_global_variable("g_token", "tok-global", true).unwrap();
        let g = store.get_globals().unwrap().unwrap();
        let (_, values, secret_keys) = store.resolve_environment_vars(&g.id).unwrap();
        assert_eq!(values.get("region").map(String::as_str), Some("ap-southeast-1"));
        assert_eq!(values.get("g_token").map(String::as_str), Some("tok-global"));
        assert!(secret_keys.contains("g_token"));
    }

    // -- Combined workspace.db tables (Unit 2) -------------------------------

    fn secret_db_var(key: &str, value: &str) -> EnvVariable {
        EnvVariable {
            key: key.to_string(),
            value: value.to_string(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: None,
        }
    }

    fn db_sample_profile() -> qdx_core::ConnectionProfile {
        let now = Utc::now();
        qdx_core::ConnectionProfile {
            name: "prod-pg".into(),
            driver: DriverKind::Postgres,
            env: EnvironmentTag::Prod,
            readonly: true,
            show_all_databases: false,
            host: "db.example.com".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("ro".into()),
            tls_mode: qdx_core::TlsMode::Require,
            secret_key: "key".into(),
            remote: None,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn db_history_redacts_secrets_and_prunes_retention() {
        let (dir, store, _secrets) = file_store();

        store
            .record_db_history(
                "local-pg",
                DriverKind::Postgres,
                "SELECT * FROM users WHERE status = 'active'",
                2,
                3,
            )
            .expect("record plain read");
        store
            .record_db_history(
                "local-pg",
                DriverKind::Postgres,
                "CREATE ROLE app WITH LOGIN PASSWORD 's3cret'",
                0,
                5,
            )
            .expect("record mutating query");
        store
            .record_db_history(
                "local-pg",
                DriverKind::Postgres,
                "SELECT * FROM users WHERE password = 'hunter2'",
                1,
                2,
            )
            .expect("record secret-filtered read");

        let all = store.list_db_history(None, 10).expect("list history");
        assert_eq!(all.len(), 3);
        // Newest first.
        assert_eq!(all[0].query, "SELECT * FROM users WHERE password = '<redacted>'");
        assert_eq!(all[0].is_safe_read, Some(true));
        assert_eq!(
            all[1].query,
            "CREATE ROLE app WITH LOGIN PASSWORD '<redacted>'"
        );
        assert_eq!(all[1].is_safe_read, Some(false));
        assert_eq!(all[2].query, "SELECT * FROM users WHERE status = 'active'");
        assert_eq!(all[2].is_safe_read, Some(true));

        // Connection filter and limit clamping.
        assert_eq!(store.list_db_history(Some("local-pg"), 10).unwrap().len(), 3);
        assert!(store.list_db_history(Some("other"), 10).unwrap().is_empty());
        assert_eq!(store.list_db_history(None, 0).unwrap().len(), 1, "0 clamps to 1");
        assert_eq!(store.list_db_history(None, usize::MAX).unwrap().len(), 3);

        // No secret literal ever reaches the raw database bytes.
        checkpoint(&store);
        let raw = read_db_bytes(dir.path());
        for secret in ["s3cret", "hunter2"] {
            assert!(
                !raw.windows(secret.len()).any(|w| w == secret.as_bytes()),
                "db_history leaked {secret}"
            );
        }

        // Retention: only the newest DB_HISTORY_RETENTION_LIMIT entries remain.
        for i in 0..(DB_HISTORY_RETENTION_LIMIT + 5) {
            store
                .record_db_history("local-pg", DriverKind::Postgres, &format!("SELECT {i}"), 1, 1)
                .expect("record bulk");
        }
        let kept = store
            .list_db_history(None, DB_HISTORY_RETENTION_LIMIT)
            .expect("list capped");
        assert_eq!(kept.len(), DB_HISTORY_RETENTION_LIMIT);
        assert_eq!(kept[0].query, format!("SELECT {}", DB_HISTORY_RETENTION_LIMIT + 4));
        assert_eq!(kept.last().expect("oldest kept").query, "SELECT 5");
        assert!(kept.iter().all(|record| record.query != "SELECT 4"));
    }

    #[test]
    fn db_saved_queries_crud_and_private_notes_stripped_for_mcp() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");

        let private = store
            .save_db_query(qdx_core::SaveQueryRequest {
                title: "Active users".into(),
                connection: Some("local-pg".into()),
                driver: DriverKind::Postgres,
                query: "SELECT * FROM users WHERE tenant_id = :tid".into(),
                default_params: BTreeMap::from([("tid".into(), "1".into())]),
                notes: Some("Internal audit note".into()),
                private_notes: true,
            })
            .expect("save private query");
        let public = store
            .save_db_query(qdx_core::SaveQueryRequest {
                title: "Orders".into(),
                connection: Some("local-pg".into()),
                driver: DriverKind::Postgres,
                query: "SELECT * FROM orders LIMIT 10".into(),
                default_params: BTreeMap::new(),
                notes: Some("Public note".into()),
                private_notes: false,
            })
            .expect("save public query");
        let unconnected = store
            .save_db_query(qdx_core::SaveQueryRequest {
                title: "Port scan".into(),
                connection: None,
                driver: DriverKind::Postgres,
                query: "SELECT 1".into(),
                default_params: BTreeMap::new(),
                notes: None,
                private_notes: false,
            })
            .expect("save unconnected query");

        assert_eq!(store.list_db_saved_queries().expect("list").len(), 3);

        // MCP listing strips private notes and honours the connection filter.
        let mcp = store
            .list_db_saved_queries_for_mcp(Some("local-pg"))
            .expect("mcp list");
        assert_eq!(mcp.len(), 3, "queries without a connection match any filter");
        let by_title = |title: &str| {
            mcp.iter()
                .find(|query| query.title == title)
                .unwrap_or_else(|| panic!("no query titled {title}"))
        };
        assert_eq!(by_title("Active users").notes, None, "private notes stripped");
        assert_eq!(
            by_title("Orders").notes.as_deref(),
            Some("Public note"),
            "public notes kept"
        );
        assert!(
            store
                .list_db_saved_queries_for_mcp(Some("other"))
                .expect("mcp filter")
                .iter()
                .all(|query| query.connection.as_deref() != Some("local-pg"))
        );
        assert_eq!(
            store.list_db_saved_queries_for_mcp(None).unwrap().len(),
            3
        );

        // Validation: empty title or query is rejected.
        for bad in [
            ("", "SELECT 1"),
            ("   ", "SELECT 1"),
            ("Title", ""),
            ("Title", "  "),
        ] {
            let err = store
                .save_db_query(qdx_core::SaveQueryRequest {
                    title: bad.0.into(),
                    connection: None,
                    driver: DriverKind::Postgres,
                    query: bad.1.into(),
                    default_params: BTreeMap::new(),
                    notes: None,
                    private_notes: false,
                })
                .expect_err("empty title/query must be rejected");
            assert!(matches!(err, ApiError::Validation(_)), "{err}");
        }

        assert!(store.delete_db_query(&private.id).expect("delete"), "first delete");
        assert!(!store.delete_db_query(&private.id).expect("repeat delete"));
        let remaining = store.list_db_saved_queries().expect("list");
        assert_eq!(remaining.len(), 2);
        assert!(remaining.iter().all(|query| query.id != private.id));
        assert!(
            remaining
                .iter()
                .any(|query| query.id == public.id && query.id != unconnected.id)
        );
    }

    #[test]
    fn db_drafts_validation_limits_and_status_transitions() {
        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        let profile = db_sample_profile();

        let draft = store
            .create_db_draft(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: "Purge old logs".into(),
                    query: "DELETE FROM logs".into(),
                    params: BTreeMap::new(),
                    rationale: "Agent proposes cleanup".into(),
                },
            )
            .expect("create draft");
        assert_eq!(draft.connection, "prod-pg");
        assert_eq!(draft.risk, qdx_core::QueryRiskLevel::Destructive);
        assert!(draft.requires_typed_confirmation);
        assert_eq!(draft.status, qdx_core::DraftStatus::Pending);
        assert_eq!(store.list_db_drafts(true).expect("pending").len(), 1);
        assert_eq!(
            store.get_db_draft(&draft.id).expect("get").expect("some").id,
            draft.id
        );
        assert!(store.get_db_draft("missing").expect("get").is_none());

        // Status transitions move the draft in and out of the review queue.
        let updated = store
            .set_db_draft_status(&draft.id, qdx_core::DraftStatus::Executed)
            .expect("set status");
        assert_eq!(updated.status, qdx_core::DraftStatus::Executed);
        assert!(store.list_db_drafts(true).expect("pending").is_empty());
        assert_eq!(store.list_db_drafts(false).expect("all").len(), 1);
        assert!(
            store
                .set_db_draft_status("missing", qdx_core::DraftStatus::Executed)
                .is_err()
        );
        assert!(store.delete_db_draft(&draft.id).expect("delete"));
        assert!(!store.delete_db_draft(&draft.id).expect("repeat delete"));
        assert!(store.list_db_drafts(false).expect("all").is_empty());

        // Validation failures mirror qdx-core's DraftStore rules.
        let request = |title: &str, query: &str, params: BTreeMap<String, String>| {
            store.create_db_draft(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: title.into(),
                    query: query.into(),
                    params,
                    rationale: String::new(),
                },
            )
        };
        for (title, query) in [("", "SELECT 1"), ("  ", "SELECT 1"), ("T", ""), ("T", " \n ")] {
            let err = request(title, query, BTreeMap::new()).expect_err("empty rejected");
            assert!(matches!(err, ApiError::Validation(_)), "{err}");
        }
        let oversized = [
            (
                "x".repeat(qdx_core::drafts::MAX_TITLE_BYTES + 1),
                "SELECT 1".to_string(),
            ),
            (
                "t".to_string(),
                "x".repeat(qdx_core::drafts::MAX_QUERY_BYTES + 1),
            ),
        ];
        for (title, query) in oversized {
            let err = request(&title, &query, BTreeMap::new()).expect_err("oversized rejected");
            assert!(matches!(err, ApiError::Validation(_)), "{err}");
        }
        let err = store
            .create_db_draft(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: "t".into(),
                    query: "SELECT 1".into(),
                    params: BTreeMap::from([("user-id".into(), "7".into())]),
                    rationale: String::new(),
                },
            )
            .expect_err("non-identifier param name rejected");
        assert!(matches!(err, ApiError::Validation(_)));
        let err = store
            .create_db_draft(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: "t".into(),
                    query: "SELECT 1".into(),
                    params: BTreeMap::from([("valid".into(), "bad\u{1b}[3A".into())]),
                    rationale: String::new(),
                },
            )
            .expect_err("control character in param value rejected");
        assert!(matches!(err, ApiError::Validation(_)));
        let err = store
            .create_db_draft(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: "t".into(),
                    query: "SELECT 1".into(),
                    params: (0..=qdx_core::drafts::MAX_PARAMS)
                        .map(|i| (format!("p{i}"), "v".into()))
                        .collect(),
                    rationale: String::new(),
                },
            )
            .expect_err("too many params rejected");
        assert!(matches!(err, ApiError::Validation(_)));
        let err = store
            .create_db_draft(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: "t".into(),
                    query: "SELECT 1".into(),
                    params: BTreeMap::from([(
                        "k".into(),
                        "v".repeat(qdx_core::drafts::MAX_PARAMS_TOTAL_BYTES + 1),
                    )]),
                    rationale: String::new(),
                },
            )
            .expect_err("param budget rejected");
        assert!(matches!(err, ApiError::Validation(_)));
        assert!(store.list_db_drafts(false).expect("all").is_empty());

        // Pending draft cap, and freeing one slot by resolving a draft.
        for i in 0..qdx_core::drafts::MAX_PENDING_DRAFTS {
            store
                .create_db_draft(
                    &profile,
                    qdx_core::CreateDraftRequest {
                        title: format!("Draft {i}"),
                        query: "SELECT 1".into(),
                        params: BTreeMap::new(),
                        rationale: String::new(),
                    },
                )
                .unwrap_or_else(|err| panic!("draft {i} rejected: {err}"));
        }
        let err = request("one too many", "SELECT 1", BTreeMap::new())
            .expect_err("pending cap must reject");
        assert!(matches!(err, ApiError::Conflict(_)), "{err}");
        let oldest = store.list_db_drafts(true).expect("pending").remove(0);
        store
            .set_db_draft_status(&oldest.id, qdx_core::DraftStatus::Dismissed)
            .expect("dismiss");
        request("fits again", "SELECT 1", BTreeMap::new()).expect("slot freed");
        assert!(
            request("still full", "SELECT 1", BTreeMap::new()).is_err(),
            "cap is still enforced"
        );
    }

    #[test]
    fn collection_tree_with_secrets_resolves_values_and_clears_vault_refs() {
        let (_dir, store, secrets) = file_store();

        let mut collection = Collection::default();
        collection.name = "Secured".into();
        collection
            .variables
            .push(secret_db_var("DB_PASSWORD", "tree-hunter2"));
        collection.auth = AuthConfig::Basic {
            username: "alice".into(),
            password: "tree-basic-pw".into(),
            vault_ref: None,
        };
        store.upsert_collection(&collection).expect("upsert");

        let mut folder = Folder::default();
        folder.collection_id = collection.id.clone();
        folder.name = "Auth".into();
        folder.auth = AuthConfig::Bearer {
            token: "tree-folder-token".into(),
            vault_ref: None,
        };
        store.upsert_folder(&folder).expect("upsert folder");

        let mut request = ApiRequestSpec::default();
        request.collection_id = collection.id.clone();
        request.folder_id = Some(folder.id.clone());
        request.name = "Login".into();
        request.auth = AuthConfig::ApiKey {
            key: "X-Key".into(),
            value: "tree-request-key".into(),
            location: crate::model::ApiKeyLocation::Header,
            vault_ref: None,
        };
        store.upsert_request(&request).expect("upsert request");

        // The stored read stays stripped.
        let stored = store.get_collection(&collection.id).expect("stored");
        assert_eq!(stored.variables[0].value, "");
        assert!(stored.variables[0].vault_ref.is_some());

        // The transfer boundary read resolves everything and clears the refs.
        let tree = store
            .get_collection_tree_with_secrets(&collection.id)
            .expect("hydrated tree");
        let var = &tree.collection.variables[0];
        assert_eq!(var.value, "tree-hunter2");
        assert_eq!(var.vault_ref, None);
        assert!(matches!(
            &tree.collection.auth,
            AuthConfig::Basic { username, password, vault_ref }
                if username == "alice" && password == "tree-basic-pw" && vault_ref.is_none()
        ));
        assert!(matches!(
            &tree.folders[0].auth,
            AuthConfig::Bearer { token, vault_ref }
                if token == "tree-folder-token" && vault_ref.is_none()
        ));
        assert!(matches!(
            &tree.requests[0].auth,
            AuthConfig::ApiKey { value, vault_ref, .. }
                if value == "tree-request-key" && vault_ref.is_none()
        ));
        // Nothing was written to the vault by the resolution itself.
        assert_eq!(
            secrets
                .get_secret(&vault_key_collection_var(&collection.id, "DB_PASSWORD"))
                .expect("vault read")
                .expect("present")
                .expose(),
            "tree-hunter2"
        );
        assert!(matches!(
            store.get_collection_tree_with_secrets("missing"),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn sync_to_folder_writes_git_safe_yaml_files() {
        let (_dir, store, _secrets) = file_store();
        let mut collection = Collection::default();
        collection.name = "Synced".into();
        store.upsert_collection(&collection).expect("upsert");

        let out = TempDir::new().expect("out dir");
        let written = store.sync_to_folder(out.path()).expect("sync");
        assert_eq!(written, 1, "one collection file, no environments");
        assert!(out.path().join("collections").join("synced.yaml").exists());
        assert!(out.path().join("environments").exists());
    }

    // -- Workspace stores (open_for_workspace) -------------------------------

    fn default_paths(dir: &Path) -> WorkspacePaths {
        WorkspacePaths {
            workspace_id: qdx_core::DEFAULT_WORKSPACE_ID.to_string(),
            kind: WorkspaceKind::Default,
            root_config_dir: dir.to_path_buf(),
            state_dir: Some(dir.to_path_buf()),
            definitions_dir: Some(dir.to_path_buf()),
        }
    }

    fn write_legacy_json_files(dir: &Path) {
        let history = serde_json::json!({
            "entries": [
                {
                    "id": "legacy-h-1",
                    "connection": "local-pg",
                    "driver": "postgres",
                    "query": "SELECT 1",
                    "row_count": 1,
                    "elapsed_ms": 2,
                    "executed_at": "2024-01-01T00:00:00Z",
                    "is_safe_read": true
                },
                {
                    "id": "legacy-h-2",
                    "connection": "local-pg",
                    "driver": "postgres",
                    "query": "CREATE ROLE app WITH LOGIN PASSWORD 'legacy-secret'",
                    "row_count": 0,
                    "elapsed_ms": 5,
                    "executed_at": "2024-01-01T00:00:01Z"
                }
            ]
        });
        let saved = serde_json::json!({
            "queries": [
                {
                    "id": "sq-legacy1",
                    "title": "Legacy query",
                    "connection": "local-pg",
                    "driver": "postgres",
                    "query": "SELECT 2",
                    "default_params": {"tid": "1"},
                    "notes": "legacy note",
                    "private_notes": true,
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2024-01-01T00:00:00Z"
                }
            ]
        });
        let drafts = serde_json::json!({
            "drafts": [
                {
                    "id": "draft-legacy1",
                    "connection": "prod-pg",
                    "title": "Legacy draft",
                    "query": "DELETE FROM x",
                    "params": {"p": "1"},
                    "rationale": "legacy rationale",
                    "risk": "destructive",
                    "hazards": [],
                    "requires_typed_confirmation": true,
                    "status": "pending",
                    "created_at": "2024-01-01T00:00:00Z",
                    "updated_at": "2024-01-01T00:00:00Z"
                }
            ]
        });
        fs::write(dir.join("history.json"), serde_json::to_vec_pretty(&history).unwrap()).unwrap();
        fs::write(
            dir.join("saved_queries.json"),
            serde_json::to_vec_pretty(&saved).unwrap(),
        )
        .unwrap();
        fs::write(dir.join("drafts.json"), serde_json::to_vec_pretty(&drafts).unwrap()).unwrap();
    }

    #[test]
    fn open_for_workspace_imports_legacy_json_idempotently() {
        let dir = TempDir::new().expect("tempdir");
        write_legacy_json_files(dir.path());
        let root_secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());

        let store =
            ApiStore::open_for_workspace(&default_paths(dir.path()), root_secrets.clone())
                .expect("first open");
        let history = store.list_db_history(None, 100).expect("history");
        assert_eq!(history.len(), 2);
        assert_eq!(history[1].id, "legacy-h-1");
        assert_eq!(history[1].query, "SELECT 1");
        assert_eq!(history[1].is_safe_read, Some(true));
        // Imported rows keep the legacy file's text verbatim (it was already
        // redacted by qdx-core's HistoryStore when it was written) and carry
        // `is_safe_read: None` when the legacy record predates the flag.
        assert_eq!(history[0].id, "legacy-h-2");
        assert_eq!(
            history[0].query,
            "CREATE ROLE app WITH LOGIN PASSWORD 'legacy-secret'"
        );
        assert_eq!(history[0].is_safe_read, None);
        let saved = store.list_db_saved_queries().expect("saved");
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].id, "sq-legacy1");
        let drafts = store.list_db_drafts(false).expect("drafts");
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].id, "draft-legacy1");
        assert_eq!(drafts[0].risk, qdx_core::QueryRiskLevel::Destructive);

        // The legacy files are never deleted by the import.
        assert!(dir.path().join("history.json").exists());
        assert!(dir.path().join("saved_queries.json").exists());
        assert!(dir.path().join("drafts.json").exists());

        // Second open on the same dir: the flag guards a re-import, and
        // `INSERT OR IGNORE` would keep it duplicate-free regardless.
        drop(store);
        let reopened =
            ApiStore::open_for_workspace(&default_paths(dir.path()), root_secrets.clone())
                .expect("second open");
        assert_eq!(reopened.list_db_history(None, 100).unwrap().len(), 2);
        assert_eq!(reopened.list_db_saved_queries().unwrap().len(), 1);
        assert_eq!(reopened.list_db_drafts(false).unwrap().len(), 1);

        // The completion flag is recorded in workspace_meta.
        {
            let conn = reopened.lock_conn();
            let flagged: Option<String> = conn
                .query_row(
                    "SELECT value FROM workspace_meta WHERE key = 'legacy_db_json_imported_v1'",
                    [],
                    |row| row.get(0),
                )
                .optional()
                .expect("flag query");
            assert!(flagged.is_some(), "import flag must be persisted");
        }

        // New executions recorded after the import follow the redaction rule,
        // so the raw database bytes never hold a fresh secret literal.
        reopened
            .record_db_history(
                "local-pg",
                DriverKind::Postgres,
                "CREATE ROLE app WITH LOGIN PASSWORD 'fresh-secret-42'",
                0,
                5,
            )
            .expect("record after import");
        checkpoint(&reopened);
        let raw = read_db_bytes(dir.path());
        assert!(
            !raw.windows("fresh-secret-42".len()).any(|w| w == b"fresh-secret-42"),
            "db_history leaked a freshly recorded secret literal"
        );
    }

    #[test]
    fn open_for_workspace_wires_local_folder_and_scratch_stores() {
        let dir = TempDir::new().expect("tempdir");
        let root_secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());

        // Local workspace: workspace.db inside its private state dir.
        let local_paths = WorkspacePaths {
            workspace_id: "team".into(),
            kind: WorkspaceKind::Local,
            root_config_dir: dir.path().to_path_buf(),
            state_dir: Some(dir.path().join("workspaces").join("team")),
            definitions_dir: Some(dir.path().join("workspaces").join("team")),
        };
        let local =
            ApiStore::open_for_workspace(&local_paths, root_secrets.clone()).expect("local open");
        assert_eq!(
            local.path().expect("file-backed").extension().and_then(|e| e.to_str()),
            Some("db")
        );
        assert_eq!(
            local.path().expect("path").to_path_buf(),
            dir.path().join("workspaces").join("team").join("workspace.db")
        );

        // Scratch workspace: no db path at all, isolated in-memory secrets.
        let scratch_paths = WorkspacePaths {
            workspace_id: "scratch-1".into(),
            kind: WorkspaceKind::Scratch,
            root_config_dir: dir.path().to_path_buf(),
            state_dir: None,
            definitions_dir: None,
        };
        let scratch = ApiStore::open_for_workspace(&scratch_paths, root_secrets.clone())
            .expect("scratch open");
        assert!(scratch.path().is_none(), "scratch must be in-memory");
        scratch
            .set_global_variable("SCRATCH_TOKEN", "scratch-secret", true)
            .expect("scratch var");
        assert!(scratch.list_environments().expect("list").len() == 1);

        // Folder workspace: collections/environments are imported from `.qdx`.
        let folder_root = dir.path().join("proj");
        fs::create_dir_all(folder_root.join(".qdx")).expect("mkdir .qdx");
        let donor = ApiStore::open_in_memory(memory_store()).expect("donor");
        let mut collection = Collection::default();
        collection.name = "Folder API".into();
        donor.upsert_collection(&collection).expect("upsert");
        let mut env = Environment::default();
        env.name = "Folder env".into();
        donor.upsert_environment(&env).expect("upsert env");
        let synced = donor.sync_to_folder(&folder_root.join(".qdx")).expect("export");
        assert_eq!(synced, 2);

        let folder_paths = WorkspacePaths {
            workspace_id: "proj-ws".into(),
            kind: WorkspaceKind::Folder,
            root_config_dir: dir.path().to_path_buf(),
            state_dir: Some(dir.path().join("workspaces").join("proj-ws")),
            definitions_dir: Some(folder_root.join(".qdx")),
        };
        let folder_store =
            ApiStore::open_for_workspace(&folder_paths, root_secrets.clone()).expect("folder open");
        let collections = folder_store.list_collections().expect("imported collections");
        assert_eq!(collections.len(), 1);
        assert_eq!(collections[0].name, "Folder API");
        assert_eq!(
            folder_store
                .list_environments()
                .expect("imported environments")
                .len(),
            1
        );

        // Re-opening imports nothing twice (Skip keeps the same rows).
        drop(folder_store);
        let reopened = ApiStore::open_for_workspace(&folder_paths, root_secrets).expect("reopen");
        assert_eq!(reopened.list_collections().unwrap().len(), 1);
        assert_eq!(reopened.list_environments().unwrap().len(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn export_to_dir_refuses_symlinks_without_writing_target() {
        let dir = TempDir::new().expect("tempdir");
        let target_dir = TempDir::new().expect("target");
        let target_file = target_dir.path().join("victim.yaml");
        fs::write(&target_file, "DO_NOT_OVERWRITE").expect("seed victim");

        let store = ApiStore::open_in_memory(memory_store()).expect("store");
        let mut collection = Collection::default();
        collection.name = "Victim".into();
        store.upsert_collection(&collection).expect("upsert");

        // 1. Symlinked export root dir.
        let linked_root = dir.path().join("linked-root");
        std::os::unix::fs::symlink(target_dir.path(), &linked_root).expect("symlink root");
        assert!(store.export_to_dir(&linked_root).is_err());

        // 2. Symlinked collections dir.
        let real_root = dir.path().join("real-root");
        fs::create_dir_all(&real_root).expect("mkdir real");
        std::os::unix::fs::symlink(target_dir.path(), real_root.join("collections"))
            .expect("symlink collections");
        assert!(store.export_to_dir(&real_root).is_err());

        // 3. Symlinked output YAML file inside a real collections dir.
        let clean_root = dir.path().join("clean-root");
        fs::create_dir_all(clean_root.join("collections")).expect("mkdir collections");
        std::os::unix::fs::symlink(
            &target_file,
            clean_root.join("collections").join("victim.yaml"),
        )
        .expect("symlink yaml");
        assert!(store.export_to_dir(&clean_root).is_err());
        assert_eq!(
            fs::read_to_string(&target_file).expect("read victim"),
            "DO_NOT_OVERWRITE"
        );
    }

    #[test]
    fn open_for_workspace_with_scoped_secrets_avoids_double_wrap() {
        let dir = TempDir::new().expect("tempdir");
        let root_secrets: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let paths = WorkspacePaths {
            workspace_id: "team-a".into(),
            kind: WorkspaceKind::Local,
            root_config_dir: dir.path().to_path_buf(),
            state_dir: Some(dir.path().join("workspaces").join("team-a")),
            definitions_dir: Some(dir.path().join("workspaces").join("team-a")),
        };
        let already_scoped = paths.scoped_secrets(root_secrets.clone()).expect("scoped");
        let store = ApiStore::open_for_workspace_with_scoped_secrets(&paths, already_scoped)
            .expect("open without double wrap");
        let env = Environment {
            id: "env-1".into(),
            name: "Dev".into(),
            variables: vec![EnvVariable {
                key: "API_TOKEN".into(),
                value: "top-secret-token".into(),
                secret: true,
                enabled: true,
                ..EnvVariable::default()
            }],
            ..Environment::default()
        };
        store.upsert_environment(&env).expect("upsert env");
        let (_, resolved) = store.get_environment_with_secrets("env-1").expect("resolve");
        assert_eq!(
            resolved.get("API_TOKEN").map(String::as_str),
            Some("top-secret-token")
        );
        // Stored in root vault under exactly one `ws:team-a:` prefix.
        assert_eq!(
            root_secrets
                .get_secret("ws:team-a:api:env:env-1:API_TOKEN")
                .unwrap()
                .map(|s| s.expose().to_string())
                .as_deref(),
            Some("top-secret-token")
        );

        // purge_all_secrets clears collection, environment, and cookie secrets.
        let col = Collection {
            id: "col-1".into(),
            name: "Col".into(),
            variables: vec![EnvVariable {
                key: "COL_SECRET".into(),
                value: "col-val".into(),
                secret: true,
                enabled: true,
                ..EnvVariable::default()
            }],
            ..Collection::default()
        };
        store.upsert_collection(&col).expect("upsert col");
        store
            .upsert_cookie(&CookieRecord {
                id: "ck-1".into(),
                domain: "example.com".into(),
                path: "/".into(),
                name: "sid".into(),
                value: "cookie-val".into(),
                ..CookieRecord::default()
            })
            .expect("upsert cookie");
        store.purge_all_secrets();
        for key in [
            "ws:team-a:api:env:env-1:API_TOKEN",
            "ws:team-a:api:col:col-1:COL_SECRET",
            "ws:team-a:api:cookie:ck-1",
        ] {
            assert!(
                root_secrets.get_secret(key).unwrap().is_none(),
                "expected {key} to be purged"
            );
        }
    }
}
