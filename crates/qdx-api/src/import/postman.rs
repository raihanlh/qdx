//! Postman import.
//!
//! Supports Collection v2.0/v2.1 JSON, Environment JSON, Globals JSON, Postman Bulk Data
//! Export `.zip` archives (with strict zip-slip and size bounds), directory trees of
//! Postman JSON files, and an optional Postman API pull. Secret values (auth credentials
//! and `secret`-typed variables) are extracted into `(vault_key, SecretString)` pairs and
//! blanked inside the imported structures, so plaintext secrets never enter the
//! collection or environment models.

use std::fs::File;
use std::io::Read;
use std::path::{Component, Path};

use qdx_core::SecretString;
use serde_json::Value;
use uuid::Uuid;

use super::{ImportBundle, build_preview};
use crate::error::{ApiError, Result};
use crate::model::{
    ApiKeyLocation, ApiRequestSpec, AuthConfig, BodySpec, Collection, CollectionTree, EnvVariable,
    Environment, Folder, HttpMethod, ImportCompatibilityWarning, ImportPreview, KeyValueRow,
    OAuth2GrantType, ProtocolKind, RawBodyLanguage, RequestSettings, SavedExample, ScriptBlock,
    MAX_ZIP_ENTRIES, MAX_ZIP_ENTRY_BYTES, MAX_ZIP_TOTAL_BYTES, is_likely_secret_key,
    vault_key_auth_field, vault_key_collection_var, vault_key_env_var,
};

/// Base URL of the Postman API. HTTPS only — never overridden or downgraded.
pub const POSTMAN_API_BASE_URL: &str = "https://api.getpostman.com";

/// Total HTTP timeout for Postman API requests.
const POSTMAN_API_TIMEOUT_SECS: u64 = 60;

/// Connect timeout for Postman API requests.
const POSTMAN_API_CONNECT_TIMEOUT_SECS: u64 = 15;

/// Maximum response bytes accepted per Postman API document (32 MiB).
const POSTMAN_API_MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum attempts per Postman API request on transient transport / 429 / 5xx errors.
const POSTMAN_API_MAX_ATTEMPTS: usize = 3;

/// Maximum concurrent detail fetches against the Postman API.
const POSTMAN_API_CONCURRENCY: usize = 4;

/// Node.js core modules that qdx's script sandbox cannot provide; `require(...)` calls
/// referencing these emit import compatibility warnings.
const UNSUPPORTED_REQUIRE_MODULES: &[&str] = &[
    "fs",
    "child_process",
    "http",
    "https",
    "net",
    "tls",
    "dns",
    "os",
    "path",
    "crypto",
    "cluster",
    "worker_threads",
    "vm",
    "process",
];

// ---------------------------------------------------------------------------
// Public entry points
// ---------------------------------------------------------------------------

/// Parsed Postman collection bundle: tree, extracted vault secrets, and warnings.
pub type ParsedPostmanCollection = (
    CollectionTree,
    Vec<(String, SecretString)>,
    Vec<ImportCompatibilityWarning>,
);

/// Parses a Postman Collection v2.0/v2.1 JSON document into a [`CollectionTree`].
///
/// Returns the tree, the extracted `(vault_key, secret)` pairs (auth credentials and
/// secret-typed collection variables, blanked inside the tree), and compatibility
/// warnings (unsupported script APIs, unrecognized auth types, skipped items).
pub fn parse_postman_collection_json(json_str: &str) -> Result<ParsedPostmanCollection> {
    let doc: Value =
        serde_json::from_str(json_str).map_err(|err| ApiError::Import(format!(
            "invalid Postman collection JSON: {err}"
        )))?;
    if doc.get("item").and_then(Value::as_array).is_none() {
        return Err(ApiError::Import(
            "not a Postman collection: missing the 'item' array".into(),
        ));
    }
    let mut secrets = Vec::new();
    let mut warnings = Vec::new();
    let tree = parse_collection_root(&doc, &mut secrets, &mut warnings);
    Ok((tree, secrets, warnings))
}

/// Parses a Postman Environment JSON document into an [`Environment`].
///
/// Values with `type: "secret"` or credential-looking names are extracted into the
/// returned vault pairs and blanked inside the environment. The `EnvironmentTag` is
/// inferred from the environment name (prod/production -> Prod, stag/stg -> Staging,
/// dev -> Development, otherwise Local).
pub fn parse_postman_environment_json(
    json_str: &str,
) -> Result<(Environment, Vec<(String, SecretString)>)> {
    let doc: Value = serde_json::from_str(json_str)
        .map_err(|err| ApiError::Import(format!("invalid Postman environment JSON: {err}")))?;
    ensure_environment_document(&doc)?;
    Ok(parse_environment_document(&doc, "Imported environment", false))
}

/// Parses a Postman Globals JSON document into an [`Environment`] with `is_globals = true`.
pub fn parse_postman_globals_json(
    json_str: &str,
) -> Result<(Environment, Vec<(String, SecretString)>)> {
    let doc: Value = serde_json::from_str(json_str)
        .map_err(|err| ApiError::Import(format!("invalid Postman globals JSON: {err}")))?;
    ensure_environment_document(&doc)?;
    Ok(parse_environment_document(&doc, "Globals", true))
}

/// Parses a Postman Bulk Data Export `.zip` archive.
///
/// Security bounds: at most [`MAX_ZIP_ENTRIES`] entries, no absolute paths, no `..`
/// components, no backslashes, no symlink entries, at most [`MAX_ZIP_ENTRY_BYTES`] per
/// uncompressed entry, and at most [`MAX_ZIP_TOTAL_BYTES`] cumulatively. JSON entries are
/// classified automatically as collection, environment, or globals.
pub fn parse_postman_zip(path: &Path) -> Result<ImportBundle> {
    let file = File::open(path).map_err(|err| {
        ApiError::Import(format!("cannot open Postman zip '{}': {err}", path.display()))
    })?;
    let mut archive =
        zip::ZipArchive::new(file).map_err(|err| ApiError::Import(format!(
            "invalid zip archive '{}': {err}",
            path.display()
        )))?;

    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(ApiError::Import(format!(
            "zip archive contains {} entries, exceeding the limit of {MAX_ZIP_ENTRIES}",
            archive.len()
        )));
    }

    let mut parts = BundleParts::default();
    let mut total_uncompressed: usize = 0;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|err| ApiError::Import(format!("cannot read zip entry {index}: {err}")))?;

        // Zip-slip guard: reject symlinks and unsafe names before touching the content.
        if entry.is_symlink() {
            return Err(ApiError::Import(
                "zip archive contains a symlink entry, which is not allowed".into(),
            ));
        }
        let name = entry
            .name()
            .map_err(|err| ApiError::Import(format!("zip entry {index} has an unreadable name: {err}")))?
            .into_owned();
        ensure_safe_zip_path(&name)?;
        if entry.is_dir() {
            continue;
        }

        // Stream-read the entry with a hard cap, plus a cumulative byte budget.
        let mut limited = entry.take((MAX_ZIP_ENTRY_BYTES as u64) + 1);
        let mut bytes = Vec::new();
        limited
            .read_to_end(&mut bytes)
            .map_err(|err| ApiError::Import(format!("failed reading zip entry '{name}': {err}")))?;
        if bytes.len() > MAX_ZIP_ENTRY_BYTES {
            return Err(ApiError::Import(format!(
                "zip entry '{name}' exceeds the per-entry limit of {MAX_ZIP_ENTRY_BYTES} bytes"
            )));
        }
        total_uncompressed += bytes.len();
        if total_uncompressed > MAX_ZIP_TOTAL_BYTES {
            return Err(ApiError::Import(format!(
                "zip archive exceeds the total uncompressed size limit of {MAX_ZIP_TOTAL_BYTES} bytes"
            )));
        }

        ingest_json_file(&name, &bytes, &mut parts);
    }

    Ok(parts.into_bundle("Postman archive"))
}

/// Parses a Postman import source at `path`: a `.zip` bulk export, a single `.json`
/// file (collection, environment, globals, or `backup-*.json` dump), a LevelDB
/// `*.indexeddb.leveldb` cache directory (best-effort, read-only), or a directory
/// containing Postman JSON files.
pub fn parse_postman_path(path: &Path) -> Result<ImportBundle> {
    if path.is_dir() {
        if super::postman_local::is_leveldb_dir(path) {
            return super::postman_local::parse_postman_leveldb_dir(path);
        }
        let mut parts = BundleParts::default();
        parse_postman_directory(path, 0, &mut parts)?;
        if parts.collections.is_empty()
            && parts.environments.is_empty()
            && parts.globals.is_none()
        {
            return Err(ApiError::Import(format!(
                "no Postman JSON files found in directory '{}'",
                path.display()
            )));
        }
        let label = path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("Postman directory");
        return Ok(parts.into_bundle(label));
    }

    if !path.is_file() {
        return Err(ApiError::Import(format!(
            "path '{}' does not exist or is not a readable file",
            path.display()
        )));
    }

    match path.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("zip") => parse_postman_zip(path),
        Some(ext) if ext.eq_ignore_ascii_case("json") => {
            let bytes = read_file_bounded(path, MAX_ZIP_ENTRY_BYTES)?;
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("import.json")
                .to_string();
            let mut parts = BundleParts::default();
            ingest_json_file(&name, &bytes, &mut parts);
            if parts.collections.is_empty()
                && parts.environments.is_empty()
                && parts.globals.is_none()
            {
                return Err(ApiError::Import(format!(
                    "'{}' is not a recognizable Postman collection, environment, or globals file",
                    path.display()
                )));
            }
            let label = path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .unwrap_or("Postman file");
            Ok(parts.into_bundle(label))
        }
        other => Err(ApiError::Import(format!(
            "unsupported Postman import file type '{}'; expected .json or .zip",
            other.unwrap_or("")
        ))),
    }
}

/// Optional Postman API pull: downloads all collections and environments visible to the
/// API key (optionally scoped to a workspace) from `https://api.getpostman.com`.
///
/// Security: HTTPS only, explicit request timeout, bounded response sizes, and the API
/// key is only sent as the `X-Api-Key` header — it is never logged or persisted.
pub async fn fetch_postman_workspace_via_api(
    api_key: &SecretString,
    workspace_id: Option<&str>,
) -> Result<ImportBundle> {
    if !POSTMAN_API_BASE_URL.starts_with("https://") {
        return Err(ApiError::Import(
            "Postman API access requires an https:// URL".into(),
        ));
    }
    fetch_postman_workspace_from_base(POSTMAN_API_BASE_URL, api_key, workspace_id).await
}

fn is_valid_postman_uid(uid: &str) -> bool {
    !uid.is_empty()
        && uid
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

async fn fetch_postman_workspace_from_base(
    base_url: &str,
    api_key: &SecretString,
    workspace_id: Option<&str>,
) -> Result<ImportBundle> {
    use futures::StreamExt as _;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .http1_only()
        .timeout(std::time::Duration::from_secs(POSTMAN_API_TIMEOUT_SECS))
        .connect_timeout(std::time::Duration::from_secs(
            POSTMAN_API_CONNECT_TIMEOUT_SECS,
        ))
        .pool_idle_timeout(std::time::Duration::from_secs(15))
        .tcp_keepalive(std::time::Duration::from_secs(15))
        .user_agent(concat!("qdx-import/", env!("CARGO_PKG_VERSION")))
        .build()?;

    let workspace_suffix = match workspace_id {
        Some(id) => {
            // Workspace ids are opaque alphanumerics; reject anything that could alter the query.
            if !is_valid_postman_uid(id) {
                return Err(ApiError::Import(
                    "workspace id contains characters outside [A-Za-z0-9_-]".into(),
                ));
            }
            Some(format!("?workspace={id}"))
        }
        None => None,
    };

    let mut parts = BundleParts::default();
    let mut first_item_err: Option<ApiError> = None;

    // Collections list, then fetch each collection document with bounded concurrency & retries.
    let list = fetch_postman_json(
        &client,
        api_key,
        &format!(
            "{base_url}/collections{}",
            workspace_suffix.as_deref().unwrap_or("")
        ),
    )
    .await?;
    let collection_refs = list
        .get("collections")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if collection_refs.len() > MAX_ZIP_ENTRIES {
        return Err(ApiError::Import(format!(
            "Postman workspace exposes {} collections, exceeding the import limit of {MAX_ZIP_ENTRIES}",
            collection_refs.len()
        )));
    }

    let mut col_tasks: Vec<(usize, String, String)> = Vec::new();
    for (idx, reference) in collection_refs.iter().enumerate() {
        let name = reference
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed collection")
            .to_string();
        let Some(uid) = reference.get("uid").and_then(Value::as_str) else {
            parts.warnings.push(ImportCompatibilityWarning {
                item_name: name,
                message: "collection without a uid; skipped".into(),
            });
            continue;
        };
        if !is_valid_postman_uid(uid) {
            parts.warnings.push(ImportCompatibilityWarning {
                item_name: name,
                message: "collection uid contains invalid characters; skipped".into(),
            });
            continue;
        }
        col_tasks.push((idx, name, uid.to_string()));
    }

    let mut fetched_cols: Vec<(usize, String, String, Result<Value>)> =
        futures::stream::iter(col_tasks.into_iter().map(|(idx, name, uid)| {
            let client = client.clone();
            let key = api_key.clone();
            let url = format!("{base_url}/collections/{uid}");
            async move {
                let res = fetch_postman_json(&client, &key, &url).await;
                (idx, name, uid, res)
            }
        }))
        .buffer_unordered(POSTMAN_API_CONCURRENCY)
        .collect()
        .await;
    fetched_cols.sort_by_key(|(idx, _, _, _)| *idx);

    for (_, name, uid, result) in fetched_cols {
        match result {
            Ok(detail) => {
                let Some(collection_doc) = detail.get("collection") else {
                    parts.warnings.push(ImportCompatibilityWarning {
                        item_name: name,
                        message:
                            "Postman API response did not contain a 'collection' document; skipped"
                                .into(),
                    });
                    continue;
                };
                ingest_collection_doc(collection_doc, &mut parts);
            }
            Err(err) => {
                parts.warnings.push(ImportCompatibilityWarning {
                    item_name: format!("{name} ({uid})"),
                    message: format!("skipped: {err}"),
                });
                if first_item_err.is_none() {
                    first_item_err = Some(err);
                }
            }
        }
    }

    // Environments list, then fetch each environment document with bounded concurrency & retries.
    let list = fetch_postman_json(
        &client,
        api_key,
        &format!(
            "{base_url}/environments{}",
            workspace_suffix.as_deref().unwrap_or("")
        ),
    )
    .await?;
    let environment_refs = list
        .get("environments")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if environment_refs.len() > MAX_ZIP_ENTRIES {
        return Err(ApiError::Import(format!(
            "Postman workspace exposes {} environments, exceeding the import limit of {MAX_ZIP_ENTRIES}",
            environment_refs.len()
        )));
    }

    let mut env_tasks: Vec<(usize, String, String)> = Vec::new();
    for (idx, reference) in environment_refs.iter().enumerate() {
        let Some(uid) = reference.get("uid").and_then(Value::as_str) else {
            continue;
        };
        if !is_valid_postman_uid(uid) {
            continue;
        }
        let name = reference
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or(uid)
            .to_string();
        env_tasks.push((idx, name, uid.to_string()));
    }

    let mut fetched_envs: Vec<(usize, String, String, Result<Value>)> =
        futures::stream::iter(env_tasks.into_iter().map(|(idx, name, uid)| {
            let client = client.clone();
            let key = api_key.clone();
            let url = format!("{base_url}/environments/{uid}");
            async move {
                let res = fetch_postman_json(&client, &key, &url).await;
                (idx, name, uid, res)
            }
        }))
        .buffer_unordered(POSTMAN_API_CONCURRENCY)
        .collect()
        .await;
    fetched_envs.sort_by_key(|(idx, _, _, _)| *idx);

    for (_, name, uid, result) in fetched_envs {
        match result {
            Ok(detail) => {
                // GET /environments/{uid} returns {"environment": {...}}; be lenient about the wrapper.
                let environment_doc = detail.get("environment").unwrap_or(&detail);
                if environment_doc.get("values").is_none() {
                    parts.warnings.push(ImportCompatibilityWarning {
                        item_name: name,
                        message:
                            "Postman API environment response did not contain values; skipped"
                                .into(),
                    });
                    continue;
                }
                let (environment, secrets) =
                    parse_environment_document(environment_doc, "Imported environment", false);
                parts.secrets.extend(secrets);
                parts.environments.push(environment);
            }
            Err(err) => {
                parts.warnings.push(ImportCompatibilityWarning {
                    item_name: format!("{name} ({uid})"),
                    message: format!("skipped: {err}"),
                });
                if first_item_err.is_none() {
                    first_item_err = Some(err);
                }
            }
        }
    }

    if parts.collections.is_empty()
        && parts.environments.is_empty()
        && let Some(err) = first_item_err
    {
        return Err(err);
    }

    // The Postman API has no globals endpoint; globals come only from archive exports.
    Ok(parts.into_bundle("Postman API"))
}

// ---------------------------------------------------------------------------
// Bundle assembly
// ---------------------------------------------------------------------------

/// Accumulated import results shared by the zip, directory, backup, LevelDB, and API flows.
#[derive(Default)]
pub(super) struct BundleParts {
    pub(super) collections: Vec<CollectionTree>,
    pub(super) environments: Vec<Environment>,
    pub(super) globals: Option<Environment>,
    pub(super) secrets: Vec<(String, SecretString)>,
    pub(super) warnings: Vec<ImportCompatibilityWarning>,
    files_seen: usize,
}

impl BundleParts {
    /// Counts one candidate file against the entry limit.
    fn record_file(&mut self) {
        self.files_seen += 1;
    }

    /// Total candidate files recorded so far.
    fn total_files_ingested(&self) -> usize {
        self.files_seen
    }

    /// Assembles the final [`ImportBundle`], folding accumulated warnings into the preview.
    pub(super) fn into_bundle(self, source_label: &str) -> ImportBundle {
        let mut bundle = ImportBundle {
            collections: self.collections,
            environments: self.environments,
            globals: self.globals,
            preview: ImportPreview {
                compatibility_warnings: self.warnings,
                ..ImportPreview::default()
            },
            extracted_secrets: self.secrets,
        };
        bundle.preview = build_preview(source_label, &bundle, &[], &[]);
        bundle
    }
}

/// Reads a single file with a hard byte cap.
fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|err| {
        ApiError::Import(format!("cannot open '{}': {err}", path.display()))
    })?;
    let mut limited = file.take((max_bytes as u64) + 1);
    let mut bytes = Vec::new();
    limited.read_to_end(&mut bytes).map_err(|err| {
        ApiError::Import(format!("failed reading '{}': {err}", path.display()))
    })?;
    if bytes.len() > max_bytes {
        return Err(ApiError::Import(format!(
            "file '{}' exceeds the {max_bytes} byte import limit",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Recursively ingests `.json` files from a directory (bounded depth and entry count).
fn parse_postman_directory(dir: &Path, depth: usize, parts: &mut BundleParts) -> Result<()> {
    if depth > 8 {
        return Ok(());
    }
    let entries = std::fs::read_dir(dir)
        .map_err(|err| ApiError::Import(format!("cannot read directory '{}': {err}", dir.display())))?;
    let mut entries: Vec<std::fs::DirEntry> = entries
        .filter_map(std::result::Result::ok)
        .collect();
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        if parts.total_files_ingested() > MAX_ZIP_ENTRIES {
            return Err(ApiError::Import(format!(
                "directory contains more than {MAX_ZIP_ENTRIES} files"
            )));
        }
        let path = entry.path();
        let file_type = std::fs::symlink_metadata(&path)?.file_type();
        if file_type.is_symlink() {
            continue;
        }
        if file_type.is_dir() {
            parse_postman_directory(&path, depth + 1, parts)?;
        } else if file_type.is_file()
            && path
                .extension()
                .and_then(|ext| ext.to_str())
                .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            let name = entry
                .file_name()
                .to_str()
                .unwrap_or("unknown.json")
                .to_string();
            let bytes = read_file_bounded(&path, MAX_ZIP_ENTRY_BYTES)?;
            ingest_json_file(&name, &bytes, parts);
        }
    }
    Ok(())
}

/// Classifies and ingests one JSON file (zip entry or directory file) into the bundle.
fn ingest_json_file(file_name: &str, bytes: &[u8], parts: &mut BundleParts) {
    parts.record_file();
    let lower = file_name.to_ascii_lowercase();
    if !lower.ends_with(".json") {
        return; // Non-JSON entries in bulk exports are ignored silently.
    }
    let doc: Value = match serde_json::from_slice(bytes) {
        Ok(doc) => doc,
        Err(err) => {
            push_warning(
                &mut parts.warnings,
                file_name,
                format!("skipped: not valid JSON ({err})"),
            );
            return;
        }
    };

    ingest_json_value(file_name, &doc, parts);
}

/// Classifies and ingests an already-parsed JSON document into `parts`.
pub(super) fn ingest_json_value(file_name: &str, doc: &Value, parts: &mut BundleParts) {
    match classify_postman_json(doc, file_name) {
        PostmanKind::Collection => ingest_collection_doc(doc, parts),
        PostmanKind::BackupDump => ingest_backup_dump_doc(doc, parts),
        PostmanKind::Environment => {
            let (environment, secrets) =
                parse_environment_document(doc, file_stem(file_name), false);
            parts.secrets.extend(secrets);
            parts.environments.push(environment);
        }
        PostmanKind::Globals => {
            let (environment, secrets) = parse_environment_document(doc, "Globals", true);
            parts.secrets.extend(secrets);
            if parts.globals.replace(environment).is_some() {
                push_warning(
                    &mut parts.warnings,
                    file_name,
                    "multiple globals files found; only the first was kept",
                );
            }
        }
        PostmanKind::Unknown => {
            push_warning(
                &mut parts.warnings,
                file_name,
                "skipped: not a recognizable Postman collection, environment, or globals file",
            );
        }
    }
}

/// Ingests a Postman `backup-*.json` desktop dump containing `collections`,
/// optional `environments`, and optional `globals`.
fn ingest_backup_dump_doc(doc: &Value, parts: &mut BundleParts) {
    if let Some(collections) = doc.get("collections").and_then(Value::as_array) {
        for collection in collections {
            if collection.get("info").is_some() && collection.get("item").is_some() {
                ingest_collection_doc(collection, parts);
            } else {
                ingest_v1_collection_doc(collection, parts);
            }
        }
    }

    if let Some(environments) = doc.get("environments").and_then(Value::as_array) {
        for env_doc in environments {
            if env_doc.get("values").and_then(Value::as_array).is_some() {
                let fallback = env_doc
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Imported environment");
                let (env, secrets) = parse_environment_document(env_doc, fallback, false);
                parts.secrets.extend(secrets);
                parts.environments.push(env);
            }
        }
    }

    if let Some(globals_val) = doc.get("globals") {
        let wrapped = if globals_val.is_array() {
            Some(serde_json::json!({ "name": "Globals", "values": globals_val }))
        } else if globals_val.get("values").and_then(Value::as_array).is_some() {
            Some(globals_val.clone())
        } else {
            None
        };
        if let Some(g_doc) = wrapped {
            let (globals, secrets) = parse_environment_document(&g_doc, "Globals", true);
            parts.secrets.extend(secrets);
            if parts.globals.replace(globals).is_some() {
                push_warning(
                    &mut parts.warnings,
                    "globals",
                    "multiple globals blocks found; only the first was kept",
                );
            }
        }
    }
}

/// Parses a Postman v1 / desktop-backup collection object (`id`, `name`, `folders`,
/// `requests`, `order`, `folders_order`, `variables`, `auth`, `events`).
pub(super) fn ingest_v1_collection_doc(doc: &Value, parts: &mut BundleParts) {
    if parts.collections.len() >= MAX_ZIP_ENTRIES {
        let name = doc
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("unnamed collection");
        push_warning(
            &mut parts.warnings,
            name,
            format!("collection skipped: the {MAX_ZIP_ENTRIES} collection limit was reached"),
        );
        return;
    }

    let collection_id = Uuid::new_v4().to_string();
    let name = doc
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or("Imported collection")
        .to_string();
    let description = doc
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let now = chrono::Utc::now();
    let variables = parse_postman_variables(
        doc.get("variables").or_else(|| doc.get("variable")),
        &collection_id,
        vault_key_collection_var,
        &mut parts.secrets,
    );
    let auth = doc.get("auth").map_or(AuthConfig::NoAuth, |auth_val| {
        parse_postman_auth(
            auth_val,
            "collection",
            &collection_id,
            &mut parts.secrets,
            &mut parts.warnings,
            &name,
        )
    });
    let scripts = parse_postman_events(doc.get("events").or_else(|| doc.get("event")));
    scan_script_compatibility(&name, &scripts, &mut parts.warnings);

    // Map legacy folder & request IDs to fresh qdx IDs so parent references stay consistent.
    let mut folder_id_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut request_folder_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut folder_parent_map: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();

    let raw_folders = doc
        .get("folders")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    for rf in raw_folders {
        if let Some(old_id) = rf.get("id").and_then(Value::as_str) {
            folder_id_map.insert(old_id.to_string(), Uuid::new_v4().to_string());
        }
    }
    for rf in raw_folders {
        let Some(old_id) = rf.get("id").and_then(Value::as_str) else {
            continue;
        };
        if let Some(order) = rf.get("folders_order").and_then(Value::as_array) {
            for child in order {
                if let Some(cid) = child.as_str() {
                    folder_parent_map.insert(cid.to_string(), old_id.to_string());
                }
            }
        }
        if let Some(parent_id) = rf
            .get("folder")
            .or_else(|| rf.get("parent"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            folder_parent_map
                .entry(old_id.to_string())
                .or_insert_with(|| parent_id.to_string());
        }
        if let Some(order) = rf.get("order").and_then(Value::as_array) {
            for req_id in order {
                if let Some(rid) = req_id.as_str() {
                    request_folder_map.insert(rid.to_string(), old_id.to_string());
                }
            }
        }
    }

    let mut folders = Vec::with_capacity(raw_folders.len());
    for (idx, rf) in raw_folders.iter().enumerate() {
        let old_id = rf.get("id").and_then(Value::as_str).unwrap_or("");
        let fid = folder_id_map
            .get(old_id)
            .cloned()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let parent_folder_id = folder_parent_map
            .get(old_id)
            .and_then(|old_parent| folder_id_map.get(old_parent))
            .cloned();
        let fname = rf
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Folder")
            .to_string();
        let fdesc = rf
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let fauth = rf.get("auth").map_or(AuthConfig::Inherit, |a| {
            parse_postman_auth(
                a,
                "folder",
                &fid,
                &mut parts.secrets,
                &mut parts.warnings,
                &fname,
            )
        });
        let fscripts = parse_postman_events(rf.get("events").or_else(|| rf.get("event")));
        scan_script_compatibility(&fname, &fscripts, &mut parts.warnings);
        folders.push(Folder {
            id: fid,
            collection_id: collection_id.clone(),
            parent_folder_id,
            name: fname,
            description: (!fdesc.is_empty()).then_some(fdesc),
            auth: fauth,
            scripts: fscripts,
            sort_order: idx as i64,
            updated_at: now,
        });
    }

    let raw_requests = doc
        .get("requests")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut requests = Vec::with_capacity(raw_requests.len());
    for (idx, rr) in raw_requests.iter().enumerate() {
        let old_rid = rr.get("id").and_then(Value::as_str).unwrap_or("");
        let old_folder = rr
            .get("folder")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| request_folder_map.get(old_rid).map(String::as_str));
        let folder_id = old_folder.and_then(|of| folder_id_map.get(of)).cloned();

        let rid = Uuid::new_v4().to_string();
        let rname = rr
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Request")
            .to_string();
        let rdesc = rr
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let method = rr
            .get("method")
            .and_then(Value::as_str)
            .map(HttpMethod::parse_lossy)
            .unwrap_or(HttpMethod::Get);
        let url = rr
            .get("url")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let headers = if let Some(arr) = rr.get("headerData").and_then(Value::as_array) {
            arr.iter()
                .filter_map(Value::as_object)
                .filter_map(|o| {
                    let key = o.get("key").and_then(Value::as_str)?.to_string();
                    if key.is_empty() {
                        return None;
                    }
                    let value = o
                        .get("value")
                        .map(value_to_string)
                        .unwrap_or_default();
                    let enabled = o.get("enabled").and_then(Value::as_bool) != Some(false);
                    Some(KeyValueRow {
                        key,
                        value,
                        enabled,
                        ..KeyValueRow::default()
                    })
                })
                .collect()
        } else if let Some(raw_headers) = rr.get("headers").and_then(Value::as_str) {
            raw_headers
                .lines()
                .filter_map(|line| {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with("//") {
                        return None;
                    }
                    let (k, v) = trimmed.split_once(':')?;
                    Some(KeyValueRow::new(k.trim(), v.trim()))
                })
                .collect()
        } else {
            Vec::new()
        };

        let params: Vec<KeyValueRow> = rr
            .get("queryParams")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_object)
                    .filter_map(|o| {
                        let key = o.get("key").and_then(Value::as_str)?.to_string();
                        if key.is_empty() {
                            return None;
                        }
                        let value = o
                            .get("value")
                            .map(value_to_string)
                            .unwrap_or_default();
                        let enabled = o.get("enabled").and_then(Value::as_bool) != Some(false);
                        Some(KeyValueRow {
                            key,
                            value,
                            enabled,
                            ..KeyValueRow::default()
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let data_mode = rr.get("dataMode").and_then(Value::as_str).unwrap_or("");
        let body = match data_mode {
            "raw" => {
                let content = rr
                    .get("rawModeData")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let language = if content.trim_start().starts_with('{')
                    || content.trim_start().starts_with('[')
                {
                    RawBodyLanguage::Json
                } else {
                    RawBodyLanguage::Text
                };
                if content.is_empty() {
                    BodySpec::None
                } else {
                    BodySpec::Raw { content, language }
                }
            }
            "urlencoded" | "params" => {
                let items: Vec<KeyValueRow> = rr
                    .get("data")
                    .and_then(Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(Value::as_object)
                            .filter_map(|o| {
                                let key = o.get("key").and_then(Value::as_str)?.to_string();
                                let value = o
                                    .get("value")
                                    .map(value_to_string)
                                    .unwrap_or_default();
                                let enabled =
                                    o.get("enabled").and_then(Value::as_bool) != Some(false);
                                Some(KeyValueRow {
                                    key,
                                    value,
                                    enabled,
                                    ..KeyValueRow::default()
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if data_mode == "params" {
                    BodySpec::MultipartFormData { items }
                } else {
                    BodySpec::FormUrlEncoded { items }
                }
            }
            _ => BodySpec::None,
        };

        let rauth = rr.get("auth").map_or(AuthConfig::Inherit, |a| {
            parse_postman_auth(
                a,
                "request",
                &rid,
                &mut parts.secrets,
                &mut parts.warnings,
                &rname,
            )
        });

        let mut rscripts = parse_postman_events(rr.get("events").or_else(|| rr.get("event")));
        if let Some(pre) = rr.get("preRequestScript").and_then(Value::as_str) {
            append_script(&mut rscripts.pre_request, pre);
        }
        if let Some(tests) = rr.get("tests").and_then(Value::as_str) {
            append_script(&mut rscripts.post_response, tests);
        }
        scan_script_compatibility(&rname, &rscripts, &mut parts.warnings);

        requests.push(ApiRequestSpec {
            id: rid,
            collection_id: collection_id.clone(),
            folder_id,
            name: rname,
            description: (!rdesc.is_empty()).then_some(rdesc),
            protocol: ProtocolKind::Http,
            method,
            url,
            params,
            headers,
            auth: rauth,
            body,
            scripts: rscripts,
            settings: RequestSettings::default(),
            sort_order: idx as i64,
            ..ApiRequestSpec::default()
        });
    }

    parts.collections.push(CollectionTree {
        collection: Collection {
            id: collection_id,
            name,
            description: (!description.is_empty()).then_some(description),
            auth,
            variables,
            scripts,
            sort_order: 0,
            pinned: false,
            updated_at: now,
        },
        folders,
        requests,
    });
}

/// Parses and stores one collection document inside a bundle flow.
fn ingest_collection_doc(doc: &Value, parts: &mut BundleParts) {
    if parts.collections.len() >= MAX_ZIP_ENTRIES {
        push_warning(
            &mut parts.warnings,
            collection_display_name(doc),
            format!("collection skipped: the {MAX_ZIP_ENTRIES} collection limit was reached"),
        );
        return;
    }
    let mut secrets = Vec::new();
    let tree = parse_collection_root(doc, &mut secrets, &mut parts.warnings);
    parts.secrets.extend(secrets);
    parts.collections.push(tree);
}

fn collection_display_name(doc: &Value) -> &str {
    doc.pointer("/info/name")
        .and_then(Value::as_str)
        .unwrap_or("unnamed collection")
}

fn file_stem(file_name: &str) -> &str {
    Path::new(file_name)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(file_name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostmanKind {
    Collection,
    BackupDump,
    Environment,
    Globals,
    Unknown,
}

/// Classifies a parsed JSON document as a Postman collection, desktop backup dump,
/// environment, or globals.
fn classify_postman_json(doc: &Value, file_name: &str) -> PostmanKind {
    let has_item = doc.get("item").is_some();
    let has_info = doc.get("info").is_some();
    if has_info && has_item {
        return PostmanKind::Collection;
    }
    if doc.get("collections").is_some_and(Value::is_array) {
        return PostmanKind::BackupDump;
    }
    let is_values = doc
        .get("values")
        .is_some_and(|values| values.is_array());
    if is_values {
        let stem = file_stem(file_name).to_ascii_lowercase();
        let name = doc
            .get("name")
            .and_then(Value::as_str)
            .map(|name| name.to_ascii_lowercase());
        let mentions_globals =
            stem.contains("globals") || name.as_deref().is_some_and(|n| n.contains("globals"));
        if mentions_globals || name.is_none() {
            // Postman globals exports carry a bare `values` array without a name.
            return PostmanKind::Globals;
        }
        return PostmanKind::Environment;
    }
    PostmanKind::Unknown
}

/// Rejects environment documents that are actually collections (common misclick).
fn ensure_environment_document(doc: &Value) -> Result<()> {
    if doc.get("item").is_some() {
        return Err(ApiError::Import(
            "input looks like a Postman collection, not an environment/globals file".into(),
        ));
    }
    if doc.get("values").and_then(Value::as_array).is_none() {
        return Err(ApiError::Import(
            "not a Postman environment: missing the 'values' array".into(),
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Zip-slip guard
// ---------------------------------------------------------------------------

/// Rejects zip entry names that could escape the import sandbox: absolute paths, `..`
/// components, backslashes, NUL bytes, Windows drive prefixes, and symlink entries.
fn ensure_safe_zip_path(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(ApiError::Import("zip entry has an empty name".into()));
    }
    if name.contains('\\') {
        return Err(ApiError::Import(format!(
            "unsafe zip entry path (zip-slip guard, contains backslash): '{name}'"
        )));
    }
    if name.contains('\0') {
        return Err(ApiError::Import(
            "unsafe zip entry path (zip-slip guard, contains NUL)".into(),
        ));
    }
    let path = Path::new(name);
    if path.is_absolute() {
        return Err(ApiError::Import(format!(
            "unsafe zip entry path (zip-slip guard, absolute path): '{name}'"
        )));
    }
    for component in path.components() {
        match component {
            Component::ParentDir => {
                return Err(ApiError::Import(format!(
                    "unsafe zip entry path (zip-slip guard, '..' component): '{name}'"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ApiError::Import(format!(
                    "unsafe zip entry path (zip-slip guard, rooted/prefixed path): '{name}'"
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Collection parsing
// ---------------------------------------------------------------------------

/// Parses a collection document root (info, auth, variables, scripts, items).
fn parse_collection_root(
    doc: &Value,
    secrets: &mut Vec<(String, SecretString)>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) -> CollectionTree {
    let collection_id = sanitized_id(
        doc.pointer("/info/_postman_id")
            .or(doc.pointer("/info/id"))
            .and_then(Value::as_str),
    );
    let collection_name = doc
        .pointer("/info/name")
        .and_then(Value::as_str)
        .unwrap_or("Imported collection")
        .to_string();
    let description = doc
        .pointer("/info/description")
        .and_then(postman_description_text);

    let auth = match doc.get("auth") {
        Some(auth) => parse_postman_auth(
            auth,
            "collection",
            &collection_id,
            secrets,
            warnings,
            &collection_name,
        ),
        None => AuthConfig::Inherit,
    };

    let variables = parse_postman_variables(
        doc.get("variable"),
        &collection_id,
        vault_key_collection_var,
        secrets,
    );

    let scripts = parse_postman_events(doc.get("event"));
    scan_script_compatibility(&collection_name, &scripts, warnings);

    let mut folders = Vec::new();
    let mut requests = Vec::new();
    if let Some(items) = doc.get("item").and_then(Value::as_array) {
        parse_postman_items(
            items,
            &collection_id,
            None,
            &mut folders,
            &mut requests,
            secrets,
            warnings,
        );
    }

    CollectionTree {
        collection: Collection {
            id: collection_id,
            name: collection_name,
            description,
            auth,
            variables,
            scripts,
            ..Collection::default()
        },
        folders,
        requests,
    }
}

/// Recursively parses Postman `item` arrays into folders and requests.
fn parse_postman_items(
    items: &[Value],
    collection_id: &str,
    parent_folder_id: Option<&str>,
    folders: &mut Vec<Folder>,
    requests: &mut Vec<ApiRequestSpec>,
    secrets: &mut Vec<(String, SecretString)>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) {
    for item in items {
        let Some(item) = item.as_object() else {
            push_warning(warnings, "collection", "skipped a non-object item entry");
            continue;
        };
        let item_name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Unnamed item");
        let item_id = sanitized_id(item.get("_postman_id").or(item.get("id")).and_then(Value::as_str));

        if let Some(request) = item.get("request") {
            parse_postman_request(
                item,
                request,
                item_name,
                item_id.as_str(),
                parent_folder_id,
                collection_id,
                requests,
                secrets,
                warnings,
            );
        } else if let Some(nested) = item.get("item").and_then(Value::as_array) {
            let folder_id = item_id;
            let folder_auth = match item.get("auth") {
                Some(auth) => parse_postman_auth(
                    auth,
                    "folder",
                    &folder_id,
                    secrets,
                    warnings,
                    item_name,
                ),
                None => AuthConfig::Inherit,
            };
            let folder_scripts = parse_postman_events(item.get("event"));
            scan_script_compatibility(item_name, &folder_scripts, warnings);
            folders.push(Folder {
                id: folder_id.clone(),
                collection_id: collection_id.to_string(),
                parent_folder_id: parent_folder_id.map(str::to_string),
                name: item_name.to_string(),
                description: item
                    .get("description")
                    .and_then(postman_description_text),
                auth: folder_auth,
                scripts: folder_scripts,
                sort_order: folders.len() as i64,
                ..Folder::default()
            });
            parse_postman_items(
                nested,
                collection_id,
                Some(folder_id.as_str()),
                folders,
                requests,
                secrets,
                warnings,
            );
        } else {
            push_warning(
                warnings,
                item_name,
                "skipped: item has neither a 'request' nor a nested 'item' array",
            );
        }
    }
}

/// Parses one request item (URL, headers, body, auth override, events, examples).
#[allow(clippy::too_many_arguments)]
fn parse_postman_request(
    item: &serde_json::Map<String, Value>,
    request: &Value,
    item_name: &str,
    item_id: &str,
    parent_folder_id: Option<&str>,
    collection_id: &str,
    requests: &mut Vec<ApiRequestSpec>,
    secrets: &mut Vec<(String, SecretString)>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) {
    let method = request
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("GET");
    let parsed_url = parse_postman_url(request.get("url"), item_name, warnings);

    // Auth override at the request level; requests without auth inherit.
    let auth = match item
        .get("auth")
        .or_else(|| request.get("auth"))
    {
        Some(auth) => parse_postman_auth(
            auth,
            "request",
            item_id,
            secrets,
            warnings,
            item_name,
        ),
        None => AuthConfig::Inherit,
    };

    let scripts = parse_postman_events(item.get("event"));
    scan_script_compatibility(item_name, &scripts, warnings);

    let description = request
        .get("description")
        .and_then(postman_description_text)
        .or_else(|| item.get("description").and_then(postman_description_text));

    let examples = parse_postman_examples(item.get("response").or_else(|| request.get("response")));

    requests.push(ApiRequestSpec {
        id: item_id.to_string(),
        collection_id: collection_id.to_string(),
        folder_id: parent_folder_id.map(str::to_string),
        name: item_name.to_string(),
        description,
        protocol: ProtocolKind::Http,
        method: HttpMethod::parse_lossy(method),
        url: parsed_url.raw,
        params: parsed_url.params,
        headers: parse_postman_headers(request.get("header")),
        auth,
        body: parse_postman_body(request.get("body"), item_name, warnings),
        scripts,
        settings: RequestSettings::default(),
        examples,
        db_assertions: Vec::new(),
        extractors: Vec::new(),
        assertions: Vec::new(),
        sort_order: requests.len() as i64,
        ..ApiRequestSpec::default()
    });
}

// ---------------------------------------------------------------------------
// URL parsing
// ---------------------------------------------------------------------------

struct ParsedPostmanUrl {
    raw: String,
    params: Vec<KeyValueRow>,
}

/// Parses a Postman URL, which may be a plain string or a structured object with
/// `raw`/`protocol`/`host`/`path`/`query`/`variable`.
fn parse_postman_url(
    url: Option<&Value>,
    item_name: &str,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) -> ParsedPostmanUrl {
    let Some(url) = url else {
        return ParsedPostmanUrl {
            raw: String::new(),
            params: Vec::new(),
        };
    };

    let (mut raw, mut params) = match url {
        Value::String(raw) => (raw.clone(), Vec::new()),
        Value::Object(object) => {
            let mut raw = object
                .get("raw")
                .or(object.get("url"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut params = Vec::new();
            if let Some(query) = object.get("query").and_then(Value::as_array) {
                params = postman_query_rows(query);
            }
            if raw.is_empty() {
                raw = rebuild_raw_from_parts(object, &params);
            }
            (raw, params)
        }
        _ => (String::new(), Vec::new()),
    };

    // Convert Postman `:variable` path segments to qdx `{{variable}}` templates, and
    // record declared path-variable defaults in the request description notes.
    let mut path_variable_notes: Vec<String> = Vec::new();
    if let Some(variables) = url.get("variable").and_then(Value::as_array) {
        for variable in variables {
            let Some(id) = variable.get("id").and_then(Value::as_str) else {
                continue;
            };
            match variable.get("value").and_then(Value::as_str) {
                Some(value) if !value.is_empty() => {
                    path_variable_notes.push(format!("{{{id}}} = {value}"));
                }
                _ => path_variable_notes.push(format!("{{{id}}} = (no value)")),
            }
        }
    }
    raw = convert_path_variables(&raw, &mut path_variable_notes, item_name, warnings);

    // When params came only from a raw string, split them out for the params editor.
    if params.is_empty() {
        params = query_rows_from_raw(&raw);
    }
    // The query string lives in the params rows now; keep the URL itself clean.
    if !params.is_empty()
        && let Some(without_query) = raw.split('?').next()
    {
        raw = without_query.to_string();
    }

    ParsedPostmanUrl { raw, params }
}

/// Rebuilds `protocol://host/path[?query]` when a structured URL has no `raw`.
fn rebuild_raw_from_parts(object: &serde_json::Map<String, Value>, params: &[KeyValueRow]) -> String {
    let protocol = object
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("https");
    let host = match object.get("host") {
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("."),
        Some(Value::String(host)) => host.clone(),
        _ => String::new(),
    };
    let path = match object.get("path") {
        Some(Value::Array(parts)) => parts
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("/"),
        Some(Value::String(path)) => path.clone(),
        _ => String::new(),
    };
    let mut raw = if host.is_empty() {
        String::new()
    } else {
        format!("{protocol}://{host}")
    };
    if !path.is_empty() {
        if !path.starts_with('/') && !raw.is_empty() {
            raw.push('/');
        }
        raw.push_str(&path);
    }
    if !params.is_empty() && !raw.contains('?') {
        let query = params
            .iter()
            .map(|row| {
                if row.value.is_empty() {
                    row.key.clone()
                } else {
                    format!("{}={}", row.key, row.value)
                }
            })
            .collect::<Vec<_>>()
            .join("&");
        raw.push('?');
        raw.push_str(&query);
    }
    raw
}

/// Splits `?a=1&b=2` from a raw URL into param rows.
fn query_rows_from_raw(raw: &str) -> Vec<KeyValueRow> {
    let Some((_, query)) = raw.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let mut row = match pair.split_once('=') {
                Some((key, value)) => KeyValueRow::new(key, value),
                None => KeyValueRow::new(pair, String::new()),
            };
            row.value = row.value.replace("%20", " ");
            row
        })
        .collect()
}

/// Converts Postman `:name` path segments into `{{name}}` templates.
fn convert_path_variables(
    raw: &str,
    notes: &mut [String],
    item_name: &str,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) -> String {
    // Only rewrite the path portion, never the scheme (`https:`) or query string.
    let (prefix, rest) = match raw.split_once("://") {
        Some((scheme, rest)) => {
            let host_end = rest.find('/').unwrap_or(rest.len());
            (
                format!("{scheme}://{}", &rest[..host_end]),
                rest.get(host_end..).unwrap_or_default(),
            )
        }
        None => (String::new(), raw),
    };
    let (path, query) = match rest.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (rest, None),
    };

    let mut converted = String::with_capacity(path.len() + 8);
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            converted.push('/');
        }
        if let Some(name) = segment.strip_prefix(':')
            && !name.is_empty()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            converted.push_str("{{");
            converted.push_str(name);
            converted.push_str("}}");
            // Surface the declared default (if any) so the value is not lost.
            if let Some(note) = notes
                .iter()
                .find(|note| note.starts_with(&format!("{{{name}}}")))
            {
                push_warning(
                    warnings,
                    item_name,
                    format!("path variable {note}; provide it via an environment or collection variable"),
                );
            }
        } else {
            converted.push_str(segment);
        }
    }

    let mut out = prefix;
    out.push_str(&converted);
    if let Some(query) = query {
        out.push('?');
        out.push_str(query);
    }
    out
}

/// Maps a Postman `query` array onto param rows (`disabled` respected).
fn postman_query_rows(query: &[Value]) -> Vec<KeyValueRow> {
    query
        .iter()
        .filter_map(|entry| entry.as_object())
        .map(|object| {
            let key = object
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let value = object
                .get("value")
                .and_then(|value| match value {
                    Value::String(s) => Some(s.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    Value::Bool(b) => Some(b.to_string()),
                    _ => None,
                })
                .unwrap_or_default();
            let mut row = KeyValueRow::new(key, value);
            row.enabled = object.get("disabled").and_then(Value::as_bool) != Some(true);
            row.description = object
                .get("description")
                .and_then(postman_description_text);
            row
        })
        .filter(|row| !row.key.is_empty())
        .collect()
}

// ---------------------------------------------------------------------------
// Headers, variables, body, events, examples
// ---------------------------------------------------------------------------

/// Maps a Postman `header` array onto [`KeyValueRow`]s.
fn parse_postman_headers(headers: Option<&Value>) -> Vec<KeyValueRow> {
    let Some(entries) = headers.and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| entry.as_object())
        .map(|object| {
            let key = object
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let value = object
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut row = KeyValueRow::new(key, value);
            row.enabled = object.get("disabled").and_then(Value::as_bool) != Some(true);
            row.description = object
                .get("description")
                .and_then(postman_description_text);
            row
        })
        .filter(|row| !row.key.is_empty())
        .collect()
}

/// Maps a Postman `variable` array onto [`EnvVariable`] rows. Secret-typed variables
/// (`type: "secret"` or credential-looking keys) are extracted into vault pairs and
/// blanked inside the rows.
fn parse_postman_variables(
    variables: Option<&Value>,
    owner_id: &str,
    make_vault_key: fn(&str, &str) -> String,
    secrets: &mut Vec<(String, SecretString)>,
) -> Vec<EnvVariable> {
    let Some(entries) = variables.and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| entry.as_object())
        .map(|object| {
            let key = object
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let raw_value = object
                .get("value")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let is_secret_type = object.get("type").and_then(Value::as_str)
                == Some("secret")
                || is_likely_secret_key(&key);
            let enabled = object.get("disabled").and_then(Value::as_bool) != Some(true);
            let description = object
                .get("description")
                .and_then(postman_description_text);

            if key.is_empty() {
                return EnvVariable::default();
            }
            if is_secret_type && !raw_value.is_empty() {
                let vault_key = make_vault_key(owner_id, &key);
                secrets.push((vault_key.clone(), SecretString::new(raw_value)));
                return EnvVariable {
                    key,
                    value: String::new(),
                    initial_value: None,
                    enabled,
                    secret: true,
                    vault_ref: Some(vault_key),
                    description,
                };
            }
            EnvVariable {
                key,
                value: raw_value,
                initial_value: None,
                enabled,
                secret: is_secret_type,
                vault_ref: None,
                description,
            }
        })
        .filter(|row| !row.key.is_empty())
        .collect()
}

/// Parses a Postman request `body` into a [`BodySpec`].
fn parse_postman_body(
    body: Option<&Value>,
    item_name: &str,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) -> BodySpec {
    let Some(body) = body.and_then(Value::as_object) else {
        return BodySpec::None;
    };
    let mode = body
        .get("mode")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    match mode.as_str() {
        "raw" | "" => {
            let Some(content) = body.get("raw").and_then(Value::as_str) else {
                return BodySpec::None;
            };
            if content.is_empty() {
                return BodySpec::None;
            }
            let declared = body
                .get("options")
                .and_then(|options| options.get("raw"))
                .and_then(|raw| raw.get("language"))
                .and_then(Value::as_str)
                .map(|language| match language {
                    "json" => Some(RawBodyLanguage::Json),
                    "xml" => Some(RawBodyLanguage::Xml),
                    "html" => Some(RawBodyLanguage::Html),
                    "javascript" => Some(RawBodyLanguage::Javascript),
                    _ => Some(RawBodyLanguage::Text),
                })
                .unwrap_or(None);
            let language = declared.unwrap_or_else(|| {
                let trimmed = content.trim_start();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    RawBodyLanguage::Json
                } else if trimmed.starts_with('<') && trimmed.to_ascii_lowercase().contains("xml") {
                    RawBodyLanguage::Xml
                } else {
                    RawBodyLanguage::Text
                }
            });
            BodySpec::Raw {
                content: content.to_string(),
                language,
            }
        }
        "graphql" => {
            let query = body
                .get("query")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let variables = match body.get("variables") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Object(_)) | Some(Value::Array(_)) => serde_json::to_string(
                    body.get("variables").unwrap_or(&Value::Null),
                )
                .unwrap_or_default(),
                _ => String::new(),
            };
            BodySpec::Graphql {
                query,
                variables,
                operation_name: body
                    .get("operationName")
                    .and_then(Value::as_str)
                    .map(String::from),
            }
        }
        "urlencoded" => BodySpec::FormUrlEncoded {
            items: postman_data_rows(body.get("urlencoded")),
        },
        "formdata" => {
            let rows = postman_data_rows(body.get("formdata"));
            BodySpec::MultipartFormData { items: rows }
        }
        "file" => {
            let file_path = match body.get("src") {
                Some(Value::String(src)) => src.clone(),
                Some(Value::Object(object)) => object
                    .get("src")
                    .or(object.get("path"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                _ => String::new(),
            };
            if file_path.is_empty() {
                push_warning(
                    warnings,
                    item_name,
                    "file body without a source path; imported as empty binary body",
                );
            }
            BodySpec::Binary {
                file_path,
                content_type: None,
            }
        }
        other => {
            push_warning(
                warnings,
                item_name,
                format!("unsupported body mode '{other}'; body was not imported"),
            );
            BodySpec::None
        }
    }
}

/// Maps Postman urlencoded/formdata entries onto [`KeyValueRow`]s, resolving file rows.
fn postman_data_rows(entries: Option<&Value>) -> Vec<KeyValueRow> {
    let Some(entries) = entries.and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| entry.as_object())
        .map(|object| {
            let key = object
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let row_type = object.get("type").and_then(Value::as_str).unwrap_or("text");
            let mut row = if row_type == "file" {
                let src = match object.get("src") {
                    Some(Value::String(src)) => src.clone(),
                    Some(Value::Array(parts)) => parts
                        .iter()
                        .filter_map(Value::as_str)
                        .next()
                        .unwrap_or("")
                        .to_string(),
                    _ => String::new(),
                };
                let mut row = KeyValueRow::new(key, src);
                row.is_file = true;
                row
            } else {
                let value = object
                    .get("value")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                KeyValueRow::new(key, value)
            };
            row.content_type = object
                .get("contentType")
                .and_then(Value::as_str)
                .map(String::from);
            row.enabled = object.get("disabled").and_then(Value::as_bool) != Some(true);
            row.description = object
                .get("description")
                .and_then(postman_description_text);
            row
        })
        .filter(|row| !row.key.is_empty())
        .collect()
}

/// Maps Postman `event` arrays (`prerequest`/`test`) onto a [`ScriptBlock`], joining
/// script lines with `\n`. The `script` payload may be a bare string, an array of lines,
/// or the v2.1 object form `{ type, exec: [...] }`.
fn parse_postman_events(events: Option<&Value>) -> ScriptBlock {
    let mut scripts = ScriptBlock::default();
    let Some(entries) = events.and_then(Value::as_array) else {
        return scripts;
    };
    for entry in entries {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        let listen = entry.get("listen").and_then(Value::as_str).unwrap_or("");
        let script_text = entry
            .get("script")
            .map(script_payload_text)
            .unwrap_or_default();
        if script_text.trim().is_empty() {
            continue;
        }
        match listen {
            "prerequest" => append_script(&mut scripts.pre_request, &script_text),
            "test" => append_script(&mut scripts.post_response, &script_text),
            _ => {}
        }
    }
    scripts
}

/// Normalizes one Postman `script` payload into its source text.
fn script_payload_text(script: &Value) -> String {
    match script {
        Value::String(text) => text.clone(),
        Value::Array(lines) => lines
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join("\n"),
        Value::Object(object) => match object.get("exec") {
            Some(Value::Array(lines)) => lines
                .iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join("\n"),
            Some(Value::String(text)) => text.clone(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

fn append_script(target: &mut String, addition: &str) {
    if target.trim().is_empty() {
        *target = addition.to_string();
    } else {
        target.push('\n');
        target.push_str(addition);
    }
}

/// Maps saved Postman `response` entries onto [`SavedExample`]s.
fn parse_postman_examples(responses: Option<&Value>) -> Vec<SavedExample> {
    let Some(entries) = responses.and_then(Value::as_array) else {
        return Vec::new();
    };
    entries
        .iter()
        .filter_map(|entry| entry.as_object())
        .map(|object| {
            let status_code = object
                .get("code")
                .and_then(Value::as_u64)
                .map(|code| code.clamp(100, 599) as u16)
                .unwrap_or(200);
            let headers = match object.get("header") {
                Some(Value::String(raw)) => header_rows_from_string(raw),
                other => parse_postman_headers(other),
            };
            SavedExample {
                id: sanitized_id(
                    object
                        .get("_postman_id")
                        .or(object.get("id"))
                        .and_then(Value::as_str),
                ),
                name: object
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("Example")
                    .to_string(),
                status_code,
                status_text: object
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                headers,
                body: object
                    .get("body")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            }
        })
        .collect()
}

/// Parses raw `Header: value` text (some exports store example headers as a string).
fn header_rows_from_string(raw: &str) -> Vec<KeyValueRow> {
    raw.lines()
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            let key = key.trim();
            if key.is_empty() {
                return None;
            }
            Some(KeyValueRow::new(key, value.trim()))
        })
        .collect()
}

/// Postman descriptions may be a plain string or `{ content: "..." }` objects.
fn postman_description_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => {
            if text.trim().is_empty() {
                None
            } else {
                Some(text.clone())
            }
        }
        Value::Object(object) => object
            .get("content")
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .map(String::from),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Auth mapping
// ---------------------------------------------------------------------------

/// Parses a Postman `auth` block (v2.0 array form and v2.1 object form) into an
/// [`AuthConfig`], extracting credential fields into vault pairs via
/// [`vault_key_auth_field`] and blanking them inside the config.
#[allow(clippy::too_many_lines)]
fn parse_postman_auth(
    auth: &Value,
    scope: &str,
    owner_id: &str,
    secrets: &mut Vec<(String, SecretString)>,
    warnings: &mut Vec<ImportCompatibilityWarning>,
    item_name: &str,
) -> AuthConfig {
    let Some(auth_type) = auth.get("type").and_then(Value::as_str) else {
        return AuthConfig::Inherit;
    };

    // v2.1: `auth.<type>` is an object of key/values; v2.0: an array of {key, value}.
    let params: Vec<(String, String)> = match auth.get(auth_type) {
        Some(Value::Object(object)) => object
            .iter()
            .map(|(key, value)| (key.clone(), value_to_string(value)))
            .collect(),
        Some(Value::Array(entries)) => entries
            .iter()
            .filter_map(|entry| entry.as_object())
            .filter_map(|object| {
                let key = object.get("key").and_then(Value::as_str)?;
                let value = object
                    .get("value")
                    .map(value_to_string)
                    .unwrap_or_default();
                Some((key.to_string(), value))
            })
            .collect(),
        _ => Vec::new(),
    };
    let param = |key: &str| -> String {
        params
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.clone())
            .unwrap_or_default()
    };
    let mut extract = |field: &str, raw: String| -> (String, Option<String>) {
        extract_auth_secret(secrets, scope, owner_id, field, &raw)
    };

    match auth_type {
        "noauth" => AuthConfig::NoAuth,
        "bearer" => {
            let (token, vault_ref) = extract("token", param("token"));
            AuthConfig::Bearer { token, vault_ref }
        }
        "basic" => {
            let username = param("username");
            let (password, vault_ref) = extract("password", param("password"));
            AuthConfig::Basic {
                username,
                password,
                vault_ref,
            }
        }
        "apikey" => {
            let key = param("key");
            let (value, vault_ref) = extract("value", param("value"));
            let location = if param("in").eq_ignore_ascii_case("query") {
                ApiKeyLocation::Query
            } else {
                ApiKeyLocation::Header
            };
            AuthConfig::ApiKey {
                key,
                value,
                location,
                vault_ref,
            }
        }
        "digest" => {
            let username = param("username");
            let (password, vault_ref) = extract("password", param("password"));
            AuthConfig::Digest {
                username,
                password,
                algorithm: non_empty_option(&param("algorithm")),
                vault_ref,
            }
        }
        "awsv4" => {
            let access_key_id = param("accessKey");
            let (secret_access_key, secret_vault_ref) = extract("secretKey", param("secretKey"));
            let session_raw = param("sessionToken");
            let (_, session_vault_ref) = extract("sessionToken", session_raw);
            let session_token = if session_vault_ref.is_some() {
                None
            } else {
                non_empty_option(&param("sessionToken"))
            };
            AuthConfig::AwsSigV4 {
                access_key_id,
                secret_access_key,
                session_token,
                region: param("region"),
                service: param("service"),
                secret_vault_ref,
                session_vault_ref,
            }
        }
        "oauth2" => {
            let grant_type = if param("grant_type")
                .to_ascii_lowercase()
                .contains("authorization_code")
            {
                OAuth2GrantType::AuthorizationCodePkce
            } else {
                OAuth2GrantType::ClientCredentials
            };
            let auth_url = non_empty_option(&param("authUrl"))
                .or_else(|| non_empty_option(&param("callbackUrl")));
            let token_url = non_empty_option(&param("accessTokenUrl"))
                .or_else(|| non_empty_option(&param("requestTokenUrl")))
                .unwrap_or_default();
            let client_id = param("clientId");
            let (client_secret, client_secret_vault_ref) =
                extract("clientSecret", param("clientSecret"));
            let (_, access_token_vault_ref) = extract("accessToken", param("accessToken"));
            let (_, refresh_token_vault_ref) = extract("refreshToken", param("refreshToken"));
            AuthConfig::OAuth2 {
                grant_type,
                auth_url,
                token_url,
                client_id,
                client_secret,
                scope: non_empty_option(&param("scope")),
                audience: non_empty_option(&param("audience")),
                redirect_port: None,
                client_secret_vault_ref,
                access_token_vault_ref,
                refresh_token_vault_ref,
            }
        }
        other => {
            push_warning(
                warnings,
                item_name,
                format!("unsupported Postman auth type '{other}'; auth was left as inherit"),
            );
            AuthConfig::Inherit
        }
    }
}

/// Extracts one auth credential into a `(vault_key, SecretString)` pair and returns the
/// blanked placeholder plus the vault reference to store in the config.
fn extract_auth_secret(
    secrets: &mut Vec<(String, SecretString)>,
    scope: &str,
    owner_id: &str,
    field: &str,
    raw: &str,
) -> (String, Option<String>) {
    if raw.is_empty() {
        return (String::new(), None);
    }
    let vault_key = vault_key_auth_field(scope, owner_id, field);
    secrets.push((vault_key.clone(), SecretString::new(raw)));
    (String::new(), Some(vault_key))
}

fn value_to_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

fn non_empty_option(value: &str) -> Option<String> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

// ---------------------------------------------------------------------------
// Environment & globals parsing
// ---------------------------------------------------------------------------

/// Parses an environment/globals document into an [`Environment`], extracting secret
/// values into vault pairs via [`vault_key_env_var`] and blanking them inside.
fn parse_environment_document(
    doc: &Value,
    fallback_name: &str,
    is_globals: bool,
) -> (Environment, Vec<(String, SecretString)>) {
    let name = doc
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or(fallback_name)
        .to_string();
    let env_tag = infer_environment_tag(&name);
    let environment_id = Uuid::new_v4().to_string();

    let mut secrets = Vec::new();
    let variables: Vec<EnvVariable> = doc
        .get("values")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(|entry| entry.as_object())
                .map(|object| {
                    let key = object
                        .get("key")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let raw_value = object
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let enabled =
                        object.get("enabled").and_then(Value::as_bool) != Some(false);
                    let is_secret = object.get("type").and_then(Value::as_str) == Some("secret")
                        || is_likely_secret_key(&key);
                    if key.is_empty() {
                        return EnvVariable::default();
                    }
                    if is_secret && !raw_value.is_empty() {
                        let vault_key = vault_key_env_var(&environment_id, &key);
                        secrets.push((vault_key.clone(), SecretString::new(raw_value)));
                        return EnvVariable {
                            key,
                            value: String::new(),
                            initial_value: None,
                            enabled,
                            secret: true,
                            vault_ref: Some(vault_key),
                            description: None,
                        };
                    }
                    EnvVariable {
                        key,
                        value: raw_value,
                        initial_value: None,
                        enabled,
                        secret: is_secret,
                        vault_ref: None,
                        description: None,
                    }
                })
                .filter(|row| !row.key.is_empty())
                .collect()
        })
        .unwrap_or_default();

    (
        Environment {
            id: environment_id,
            name,
            env_tag,
            is_globals,
            variables,
            updated_at: chrono::Utc::now(),
        },
        secrets,
    )
}

/// Infers an [`EnvironmentTag`] from an environment name.
fn infer_environment_tag(name: &str) -> qdx_core::EnvironmentTag {
    use qdx_core::EnvironmentTag;

    let lower = name.to_ascii_lowercase();
    if lower.contains("prod") {
        EnvironmentTag::Prod
    } else if lower.contains("stag") || lower.contains("stg") {
        EnvironmentTag::Staging
    } else if lower.contains("dev") {
        EnvironmentTag::Development
    } else {
        EnvironmentTag::Local
    }
}

// ---------------------------------------------------------------------------
// Script compatibility scanner
// ---------------------------------------------------------------------------

/// Scans imported scripts for Node.js / Postman-cloud APIs that qdx's sandbox does not
/// provide (`require('fs')`, `require('child_process')`, `require('http')`,
/// `require('net')`, `pm.visualizer`, `pm.vault`, ...) and emits warnings.
fn scan_script_compatibility(
    item_name: &str,
    scripts: &ScriptBlock,
    warnings: &mut Vec<ImportCompatibilityWarning>,
) {
    for (context, text) in [
        ("pre-request", scripts.pre_request.as_str()),
        ("test", scripts.post_response.as_str()),
    ] {
        if text.trim().is_empty() {
            continue;
        }
        for module in UNSUPPORTED_REQUIRE_MODULES {
            let single = format!("require('{module}')");
            let double = format!("require(\"{module}\")");
            if text.contains(&single) || text.contains(&double) {
                push_warning(
                    warnings,
                    item_name,
                    format!(
                        "{context} script uses require('{module}') (a Node.js core module), which is not available in the qdx script sandbox"
                    ),
                );
            }
        }
        if text.contains("pm.visualizer") {
            push_warning(
                warnings,
                item_name,
                format!(
                    "{context} script uses pm.visualizer, which is not supported by qdx; the call was kept verbatim"
                ),
            );
        }
        if text.contains("pm.vault") {
            push_warning(
                warnings,
                item_name,
                format!(
                    "{context} script uses pm.vault, which is not supported by qdx; secrets live in the local vault instead"
                ),
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

/// Keeps a Postman id when it is a safe opaque identifier; otherwise mints a fresh UUID.
fn sanitized_id(raw: Option<&str>) -> String {
    match raw {
        Some(id)
            if !id.is_empty()
                && id.len() <= 64
                && id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') =>
        {
            id.to_string()
        }
        _ => Uuid::new_v4().to_string(),
    }
}

pub(super) fn push_warning(
    warnings: &mut Vec<ImportCompatibilityWarning>,
    item_name: &str,
    message: impl Into<String>,
) {
    let warning = ImportCompatibilityWarning {
        item_name: item_name.to_string(),
        message: message.into(),
    };
    if !warnings.contains(&warning) {
        warnings.push(warning);
    }
}

// ---------------------------------------------------------------------------
// Postman API transport
// ---------------------------------------------------------------------------

/// GETs one JSON document from the Postman API with bounded response size.
fn parse_retry_after_secs(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    headers
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .map(|s| s.min(5))
}

async fn fetch_postman_json(
    client: &reqwest::Client,
    api_key: &SecretString,
    url: &str,
) -> Result<Value> {
    let allowed = url.starts_with("https://")
        || (cfg!(test) && url.starts_with("http://127.0.0.1:"));
    if !allowed {
        return Err(ApiError::Import(
            "Postman API access requires an https:// URL".into(),
        ));
    }

    let mut last_err: Option<ApiError> = None;
    for attempt in 0..POSTMAN_API_MAX_ATTEMPTS {
        let send_res = client
            .get(url)
            .header("X-Api-Key", api_key.expose())
            .send()
            .await;
        let response = match send_res {
            Ok(resp) => resp,
            Err(err) => {
                last_err = Some(ApiError::from(err));
                if attempt + 1 < POSTMAN_API_MAX_ATTEMPTS {
                    tokio::time::sleep(std::time::Duration::from_millis(
                        300 * (attempt as u64 + 1),
                    ))
                    .await;
                    continue;
                }
                break;
            }
        };

        let status = response.status();
        if status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error() {
            let wait_secs = parse_retry_after_secs(response.headers());
            last_err = Some(ApiError::Import(format!(
                "Postman API returned {status} for {url}"
            )));
            if attempt + 1 < POSTMAN_API_MAX_ATTEMPTS {
                let delay = wait_secs
                    .map(std::time::Duration::from_secs)
                    .unwrap_or_else(|| {
                        std::time::Duration::from_millis(300 * (attempt as u64 + 1))
                    });
                tokio::time::sleep(delay).await;
                continue;
            }
            break;
        }
        if !status.is_success() {
            // Never include the API key (or auth headers) in error text.
            return Err(ApiError::Import(format!(
                "Postman API returned {status} for {url}"
            )));
        }

        let bytes = match read_response_bounded(response, POSTMAN_API_MAX_RESPONSE_BYTES).await {
            Ok(b) => b,
            Err(err) => {
                // Retry transient body-stream drops, not size-limit violations.
                if matches!(err, ApiError::Http(_)) && attempt + 1 < POSTMAN_API_MAX_ATTEMPTS {
                    last_err = Some(err);
                    tokio::time::sleep(std::time::Duration::from_millis(
                        300 * (attempt as u64 + 1),
                    ))
                    .await;
                    continue;
                }
                return Err(err);
            }
        };
        return serde_json::from_slice(&bytes)
            .map_err(|err| ApiError::Import(format!("Postman API returned invalid JSON: {err}")));
    }

    Err(last_err.unwrap_or_else(|| ApiError::Http(format!("failed fetching {url}"))))
}

/// Streams a response body with a hard size cap.
async fn read_response_bounded(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    if let Some(length) = response.content_length()
        && length as usize > max_bytes
    {
        return Err(ApiError::Import(format!(
            "Postman API response exceeds the {max_bytes} byte limit"
        )));
    }
    let mut out = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if out.len() + chunk.len() > max_bytes {
            return Err(ApiError::Import(format!(
                "Postman API response exceeds the {max_bytes} byte limit"
            )));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::vault_key_collection_var;

    const V21_COLLECTION: &str = r#"{
        "info": {
            "name": "Pets API",
            "_postman_id": "abc-123",
            "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
            "description": { "content": "The pets collection" }
        },
        "auth": { "type": "basic", "basic": { "username": "admin", "password": "hunter2" } },
        "variable": [
            { "key": "api_key", "value": "sk-live-999", "type": "secret" },
            { "key": "base", "value": "https://api.example.com" }
        ],
        "event": [
            {
                "listen": "prerequest",
                "script": { "type": "text/javascript", "exec": ["console.log('a');", "console.log('b');"] }
            }
        ],
        "item": [
            {
                "name": "Authed calls",
                "_postman_id": "folder-auth",
                "auth": { "type": "bearer", "bearer": { "token": "tok_123" } },
                "item": [
                    {
                        "name": "Get pet",
                        "_postman_id": "req-get-1",
                        "event": [
                            {
                                "listen": "test",
                                "script": { "exec": ["pm.test('ok', () => true);", "pm.visualizer.set('{}');"] }
                            }
                        ],
                        "request": {
                            "method": "GET",
                            "url": {
                                "raw": "https://{{base}}/pets/:petId?limit=10",
                                "query": [ { "key": "limit", "value": "10" } ],
                                "variable": [ { "id": "petId", "value": "42" } ]
                            },
                            "header": [ { "key": "X-Debug", "value": "1", "disabled": true } ],
                            "auth": {
                                "type": "apikey",
                                "apikey": [
                                    { "key": "key", "value": "X-Api-Key" },
                                    { "key": "value", "value": "ak_secret_77" },
                                    { "key": "in", "value": "header" }
                                ]
                            },
                            "description": "Fetch a pet"
                        },
                        "response": [
                            {
                                "name": "sample",
                                "code": 200,
                                "status": "OK",
                                "header": "content-type: application/json",
                                "body": "{\"id\":42}"
                            }
                        ]
                    },
                    {
                        "name": "Create pet",
                        "_postman_id": "req-create-2",
                        "request": {
                            "method": "POST",
                            "url": "https://{{base}}/pets",
                            "header": [ { "key": "Content-Type", "value": "application/json" } ],
                            "body": {
                                "mode": "raw",
                                "raw": "{\"name\":\"Rex\"}",
                                "options": { "raw": { "language": "json" } }
                            }
                        }
                    }
                ]
            }
        ]
    }"#;

    #[test]
    fn parses_v21_nested_collection_with_inherited_auth_and_extracts_secrets() {
        let (tree, secrets, warnings) = parse_postman_collection_json(V21_COLLECTION).unwrap();

        // Collection-level basic auth: password extracted and blanked.
        match &tree.collection.auth {
            AuthConfig::Basic {
                username,
                password,
                vault_ref,
            } => {
                assert_eq!(username, "admin");
                assert!(password.is_empty(), "password must be blanked");
                assert_eq!(
                    vault_ref.as_deref(),
                    Some("api:auth:collection:abc-123:password")
                );
            }
            other => panic!("expected basic auth, got {other:?}"),
        }
        assert!(
            secrets
                .iter()
                .any(|(key, value)| key == "api:auth:collection:abc-123:password"
                    && value.expose() == "hunter2")
        );

        // Collection description from the { content } object form.
        assert_eq!(
            tree.collection.description.as_deref(),
            Some("The pets collection")
        );

        // Secret collection variable extracted to vault_key_collection_var, plain kept.
        let api_key_var = tree
            .collection
            .variables
            .iter()
            .find(|v| v.key == "api_key")
            .unwrap();
        assert!(api_key_var.secret);
        assert!(api_key_var.value.is_empty(), "secret var value must be blanked");
        assert_eq!(
            api_key_var.vault_ref.as_deref(),
            Some("api:col:abc-123:api_key")
        );
        assert!(
            secrets
                .iter()
                .any(|(key, value)| key == "api:col:abc-123:api_key"
                    && value.expose() == "sk-live-999")
        );
        let base_var = tree
            .collection
            .variables
            .iter()
            .find(|v| v.key == "base")
            .unwrap();
        assert!(!base_var.secret);
        assert_eq!(base_var.value, "https://api.example.com");
        assert_eq!(base_var.vault_ref, None);

        // Collection scripts joined with \n.
        assert_eq!(
            tree.collection.scripts.pre_request,
            "console.log('a');\nconsole.log('b');"
        );

        // Folder structure and inherited auth.
        assert_eq!(tree.folders.len(), 1);
        let folder = &tree.folders[0];
        assert_eq!(folder.id, "folder-auth");
        assert_eq!(folder.name, "Authed calls");
        match &folder.auth {
            AuthConfig::Bearer { token, vault_ref } => {
                assert!(token.is_empty(), "bearer token must be blanked");
                assert_eq!(
                    vault_ref.as_deref(),
                    Some("api:auth:folder:folder-auth:token")
                );
            }
            other => panic!("expected bearer auth, got {other:?}"),
        }
        assert!(
            secrets
                .iter()
                .any(|(key, value)| key == "api:auth:folder:folder-auth:token"
                    && value.expose() == "tok_123")
        );

        assert_eq!(tree.requests.len(), 2);

        // Request-level apikey override with the v2.0 array form.
        let get_pet = &tree.requests[0];
        assert_eq!(get_pet.id, "req-get-1");
        assert_eq!(get_pet.method, HttpMethod::Get);
        assert_eq!(
            get_pet.auth,
            AuthConfig::ApiKey {
                key: "X-Api-Key".into(),
                value: String::new(),
                location: ApiKeyLocation::Header,
                vault_ref: Some("api:auth:request:req-get-1:value".into()),
            }
        );
        assert!(
            secrets
                .iter()
                .any(|(key, value)| key == "api:auth:request:req-get-1:value"
                    && value.expose() == "ak_secret_77")
        );

        // URL: :petId converted to a template; the query lives in the params rows.
        assert_eq!(get_pet.url, "https://{{base}}/pets/{{petId}}");
        assert_eq!(get_pet.params.len(), 1);
        assert_eq!(get_pet.params[0].key, "limit");
        assert_eq!(get_pet.params[0].value, "10");
        assert!(get_pet.params[0].enabled);
        assert_eq!(get_pet.folder_id.as_deref(), Some("folder-auth"));

        // Disabled header stays, marked disabled.
        assert_eq!(get_pet.headers.len(), 1);
        assert!(!get_pet.headers[0].enabled);

        // Saved example mapped, headers parsed from string form.
        assert_eq!(get_pet.examples.len(), 1);
        let example = &get_pet.examples[0];
        assert_eq!(example.name, "sample");
        assert_eq!(example.status_code, 200);
        assert_eq!(example.status_text, "OK");
        assert_eq!(example.headers.len(), 1);
        assert_eq!(example.headers[0].key, "content-type");
        assert_eq!(example.body, "{\"id\":42}");

        // Test script kept verbatim and visualizer flagged.
        assert!(
            get_pet
                .scripts
                .post_response
                .contains("pm.test('ok', () => true);")
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.item_name == "Get pet" && w.message.contains("pm.visualizer")),
            "expected a pm.visualizer warning, got {warnings:?}"
        );

        // Plain raw body with declared JSON language.
        let create_pet = &tree.requests[1];
        assert_eq!(create_pet.method, HttpMethod::Post);
        assert!(matches!(
            &create_pet.body,
            BodySpec::Raw { content, language }
                if content == "{\"name\":\"Rex\"}" && *language == RawBodyLanguage::Json
        ));
        // Inherit when the request has no auth of its own.
        assert_eq!(create_pet.auth, AuthConfig::Inherit);

        // Path variable defaults surfaced as warnings.
        assert!(
            warnings
                .iter()
                .any(|w| w.message.contains("petId") && w.message.contains("42")),
            "expected a path-variable warning, got {warnings:?}"
        );
    }

    #[test]
    fn parses_v20_collection_with_array_auth_form() {
        let v20 = r#"{
            "info": { "name": "Old", "_postman_id": "old-1", "schema": "https://schema.getpostman.com/json/collection/v2.0.0/collection.json" },
            "auth": {
                "type": "basic",
                "basic": [
                    { "key": "username", "value": "user", "type": "string" },
                    { "key": "password", "value": "pw123", "type": "string" }
                ]
            },
            "item": [
                {
                    "name": "Ping",
                    "request": {
                        "method": "GET",
                        "url": { "url": "https://api.example.com/ping?a=1", "query": [ { "key": "a", "value": "1" } ] }
                    }
                }
            ]
        }"#;
        let (tree, secrets, _) = parse_postman_collection_json(v20).unwrap();
        match &tree.collection.auth {
            AuthConfig::Basic {
                username,
                password,
                vault_ref,
            } => {
                assert_eq!(username, "user");
                assert!(password.is_empty());
                assert_eq!(vault_ref.as_deref(), Some("api:auth:collection:old-1:password"));
            }
            other => panic!("expected basic auth, got {other:?}"),
        }
        assert!(
            secrets
                .iter()
                .any(|(key, value)| key == "api:auth:collection:old-1:password"
                    && value.expose() == "pw123")
        );
        assert_eq!(tree.requests[0].url, "https://api.example.com/ping");
        assert_eq!(tree.requests[0].params.len(), 1);
        assert_eq!(tree.requests[0].params[0].key, "a");
        assert_eq!(tree.requests[0].params[0].value, "1");
    }

    #[test]
    fn parses_environments_with_tag_inference_and_secret_extraction() {
        let env_json = r#"{
            "name": "Production API",
            "values": [
                { "key": "token", "value": "prod-token-1", "enabled": true, "type": "secret" },
                { "key": "client_secret", "value": "cs-9", "enabled": true },
                { "key": "host", "value": "api.example.com", "enabled": true },
                { "key": "disabled_var", "value": "x", "enabled": false }
            ]
        }"#;
        let (environment, secrets) = parse_postman_environment_json(env_json).unwrap();
        assert_eq!(environment.name, "Production API");
        assert_eq!(environment.env_tag, qdx_core::EnvironmentTag::Prod);
        assert!(!environment.is_globals);

        let token = environment
            .variables
            .iter()
            .find(|v| v.key == "token")
            .unwrap();
        assert!(token.secret);
        assert!(token.value.is_empty());
        assert!(token.vault_ref.is_some());
        let vault_key = token.vault_ref.clone().unwrap();
        assert!(vault_key.starts_with("api:env:"));
        assert!(vault_key.ends_with(":token"));
        assert!(
            secrets
                .iter()
                .any(|(key, value)| *key == vault_key && value.expose() == "prod-token-1")
        );

        // Credential-looking name (client_secret) without explicit secret type.
        let client_secret = environment
            .variables
            .iter()
            .find(|v| v.key == "client_secret")
            .unwrap();
        assert!(client_secret.secret);
        assert!(client_secret.value.is_empty());

        let host = environment.variables.iter().find(|v| v.key == "host").unwrap();
        assert!(!host.secret);
        assert_eq!(host.value, "api.example.com");

        let disabled = environment
            .variables
            .iter()
            .find(|v| v.key == "disabled_var")
            .unwrap();
        assert!(!disabled.enabled);
    }

    #[test]
    fn infers_environment_tags_from_names() {
        let doc = |name: &str| {
            format!(
                r#"{{ "name": "{name}", "values": [ {{ "key": "a", "value": "b" }} ] }}"#
            )
        };
        assert_eq!(
            parse_postman_environment_json(&doc("production")).unwrap().0.env_tag,
            qdx_core::EnvironmentTag::Prod
        );
        assert_eq!(
            parse_postman_environment_json(&doc("staging-2")).unwrap().0.env_tag,
            qdx_core::EnvironmentTag::Staging
        );
        assert_eq!(
            parse_postman_environment_json(&doc("stg cluster")).unwrap().0.env_tag,
            qdx_core::EnvironmentTag::Staging
        );
        assert_eq!(
            parse_postman_environment_json(&doc("dev box")).unwrap().0.env_tag,
            qdx_core::EnvironmentTag::Development
        );
        assert_eq!(
            parse_postman_environment_json(&doc("office wifi")).unwrap().0.env_tag,
            qdx_core::EnvironmentTag::Local
        );
    }

    #[test]
    fn parses_globals_with_is_globals_flag() {
        let globals_json = r#"{
            "values": [
                { "key": "shared_token", "value": "gl-1", "type": "secret" },
                { "key": "region", "value": "eu-1" }
            ]
        }"#;
        let (globals, secrets) = parse_postman_globals_json(globals_json).unwrap();
        assert!(globals.is_globals);
        assert_eq!(globals.name, "Globals");
        assert_eq!(globals.variables.len(), 2);
        assert!(
            secrets
                .iter()
                .any(|(key, value)| key.ends_with(":shared_token") && value.expose() == "gl-1")
        );
        let token = globals
            .variables
            .iter()
            .find(|v| v.key == "shared_token")
            .unwrap();
        assert!(token.value.is_empty());
    }

    #[test]
    fn rejects_environment_input_that_is_a_collection() {
        let err = parse_postman_environment_json(
            r#"{ "info": { "name": "X" }, "item": [], "values": [] }"#,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("looks like a Postman collection"),
            "{err}"
        );
    }

    #[test]
    fn graphql_and_form_bodies_map() {
        let collection = r#"{
            "info": { "name": "Bodies", "_postman_id": "b-1" },
            "item": [
                {
                    "name": "GQL",
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/graphql",
                        "body": {
                            "mode": "graphql",
                            "query": "query { pets { id } }",
                            "variables": "{ \"limit\": 5 }"
                        }
                    }
                },
                {
                    "name": "Form",
                    "request": {
                        "method": "POST",
                        "url": "https://api.example.com/login",
                        "body": {
                            "mode": "urlencoded",
                            "urlencoded": [
                                { "key": "user", "value": "a", "disabled": false },
                                { "key": "pw", "value": "b", "disabled": true }
                            ]
                        }
                    }
                },
                {
                    "name": "Upload",
                    "request": {
                        "method": "PUT",
                        "url": "https://api.example.com/upload",
                        "body": {
                            "mode": "formdata",
                            "formdata": [
                                { "key": "note", "value": "hi", "type": "text" },
                                { "key": "doc", "type": "file", "src": "/tmp/report.pdf", "contentType": "application/pdf" }
                            ]
                        }
                    }
                }
            ]
        }"#;
        let (tree, _, _) = parse_postman_collection_json(collection).unwrap();
        assert!(matches!(
            &tree.requests[0].body,
            BodySpec::Graphql { query, variables, .. }
                if query == "query { pets { id } }" && variables == "{ \"limit\": 5 }"
        ));
        let BodySpec::FormUrlEncoded { items } = &tree.requests[1].body else {
            panic!("expected urlencoded body");
        };
        assert_eq!(items.len(), 2);
        assert!(items[0].enabled);
        assert!(!items[1].enabled);
        let BodySpec::MultipartFormData { items } = &tree.requests[2].body else {
            panic!("expected formdata body");
        };
        assert!(!items[0].is_file);
        assert_eq!(items[0].value, "hi");
        assert!(items[1].is_file);
        assert_eq!(items[1].value, "/tmp/report.pdf");
        assert_eq!(items[1].content_type.as_deref(), Some("application/pdf"));
    }

    #[test]
    fn flags_unsupported_script_apis() {
        let collection = r#"{
            "info": { "name": "Scripts", "_postman_id": "s-1" },
            "item": [
                {
                    "name": "Weird",
                    "event": [
                        { "listen": "prerequest", "script": { "exec": ["require('fs').readFileSync('/etc/passwd');"] } },
                        { "listen": "test", "script": { "exec": ["require(\"child_process\").execSync('ls');", "pm.vault.get('x');"] } }
                    ],
                    "request": { "method": "GET", "url": "https://api.example.com/x" }
                }
            ]
        }"#;
        let (_, _, warnings) = parse_postman_collection_json(collection).unwrap();
        for needle in ["require('fs')", "require('child_process')", "pm.vault"] {
            assert!(
                warnings.iter().any(|w| w.message.contains(needle)),
                "expected a warning mentioning {needle}: {warnings:?}"
            );
        }
    }

    #[test]
    fn build_zip_and_parse_bundle_with_classification() {
        let dir = tempfile::TempDir::new().unwrap();
        let zip_path = dir.path().join("export.zip");
        let collection_json = r#"{ "info": { "name": "Zip Collection", "_postman_id": "zc-1" }, "item": [ { "name": "R", "request": { "method": "GET", "url": "https://api.example.com" } } ] }"#;
        let env_json = r#"{ "name": "staging export", "values": [ { "key": "host", "value": "stg.example.com" } ] }"#;
        let globals_json = r#"{ "values": [ { "key": "global_var", "value": "g1" } ] }"#;

        write_zip(
            &zip_path,
            &[
                ("collections/zip-collection.postman_collection.json", collection_json.as_bytes()),
                ("environments/staging.postman_environment.json", env_json.as_bytes()),
                ("globals.json", globals_json.as_bytes()),
                ("readme.txt", b"not json, ignored"),
            ],
        );

        let bundle = parse_postman_zip(&zip_path).unwrap();
        assert_eq!(bundle.collections.len(), 1);
        assert_eq!(bundle.collections[0].collection.name, "Zip Collection");
        assert_eq!(bundle.environments.len(), 1);
        assert_eq!(bundle.environments[0].name, "staging export");
        assert_eq!(
            bundle.environments[0].env_tag,
            qdx_core::EnvironmentTag::Staging
        );
        assert!(bundle.globals.is_some());
        assert!(bundle.globals.as_ref().unwrap().is_globals);
        assert_eq!(bundle.preview.total_requests, 1);
        assert_eq!(bundle.preview.source_label, "Postman archive");
        assert_eq!(bundle.extracted_secrets.len(), 0);
    }

    #[test]
    fn zip_rejects_path_traversal_entries() {
        let dir = tempfile::TempDir::new().unwrap();
        let zip_path = dir.path().join("evil.zip");
        let env_json = r#"{ "name": "staging", "values": [] }"#;
        write_zip(&zip_path, &[("../evil.json", env_json.as_bytes())]);

        let err = parse_postman_zip(&zip_path).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("zip-slip") && message.contains(".."),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn zip_rejects_absolute_and_backslash_entries() {
        let dir = tempfile::TempDir::new().unwrap();

        let absolute = dir.path().join("absolute.zip");
        write_zip(&absolute, &[("/etc/evil.json", b"{}")]);
        let err = parse_postman_zip(&absolute).unwrap_err();
        assert!(err.to_string().contains("zip-slip"), "{err}");

        let backslash = dir.path().join("backslash.zip");
        write_zip(&backslash, &[("sub\\evil.json", b"{}")]);
        let err = parse_postman_zip(&backslash).unwrap_err();
        assert!(
            err.to_string().contains("zip-slip") && err.to_string().contains("backslash"),
            "{err}"
        );
    }

    #[test]
    fn zip_rejects_oversized_entries() {
        let dir = tempfile::TempDir::new().unwrap();
        let zip_path = dir.path().join("big.zip");

        // One byte more than MAX_ZIP_ENTRY_BYTES.
        let payload = vec![b'x'; MAX_ZIP_ENTRY_BYTES + 1];
        let mut writer = zip::ZipWriter::new(std::fs::File::create(&zip_path).unwrap());
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("big.json", options).unwrap();
        use std::io::Write as _;
        writer.write_all(&payload).unwrap();
        writer.finish().unwrap();

        let err = parse_postman_zip(&zip_path).unwrap_err();
        assert!(
            err.to_string().contains("exceeds the per-entry limit"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parse_postman_path_handles_single_json_and_directory() {
        let dir = tempfile::TempDir::new().unwrap();

        // Single collection file.
        let collection_path = dir.path().join("sample.postman_collection.json");
        std::fs::write(
            &collection_path,
            r#"{ "info": { "name": "Solo", "_postman_id": "solo-1" }, "item": [] }"#,
        )
        .unwrap();
        let bundle = parse_postman_path(&collection_path).unwrap();
        assert_eq!(bundle.collections.len(), 1);
        assert_eq!(bundle.collections[0].collection.name, "Solo");

        // Single environment file.
        let env_path = dir.path().join("dev.postman_environment.json");
        std::fs::write(
            &env_path,
            r#"{ "name": "dev env", "values": [ { "key": "k", "value": "v" } ] }"#,
        )
        .unwrap();
        let bundle = parse_postman_path(&env_path).unwrap();
        assert_eq!(bundle.environments.len(), 1);
        assert_eq!(
            bundle.environments[0].env_tag,
            qdx_core::EnvironmentTag::Development
        );

        // Directory of mixed files.
        let nested = dir.path().join("workspace");
        std::fs::create_dir_all(nested.join("environments")).unwrap();
        std::fs::write(
            nested.join("api.postman_collection.json"),
            r#"{ "info": { "name": "API", "_postman_id": "api-1" }, "item": [ { "name": "R", "request": { "method": "GET", "url": "https://x" } } ] }"#,
        )
        .unwrap();
        std::fs::write(
            nested.join("environments/prod.json"),
            r#"{ "name": "prod env", "values": [ { "key": "tok", "value": "t1", "type": "secret" } ] }"#,
        )
        .unwrap();
        std::fs::write(nested.join("notes.txt"), "ignored").unwrap();
        let bundle = parse_postman_path(&nested).unwrap();
        assert_eq!(bundle.collections.len(), 1);
        assert_eq!(bundle.environments.len(), 1);
        assert_eq!(bundle.extracted_secrets.len(), 1);
        assert!(bundle.preview.secret_count >= 1);

        // Unsupported extension.
        let txt = dir.path().join("nope.txt");
        std::fs::write(&txt, "x").unwrap();
        assert!(parse_postman_path(&txt).is_err());
    }

    #[test]
    fn vault_key_helpers_produce_canonical_keys() {
        assert_eq!(
            crate::model::vault_key_auth_field("request", "r1", "token"),
            "api:auth:request:r1:token"
        );
        assert_eq!(vault_key_collection_var("c1", "api_key"), "api:col:c1:api_key");
        assert_eq!(
            crate::model::vault_key_env_var("e1", "token"),
            "api:env:e1:token"
        );
    }

    #[test]
    fn parses_backup_dump_v1_collection_folders_env_globals_and_extracts_secrets() {
        let dump = serde_json::json!({
            "version": 1,
            "collections": [{
                "id": "col-old-1",
                "name": "Legacy Dump API",
                "description": "from backup-*.json",
                "folders": [{
                    "id": "fol-old-1",
                    "name": "Auth Folder",
                    "order": ["req-old-1"]
                }],
                "requests": [{
                    "id": "req-old-1",
                    "name": "Create Token",
                    "method": "POST",
                    "url": "https://api.example.com/v1/token",
                    "headers": "Content-Type: application/json\nX-Trace: 1",
                    "dataMode": "raw",
                    "rawModeData": "{\"grant\":\"client_credentials\"}",
                    "preRequestScript": "console.log('pre');",
                    "tests": "pm.test('ok', () => true);",
                    "auth": {
                        "type": "bearer",
                        "bearer": [{ "key": "token", "value": "dump-bearer-secret" }]
                    }
                }],
                "variables": [{ "key": "api_secret", "value": "col-secret-1", "type": "secret" }]
            }],
            "environments": [{
                "name": "Staging",
                "values": [
                    { "key": "base_url", "value": "https://staging.example.com", "enabled": true },
                    { "key": "token", "value": "env-secret-1", "type": "secret", "enabled": true }
                ]
            }],
            "globals": [
                { "key": "region", "value": "ap-southeast-1", "enabled": true }
            ]
        });

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("backup-2026-12-28T08-00-00.json");
        std::fs::write(&path, serde_json::to_string(&dump).unwrap()).unwrap();

        let bundle = parse_postman_path(&path).unwrap();
        assert_eq!(bundle.collections.len(), 1);
        let tree = &bundle.collections[0];
        assert_eq!(tree.collection.name, "Legacy Dump API");
        assert_eq!(tree.folders.len(), 1);
        assert_eq!(tree.requests.len(), 1);
        assert_eq!(tree.requests[0].folder_id.as_deref(), Some(tree.folders[0].id.as_str()));
        assert_eq!(tree.requests[0].method, HttpMethod::Post);
        assert_eq!(tree.requests[0].headers.len(), 2);
        assert!(tree.requests[0].scripts.pre_request.contains("console.log('pre')"));
        assert!(tree.requests[0].scripts.post_response.contains("pm.test('ok'"));
        assert_eq!(bundle.environments.len(), 1);
        assert!(bundle.globals.is_some());
        assert_eq!(bundle.extracted_secrets.len(), 3);
        let json_repr = serde_json::to_string(&tree.requests[0]).unwrap();
        assert!(!json_repr.contains("dump-bearer-secret"));
    }

    #[tokio::test]
    async fn postman_api_fetch_retries_429_and_survives_single_403_collection() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let retry_hits = Arc::new(AtomicUsize::new(0));
        let retry_hits_srv = retry_hits.clone();
        let app = axum::Router::new()
            .route(
                "/collections",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "collections": [
                            { "uid": "col-retry", "name": "Retry API" },
                            { "uid": "col-forbidden", "name": "Forbidden API" }
                        ]
                    }))
                }),
            )
            .route(
                "/collections/col-retry",
                axum::routing::get(move || {
                    let hits = retry_hits_srv.clone();
                    async move {
                        if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                            let mut headers = axum::http::HeaderMap::new();
                            headers.insert("retry-after", "0".parse().unwrap());
                            (
                                axum::http::StatusCode::TOO_MANY_REQUESTS,
                                headers,
                                String::new(),
                            )
                        } else {
                            let body = serde_json::json!({
                                "collection": {
                                    "info": { "name": "Retry API", "_postman_id": "r1" },
                                    "variable": [{ "key": "api_secret", "value": "sec-api", "type": "secret" }],
                                    "item": [{ "name": "Ping", "request": { "method": "GET", "url": "https://api.example.com/ping" } }]
                                }
                            })
                            .to_string();
                            (axum::http::StatusCode::OK, axum::http::HeaderMap::new(), body)
                        }
                    }
                }),
            )
            .route(
                "/collections/col-forbidden",
                axum::routing::get(|| async { (axum::http::StatusCode::FORBIDDEN, "nope") }),
            )
            .route(
                "/environments",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "environments": [{ "uid": "env-1", "name": "Staging" }]
                    }))
                }),
            )
            .route(
                "/environments/env-1",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "environment": {
                            "name": "Staging",
                            "values": [{ "key": "token", "value": "env-tok", "type": "secret", "enabled": true }]
                        }
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let key = SecretString::new("PMAK-test");
        let bundle =
            fetch_postman_workspace_from_base(&format!("http://{addr}"), &key, None)
                .await
                .unwrap();
        assert_eq!(retry_hits.load(Ordering::SeqCst), 2);
        assert_eq!(bundle.collections.len(), 1);
        assert_eq!(bundle.collections[0].collection.name, "Retry API");
        assert_eq!(bundle.environments.len(), 1);
        assert_eq!(bundle.extracted_secrets.len(), 2);
        assert!(
            bundle
                .preview
                .compatibility_warnings
                .iter()
                .any(|w| w.item_name.contains("col-forbidden") && w.message.contains("403")),
            "expected warning for 403 collection: {:?}",
            bundle.preview.compatibility_warnings
        );
    }

    /// Writes a zip archive with the given `(name, bytes)` entries (stored, uncompressed).
    fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = std::fs::File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options =
            zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, bytes) in entries {
            writer.start_file(*name, options).unwrap();
            std::io::Write::write_all(&mut writer, bytes).unwrap();
        }
        writer.finish().unwrap();
    }
}
