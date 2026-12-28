//! Read-only and draft-only MCP tool helpers over the local API collections
//! store (the configured workspace's own `workspace.db` / the default
//! workspace's `api.db`; the server opens exactly its own workspace's store).
//!
//! Everything in this module is safe by construction:
//! - Functions never execute HTTP requests, scripts, load tests or mocks; they
//!   only read from [`ApiStore`] or persist a pending [`ApiDraft`] for a human
//!   to review and run elsewhere.
//! - Vault-backed secret values are never read or resolved. Anything that is
//!   secret-bearing (marked secret, a credential-looking key, or an auth
//!   secret field) is masked to `"[REDACTED]"` before it can reach an MCP
//!   client.

use std::collections::BTreeMap;

use qdx_api::model::{
    is_likely_secret_key, ApiDraft, ApiDraftStatus, ApiRequestSpec, AuthConfig, BodySpec,
    EnvVariable, HttpMethod, KeyValueRow, ProtocolKind, RawBodyLanguage, ScriptBlock,
};
use qdx_api::store::ApiStore;
use qdx_core::sanitize_uri;
use serde::Deserialize;
use serde_json::{json, Value};

/// Mask substituted for every secret-bearing value shown to an MCP client.
const REDACTED: &str = "[REDACTED]";

/// Display bound applied to each script when describing a request (16 KiB).
const MAX_SCRIPT_DISPLAY_BYTES: usize = 16 * 1024;
/// Display bound applied to body content when describing a request (16 KiB).
const MAX_BODY_DISPLAY_BYTES: usize = 16 * 1024;

/// Maximum draft title length in bytes.
const MAX_TITLE_BYTES: usize = 200;
/// Maximum draft rationale length in bytes.
const MAX_RATIONALE_BYTES: usize = 2_000;
/// Maximum draft URL length in bytes.
const MAX_DRAFT_URL_BYTES: usize = 4_096;
/// Maximum draft JSON body length in bytes (256 KiB).
const MAX_DRAFT_BODY_BYTES: usize = 256 * 1024;
/// Maximum length of each draft script in bytes (64 KiB).
const MAX_DRAFT_SCRIPT_BYTES: usize = 64 * 1024;
/// Maximum number of headers accepted on a draft.
const MAX_DRAFT_HEADER_COUNT: usize = 100;

/// URL schemes a draft may target (anything else must start with a `{{var}}`
/// template so the scheme itself is resolved from an environment variable).
const ALLOWED_DRAFT_URL_PREFIXES: &[&str] = &["http://", "https://", "ws://", "wss://"];

// ---------------------------------------------------------------------------
// MCP parameter structs
// ---------------------------------------------------------------------------

/// Parameters for `describe_api_request`.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DescribeApiRequestParams {
    /// Request ID, or the exact request name when the ID is unknown.
    pub request: String,
}

/// Parameters for `draft_api_request`. Persists a *pending draft* only — the
/// request is never executed.
#[derive(Debug, Deserialize, schemars::JsonSchema)]
pub struct DraftApiRequestParams {
    /// Short human-readable title for the draft (<= 200 bytes).
    pub title: String,
    /// Why this request should exist; shown to the reviewer (<= 2000 bytes).
    pub rationale: String,
    /// HTTP method, e.g. `GET`, `POST`; unknown values are upper-cased.
    pub method: String,
    /// Request URL (`http://`, `https://`, `ws://`, `wss://`, or `{{var}}` template).
    pub url: String,
    /// Optional protocol: `http` (default), `graphql`, `websocket`, `sse`, `grpc`.
    pub protocol: Option<String>,
    /// Optional collection the request belongs to.
    pub collection_id: Option<String>,
    /// Optional folder inside the collection.
    pub folder_id: Option<String>,
    /// Optional request headers (<= 100 entries).
    pub headers: Option<BTreeMap<String, String>>,
    /// Optional raw JSON request body (<= 256 KiB).
    pub body_json: Option<String>,
    /// Optional pre-request script (<= 64 KiB). Stored, never executed here.
    pub pre_request_script: Option<String>,
    /// Optional post-response script (<= 64 KiB). Stored, never executed here.
    pub post_response_script: Option<String>,
}

// ---------------------------------------------------------------------------
// Redaction helpers
// ---------------------------------------------------------------------------

/// True when a header or query-parameter key is known-sensitive or looks like
/// it carries a credential.
#[must_use]
fn is_sensitive_key(key: &str) -> bool {
    matches!(
        key.trim().to_ascii_lowercase().as_str(),
        "authorization" | "proxy-authorization" | "cookie" | "set-cookie" | "x-api-key"
    ) || is_likely_secret_key(key)
}

/// Truncate `text` to at most `max_bytes` without splitting a UTF-8 code point.
#[must_use]
fn truncate_utf8(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Render a string as `{ content, truncated }`, cutting at a UTF-8 boundary.
#[must_use]
fn truncated_value(text: &str, max_bytes: usize) -> Value {
    let cut = truncate_utf8(text, max_bytes);
    json!({
        "content": cut,
        "truncated": cut.len() < text.len(),
    })
}

/// Serialize any serde value (protocol, method, grant type, ...) as JSON,
/// falling back to `null` rather than failing the whole tool call.
#[must_use]
fn enum_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

/// Redact a list of key/value rows (headers, query parameters, form fields),
/// masking values whose key is sensitive or whose row is flagged secret.
#[must_use]
fn redact_kv_rows(rows: &[KeyValueRow]) -> Vec<Value> {
    rows.iter()
        .map(|row| {
            let masked = row.secret || is_sensitive_key(&row.key);
            json!({
                "key": row.key,
                "value": if masked { REDACTED } else { row.value.as_str() },
                "enabled": row.enabled,
                "secret": masked,
            })
        })
        .collect()
}

/// Redact request headers for display: sensitive keys are masked to
/// `"[REDACTED]"`.
#[must_use]
pub fn redact_header_rows(rows: &[KeyValueRow]) -> Vec<Value> {
    redact_kv_rows(rows)
}

/// Serialize an [`AuthConfig`] with every secret field masked to
/// `"[REDACTED]"`. Descriptive fields (usernames, URLs, regions, vault
/// references) are preserved so a client can see how the request authenticates
/// without seeing any credential.
#[must_use]
pub fn redact_auth(auth: &AuthConfig) -> Value {
    match auth {
        AuthConfig::Inherit => json!({ "type": "inherit" }),
        AuthConfig::NoAuth => json!({ "type": "no_auth" }),
        AuthConfig::Bearer { vault_ref, .. } => json!({
            "type": "bearer",
            "token": REDACTED,
            "vault_ref": vault_ref,
        }),
        AuthConfig::Basic {
            username, vault_ref, ..
        } => json!({
            "type": "basic",
            "username": username,
            "password": REDACTED,
            "vault_ref": vault_ref,
        }),
        AuthConfig::ApiKey {
            key,
            location,
            vault_ref,
            ..
        } => json!({
            "type": "api_key",
            "key": key,
            "value": REDACTED,
            "location": enum_value(location),
            "vault_ref": vault_ref,
        }),
        AuthConfig::Digest {
            username,
            algorithm,
            vault_ref,
            ..
        } => json!({
            "type": "digest",
            "username": username,
            "password": REDACTED,
            "algorithm": algorithm,
            "vault_ref": vault_ref,
        }),
        AuthConfig::AwsSigV4 {
            region,
            service,
            secret_vault_ref,
            session_vault_ref,
            ..
        } => json!({
            "type": "aws_sig_v4",
            "access_key_id": REDACTED,
            "secret_access_key": REDACTED,
            "session_token": REDACTED,
            "region": region,
            "service": service,
            "secret_vault_ref": secret_vault_ref,
            "session_vault_ref": session_vault_ref,
        }),
        AuthConfig::OAuth2 {
            grant_type,
            auth_url,
            token_url,
            client_id,
            scope,
            audience,
            redirect_port,
            client_secret_vault_ref,
            access_token_vault_ref,
            refresh_token_vault_ref,
            ..
        } => json!({
            "type": "oauth2",
            "grant_type": enum_value(grant_type),
            "auth_url": auth_url,
            "token_url": token_url,
            "client_id": client_id,
            "client_secret": REDACTED,
            "scope": scope,
            "audience": audience,
            "redirect_port": redirect_port,
            "client_secret_vault_ref": client_secret_vault_ref,
            "access_token_vault_ref": access_token_vault_ref,
            "refresh_token_vault_ref": refresh_token_vault_ref,
        }),
    }
}

/// Redact an environment variable: secret rows (flagged, or with a
/// credential-looking key) never expose their value or initial value.
#[must_use]
fn redact_env_variable(var: &EnvVariable) -> Value {
    let masked = var.secret || is_likely_secret_key(&var.key);
    json!({
        "key": var.key,
        "value": if masked { REDACTED } else { var.value.as_str() },
        "initial_value": if masked { None::<&str> } else { var.initial_value.as_deref() },
        "enabled": var.enabled,
        "secret": var.secret,
        "description": var.description,
    })
}

/// Redact a body spec: form rows are masked like headers, large text bodies
/// are truncated on a UTF-8 boundary.
#[must_use]
fn redacted_body(body: &BodySpec) -> Value {
    match body {
        BodySpec::None => json!({ "mode": "none" }),
        BodySpec::Raw { content, language } => json!({
            "mode": "raw",
            "language": enum_value(language),
            "content": truncated_value(content, MAX_BODY_DISPLAY_BYTES),
        }),
        BodySpec::FormUrlEncoded { items } => json!({
            "mode": "form_url_encoded",
            "items": redact_kv_rows(items),
        }),
        BodySpec::MultipartFormData { items } => json!({
            "mode": "multipart_form_data",
            "items": redact_kv_rows(items),
        }),
        BodySpec::Graphql {
            query,
            variables,
            operation_name,
        } => json!({
            "mode": "graphql",
            "query": truncated_value(query, MAX_BODY_DISPLAY_BYTES),
            "variables": truncated_value(variables, MAX_BODY_DISPLAY_BYTES),
            "operation_name": operation_name,
        }),
        BodySpec::Binary {
            file_path,
            content_type,
        } => json!({
            "mode": "binary",
            "file_path": file_path,
            "content_type": content_type,
        }),
        BodySpec::Grpc {
            proto_path,
            service,
            method,
            payload_json,
            use_grpc_web,
        } => json!({
            "mode": "grpc",
            "proto_path": proto_path,
            "service": service,
            "method": method,
            "payload_json": truncated_value(payload_json, MAX_BODY_DISPLAY_BYTES),
            "use_grpc_web": use_grpc_web,
        }),
    }
}

/// Redact a script block, truncating each script to 16 KiB on a UTF-8
/// boundary. Scripts are shown but never executed by this module.
#[must_use]
fn redacted_scripts(scripts: &ScriptBlock) -> Value {
    json!({
        "pre_request": truncated_value(&scripts.pre_request, MAX_SCRIPT_DISPLAY_BYTES),
        "post_response": truncated_value(&scripts.post_response, MAX_SCRIPT_DISPLAY_BYTES),
    })
}

// ---------------------------------------------------------------------------
// Read-only tools
// ---------------------------------------------------------------------------

/// List every collection tree with folders and requests. Request URLs are
/// passed through [`sanitize_uri`] so credentials embedded in URLs never
/// reach the client.
///
/// # Errors
/// Returns the storage error text when the store cannot be read.
///
/// # Panics
/// Never panics; serialization failures degrade to placeholder values.
pub fn list_api_collections_json(api: &ApiStore) -> Result<Value, String> {
    let trees = api.list_collection_trees().map_err(|e| e.to_string())?;
    let collections = trees
        .iter()
        .map(|tree| {
            json!({
                "id": tree.collection.id,
                "name": tree.collection.name,
                "folders": tree
                    .folders
                    .iter()
                    .map(|folder| {
                        json!({
                            "id": folder.id,
                            "name": folder.name,
                            "parent_folder_id": folder.parent_folder_id,
                        })
                    })
                    .collect::<Vec<_>>(),
                "requests": tree
                    .requests
                    .iter()
                    .map(|request| {
                        json!({
                            "id": request.id,
                            "name": request.name,
                            "folder_id": request.folder_id,
                            "protocol": enum_value(&request.protocol),
                            "method": request.method.as_str(),
                            "url_redacted": sanitize_uri(&request.url),
                        })
                    })
                    .collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({ "collections": collections }))
}

/// Describe one request (matched by exact ID first, then exact name) with all
/// secret-bearing fields redacted: sensitive headers and query parameters,
/// every auth secret field, and the URL via [`sanitize_uri`]. Scripts are
/// truncated to 16 KiB each on a UTF-8 boundary.
///
/// # Errors
/// Returns an error string when the store cannot be read or no request
/// matches `request_ref`.
///
/// # Panics
/// Never panics; serialization failures degrade to placeholder values.
pub fn describe_api_request_json(api: &ApiStore, request_ref: &str) -> Result<Value, String> {
    let requests = api.list_requests().map_err(|e| e.to_string())?;
    let request = requests
        .iter()
        .find(|r| r.id == request_ref)
        .or_else(|| requests.iter().find(|r| r.name == request_ref))
        .ok_or_else(|| format!("no API request matches id or name {request_ref:?}"))?;

    Ok(json!({
        "id": request.id,
        "name": request.name,
        "description": request.description,
        "collection_id": request.collection_id,
        "folder_id": request.folder_id,
        "protocol": enum_value(&request.protocol),
        "method": request.method.as_str(),
        "url": sanitize_uri(&request.url),
        "params": redact_kv_rows(&request.params),
        "headers": redact_header_rows(&request.headers),
        "auth": redact_auth(&request.auth),
        "body": redacted_body(&request.body),
        "scripts": redacted_scripts(&request.scripts),
        "settings": {
            "follow_redirects": request.settings.follow_redirects,
            "timeout_ms": request.settings.timeout_ms,
            "max_response_bytes": request.settings.max_response_bytes,
            "verify_tls": request.settings.verify_tls,
            "proxy_url": request.settings.proxy_url.as_deref().map(sanitize_uri),
        },
        "examples_count": request.examples.len(),
        "db_assertions_count": request.db_assertions.len(),
    }))
}

/// List every environment with its variables. Variables that are flagged
/// secret, or whose key looks like a credential, are masked: `value` becomes
/// `"[REDACTED]"` and `initial_value` is dropped. Vault-backed values are
/// never read.
///
/// # Errors
/// Returns the storage error text when the store cannot be read.
///
/// # Panics
/// Never panics; serialization failures degrade to placeholder values.
pub fn list_api_environments_json(api: &ApiStore) -> Result<Value, String> {
    let environments = api.list_environments().map_err(|e| e.to_string())?;
    let environments = environments
        .iter()
        .map(|env| {
            json!({
                "id": env.id,
                "name": env.name,
                "env_tag": env.env_tag.as_str(),
                "is_globals": env.is_globals,
                "variables": env
                    .variables
                    .iter()
                    .map(redact_env_variable)
                    .collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({ "environments": environments }))
}

// ---------------------------------------------------------------------------
// Draft tool (persists only; never executes anything)
// ---------------------------------------------------------------------------

/// Parse a protocol label; unknown or missing values fall back to HTTP.
#[must_use]
fn parse_protocol(raw: Option<&str>) -> ProtocolKind {
    match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
        Some("graphql" | "gql") => ProtocolKind::Graphql,
        Some("websocket" | "ws") => ProtocolKind::Websocket,
        Some("sse") => ProtocolKind::Sse,
        Some("grpc") => ProtocolKind::Grpc,
        _ => ProtocolKind::Http,
    }
}

/// True when a draft URL uses an explicitly allowed scheme (or a `{{var}}`
/// template that will resolve the scheme later).
#[must_use]
fn is_allowed_draft_url(url: &str) -> bool {
    url.starts_with("{{")
        || ALLOWED_DRAFT_URL_PREFIXES
            .iter()
            .any(|prefix| url.starts_with(prefix))
}

/// Validate an optional collection reference, treating empty as absent.
fn validated_collection_id(api: &ApiStore, raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(id) = raw.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let exists = api
        .list_collection_trees()
        .map_err(|e| e.to_string())?
        .iter()
        .any(|tree| tree.collection.id == id);
    if !exists {
        return Err(format!("collection {id:?} does not exist"));
    }
    Ok(Some(id.to_string()))
}

/// Validate an optional folder reference, treating empty as absent.
fn validated_folder_id(api: &ApiStore, raw: Option<&str>) -> Result<Option<String>, String> {
    let Some(id) = raw.map(str::trim).filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let exists = api
        .list_collection_trees()
        .map_err(|e| e.to_string())?
        .iter()
        .any(|tree| tree.folders.iter().any(|folder| folder.id == id));
    if !exists {
        return Err(format!("folder {id:?} does not exist"));
    }
    Ok(Some(id.to_string()))
}

/// Validate draft parameters against the accepted bounds and return the
/// normalized title, rationale, URL and optional scripts.
fn validated_draft_fields(
    params: &DraftApiRequestParams,
) -> Result<(String, String, String), String> {
    let title = params.title.trim();
    if title.is_empty() {
        return Err("title must not be empty".to_string());
    }
    if title.len() > MAX_TITLE_BYTES {
        return Err(format!(
            "title is {} bytes; limit is {MAX_TITLE_BYTES}",
            title.len()
        ));
    }

    let rationale = params.rationale.trim();
    if rationale.len() > MAX_RATIONALE_BYTES {
        return Err(format!(
            "rationale is {} bytes; limit is {MAX_RATIONALE_BYTES}",
            rationale.len()
        ));
    }

    let url = params.url.trim();
    if url.is_empty() {
        return Err("url must not be empty".to_string());
    }
    if url.len() > MAX_DRAFT_URL_BYTES {
        return Err(format!(
            "url is {} bytes; limit is {MAX_DRAFT_URL_BYTES}",
            url.len()
        ));
    }
    if !is_allowed_draft_url(url) {
        return Err(format!(
            "url must start with one of {} or a {{{{var}}}} template",
            ALLOWED_DRAFT_URL_PREFIXES.join(", ")
        ));
    }

    if let Some(body_json) = params.body_json.as_deref()
        && body_json.len() > MAX_DRAFT_BODY_BYTES
    {
        return Err(format!(
            "body_json is {} bytes; limit is {MAX_DRAFT_BODY_BYTES}",
            body_json.len()
        ));
    }
    if let Some(script) = params.pre_request_script.as_deref()
        && script.len() > MAX_DRAFT_SCRIPT_BYTES
    {
        return Err(format!(
            "pre_request_script is {} bytes; limit is {MAX_DRAFT_SCRIPT_BYTES}",
            script.len()
        ));
    }
    if let Some(script) = params.post_response_script.as_deref()
        && script.len() > MAX_DRAFT_SCRIPT_BYTES
    {
        return Err(format!(
            "post_response_script is {} bytes; limit is {MAX_DRAFT_SCRIPT_BYTES}",
            script.len()
        ));
    }

    let header_count = params.headers.as_ref().map_or(0, BTreeMap::len);
    if header_count > MAX_DRAFT_HEADER_COUNT {
        return Err(format!(
            "headers has {header_count} entries; limit is {MAX_DRAFT_HEADER_COUNT}"
        ));
    }

    Ok((
        title.to_string(),
        rationale.to_string(),
        url.to_string(),
    ))
}

/// Persist a *pending draft* of an API request. This only writes a draft row
/// to `api.db` for a human to review — it never executes HTTP, never runs
/// scripts, and never touches the vault.
///
/// # Errors
/// Returns an error string when a bound is violated, a referenced collection
/// or folder does not exist, or the draft cannot be persisted.
///
/// # Panics
/// Never panics; serialization failures degrade to placeholder values.
pub fn draft_api_request_json(api: &ApiStore, params: DraftApiRequestParams) -> Result<Value, String> {
    let (title, rationale, url) = validated_draft_fields(&params)?;

    let headers = params
        .headers
        .unwrap_or_default()
        .into_iter()
        .map(|(key, value)| {
            let key = key.trim().to_string();
            let secret = is_sensitive_key(&key);
            KeyValueRow {
                key,
                value,
                secret,
                enabled: true,
                ..KeyValueRow::default()
            }
        })
        .collect::<Vec<_>>();

    let body = match params.body_json.as_deref() {
        Some(content) if !content.trim().is_empty() => BodySpec::Raw {
            content: content.to_string(),
            language: RawBodyLanguage::Json,
        },
        _ => BodySpec::None,
    };

    let collection_id = validated_collection_id(api, params.collection_id.as_deref())?;
    let folder_id = validated_folder_id(api, params.folder_id.as_deref())?;

    let request = ApiRequestSpec {
        collection_id: collection_id.unwrap_or_default(),
        folder_id,
        name: title.clone(),
        protocol: parse_protocol(params.protocol.as_deref()),
        method: HttpMethod::parse_lossy(&params.method),
        url,
        headers,
        body,
        scripts: ScriptBlock {
            pre_request: params.pre_request_script.unwrap_or_default(),
            post_response: params.post_response_script.unwrap_or_default(),
        },
        ..ApiRequestSpec::default()
    };

    // `chrono` is not a direct dependency of this crate; take the wall-clock
    // timestamp from the freshly built spec, whose `updated_at` is `Utc::now()`
    // as set by `ApiRequestSpec::default()`.
    let created_at = request.updated_at;

    let draft = ApiDraft {
        id: uuid::Uuid::new_v4().to_string(),
        title,
        rationale,
        request,
        status: ApiDraftStatus::Pending,
        created_at,
    };
    api.create_draft(&draft).map_err(|e| e.to_string())?;

    Ok(json!({
        "id": draft.id,
        "title": draft.title,
        "status": enum_value(&draft.status),
    }))
}

/// List pending drafts with redacted URL, headers and auth so a client can
/// review what would run without seeing any credential. Drafts are read-only
/// here: running, opening or dismissing them happens in the desktop UI.
///
/// # Errors
/// Returns the storage error text when the store cannot be read.
///
/// # Panics
/// Never panics; serialization failures degrade to placeholder values.
pub fn list_api_drafts_json(api: &ApiStore) -> Result<Value, String> {
    let drafts = api
        .list_drafts(Some(ApiDraftStatus::Pending))
        .map_err(|e| e.to_string())?;
    let drafts = drafts
        .iter()
        .map(|draft| {
            json!({
                "id": draft.id,
                "title": draft.title,
                "rationale": draft.rationale,
                "status": enum_value(&draft.status),
                "created_at": draft.created_at.to_rfc3339(),
                "request": {
                    "method": draft.request.method.as_str(),
                    "url_redacted": sanitize_uri(&draft.request.url),
                    "headers": redact_header_rows(&draft.request.headers),
                    "auth": redact_auth(&draft.request.auth),
                },
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({ "drafts": drafts }))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use chrono::Utc;
    use qdx_api::model::{Collection, Environment, OAuth2GrantType};
    use qdx_core::MemorySecretStore;

    fn test_store() -> ApiStore {
        ApiStore::open_in_memory(Arc::new(MemorySecretStore::new()))
            .expect("in-memory api store opens")
    }

    fn base_draft_params() -> DraftApiRequestParams {
        DraftApiRequestParams {
            title: "T".into(),
            rationale: "r".into(),
            method: "GET".into(),
            url: "https://api.example.com/x".into(),
            protocol: None,
            collection_id: None,
            folder_id: None,
            headers: None,
            body_json: None,
            pre_request_script: None,
            post_response_script: None,
        }
    }

    #[test]
    fn collections_list_redacts_url_credentials_and_tokens() {
        let api = test_store();
        let collection = Collection::default();
        api.upsert_collection(&collection).unwrap();

        let request = ApiRequestSpec {
            collection_id: collection.id.clone(),
            name: "List users".into(),
            method: HttpMethod::Get,
            url: "https://alice:hunter2@api.example.com/v1/users?access_token=sk-live-abc123&page=2"
                .into(),
            ..ApiRequestSpec::default()
        };
        api.upsert_request(&request).unwrap();

        let out = list_api_collections_json(&api).unwrap();
        let text = out.to_string();
        assert!(!text.contains("hunter2"), "password leaked: {text}");
        assert!(!text.contains("sk-live-abc123"), "token leaked: {text}");
        assert!(text.contains("***"), "sanitize marker missing: {text}");
        assert!(text.contains("List users"));

        let entry = &out["collections"][0]["requests"][0];
        assert_eq!(entry["method"], json!("GET"));
        assert_eq!(entry["protocol"], json!("http"));
        assert_eq!(entry["name"], json!("List users"));
    }

    #[test]
    fn describe_redacts_sensitive_headers_params_and_bearer_auth() {
        let api = test_store();
        let collection = Collection::default();
        api.upsert_collection(&collection).unwrap();

        let request = ApiRequestSpec {
            collection_id: collection.id.clone(),
            name: "Secure call".into(),
            url: "https://api.example.com/v1/secure".into(),
            headers: vec![
                KeyValueRow::new("Authorization", "Bearer super-secret-jwt"),
                KeyValueRow::new("X-Api-Key", "key-123456"),
                KeyValueRow::new("Cookie", "session=abc; theme=dark"),
                KeyValueRow::new("Content-Type", "application/json"),
            ],
            params: vec![KeyValueRow::new("access_token", "qp-secret-9")],
            auth: AuthConfig::Bearer {
                token: "tok-plain-42".into(),
                vault_ref: None,
            },
            ..ApiRequestSpec::default()
        };
        api.upsert_request(&request).unwrap();

        let out = describe_api_request_json(&api, "Secure call").unwrap();
        let text = out.to_string();
        for secret in [
            "super-secret-jwt",
            "key-123456",
            "session=abc",
            "qp-secret-9",
            "tok-plain-42",
        ] {
            assert!(!text.contains(secret), "leaked {secret}: {text}");
        }
        assert_eq!(out["headers"][0]["value"], json!("[REDACTED]"));
        assert_eq!(out["headers"][1]["value"], json!("[REDACTED]"));
        assert_eq!(out["headers"][2]["value"], json!("[REDACTED]"));
        assert_eq!(out["headers"][3]["value"], json!("application/json"));
        assert_eq!(out["params"][0]["value"], json!("[REDACTED]"));
        assert_eq!(out["auth"]["token"], json!("[REDACTED]"));
        assert_eq!(out["method"], json!("GET"));
    }

    #[test]
    fn describe_redacts_basic_aws_and_oauth_auth_secrets() {
        let api = test_store();
        let collection = Collection::default();
        api.upsert_collection(&collection).unwrap();

        let cases: Vec<(&str, AuthConfig)> = vec![
            (
                "Basic one",
                AuthConfig::Basic {
                    username: "alice".into(),
                    password: "hunter2".into(),
                    vault_ref: None,
                },
            ),
            (
                "AWS one",
                AuthConfig::AwsSigV4 {
                    access_key_id: "AKIDEXAMPLE".into(),
                    secret_access_key: "aws-secret".into(),
                    session_token: Some("sts-token".into()),
                    region: "us-east-1".into(),
                    service: "s3".into(),
                    secret_vault_ref: None,
                    session_vault_ref: None,
                },
            ),
            (
                "OAuth one",
                AuthConfig::OAuth2 {
                    grant_type: OAuth2GrantType::ClientCredentials,
                    auth_url: None,
                    token_url: "https://auth.example.com/token".into(),
                    client_id: "client-1".into(),
                    client_secret: "oauth-secret".into(),
                    scope: None,
                    audience: None,
                    redirect_port: None,
                    client_secret_vault_ref: None,
                    access_token_vault_ref: None,
                    refresh_token_vault_ref: None,
                },
            ),
        ];
        for (name, auth) in &cases {
            let request = ApiRequestSpec {
                collection_id: collection.id.clone(),
                name: (*name).into(),
                url: "https://api.example.com/".into(),
                auth: auth.clone(),
                ..ApiRequestSpec::default()
            };
            api.upsert_request(&request).unwrap();
        }

        let out = describe_api_request_json(&api, "Basic one").unwrap();
        let text = out.to_string();
        assert!(!text.contains("hunter2"), "basic password leaked: {text}");
        assert_eq!(out["auth"]["username"], json!("alice"));
        assert_eq!(out["auth"]["password"], json!("[REDACTED]"));

        let out = describe_api_request_json(&api, "AWS one").unwrap();
        let text = out.to_string();
        for secret in ["AKIDEXAMPLE", "aws-secret", "sts-token"] {
            assert!(!text.contains(secret), "aws secret leaked: {secret}");
        }
        assert_eq!(out["auth"]["region"], json!("us-east-1"));
        assert_eq!(out["auth"]["service"], json!("s3"));

        let out = describe_api_request_json(&api, "OAuth one").unwrap();
        let text = out.to_string();
        assert!(!text.contains("oauth-secret"), "oauth secret leaked: {text}");
        assert_eq!(out["auth"]["token_url"], json!("https://auth.example.com/token"));
        assert_eq!(out["auth"]["client_id"], json!("client-1"));
        assert_eq!(out["auth"]["client_secret"], json!("[REDACTED]"));
    }

    #[test]
    fn environments_mask_secret_variables() {
        let api = test_store();

        let env = Environment {
            name: "Staging".into(),
            variables: vec![
                EnvVariable::plain("base_url", "https://staging.example.com"),
                EnvVariable {
                    key: "db_password".into(),
                    value: String::new(),
                    initial_value: None,
                    enabled: true,
                    secret: true,
                    vault_ref: Some("api:env:x:db_password".into()),
                    description: None,
                },
                EnvVariable::plain("auth_token", "tok-777"),
            ],
            ..Environment::default()
        };
        api.upsert_environment(&env).unwrap();

        let out = list_api_environments_json(&api).unwrap();
        assert_eq!(out["environments"][0]["name"], json!("Staging"));
        assert_eq!(out["environments"][0]["env_tag"], json!("local"));

        let vars = &out["environments"][0]["variables"];
        assert_eq!(vars[0]["value"], json!("https://staging.example.com"));
        assert_eq!(vars[1]["value"], json!("[REDACTED]"));
        assert!(vars[1]["initial_value"].is_null());
        assert_eq!(vars[2]["value"], json!("[REDACTED]"));
        assert!(vars[2]["initial_value"].is_null());

        let text = out.to_string();
        assert!(!text.contains("tok-777"), "secret var leaked: {text}");
    }

    #[test]
    fn draft_persists_pending_and_rejects_bounds_violations() {
        let api = test_store();

        let mut ok = base_draft_params();
        ok.title = "Create widget".into();
        ok.rationale = "Coverage for the widget endpoint.".into();
        ok.method = "POST".into();
        ok.body_json = Some(r#"{"name":"alpha"}"#.into());
        ok.headers =
            Some(BTreeMap::from([("Content-Type".into(), "application/json".into())]));

        let out = draft_api_request_json(&api, ok).unwrap();
        assert_eq!(out["status"], json!("pending"));
        assert_eq!(out["title"], json!("Create widget"));

        let drafts = api.list_drafts(Some(ApiDraftStatus::Pending)).unwrap();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].status, ApiDraftStatus::Pending);
        assert_eq!(drafts[0].request.method, HttpMethod::Post);
        assert_eq!(
            drafts[0].request.body,
            BodySpec::Raw {
                content: r#"{"name":"alpha"}"#.into(),
                language: RawBodyLanguage::Json,
            }
        );

        let mut p = base_draft_params();
        p.title = "x".repeat(MAX_TITLE_BYTES + 1);
        assert!(draft_api_request_json(&api, p).is_err(), "oversized title");

        let mut p = base_draft_params();
        p.rationale = "x".repeat(MAX_RATIONALE_BYTES + 1);
        assert!(draft_api_request_json(&api, p).is_err(), "oversized rationale");

        let mut p = base_draft_params();
        p.url = "ftp://api.example.com/x".into();
        assert!(draft_api_request_json(&api, p).is_err(), "bad url scheme");

        let mut p = base_draft_params();
        p.url = format!("https://api.example.com/{}", "a".repeat(MAX_DRAFT_URL_BYTES));
        assert!(draft_api_request_json(&api, p).is_err(), "oversized url");

        let mut p = base_draft_params();
        p.body_json = Some("x".repeat(MAX_DRAFT_BODY_BYTES + 1));
        assert!(draft_api_request_json(&api, p).is_err(), "oversized body");

        let mut p = base_draft_params();
        p.pre_request_script = Some("x".repeat(MAX_DRAFT_SCRIPT_BYTES + 1));
        assert!(draft_api_request_json(&api, p).is_err(), "oversized script");

        let mut p = base_draft_params();
        p.headers = Some((0..=MAX_DRAFT_HEADER_COUNT).map(|i| (format!("h{i}"), "v".into())).collect());
        assert!(draft_api_request_json(&api, p).is_err(), "too many headers");

        // None of the rejected attempts may have been persisted.
        assert_eq!(api.list_drafts(Some(ApiDraftStatus::Pending)).unwrap().len(), 1);
    }

    #[test]
    fn drafts_list_redacts_url_headers_and_auth() {
        let api = test_store();

        let spec = ApiRequestSpec {
            url: "https://bob:sekrit@api.example.com/v1/secret?access_token=tok-1".into(),
            headers: vec![KeyValueRow::new("Authorization", "Bearer hdr-secret")],
            auth: AuthConfig::Basic {
                username: "bob".into(),
                password: "pw-secret".into(),
                vault_ref: None,
            },
            ..ApiRequestSpec::default()
        };
        let draft = ApiDraft {
            id: uuid::Uuid::new_v4().to_string(),
            title: "Secret draft".into(),
            rationale: "Testing redaction.".into(),
            request: spec,
            status: ApiDraftStatus::Pending,
            created_at: Utc::now(),
        };
        api.create_draft(&draft).unwrap();

        let out = list_api_drafts_json(&api).unwrap();
        let text = out.to_string();
        for secret in ["sekrit", "tok-1", "hdr-secret", "pw-secret"] {
            assert!(!text.contains(secret), "leaked {secret}: {text}");
        }
        assert_eq!(out["drafts"][0]["title"], json!("Secret draft"));
        assert_eq!(out["drafts"][0]["status"], json!("pending"));
        assert_eq!(
            out["drafts"][0]["request"]["headers"][0]["value"],
            json!("[REDACTED]")
        );
        assert_eq!(
            out["drafts"][0]["request"]["auth"]["password"],
            json!("[REDACTED]")
        );
    }
}
