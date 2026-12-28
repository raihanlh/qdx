//! HTTP executor: `reqwest`-based request execution with phase timing, TLS
//! controls, redirect-safety, a cookie jar, and a streaming response cap.
//!
//! Security invariants enforced here:
//! - TLS certificate verification defaults to **on**; disabling it appends a
//!   visible warning to `ApiResponse.warnings`.
//! - Redirects are followed **manually** (the client is built with
//!   `Policy::none`) so that on every cross-origin hop (scheme, host, or port
//!   changed) `Authorization`, `Proxy-Authorization`, and `Cookie` headers are
//!   strictly stripped before the request is re-issued. `follow_redirects` and
//!   `max_redirects` are honored exactly.
//! - Response bodies are streamed with `futures::StreamExt` and truncated at
//!   `max_response_bytes` (capped at [`MAX_RESPONSE_BYTES`]) instead of being
//!   buffered unbounded.
//! - Every error message and warning passes through [`qdx_core::redact_secrets`]
//!   with the current secret values before it is surfaced.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use futures::StreamExt;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use qdx_core::{SecretStore, redact_secrets, sanitize_uri};
use url::Url;

use crate::auth::{apply_auth_to_request, build_digest_auth_header, load_auth_secret};
use crate::error::{ApiError, Result};
use crate::model::{
    ApiResponse, ApiRequestSpec, AuthConfig, BodySpec, CookieRecord, HttpMethod, KeyValueRow,
    MAX_RESPONSE_BYTES, RawBodyLanguage, RequestSettings, ResponseTiming,
};
use crate::vars::{VariableContext, apply_url_with_params};

/// Query/header encoding set for `application/x-www-form-urlencoded` bodies.
const FORM_URLENCODED_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'*');

/// Upper cap for a single connect phase regardless of `timeout_ms`.
const MAX_CONNECT_TIMEOUT_MS: u64 = 15_000;

/// Shorter than common ALB/Nginx/VPN idle timeouts (60 s) so pooled sockets
/// are retired proactively before the peer silently drops them.
const POOL_IDLE_TIMEOUT_SECS: u64 = 15;
const TCP_KEEPALIVE_SECS: u64 = 15;
const HTTP2_KEEPALIVE_INTERVAL_SECS: u64 = 15;
const HTTP2_KEEPALIVE_TIMEOUT_SECS: u64 = 10;
const DEFAULT_USER_AGENT: &str = concat!("qdx/", env!("CARGO_PKG_VERSION"));

/// Header names stripped on cross-origin redirects (matched case-insensitively).
const CROSS_ORIGIN_STRIPPED_HEADERS: &[&str] = &["authorization", "proxy-authorization", "cookie"];

// ---------------------------------------------------------------------------
// Cookie jar
// ---------------------------------------------------------------------------

/// RFC 6265 §5.1.4 path-match: `/` matches everything; otherwise the request
/// path must equal the cookie path or extend it at a `/` boundary.
fn cookie_path_matches(request_path: &str, cookie_path: &str) -> bool {
    let cp = if cookie_path.is_empty() { "/" } else { cookie_path };
    if !request_path.starts_with(cp) {
        return false;
    }
    cp.ends_with('/')
        || request_path.len() == cp.len()
        || request_path.as_bytes().get(cp.len()) == Some(&b'/')
}

/// Returns the cookies that apply to `url`: domain suffix match, path prefix
/// match, `secure` requires `https`, and expired cookies are dropped. Longer
/// paths sort first per RFC 6265 §5.4.
#[must_use]
pub fn match_cookies(cookies: &[CookieRecord], url: &Url) -> Vec<CookieRecord> {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    if host.is_empty() {
        return Vec::new();
    }
    let path = url.path();
    let secure_ok = url.scheme().eq_ignore_ascii_case("https");
    let now = chrono::Utc::now();
    let mut matched: Vec<CookieRecord> = cookies
        .iter()
        .filter(|cookie| {
            let domain = cookie.domain.trim().trim_start_matches('.').to_ascii_lowercase();
            !domain.is_empty() && (host == domain || host.ends_with(&format!(".{domain}")))
        })
        .filter(|cookie| cookie_path_matches(path, &cookie.path))
        .filter(|cookie| !cookie.secure || secure_ok)
        .filter(|cookie| cookie.expires_at.is_none_or(|expires| expires > now))
        .cloned()
        .collect();
    matched.sort_by_key(|cookie| std::cmp::Reverse(cookie.path.len()));
    matched
}

/// Parses a `Set-Cookie` attribute list into a [`CookieRecord`] anchored at
/// `url` (host-only when no `Domain` attribute is present).
#[must_use]
pub fn parse_set_cookie(value: &str, url: &Url) -> Option<CookieRecord> {
    let mut parts = value.split(';');
    let pair = parts.next()?;
    let (name, val) = pair.split_once('=')?;
    let name = name.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let request_host = url.host_str()?.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut record = CookieRecord {
        name,
        value: val.trim().to_string(),
        domain: request_host.clone(),
        path: "/".to_string(),
        ..CookieRecord::default()
    };
    let mut expires: Option<chrono::DateTime<chrono::Utc>> = None;
    let mut max_age: Option<i64> = None;
    for attribute in parts {
        let attribute = attribute.trim();
        let (key, val) = match attribute.split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), v.trim().to_string()),
            None => (attribute.to_ascii_lowercase(), String::new()),
        };
        match key.as_str() {
            "expires" => expires = parse_http_date(&val),
            "max-age" => max_age = val.parse::<i64>().ok(),
            "domain" => {
                let domain = val
                    .trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if domain.is_empty() {
                    continue;
                }
                // RFC 6265 §5.3.6: reject Domain attributes that do not domain-match
                // the origin host (or are IP mismatches).
                let is_ip = request_host.parse::<std::net::IpAddr>().is_ok();
                let matches = if is_ip {
                    request_host == domain
                } else {
                    domain.contains('.')
                        && (request_host == domain
                            || request_host.ends_with(&format!(".{domain}")))
                };
                if !matches {
                    return None;
                }
                record.domain = domain;
            }
            "path" => {
                if !val.is_empty() {
                    record.path = val;
                }
            }
            "secure" => record.secure = true,
            "httponly" => record.http_only = true,
            _ => {}
        }
    }
    // RFC 6265 §5.3.10: Max-Age wins over Expires; clamp to prevent Duration overflow panic.
    record.expires_at = max_age
        .map(|seconds| {
            let clamped = seconds.clamp(-315_360_000, 315_360_000);
            chrono::Utc::now()
                + chrono::Duration::try_seconds(clamped).unwrap_or_else(chrono::Duration::zero)
        })
        .or(expires);
    Some(record)
}

/// Parses every enabled `Set-Cookie` header row against the final URL.
#[must_use]
pub fn parse_set_cookie_headers(headers: &[KeyValueRow], url: &Url) -> Vec<CookieRecord> {
    let mut out = Vec::new();
    for row in headers {
        if !row.enabled || !row.key.trim().eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        if let Some(record) = parse_set_cookie(&row.value, url) {
            out.push(record);
        }
    }
    out
}

/// Parses common HTTP date formats used in `Expires` attributes (RFC 1123 and
/// the Netscape `Wed, 21-Oct-2015 07:28:00 GMT` variant).
fn parse_http_date(raw: &str) -> Option<chrono::DateTime<chrono::Utc>> {
    let trimmed = raw.trim();
    let normalized = trimmed.replace('-', " ");
    for candidate in [trimmed, normalized.as_str()] {
        for fmt in ["%a, %d %b %Y %H:%M:%S", "%a %b %d %H:%M:%S %Y", "%A, %d-%b-%y %H:%M:%S"] {
            if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(
                candidate.trim_end_matches("GMT").trim_end_matches("UTC").trim(),
                fmt,
            ) {
                return Some(naive.and_utc());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Redirect safety helpers
// ---------------------------------------------------------------------------

/// `true` when the two URLs differ in scheme, host, or effective port.
#[must_use]
pub fn is_cross_origin(previous: &Url, next: &Url) -> bool {
    previous.scheme() != next.scheme()
        || previous.host_str().map(str::to_ascii_lowercase) != next.host_str().map(str::to_ascii_lowercase)
        || previous.port_or_known_default() != next.port_or_known_default()
}

/// Removes credential-bearing headers (`Authorization`, `Proxy-Authorization`,
/// `Cookie`) from an in-flight header list. Called on every cross-origin hop.
pub fn strip_sensitive_headers(headers: &mut Vec<(String, String)>) {
    headers.retain(|(name, _)| {
        let lower = name.trim().to_ascii_lowercase();
        !CROSS_ORIGIN_STRIPPED_HEADERS.contains(&lower.as_str())
    });
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301..=303 | 307..=308)
}

fn version_string(version: reqwest::Version) -> &'static str {
    match version {
        reqwest::Version::HTTP_09 => "HTTP/0.9",
        reqwest::Version::HTTP_10 => "HTTP/1.0",
        reqwest::Version::HTTP_11 => "HTTP/1.1",
        reqwest::Version::HTTP_2 => "HTTP/2",
        reqwest::Version::HTTP_3 => "HTTP/3",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Client construction (pool cache keyed by TLS/proxy/timeout settings)
// ---------------------------------------------------------------------------

/// Cache key so load tests reuse one connection pool per distinct transport
/// configuration instead of paying TLS handshake costs per request.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientKey {
    timeout_ms: u64,
    verify_tls: bool,
    ca_cert_path: Option<String>,
    client_cert_path: Option<String>,
    client_key_path: Option<String>,
    proxy_url: Option<String>,
}

impl ClientKey {
    fn from_settings(settings: &RequestSettings) -> Self {
        Self {
            timeout_ms: settings.timeout_ms,
            verify_tls: settings.verify_tls,
            ca_cert_path: settings.ca_cert_path.clone(),
            client_cert_path: settings.client_cert_path.clone(),
            client_key_path: settings.client_key_path.clone(),
            proxy_url: settings.proxy_url.clone(),
        }
    }
}

/// Builds a `reqwest::Client` from request settings.
///
/// Redirects are intentionally handled with `Policy::none`: the executor
/// re-issues redirect requests itself so it can strip credentials on
/// cross-origin hops deterministically (see [`HttpExecutor::execute`]).
///
/// # Errors
/// [`ApiError::Io`] when certificate files cannot be read,
/// [`ApiError::Validation`] when cert/key settings are incomplete,
/// [`ApiError::Http`] when `reqwest` rejects the configuration.
pub fn build_client_for_settings(settings: &RequestSettings) -> Result<reqwest::Client> {
    build_client_for_settings_inner(settings, false)
}

fn build_client_for_settings_inner(
    settings: &RequestSettings,
    http1_only: bool,
) -> Result<reqwest::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();

    let mut builder = reqwest::Client::builder()
        .timeout(Duration::from_millis(settings.timeout_ms.max(1)))
        .connect_timeout(Duration::from_millis(
            settings.timeout_ms.clamp(1, MAX_CONNECT_TIMEOUT_MS),
        ))
        // Redirects are followed manually for credential stripping.
        .redirect(reqwest::redirect::Policy::none())
        .pool_idle_timeout(Duration::from_secs(POOL_IDLE_TIMEOUT_SECS))
        .tcp_keepalive(Duration::from_secs(TCP_KEEPALIVE_SECS));

    if http1_only {
        builder = builder.http1_only();
    } else {
        builder = builder
            .http2_keep_alive_interval(Some(Duration::from_secs(HTTP2_KEEPALIVE_INTERVAL_SECS)))
            .http2_keep_alive_timeout(Duration::from_secs(HTTP2_KEEPALIVE_TIMEOUT_SECS))
            .http2_keep_alive_while_idle(true);
    }

    // TLS verification is ON unless explicitly disabled by the user setting.
    if !settings.verify_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }

    if let Some(ca_path) = settings.ca_cert_path.as_deref().filter(|p| !p.trim().is_empty()) {
        let pem = std::fs::read(ca_path)?;
        let certificate = reqwest::tls::Certificate::from_pem(&pem)?;
        builder = builder.add_root_certificate(certificate);
    }

    let cert_path = settings
        .client_cert_path
        .as_deref()
        .filter(|p| !p.trim().is_empty());
    let key_path = settings
        .client_key_path
        .as_deref()
        .filter(|p| !p.trim().is_empty());
    match (cert_path, key_path) {
        (Some(cert), Some(key)) => {
            let mut combined = std::fs::read(cert)?;
            combined.push(b'\n');
            combined.extend_from_slice(&std::fs::read(key)?);
            let identity = reqwest::Identity::from_pem(&combined)?;
            builder = builder.identity(identity);
        }
        (Some(_), None) | (None, Some(_)) => {
            return Err(ApiError::Validation(
                "mutual TLS requires both client_cert_path and client_key_path".into(),
            ));
        }
        (None, None) => {}
    }

    if let Some(proxy) = settings.proxy_url.as_deref().filter(|p| !p.trim().is_empty()) {
        let proxy = reqwest::Proxy::all(proxy)?;
        builder = builder.proxy(proxy);
    }

    Ok(builder.build()?)
}

// ---------------------------------------------------------------------------
// Body preparation
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum MultipartData {
    Text(String),
    File {
        bytes: Vec<u8>,
        filename: String,
        content_type: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct MultipartPart {
    name: String,
    data: MultipartData,
}

#[derive(Debug, Clone)]
enum PreparedBody {
    None,
    Bytes {
        content_type: Option<String>,
        bytes: Vec<u8>,
    },
    Multipart(Vec<MultipartPart>),
}

impl PreparedBody {
    fn signing_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes { bytes, .. } => Some(bytes),
            _ => None,
        }
    }
}

fn raw_language_content_type(language: RawBodyLanguage) -> &'static str {
    match language {
        RawBodyLanguage::Json => "application/json",
        RawBodyLanguage::Text => "text/plain",
        RawBodyLanguage::Xml => "application/xml",
        RawBodyLanguage::Html => "text/html",
        RawBodyLanguage::Javascript => "application/javascript",
    }
}

fn form_encode_pair(key: &str, value: &str) -> String {
    format!(
        "{}={}",
        utf8_percent_encode(key, FORM_URLENCODED_SET),
        utf8_percent_encode(value, FORM_URLENCODED_SET)
    )
}

async fn read_upload_file_bounded(path: &str, max_bytes: usize) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;
    let file = tokio::fs::File::open(path).await?;
    let mut limited = file.take((max_bytes.saturating_add(1)) as u64);
    let mut buf = Vec::new();
    limited.read_to_end(&mut buf).await?;
    if buf.len() > max_bytes {
        return Err(ApiError::Validation(format!(
            "upload file '{path}' exceeded maximum size of {max_bytes} bytes"
        )));
    }
    Ok(buf)
}

async fn prepare_body(body: &BodySpec, vars: &VariableContext) -> Result<PreparedBody> {
    match body {
        BodySpec::None => Ok(PreparedBody::None),
        BodySpec::Raw { content, language } => {
            let expanded = vars.interpolate(content)?;
            Ok(PreparedBody::Bytes {
                content_type: Some(raw_language_content_type(*language).to_string()),
                bytes: expanded.into_bytes(),
            })
        }
        BodySpec::FormUrlEncoded { items } => {
            let mut parts = Vec::new();
            for item in items {
                if !item.enabled || item.key.trim().is_empty() {
                    continue;
                }
                let key = vars.interpolate(&item.key)?;
                let value = vars.interpolate(&item.value)?;
                parts.push(form_encode_pair(key.trim(), &value));
            }
            Ok(PreparedBody::Bytes {
                content_type: Some("application/x-www-form-urlencoded".to_string()),
                bytes: parts.join("&").into_bytes(),
            })
        }
        BodySpec::MultipartFormData { items } => {
            let mut parts = Vec::new();
            for item in items {
                if !item.enabled || item.key.trim().is_empty() {
                    continue;
                }
                let name = vars.interpolate(&item.key)?.trim().to_string();
                let content_type = match &item.content_type {
                    Some(ct) if !ct.trim().is_empty() => Some(vars.interpolate(ct)?),
                    _ => None,
                };
                if item.is_file {
                    let path = vars.interpolate(&item.value)?;
                    let bytes = read_upload_file_bounded(&path, MAX_RESPONSE_BYTES).await?;
                    let filename = std::path::Path::new(&path)
                        .file_name()
                        .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
                    parts.push(MultipartPart {
                        name,
                        data: MultipartData::File {
                            bytes,
                            filename,
                            content_type,
                        },
                    });
                } else {
                    parts.push(MultipartPart {
                        name,
                        data: MultipartData::Text(vars.interpolate(&item.value)?),
                    });
                }
            }
            Ok(PreparedBody::Multipart(parts))
        }
        BodySpec::Graphql {
            query,
            variables,
            operation_name,
        } => {
            let query = vars.interpolate(query)?;
            let variables_json = if variables.trim().is_empty() {
                serde_json::Value::Object(serde_json::Map::new())
            } else {
                let expanded = vars.interpolate(variables)?;
                let parsed: serde_json::Value = serde_json::from_str(expanded.trim()).map_err(|err| {
                    ApiError::Validation(format!("GraphQL variables are not valid JSON: {err}"))
                })?;
                if !parsed.is_object() {
                    return Err(ApiError::Validation(
                        "GraphQL variables must be a JSON object".into(),
                    ));
                }
                parsed
            };
            let mut payload = serde_json::Map::new();
            payload.insert("query".into(), serde_json::Value::String(query));
            payload.insert("variables".into(), variables_json);
            if let Some(name) = operation_name.as_deref().filter(|n| !n.trim().is_empty()) {
                payload.insert(
                    "operationName".into(),
                    serde_json::Value::String(name.trim().to_string()),
                );
            }
            Ok(PreparedBody::Bytes {
                content_type: Some("application/json".to_string()),
                bytes: serde_json::to_vec(&serde_json::Value::Object(payload))?,
            })
        }
        BodySpec::Binary {
            file_path,
            content_type,
        } => {
            let path = vars.interpolate(file_path)?;
            let bytes = read_upload_file_bounded(&path, MAX_RESPONSE_BYTES).await?;
            let content_type = match content_type {
                Some(ct) if !ct.trim().is_empty() => Some(vars.interpolate(ct)?),
                _ => Some("application/octet-stream".to_string()),
            };
            Ok(PreparedBody::Bytes { content_type, bytes })
        }
        BodySpec::Grpc { .. } => Err(ApiError::Protocol(
            "gRPC requests are not supported by the HTTP executor (use the gRPC runner)".into(),
        )),
    }
}

fn build_multipart_form(parts: &[MultipartPart]) -> reqwest::multipart::Form {
    let mut form = reqwest::multipart::Form::new();
    for part in parts {
        match &part.data {
            MultipartData::Text(value) => form = form.text(part.name.clone(), value.clone()),
            MultipartData::File {
                bytes,
                filename,
                content_type,
            } => {
                let mut file_part =
                    reqwest::multipart::Part::bytes(bytes.clone()).file_name(filename.clone());
                // Attach a MIME type only when it can form a valid header value;
                // an invalid one silently keeps the plain file part.
                if let Some(ct) = content_type
                    && ct.contains('/')
                    && !ct.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    file_part = file_part.mime_str(ct).unwrap_or_else(|_| {
                        reqwest::multipart::Part::bytes(bytes.clone())
                            .file_name(filename.clone())
                    });
                }
                form = form.part(part.name.clone(), file_part);
            }
        }
    }
    form
}

fn method_allows_body(method: &HttpMethod) -> bool {
    !matches!(method, HttpMethod::Get | HttpMethod::Head)
}

// ---------------------------------------------------------------------------
// HttpExecutor
// ---------------------------------------------------------------------------

/// Reusable HTTP executor with a `reqwest::Client` pool cache keyed by
/// TLS/proxy/timeout settings, so load tests share connection pools cleanly.
#[derive(Debug, Default)]
pub struct HttpExecutor {
    clients: Mutex<HashMap<ClientKey, reqwest::Client>>,
}

impl HttpExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cached client for the settings, building and caching one on
    /// first use.
    ///
    /// # Errors
    /// Same as [`build_client_for_settings`].
    pub fn client_for(&self, settings: &RequestSettings) -> Result<reqwest::Client> {
        let key = ClientKey::from_settings(settings);
        let mut guard = self
            .clients
            .lock()
            .map_err(|_| ApiError::Http("HTTP client cache lock poisoned".into()))?;
        if let Some(client) = guard.get(&key) {
            return Ok(client.clone());
        }
        let client = build_client_for_settings(settings)?;
        guard.insert(key, client.clone());
        Ok(client)
    }

    fn evict_client(&self, settings: &RequestSettings) {
        let key = ClientKey::from_settings(settings);
        if let Ok(mut guard) = self.clients.lock() {
            guard.remove(&key);
        }
    }

    /// Executes an interpolated, auth-signed request with phase timing,
    /// redirect-safe credential stripping, cookie handling, and a streamed
    /// response capped at `min(settings.max_response_bytes, MAX_RESPONSE_BYTES)`.
    ///
    /// # Errors
    /// [`ApiError::Variable`] for broken templates, [`ApiError::Validation`]
    /// for invalid URLs/bodies, [`ApiError::Http`] for transport failures,
    /// [`ApiError::Auth`] for digest/signing failures.
    pub async fn execute(
        &self,
        req: &ApiRequestSpec,
        effective_auth: &AuthConfig,
        vars: &VariableContext,
        cookies: &[CookieRecord],
        secrets: &dyn SecretStore,
    ) -> Result<ApiResponse> {
        let client = self.client_for(&req.settings)?;
        execute_with_client(&client, Some(self), req, effective_auth, vars, cookies, secrets).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransportRetry {
    None,
    FreshClient { http1_only: bool },
}

fn classify_transport_retry(err: &reqwest::Error, method: &HttpMethod) -> TransportRetry {
    if err.is_builder() || err.is_timeout() || err.is_redirect() || err.is_decode() {
        return TransportRetry::None;
    }
    let chain = crate::error::format_error_chain(err).to_ascii_lowercase();
    const NON_RETRYABLE_SUBSTRINGS: &[&str] = &[
        "certificate",
        "unknown issuer",
        "invalid peer",
        "self-signed",
        "handshake",
        "dns error",
        "failed to lookup address",
        "nodename nor servname",
        "name or service not known",
        "no such host",
    ];
    if NON_RETRYABLE_SUBSTRINGS.iter().any(|pat| chain.contains(pat)) {
        return TransportRetry::None;
    }

    let is_h2 = chain.contains("http2")
        || chain.contains("h2")
        || chain.contains("goaway")
        || chain.contains("refused_stream")
        || chain.contains("protocol error");
    let pre_write = err.is_connect() || chain.contains("refused_stream");
    let is_safe_method = matches!(
        method,
        HttpMethod::Get | HttpMethod::Head | HttpMethod::Options
    );

    if pre_write {
        return TransportRetry::FreshClient { http1_only: is_h2 };
    }
    if is_safe_method && err.is_request() {
        return TransportRetry::FreshClient { http1_only: true };
    }
    TransportRetry::None
}

/// Redacts every secret value found in `message` before it can reach a log,
/// warning list, or error.
fn redact_message(message: &str, vars: &VariableContext) -> String {
    let values = vars.secret_values();
    let refs: Vec<&str> = values.iter().map(String::as_str).collect();
    redact_secrets(message, &refs)
}

/// Display-safe URL for logs/warnings: strips credentials and secret-bearing
/// query parameters.
fn display_url(url: &Url) -> String {
    sanitize_uri(url.as_str())
}

async fn execute_with_client(
    client: &reqwest::Client,
    executor: Option<&HttpExecutor>,
    req: &ApiRequestSpec,
    effective_auth: &AuthConfig,
    vars: &VariableContext,
    cookies: &[CookieRecord],
    secrets: &dyn SecretStore,
) -> Result<ApiResponse> {
    // ---- URL & headers (interpolated) --------------------------------------
    let url_string = apply_url_with_params(&req.url, &req.params, vars)?;
    let mut url = Url::parse(url_string.trim()).map_err(|err| {
        ApiError::Validation(redact_message(&format!(
            "invalid request URL '{url_string}': {err}"
        ), vars))
    })?;
    if url.host_str().map(str::trim).unwrap_or_default().is_empty() {
        return Err(ApiError::Validation(redact_message(
            &format!("request URL has no host: {}", display_url(&url)),
            vars,
        )));
    }

    let mut spec_headers: Vec<(String, String)> = Vec::new();
    for row in &req.headers {
        if !row.enabled || row.key.trim().is_empty() {
            continue;
        }
        let name = vars.interpolate(&row.key)?.trim().to_string();
        if name.is_empty() {
            continue;
        }
        let value = vars.interpolate(&row.value)?;
        spec_headers.push((name, value));
    }

    // ---- Body & auth injection ---------------------------------------------
    let body = prepare_body(&req.body, vars).await?;
    let signing_bytes = body.signing_bytes().unwrap_or_default();
    if matches!(body, PreparedBody::Multipart(_))
        && matches!(effective_auth, AuthConfig::AwsSigV4 { .. })
    {
        return Err(ApiError::Auth(
            "AWS SigV4 signing does not support multipart bodies".into(),
        ));
    }
    let injection = apply_auth_to_request(
        effective_auth,
        req.method.as_str(),
        &url,
        signing_bytes,
        secrets,
        vars,
    )?;
    for (key, value) in &injection.query_params {
        url.query_pairs_mut().append_pair(key, value);
    }
    let mut working_headers = spec_headers;
    working_headers.extend(injection.headers);
    if !working_headers
        .iter()
        .any(|(name, _)| name.trim().eq_ignore_ascii_case("user-agent"))
    {
        working_headers.push(("User-Agent".to_string(), DEFAULT_USER_AGENT.to_string()));
    }
    // Multipart boundaries are generated per request; a manual content-type
    // header would break them.
    if matches!(body, PreparedBody::Multipart(_)) {
        working_headers.retain(|(name, _)| !name.trim().eq_ignore_ascii_case("content-type"));
    }
    // Structured bodies carry a default content type that is applied when the
    // user did not set one explicitly.
    if let PreparedBody::Bytes { content_type: Some(default_ct), .. } = &body
        && !working_headers
            .iter()
            .any(|(name, _)| name.trim().eq_ignore_ascii_case("content-type"))
    {
        working_headers.push(("Content-Type".to_string(), default_ct.clone()));
    }

    // ---- Redirect-following send loop --------------------------------------
    let settings = &req.settings;
    let max_hops: usize = if settings.follow_redirects {
        settings.max_redirects
    } else {
        0
    };
    let effective_max_bytes = settings.max_response_bytes.min(MAX_RESPONSE_BYTES);

    let started = Instant::now();
    let mut current_url = url;
    let mut method = req.method.clone();
    let mut current_body = body;
    let mut cross_origin_strip = false;
    let mut redirects_followed: usize = 0;
    let mut digest_retried = false;
    let mut warnings: Vec<String> = Vec::new();
    if !settings.verify_tls {
        warnings.push(
            "TLS certificate verification is disabled (verify_tls = false): connections accept untrusted certificates."
                .to_string(),
        );
    }

    let response;
    let mut ttfb_ms: u64 = 0;
    let mut active_client = client.clone();
    let mut transport_retried = false;
    loop {
        let method_str = method.as_str().to_string();
        let parsed_method = reqwest::Method::from_str(&method_str)
            .map_err(|_| ApiError::Validation(format!("invalid HTTP method '{method_str}'")))?;
        let mut request = active_client.request(parsed_method, current_url.clone());

        let mut send_headers = working_headers.clone();
        if cross_origin_strip {
            strip_sensitive_headers(&mut send_headers);
        }
        let has_explicit_cookie = send_headers
            .iter()
            .any(|(name, _)| name.trim().eq_ignore_ascii_case("cookie"));
        let cookie_header = if has_explicit_cookie {
            None
        } else {
            let matched = match_cookies(cookies, &current_url);
            if matched.is_empty() {
                None
            } else {
                Some(
                    matched
                        .iter()
                        .map(|c| format!("{}={}", c.name, c.value))
                        .collect::<Vec<_>>()
                        .join("; "),
                )
            }
        };

        for (name, value) in send_headers {
            request = request.header(name, value);
        }
        if let Some(cookie_header) = cookie_header {
            request = request.header("Cookie", cookie_header);
        }
        if method_allows_body(&method) {
            match &current_body {
                PreparedBody::None => {}
                PreparedBody::Bytes { bytes, .. } => {
                    request = request.body(bytes.clone());
                }
                PreparedBody::Multipart(parts) => {
                    request = request.multipart(build_multipart_form(parts));
                }
            }
        }

        let sent = match request.send().await {
            Ok(sent) => sent,
            Err(err) => {
                if !transport_retried
                    && started.elapsed() < Duration::from_millis(settings.timeout_ms.max(1))
                    && let TransportRetry::FreshClient { http1_only } =
                        classify_transport_retry(&err, &method)
                {
                    if let Some(exec) = executor {
                        exec.evict_client(settings);
                    }
                    if let Ok(fresh) = build_client_for_settings_inner(settings, http1_only) {
                        active_client = fresh;
                        transport_retried = true;
                        continue;
                    }
                }
                return Err(ApiError::Http(redact_message(
                    &crate::error::format_error_chain(&err),
                    vars,
                )));
            }
        };
        if ttfb_ms == 0 {
            ttfb_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        }
        let status = sent.status().as_u16();

        // Digest challenge: retry exactly once with the computed header.
        if status == 401
            && !digest_retried
            && let AuthConfig::Digest {
                username,
                password,
                vault_ref,
                ..
            } = effective_auth
            && let Some(challenge) = sent
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| value.to_ascii_lowercase().starts_with("digest"))
        {
            let password = load_auth_secret(secrets, password, vault_ref.as_deref());
            let request_uri = match current_url.query() {
                Some(query) if !query.is_empty() => {
                    format!("{}?{query}", current_url.path())
                }
                _ => current_url.path().to_string(),
            };
            let authorization = build_digest_auth_header(
                method.as_str(),
                &request_uri,
                username,
                &password,
                challenge,
            )
            .map_err(|err| ApiError::Auth(redact_message(&err.to_string(), vars)))?;
            working_headers.retain(|(name, _)| !name.trim().eq_ignore_ascii_case("authorization"));
            working_headers.push(("Authorization".to_string(), authorization));
            digest_retried = true;
            continue;
        }

        // Manual redirect handling with cross-origin credential stripping.
        if is_redirect_status(status) && redirects_followed < max_hops {
            let location = sent
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| !value.is_empty());
            let next = match location.map(|loc| current_url.join(loc)) {
                Some(Ok(next)) => next,
                _ => {
                    // Malformed/missing Location: return the 3xx as-is.
                    response = sent;
                    break;
                }
            };
            drop(sent);
            if is_cross_origin(&current_url, &next) {
                cross_origin_strip = true;
                strip_sensitive_headers(&mut working_headers);
            }
            if matches!(status, 301..=303) && matches!(method, HttpMethod::Post) {
                method = HttpMethod::Get;
                current_body = PreparedBody::None;
                working_headers
                    .retain(|(name, _)| !name.trim().eq_ignore_ascii_case("content-type"));
            } else if status == 303 && !matches!(method, HttpMethod::Get | HttpMethod::Head) {
                method = HttpMethod::Get;
                current_body = PreparedBody::None;
                working_headers
                    .retain(|(name, _)| !name.trim().eq_ignore_ascii_case("content-type"));
            }
            current_url = next;
            redirects_followed += 1;
            continue;
        }
        if is_redirect_status(status) && max_hops > 0 {
            warnings.push(format!(
                "stopped following redirects after {redirects_followed} hop(s) (next location: {})",
                sent.headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|value| value.to_str().ok())
                    .map(|loc| display_url(&current_url.join(loc).unwrap_or_else(|_| current_url.clone())))
                    .unwrap_or_else(|| display_url(&current_url)),
            ));
        }
        response = sent;
        break;
    }

    let total_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let download_ms = total_ms.saturating_sub(ttfb_ms);

    // ---- Response headers & cookies ----------------------------------------
    let mut response_headers: Vec<KeyValueRow> = Vec::new();
    for (name, value) in response.headers() {
        response_headers.push(KeyValueRow::new(
            name.as_str().to_string(),
            String::from_utf8_lossy(value.as_bytes()).into_owned(),
        ));
    }
    let response_cookies = parse_set_cookie_headers(&response_headers, &current_url);
    let content_type = response_headers
        .iter()
        .find(|row| row.key.trim().eq_ignore_ascii_case("content-type"))
        .map(|row| {
            row.value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .to_string()
        })
        .filter(|ct| !ct.is_empty());
    // Consumed by `bytes_stream` below, so read the metadata first.
    let status = response.status();
    let http_version = version_string(response.version()).to_string();
    let remote_addr = response.remote_addr().map(|addr| addr.to_string());

    // ---- Streaming body with byte cap --------------------------------------
    let mut body_bytes: Vec<u8> = Vec::new();
    let mut truncated = false;
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| {
            ApiError::Http(redact_message(
                &crate::error::format_error_chain(&err),
                vars,
            ))
        })?;
        if body_bytes.len() + chunk.len() > effective_max_bytes {
            let remaining = effective_max_bytes - body_bytes.len();
            body_bytes.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        body_bytes.extend_from_slice(&chunk);
    }
    drop(stream);
    if truncated {
        warnings.push(format!(
            "response body truncated at {effective_max_bytes} bytes (max_response_bytes)"
        ));
    }

    let body_text = String::from_utf8_lossy(&body_bytes).into_owned();
    let size_bytes = body_bytes.len();
    let timing = ResponseTiming {
        total_ms,
        ttfb_ms,
        download_ms,
        http_version,
        tls_used: current_url.scheme().eq_ignore_ascii_case("https"),
        remote_addr,
    };

    let redacted_warnings: Vec<String> = warnings
        .iter()
        .map(|warning| redact_message(warning, vars))
        .collect();

    Ok(ApiResponse {
        status_code: status.as_u16(),
        status_text: status.canonical_reason().unwrap_or("").to_string(),
        headers: response_headers,
        cookies: response_cookies,
        body: body_bytes,
        body_text,
        content_type,
        size_bytes,
        truncated,
        final_url: display_url(&current_url),
        timing,
        test_results: Vec::new(),
        console_logs: Vec::new(),
        warnings: redacted_warnings,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{HttpMethod, KeyValueRow, RequestSettings};
    use std::io::ErrorKind;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn var_ctx() -> VariableContext {
        VariableContext::new()
            .with_environment([("host", "127.0.0.1")])
            .with_secret_keys(["api_token"])
    }

    // ---- Tiny HTTP server harness ------------------------------------------

    struct RawRequest {
        method: String,
        path: String,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    async fn read_raw_request(stream: &mut tokio::net::TcpStream) -> std::io::Result<RawRequest> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = find(&buf, b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                return Err(std::io::Error::new(ErrorKind::UnexpectedEof, "client closed"));
            }
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let mut lines = head.split("\r\n");
        let request_line = lines.next().unwrap_or_default();
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or_default().to_string();
        let path = parts.next().unwrap_or_default().to_string();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        let content_length = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.parse::<usize>().ok())
            .unwrap_or(0);
        let mut body = buf[head_end.min(buf.len())..].to_vec();
        while body.len() < content_length {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_length);
        Ok(RawRequest {
            method,
            path,
            headers,
            body,
        })
    }

    async fn write_response(
        stream: &mut tokio::net::TcpStream,
        status: u16,
        reason: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> std::io::Result<()> {
        let mut head = format!("HTTP/1.1 {status} {reason}\r\n");
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str(&format!("Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()));
        stream.write_all(head.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    }

    fn header_value(req: &RawRequest, name: &str) -> Option<String> {
        req.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    }

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }

    /// Route path without the query string, for request-line based routing.
    fn route_of(req: &RawRequest) -> &str {
        req.path.split('?').next().unwrap_or("")
    }

    fn spec(url: String) -> ApiRequestSpec {
        ApiRequestSpec {
            url,
            ..ApiRequestSpec::default()
        }
    }

    // ---- Cookie matching (pure) --------------------------------------------

    fn cookie(domain: &str, path: &str, name: &str) -> CookieRecord {
        CookieRecord {
            domain: domain.to_string(),
            path: path.to_string(),
            name: name.to_string(),
            value: "v".to_string(),
            ..CookieRecord::default()
        }
    }

    #[test]
    fn cookie_domain_path_secure_and_expiry_matching() {
        let url = Url::parse("https://api.example.com/orders/list?page=1").unwrap();
        let cookies = vec![
            cookie("example.com", "/", "exact"),
            cookie("example.com", "/orders", "path-boundary"),
            cookie("api.example.com", "/", "subdomain"),
            cookie("other.example", "/", "wrong-host"),
            cookie("ample.com", "/", "not-suffix"),
            CookieRecord {
                secure: true,
                ..cookie("example.com", "/", "secure-cookie")
            },
            CookieRecord {
                expires_at: Some(chrono::Utc::now() - chrono::Duration::seconds(1)),
                ..cookie("example.com", "/", "expired")
            },
            CookieRecord {
                expires_at: Some(chrono::Utc::now() + chrono::Duration::hours(1)),
                ..cookie("example.com", "/orders/list", "deep-path")
            },
        ];
        let matched = match_cookies(&cookies, &url);
        let names: Vec<&str> = matched.iter().map(|c| c.name.as_str()).collect();
        // Host suffix match, path boundary, expiry, and secure (https) all pass.
        assert!(names.contains(&"exact"));
        assert!(names.contains(&"subdomain"));
        assert!(names.contains(&"path-boundary"));
        assert!(names.contains(&"secure-cookie"));
        assert!(names.contains(&"deep-path"));
        assert!(!names.contains(&"wrong-host"));
        assert!(!names.contains(&"not-suffix"));
        assert!(!names.contains(&"expired"));
        // Longest path first (RFC 6265 §5.4).
        let deep_index = names.iter().position(|n| *n == "deep-path").unwrap();
        let exact_index = names.iter().position(|n| *n == "exact").unwrap();
        assert!(deep_index < exact_index);

        // Secure cookies are excluded over plain http.
        let http_url = Url::parse("http://api.example.com/orders").unwrap();
        let matched = match_cookies(&cookies, &http_url);
        assert!(matched.iter().all(|c| c.name != "secure-cookie"));

        // Path boundary: /orders must not match /orders-extra.
        let tricky = Url::parse("https://api.example.com/orders-extra").unwrap();
        let matched = match_cookies(&cookies, &tricky);
        assert!(matched.iter().all(|c| c.name != "path-boundary"));
    }

    #[test]
    fn parse_set_cookie_headers_extracts_attributes() {
        let url = Url::parse("https://api.example.com/deep/path").unwrap();
        let headers = vec![
            KeyValueRow::new("Set-Cookie", "sid=abc123; Domain=.Example.com; Path=/app; Secure; HttpOnly; Expires=Wed, 21 Oct 2026 07:28:00 GMT"),
            KeyValueRow::new("set-cookie", "flash=1; Max-Age=60"),
            KeyValueRow::new("set-cookie", "gone=x; Max-Age=0"),
            {
                let mut row = KeyValueRow::new("Set-Cookie", "disabled=y");
                row.enabled = false;
                row
            },
            KeyValueRow::new("Content-Type", "text/html"),
            KeyValueRow::new("Set-Cookie", "hostonly=1"),
        ];
        let cookies = parse_set_cookie_headers(&headers, &url);
        assert_eq!(cookies.len(), 4);

        let sid = &cookies[0];
        assert_eq!(sid.name, "sid");
        assert_eq!(sid.value, "abc123");
        assert_eq!(sid.domain, "example.com");
        assert_eq!(sid.path, "/app");
        assert!(sid.secure && sid.http_only);
        assert_eq!(
            sid.expires_at.unwrap().format("%Y-%m-%d").to_string(),
            "2026-10-21"
        );

        let flash = &cookies[1];
        assert_eq!(flash.name, "flash");
        let remaining = (flash.expires_at.unwrap() - chrono::Utc::now()).num_seconds();
        assert!((0..=60).contains(&remaining), "max-age drift: {remaining}");

        let gone = &cookies[2];
        assert!(gone.expires_at.unwrap() <= chrono::Utc::now(), "max-age=0 must expire");

        let hostonly = &cookies[3];
        assert_eq!(hostonly.domain, "api.example.com");
        assert_eq!(hostonly.path, "/");
        assert!(hostonly.expires_at.is_none());
    }

    // ---- Redirect-safety helpers (pure) ------------------------------------

    #[test]
    fn cross_origin_detection_covers_scheme_host_and_port() {
        let (same_a, same_b) = (
            Url::parse("https://example.com/a").unwrap(),
            Url::parse("https://example.com/b?x=1").unwrap(),
        );
        assert!(!is_cross_origin(&same_a, &same_b));
        let (host_a, host_b) = (
            Url::parse("https://example.com/a").unwrap(),
            Url::parse("https://evil.com/a").unwrap(),
        );
        assert!(is_cross_origin(&host_a, &host_b));
        let (scheme_a, scheme_b) = (
            Url::parse("https://example.com/a").unwrap(),
            Url::parse("http://example.com/a").unwrap(),
        );
        assert!(is_cross_origin(&scheme_a, &scheme_b));
        let (port_a, port_b) = (
            Url::parse("https://example.com/a").unwrap(),
            Url::parse("https://example.com:8443/a").unwrap(),
        );
        assert!(is_cross_origin(&port_a, &port_b));
        // Case-insensitive host comparison.
        let (case_a, case_b) = (
            Url::parse("https://EXAMPLE.com/a").unwrap(),
            Url::parse("https://example.com/a").unwrap(),
        );
        assert!(!is_cross_origin(&case_a, &case_b));
    }

    #[test]
    fn sensitive_headers_are_stripped_case_insensitively() {
        let mut headers = vec![
            ("authorization".to_string(), "Bearer tok".to_string()),
            ("Authorization".to_string(), "Basic abc".to_string()),
            ("PROXY-AUTHORIZATION".to_string(), "p".to_string()),
            ("cookie".to_string(), "sid=1".to_string()),
            ("X-Keep".to_string(), "yes".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        strip_sensitive_headers(&mut headers);
        assert_eq!(
            headers,
            vec![
                ("X-Keep".to_string(), "yes".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ]
        );
    }

    // ---- Loopback executor tests -------------------------------------------

    #[tokio::test]
    async fn executor_get_post_and_response_cap() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(req) = read_raw_request(&mut stream).await else {
                    return;
                };
                match route_of(&req) {
                    "/echo" if req.method == "GET" => {
                        let _ = write_response(
                            &mut stream,
                            200,
                            "OK",
                            &[("X-Test", "t1"), ("Content-Type", "text/plain")],
                            b"hello-get",
                        )
                        .await;
                    }
                    "/echo" if req.method == "POST" => {
                        let _ = write_response(
                            &mut stream,
                            201,
                            "Created",
                            &[("Content-Type", "application/json")],
                            &req.body,
                        )
                        .await;
                    }
                    "/big" => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            2 * 1024 * 1024
                        );
                        // Writes are best-effort: the executor may abort the
                        // download once the response cap is reached.
                        let _ = stream.write_all(head.as_bytes()).await;
                        let chunk = vec![b'x'; 64 * 1024];
                        for _ in 0..32 {
                            if stream.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = stream.flush().await;
                    }
                    "/huge" => {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            17 * 1024 * 1024
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let chunk = vec![b'x'; 64 * 1024];
                        for _ in 0..272 {
                            if stream.write_all(&chunk).await.is_err() {
                                break;
                            }
                        }
                        let _ = stream.flush().await;
                    }
                    _ => {
                        let _ = write_response(&mut stream, 404, "Not Found", &[], b"nf").await;
                    }
                }
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();

        // GET with interpolated URL & custom header.
        let mut get_req = spec(format!("http://{addr}/echo?h={{{{host}}}}"));
        get_req.headers.push(KeyValueRow::new("X-Trace", "trace-{{host}}"));
        let resp = executor
            .execute(&get_req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body_text, "hello-get");
        assert_eq!(resp.content_type.as_deref(), Some("text/plain"));
        // Header names arrive lowercased (HTTP/1.1 header map normalization).
        assert!(
            resp.headers
                .iter()
                .any(|h| h.key.eq_ignore_ascii_case("x-test") && h.value == "t1")
        );
        // Phase timing is populated and coherent.
        assert!(resp.timing.ttfb_ms <= resp.timing.total_ms);
        assert!(resp.timing.download_ms <= resp.timing.total_ms);
        assert!(resp.timing.http_version.starts_with("HTTP/"));
        assert!(!resp.timing.tls_used);
        let expected_addr = addr.to_string();
        assert_eq!(resp.timing.remote_addr.as_deref(), Some(expected_addr.as_str()));
        assert!(resp.final_url.contains("h=127.0.0.1"));
        assert!(resp.warnings.is_empty());

        // POST echoes the body back.
        let mut post_req = spec(format!("http://{addr}/echo"));
        post_req.method = HttpMethod::Post;
        post_req.body = BodySpec::Raw {
            content: r#"{"name":"ada"}"#.to_string(),
            language: RawBodyLanguage::Json,
        };
        let resp = executor
            .execute(&post_req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap();
        assert_eq!(resp.status_code, 201);
        assert_eq!(resp.body_text, r#"{"name":"ada"}"#);
        assert_eq!(resp.size_bytes, resp.body.len());

        // Streaming cap: 2 MiB response truncated at the configured limit.
        let mut big_req = spec(format!("http://{addr}/big"));
        big_req.settings.max_response_bytes = 1_000;
        let resp = executor
            .execute(&big_req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap();
        assert_eq!(resp.body.len(), 1_000);
        assert!(resp.truncated);
        assert!(resp.warnings.iter().any(|w| w.contains("truncated")), "{resp:?}");

        // A capped response can never exceed the hard MAX_RESPONSE_BYTES cap:
        // an inflated setting is clamped down to the 16 MiB limit.
        let mut huge_req = spec(format!("http://{addr}/huge"));
        huge_req.settings.max_response_bytes = MAX_RESPONSE_BYTES * 10;
        let resp = executor
            .execute(&huge_req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap();
        assert_eq!(resp.body.len(), MAX_RESPONSE_BYTES);
        assert!(resp.truncated);
        assert!(resp.warnings.iter().any(|w| w.contains("truncated")), "{resp:?}");

        // A 2 MiB response under the 16 MiB hard cap is not truncated.
        let mut whole_req = spec(format!("http://{addr}/big"));
        whole_req.settings.max_response_bytes = MAX_RESPONSE_BYTES * 10;
        let resp = executor
            .execute(&whole_req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap();
        assert_eq!(resp.body.len(), 2 * 1024 * 1024);
        assert!(!resp.truncated);
    }

    #[tokio::test]
    async fn redirect_strips_credentials_cross_origin_and_keeps_them_same_origin() {
        // Server A: /same redirects within A; /cross redirects to server B.
        let listener_a = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr_a = listener_a.local_addr().unwrap();
        let listener_b = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr_b = listener_b.local_addr().unwrap();

        let port_b = addr_b.port();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener_a.accept().await else {
                    return;
                };
                let Ok(req) = read_raw_request(&mut stream).await else {
                    return;
                };
                match route_of(&req) {
                    "/same" => {
                        let location = format!("http://{addr_a}/echo");
                        let _ = write_response(&mut stream, 302, "Found", &[("Location", &location)], b"")
                            .await;
                    }
                    "/cross" => {
                        let location = format!("http://127.0.0.1:{port_b}/echo");
                        let _ = write_response(&mut stream, 302, "Found", &[("Location", &location)], b"")
                            .await;
                    }
                    "/loop" => {
                        let location = format!("http://{addr_a}/loop");
                        let _ = write_response(&mut stream, 302, "Found", &[("Location", &location)], b"")
                            .await;
                    }
                    "/echo" => {
                        let authorization =
                            header_value(&req, "Authorization").unwrap_or_else(|| "none".into());
                        let cookie = header_value(&req, "Cookie").unwrap_or_default();
                        let body = format!("authz={authorization};cookie={cookie}");
                        let _ = write_response(&mut stream, 200, "OK", &[], body.as_bytes()).await;
                    }
                    _ => {
                        let _ = write_response(&mut stream, 404, "Not Found", &[], b"nf").await;
                    }
                }
            }
        });
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener_b.accept().await else {
                    return;
                };
                let Ok(req) = read_raw_request(&mut stream).await else {
                    return;
                };
                if route_of(&req) == "/echo" {
                    let authorization =
                        header_value(&req, "Authorization").unwrap_or_else(|| "none".into());
                    let cookie = header_value(&req, "Cookie").unwrap_or_default();
                    let body = format!("authz={authorization};cookie={cookie}");
                    let _ = write_response(&mut stream, 200, "OK", &[], body.as_bytes()).await;
                } else {
                    let _ = write_response(&mut stream, 404, "Not Found", &[], b"nf").await;
                }
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let store = qdx_core::MemorySecretStore::new();

        // Same-origin redirect keeps Authorization.
        let mut same_req = spec(format!("http://{addr_a}/same"));
        same_req.headers.push(KeyValueRow::new("Authorization", "Bearer tok-1"));
        same_req.headers.push(KeyValueRow::new("Cookie", "sid=keep"));
        let resp = executor.execute(&same_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert_eq!(resp.status_code, 200);
        assert!(resp.body_text.contains("authz=Bearer tok-1"), "{}", resp.body_text);
        assert!(resp.body_text.contains("cookie=sid=keep"), "{}", resp.body_text);
        assert_eq!(resp.final_url, format!("http://{addr_a}/echo"));

        // Cross-origin redirect (different port) strips Authorization + Cookie.
        let mut cross_req = spec(format!("http://{addr_a}/cross"));
        cross_req.headers.push(KeyValueRow::new("Authorization", "Bearer tok-1"));
        cross_req.headers.push(KeyValueRow::new("Cookie", "sid=secret"));
        let resp = executor.execute(&cross_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body_text, "authz=none;cookie=");
        assert_eq!(resp.final_url, format!("http://127.0.0.1:{}/echo", port_b));

        // Redirect cap: /loop with max_redirects = 3 stops and warns.
        let mut loop_req = spec(format!("http://{addr_a}/loop"));
        loop_req.settings.max_redirects = 3;
        let resp = executor.execute(&loop_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert_eq!(resp.status_code, 302);
        assert!(resp.warnings.iter().any(|w| w.contains("redirect")), "{resp:?}");

        // follow_redirects = false returns the 3xx directly.
        let mut nofollow_req = spec(format!("http://{addr_a}/same"));
        nofollow_req.settings.follow_redirects = false;
        let resp = executor.execute(&nofollow_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert_eq!(resp.status_code, 302);
        assert!(resp.warnings.is_empty());
    }

    #[tokio::test]
    async fn cookie_jar_round_trip_between_requests() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(req) = read_raw_request(&mut stream).await else {
                    return;
                };
                match route_of(&req) {
                    "/set" => {
                        let _ = write_response(
                            &mut stream,
                            200,
                            "OK",
                            &[("Set-Cookie", "sid=abc-123; Path=/; HttpOnly")],
                            b"ok",
                        )
                        .await;
                    }
                    "/whoami" => {
                        let cookie = header_value(&req, "Cookie").unwrap_or_default();
                        let _ = write_response(&mut stream, 200, "OK", &[], cookie.as_bytes()).await;
                    }
                    _ => {
                        let _ = write_response(&mut stream, 404, "Not Found", &[], b"nf").await;
                    }
                }
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let store = qdx_core::MemorySecretStore::new();

        let resp = executor
            .execute(&spec(format!("http://{addr}/set")), &AuthConfig::NoAuth, &vars, &[], &store)
            .await
            .unwrap();
        assert_eq!(resp.cookies.len(), 1);
        let sid = &resp.cookies[0];
        assert_eq!(sid.name, "sid");
        assert_eq!(sid.value, "abc-123");
        assert!(sid.http_only);
        assert_eq!(sid.domain, addr.ip().to_string());

        // The stored cookie is replayed on the next request to the same origin.
        let resp2 = executor
            .execute(
                &spec(format!("http://{addr}/whoami")),
                &AuthConfig::NoAuth,
                &vars,
                &resp.cookies,
                &store,
            )
            .await
            .unwrap();
        assert_eq!(resp2.body_text, "sid=abc-123");
    }

    #[tokio::test]
    async fn body_specs_urlencoded_multipart_graphql_and_binary() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        let dir = tempfile::TempDir::new().unwrap();
        let file_path = dir.path().join("data.txt");
        std::fs::write(&file_path, b"file-content").unwrap();
        let bin_path = dir.path().join("payload.bin");
        std::fs::write(&bin_path, [1u8, 2, 3, 4]).unwrap();
        let file_path_str = file_path.to_string_lossy().into_owned();
        let bin_path_str = bin_path.to_string_lossy().into_owned();

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(req) = read_raw_request(&mut stream).await else {
                    return;
                };
                let body_text = String::from_utf8_lossy(&req.body).into_owned();
                let content_type = header_value(&req, "Content-Type").unwrap_or_default();
                let echo = format!("ct={content_type}|body={body_text}");
                let _ = write_response(&mut stream, 200, "OK", &[], echo.as_bytes()).await;
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let store = qdx_core::MemorySecretStore::new();

        // FormUrlEncoded.
        let mut form_req = spec(format!("http://{addr}/form"));
        form_req.method = HttpMethod::Post;
        form_req.body = BodySpec::FormUrlEncoded {
            items: vec![
                KeyValueRow::new("k", "some value"),
                KeyValueRow::new("n", "2"),
                {
                    let mut row = KeyValueRow::new("off", "x");
                    row.enabled = false;
                    row
                },
            ],
        };
        let resp = executor.execute(&form_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert!(resp.body_text.contains("ct=application/x-www-form-urlencoded"), "{}", resp.body_text);
        assert!(resp.body_text.contains("k=some%20value&n=2"), "{}", resp.body_text);

        // MultipartFormData including a file row.
        let mut multi_req = spec(format!("http://{addr}/multi"));
        multi_req.method = HttpMethod::Post;
        multi_req.body = BodySpec::MultipartFormData {
            items: vec![
                KeyValueRow::new("note", "hello"),
                {
                    let mut row = KeyValueRow::new("upload", file_path_str.clone());
                    row.is_file = true;
                    row.content_type = Some("text/plain".into());
                    row
                },
            ],
        };
        let resp = executor.execute(&multi_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert!(resp.body_text.contains("multipart/form-data"), "{}", resp.body_text);
        assert!(resp.body_text.contains("name=\"note\""), "{}", resp.body_text);
        assert!(resp.body_text.contains("name=\"upload\"; filename=\"data.txt\""), "{}", resp.body_text);
        assert!(resp.body_text.contains("file-content"), "{}", resp.body_text);

        // Graphql: JSON body with query, variables, and operationName.
        let mut gql_req = spec(format!("http://{addr}/gql"));
        gql_req.method = HttpMethod::Post;
        gql_req.body = BodySpec::Graphql {
            query: "query { users }".into(),
            variables: r#"{"limit": 2}"#.into(),
            operation_name: Some("Users".into()),
        };
        let resp = executor.execute(&gql_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert!(resp.body_text.contains("ct=application/json"), "{}", resp.body_text);
        let json_start = resp.body_text.find("body=").unwrap() + "body=".len();
        let payload: serde_json::Value = serde_json::from_str(&resp.body_text[json_start..]).unwrap();
        assert_eq!(payload["query"], "query { users }");
        assert_eq!(payload["variables"]["limit"], 2);
        assert_eq!(payload["operationName"], "Users");

        // Invalid GraphQL variables fail before sending.
        let mut bad_gql = gql_req.clone();
        bad_gql.body = BodySpec::Graphql {
            query: "query { users }".into(),
            variables: "[1,2,3]".into(),
            operation_name: None,
        };
        assert!(executor.execute(&bad_gql, &AuthConfig::NoAuth, &vars, &[], &store).await.is_err());

        // GraphQL with omitted operation name / empty variables.
        let mut gql2 = gql_req.clone();
        gql2.body = BodySpec::Graphql {
            query: "{ ping }".into(),
            variables: String::new(),
            operation_name: None,
        };
        let resp = executor.execute(&gql2, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        let json_start = resp.body_text.find("body=").unwrap() + "body=".len();
        let payload: serde_json::Value = serde_json::from_str(&resp.body_text[json_start..]).unwrap();
        assert_eq!(payload["variables"], serde_json::json!({}));
        assert!(payload.get("operationName").is_none());

        // Binary upload with explicit content type.
        let mut bin_req = spec(format!("http://{addr}/bin"));
        bin_req.method = HttpMethod::Post;
        bin_req.body = BodySpec::Binary {
            file_path: bin_path_str,
            content_type: Some("application/x-qdx".into()),
        };
        let resp = executor.execute(&bin_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert!(resp.body_text.contains("ct=application/x-qdx"), "{}", resp.body_text);
        assert!(resp.body_text.contains(|c: char| c.is_control()), "{}", resp.body_text);

        // gRPC bodies are refused by the HTTP executor.
        let mut grpc_req = spec(format!("http://{addr}/grpc"));
        grpc_req.body = BodySpec::Grpc {
            proto_path: None,
            service: "svc".into(),
            method: "m".into(),
            payload_json: "{}".into(),
            use_grpc_web: false,
        };
        let err = executor.execute(&grpc_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap_err();
        assert!(err.to_string().contains("gRPC"), "{err}");
    }

    #[tokio::test]
    async fn digest_401_challenge_is_retried_once_with_valid_response() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut unauthorized_sends = 0usize;
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(req) = read_raw_request(&mut stream).await else {
                    return;
                };
                let authorization = header_value(&req, "Authorization").unwrap_or_default();
                let valid = authorization.starts_with("Digest ") && {
                    // Re-verify the digest response with our own math.
                    let params_text = authorization
                        .strip_prefix("Digest ")
                        .unwrap_or(&authorization)
                        .to_string();
                    let param = |name: &str| -> Option<String> {
                        params_text.split(',').find_map(|part| {
                            let (k, v) = part.trim().split_once('=')?;
                            if k.trim().eq_ignore_ascii_case(name) {
                                Some(v.trim().trim_matches('"').to_string())
                            } else {
                                None
                            }
                        })
                    };
                    match (
                        param("username"),
                        param("realm"),
                        param("nonce"),
                        param("uri"),
                        param("qop"),
                        param("nc"),
                        param("cnonce"),
                        param("response"),
                    ) {
                        (
                            Some(username),
                            Some(realm),
                            Some(nonce),
                            Some(uri),
                            Some(qop),
                            Some(nc),
                            Some(cnonce),
                            Some(response),
                        ) if username == "test-user" && nonce == "n0nce-42" => {
                            let (_, expected) = crate::auth::digest_response_values(
                                Some("MD5"),
                                &username,
                                "test-pass",
                                &realm,
                                &nonce,
                                &uri,
                                "GET",
                                Some(&qop),
                                &cnonce,
                                &nc,
                            )
                            .unwrap();
                            expected == response
                        }
                        _ => false,
                    }
                };
                if valid {
                    let _ = write_response(&mut stream, 200, "OK", &[], b"authenticated").await;
                } else {
                    unauthorized_sends += 1;
                    let _ = write_response(
                        &mut stream,
                        401,
                        "Unauthorized",
                        &[(
                            "WWW-Authenticate",
                            "Digest realm=\"qdx\", qop=\"auth\", nonce=\"n0nce-42\", opaque=\"op\", algorithm=MD5",
                        )],
                        b"unauthorized",
                    )
                    .await;
                    // Never allow the server to be spammed with retries.
                    assert!(unauthorized_sends <= 1, "digest retry loop detected");
                }
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let digest = AuthConfig::Digest {
            username: "test-user".into(),
            password: "test-pass".into(),
            algorithm: None,
            vault_ref: None,
        };
        let resp = executor
            .execute(&spec(format!("http://{addr}/private")), &digest, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.body_text, "authenticated");
    }

    #[tokio::test]
    async fn disabling_tls_verification_appends_a_visible_warning() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let Ok(_req) = read_raw_request(&mut stream).await else {
                    return;
                };
                let _ = write_response(&mut stream, 200, "OK", &[], b"ok").await;
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let mut req = spec(format!("http://{addr}/echo"));
        req.settings.verify_tls = false;
        let store = qdx_core::MemorySecretStore::new();
        let resp = executor.execute(&req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert!(
            resp.warnings
                .iter()
                .any(|w| w.contains("TLS certificate verification is disabled")),
            "{resp:?}"
        );

        // The default settings keep verification ON and emit no warning.
        let default_req = spec(format!("http://{addr}/echo"));
        assert!(default_req.settings.verify_tls);
        let resp = executor.execute(&default_req, &AuthConfig::NoAuth, &vars, &[], &store).await.unwrap();
        assert!(resp.warnings.is_empty(), "{resp:?}");
    }

    #[tokio::test]
    async fn client_pool_is_shared_per_settings_and_errors_are_redacted() {
        let executor = HttpExecutor::new();
        let settings_a = RequestSettings::default();
        let settings_b = RequestSettings {
            timeout_ms: settings_a.timeout_ms + 1,
            ..RequestSettings::default()
        };
        // Cached lookups succeed for identical settings and for each distinct
        // TLS/proxy/timeout configuration.
        let _client_a1 = executor.client_for(&settings_a).unwrap();
        let _client_a2 = executor.client_for(&settings_a).unwrap();
        let _client_b = executor.client_for(&settings_b).unwrap();
        let settings_tls = RequestSettings {
            verify_tls: false,
            ..RequestSettings::default()
        };
        let _client_tls = executor.client_for(&settings_tls).unwrap();

        // Secret values leak into no error messages: request a URL whose error
        // text includes a secret var value in the query string.
        let mut vars = var_ctx();
        vars.environment
            .insert("api_token".into(), "sk-live-999".into());
        let req = spec("http://bad-host-name-with-spaces/?api_token={{api_token}}".to_string());
        let err = executor
            .execute(&req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap_err();
        let rendered = err.to_string();
        assert!(!rendered.contains("sk-live-999"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");

        // Incomplete mTLS settings fail closed with a clear message.
        let partial = RequestSettings {
            client_cert_path: Some("/tmp/only-cert.pem".into()),
            ..RequestSettings::default()
        };
        assert!(build_client_for_settings(&partial).is_err());
    }

    #[test]
    fn http_date_parser_handles_common_formats() {
        let parsed = parse_http_date("Wed, 21 Oct 2026 07:28:00 GMT").unwrap();
        assert_eq!(parsed.format("%Y-%m-%d %H:%M:%S").to_string(), "2026-10-21 07:28:00");
        let parsed = parse_http_date("Tue, 21-Oct-2025 07:28:00 GMT").unwrap();
        assert_eq!(parsed.format("%Y-%m-%d").to_string(), "2025-10-21");
        assert!(parse_http_date("not a date").is_none());
        assert!(parse_http_date("").is_none());
    }

    #[test]
    fn security_regression_set_cookie_domain_and_max_age_bounds() {
        let origin = Url::parse("https://api.example.com/v1").unwrap();
        assert!(
            parse_set_cookie("sid=evil; Domain=other.example", &origin).is_none(),
            "cross-domain Set-Cookie must be rejected"
        );
        assert!(
            parse_set_cookie("sid=ok; Domain=example.com; Max-Age=99999999999999999999", &origin)
                .is_some(),
            "huge Max-Age must clamp instead of panicking"
        );
        let ip_origin = Url::parse("http://127.0.0.1:8080/").unwrap();
        assert!(
            parse_set_cookie("sid=evil; Domain=localhost", &ip_origin).is_none(),
            "IP origin must reject mismatched domain"
        );
    }

    #[tokio::test]
    async fn get_retries_once_on_stale_keepalive_connection_and_succeeds() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let n = accepts_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                if n == 0 {
                    // First connection responds cleanly with keep-alive, then
                    // drops abruptly when the client tries to reuse it.
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                        )
                        .await;
                    let _ = socket.flush().await;
                    let _ = socket.read(&mut buf).await;
                    drop(socket);
                } else {
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\nrecovered",
                        )
                        .await;
                    let _ = socket.flush().await;
                    break;
                }
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let store = qdx_core::MemorySecretStore::new();
        let req = spec(format!("http://{addr}/ping"));

        let r1 = executor
            .execute(&req, &AuthConfig::NoAuth, &vars, &[], &store)
            .await
            .unwrap();
        assert_eq!(r1.body_text, "ok");

        let r2 = executor
            .execute(&req, &AuthConfig::NoAuth, &vars, &[], &store)
            .await
            .unwrap();
        assert_eq!(r2.body_text, "recovered");
        assert!(accepts.load(Ordering::SeqCst) >= 2);
        server.abort();
    }

    #[tokio::test]
    async fn post_does_not_retry_after_server_drops_mid_response() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 2048];
                let _ = socket.read(&mut buf).await;
                drop(socket);
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let store = qdx_core::MemorySecretStore::new();
        let mut req = spec(format!("http://{addr}/submit"));
        req.method = HttpMethod::Post;
        req.body = BodySpec::Raw {
            content: r#"{"hello":"world"}"#.into(),
            language: RawBodyLanguage::Json,
        };

        let err = executor
            .execute(&req, &AuthConfig::NoAuth, &vars, &[], &store)
            .await
            .unwrap_err();
        let msg = err.to_string();
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "POST must not be retried after request bytes were sent"
        );
        assert!(
            msg.len() > "http error: error sending request for url ()".len(),
            "expected error source chain in: {msg}"
        );
        server.abort();
    }

    #[tokio::test]
    async fn default_user_agent_is_sent_and_respects_explicit_override() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = socket.read(&mut buf).await.unwrap_or(0);
                let req_text = String::from_utf8_lossy(&buf[..n]);
                let ua = req_text
                    .lines()
                    .find_map(|line| {
                        let (k, v) = line.split_once(':')?;
                        k.eq_ignore_ascii_case("user-agent")
                            .then(|| v.trim().to_string())
                    })
                    .unwrap_or_default();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{ua}",
                    ua.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
                let _ = socket.flush().await;
            }
        });

        let executor = HttpExecutor::new();
        let vars = var_ctx();
        let store = qdx_core::MemorySecretStore::new();

        let r1 = executor
            .execute(&spec(format!("http://{addr}/ua")), &AuthConfig::NoAuth, &vars, &[], &store)
            .await
            .unwrap();
        assert!(r1.body_text.starts_with("qdx/"), "got {:?}", r1.body_text);

        let mut custom = spec(format!("http://{addr}/ua"));
        custom
            .headers
            .push(KeyValueRow::new("User-Agent", "CustomAgent/1.0"));
        let r2 = executor
            .execute(&custom, &AuthConfig::NoAuth, &vars, &[], &store)
            .await
            .unwrap();
        assert_eq!(r2.body_text, "CustomAgent/1.0");
        let _ = server.await;
    }

    #[tokio::test]
    async fn http_error_chain_includes_cause_and_redacts_secrets() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let executor = HttpExecutor::new();
        let mut vars = var_ctx();
        vars.environment
            .insert("secret_tok".into(), "super-secret-xyz".into());
        vars.secret_keys.insert("secret_tok".into());
        let req = spec(format!("http://{addr}/fail?token={{{{secret_tok}}}}"));

        let err = executor
            .execute(&req, &AuthConfig::NoAuth, &vars, &[], &qdx_core::MemorySecretStore::new())
            .await
            .unwrap_err();
        let rendered = err.to_string();
        assert!(!rendered.contains("super-secret-xyz"), "{rendered}");
        assert!(rendered.contains("[REDACTED]"), "{rendered}");
        let lower = rendered.to_ascii_lowercase();
        assert!(
            lower.contains("connect") || lower.contains("refused") || lower.contains("reset"),
            "expected underlying cause in error chain: {rendered}"
        );
    }
}
