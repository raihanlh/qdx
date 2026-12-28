//! Authentication inheritance resolution, request signing (AWS SigV4, HTTP
//! Digest), PKCE/OAuth2 flows, and auth injection into outgoing requests.
//!
//! Security invariants enforced here:
//! - Credentials are resolved through [`qdx_core::SecretStore`] vault refs and
//!   are **never** logged, displayed, or embedded in error strings.
//! - OAuth2 state validation uses [`qdx_core::constant_time_eq`] to prevent
//!   timing side channels on CSRF protection.
//! - The OAuth2 callback listener binds strictly to `127.0.0.1`.
//! - Token endpoints served over plaintext `http://` are refused unless they
//!   point at loopback (dev/test use).

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as BASE64_STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{DateTime, Utc};
use qdx_core::{SecretStore, SecretString, constant_time_eq};
use ring::{
    digest::{SHA256, digest},
    hmac::{HMAC_SHA256, Key, sign},
    rand::{SecureRandom, SystemRandom},
};
use url::Url;

use crate::error::{ApiError, Result};
use crate::model::{ApiKeyLocation, AuthConfig, Folder};
use crate::vars::VariableContext;

/// Fallback when every link of the auth inheritance chain is `Inherit`.
static NO_AUTH: AuthConfig = AuthConfig::NoAuth;

/// Per-connection read deadline for the OAuth2 callback listener.
const CALLBACK_READ_TIMEOUT_SECS: u64 = 10;
/// Maximum HTTP request head accepted by the callback listener.
const MAX_CALLBACK_HEAD_BYTES: usize = 16 * 1024;

// ---------------------------------------------------------------------------
// Auth inheritance
// ---------------------------------------------------------------------------

/// Walks the auth inheritance chain: the request auth first, then each folder
/// from innermost to outermost, then the collection auth. `Inherit` defers to
/// the next outer scope; any explicit config (including `NoAuth`) wins. An
/// all-`Inherit` chain falls back to [`AuthConfig::NoAuth`].
#[must_use]
pub fn resolve_effective_auth<'a>(
    request_auth: &'a AuthConfig,
    folders_inner_to_outer: &[&'a Folder],
    collection_auth: &'a AuthConfig,
) -> &'a AuthConfig {
    if !matches!(request_auth, AuthConfig::Inherit) {
        return request_auth;
    }
    for folder in folders_inner_to_outer {
        if !matches!(folder.auth, AuthConfig::Inherit) {
            return &folder.auth;
        }
    }
    if !matches!(collection_auth, AuthConfig::Inherit) {
        return collection_auth;
    }
    &NO_AUTH
}

/// Resolves a credential field: prefers the inline value (which may itself be
/// a `{{var}}` template) and falls back to the vault entry referenced by
/// `vault_ref` when the inline value is empty. Missing entries resolve to an
/// empty string; the value is never logged.
#[must_use]
pub fn load_auth_secret(secrets: &dyn SecretStore, inline: &str, vault_ref: Option<&str>) -> String {
    if !inline.trim().is_empty() {
        return inline.to_string();
    }
    if let Some(key) = vault_ref.map(str::trim).filter(|k| !k.is_empty())
        && let Ok(Some(secret)) = secrets.get_secret(key)
    {
        return secret.expose().to_string();
    }
    String::new()
}

/// Same as [`load_auth_secret`] but interpolates `{{var}}` templates in the
/// inline value first, so auth fields can reference collection variables.
///
/// # Errors
/// [`ApiError::Variable`] when template interpolation fails.
pub fn load_auth_secret_templated(
    secrets: &dyn SecretStore,
    inline: &str,
    vault_ref: Option<&str>,
    vars: &VariableContext,
) -> Result<String> {
    if inline.trim().is_empty() {
        return Ok(load_auth_secret(secrets, "", vault_ref));
    }
    let expanded = vars.interpolate(inline)?;
    Ok(load_auth_secret(secrets, &expanded, None))
}

// ---------------------------------------------------------------------------
// Hashing primitives
// ---------------------------------------------------------------------------

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(digest(&SHA256, data))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let skey = Key::new(HMAC_SHA256, key);
    let tag = sign(&skey, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Minimal RFC 1321 MD5 over a byte slice (little-endian state, standard
/// padding). Required for legacy HTTP Digest `MD5`/`MD5-sess` algorithms
/// without pulling in a new dependency.
#[must_use]
pub fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6,
        10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613,
        0xfd46_9501, 0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193,
        0xa679_438e, 0x49b4_0821, 0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d,
        0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8, 0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed,
        0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a, 0xfffa_3942, 0x8771_f681, 0x6d9d_6122,
        0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70, 0x289b_7ec6, 0xeaa1_27fa,
        0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665, 0xf429_2244,
        0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
        0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb,
        0xeb86_d391,
    ];

    // Message padding: 0x80, zeros, 64-bit little-endian bit length.
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut state: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

    for block in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let bytes: [u8; 4] = block[i * 4..i * 4 + 4].try_into().expect("chunk size");
            *word = u32::from_le_bytes(bytes);
        }
        let [mut a, mut b, mut c, mut d] = state;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a
                .wrapping_add(f)
                .wrapping_add(K[i])
                .wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut out = [0u8; 16];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[must_use]
pub fn md5_hex(input: &[u8]) -> String {
    hex::encode(md5(input))
}

// ---------------------------------------------------------------------------
// AWS Signature Version 4 (pure ring, zero AWS SDK dependencies)
// ---------------------------------------------------------------------------

/// AWS SigV4 URI encoding: unreserved characters pass through, `/` is kept for
/// canonical paths and encoded (`%2F`) for canonical query names/values.
fn aws_uri_encode(input: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b'/' if keep_slash => out.push('/'),
            // AWS SigV4 requires uppercase hex escapes (%2F, not %2f).
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn canonical_uri_string(url: &Url) -> String {
    let path = if url.path().is_empty() { "/" } else { url.path() };
    aws_uri_encode(path, true)
}

fn canonical_query_string(url: &Url) -> String {
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (aws_uri_encode(&k, false), aws_uri_encode(&v, false)))
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Computes AWS Signature Version 4 headers (`Authorization`, `x-amz-date`,
/// and `x-amz-security-token` when a session token is present) for a request.
///
/// Pure Rust via `ring` — no AWS SDK dependency. Deterministic for a fixed
/// `now`, which keeps signing reproducible in tests.
///
/// # Errors
/// [`ApiError::Auth`] when credentials are missing or the URL has no host.
#[allow(clippy::too_many_arguments)] // mirrors the SigV4 signing inputs
pub fn sign_aws_sigv4(
    method: &str,
    url: &Url,
    body: &[u8],
    access_key_id: &str,
    secret_access_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    now: DateTime<Utc>,
) -> Result<Vec<(String, String)>> {
    if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
        return Err(ApiError::Auth(
            "AWS SigV4 requires a non-empty access_key_id and secret_access_key".into(),
        ));
    }
    let host = url.host_str().ok_or_else(|| {
        ApiError::Auth("AWS SigV4 signing requires an absolute URL with a host".into())
    })?;
    let host_header = match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_string(),
    };
    let amz_date = now.format("%Y%m%d").to_string();
    let amz_datetime = now.format("%Y%m%dT%H%M%SZ").to_string();
    let payload_hash = sha256_hex(body);

    let mut canonical_headers = format!("host:{host_header}\nx-amz-date:{amz_datetime}\n");
    let mut signed_names = vec!["host", "x-amz-date"];
    let token = session_token.map(str::trim).filter(|t| !t.is_empty());
    if let Some(token) = token {
        canonical_headers.push_str(&format!("x-amz-security-token:{token}\n"));
        signed_names.push("x-amz-security-token");
    }
    let signed_headers = signed_names.join(";");

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        canonical_uri_string(url),
        canonical_query_string(url),
        canonical_headers,
        signed_headers,
        payload_hash,
    );
    let scope = format!("{amz_date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_datetime}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes()),
    );

    // Derive the signing key: kDate -> kRegion -> kService -> kSigning.
    let k_date = hmac_sha256(format!("AWS4{secret_access_key}").as_bytes(), amz_date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let mut headers = vec![
        (
            "Authorization".to_string(),
            format!(
                "AWS4-HMAC-SHA256 Credential={access_key_id}/{scope}, \
                 SignedHeaders={signed_headers}, Signature={signature}"
            ),
        ),
        ("x-amz-date".to_string(), amz_datetime),
    ];
    if let Some(token) = token {
        headers.push(("x-amz-security-token".to_string(), token.to_string()));
    }
    Ok(headers)
}

// ---------------------------------------------------------------------------
// HTTP Digest (RFC 7616; MD5 legacy via the RFC 1321 helper above)
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
struct DigestChallenge {
    realm: String,
    nonce: String,
    qop: Option<String>,
    opaque: Option<String>,
    algorithm: Option<String>,
    userhash: bool,
}

/// Parses a `WWW-Authenticate: Digest ...` challenge header into its params.
fn parse_digest_challenge(header: &str) -> Result<DigestChallenge> {
    let trimmed = header.trim();
    let rest = trimmed
        .strip_prefix("Digest ")
        .or_else(|| trimmed.strip_prefix("digest "))
        .or_else(|| trimmed.strip_prefix("DIGEST "))
        .ok_or_else(|| {
            ApiError::Auth("WWW-Authenticate challenge is not a Digest challenge".into())
        })?;

    let mut challenge = DigestChallenge::default();
    for raw_param in split_challenge_params(rest) {
        let Some((key, value)) = raw_param.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = unquote(value.trim());
        match key.as_str() {
            "realm" => challenge.realm = value,
            "nonce" => challenge.nonce = value,
            "qop" => challenge.qop = Some(value),
            "opaque" => challenge.opaque = Some(value),
            "algorithm" => challenge.algorithm = Some(value),
            "userhash" => challenge.userhash = value.eq_ignore_ascii_case("true"),
            _ => {}
        }
    }
    if challenge.nonce.is_empty() {
        return Err(ApiError::Auth("Digest challenge is missing the nonce".into()));
    }
    Ok(challenge)
}

/// Splits on commas that are not inside quoted strings.
fn split_challenge_params(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in input.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            ',' if !in_quotes => {
                out.push(current.clone());
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        out.push(current);
    }
    out.into_iter().map(|s| s.trim().to_string()).collect()
}

fn unquote(value: &str) -> String {
    let trimmed = value.trim();
    let unquoted = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed);
    // Unescape \" sequences inside quoted values.
    let mut out = String::with_capacity(unquoted.len());
    let mut escaped = false;
    for ch in unquoted.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn quote_param(value: &str) -> String {
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Digest hash selector: MD5 family uses the RFC 1321 helper, SHA-256 family
/// uses ring. Returns the canonical algorithm token for the header.
type DigestFn = fn(&[u8]) -> String;

fn digest_hash(algorithm: Option<&str>) -> Result<(&'static str, DigestFn)> {
    match algorithm.map(str::trim).map(str::to_ascii_uppercase) {
        None => Ok(("MD5", md5_hex)),
        Some(ref a) if a == "MD5" => Ok(("MD5", md5_hex)),
        Some(ref a) if a == "MD5-SESS" => Ok(("MD5-SESS", md5_hex)),
        Some(ref a) if a == "SHA-256" => Ok(("SHA-256", sha256_hex)),
        Some(ref a) if a == "SHA-256-SESS" => Ok(("SHA-256-SESS", sha256_hex)),
        Some(other) => Err(ApiError::Auth(format!(
            "unsupported Digest algorithm '{other}' (supported: MD5, MD5-sess, SHA-256, SHA-256-sess)"
        ))),
    }
}

fn random_cnonce() -> String {
    random_bytes(8).map_or_else(|| "qdx-cnonce-fallback".into(), hex::encode)
}

fn random_bytes(n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    SystemRandom::new().fill(&mut buf).ok()?;
    Some(buf)
}

/// Computes the RFC 7616 `response` value for the given challenge parameters.
/// Returns `(algorithm_token, response_hex)`; `cnonce` and `nc` are supplied
/// by the caller so the math is fully deterministic and unit-testable.
#[allow(clippy::too_many_arguments)] // mirrors the RFC 7616 response formula
pub fn digest_response_values(
    algorithm: Option<&str>,
    username: &str,
    password: &str,
    realm: &str,
    nonce: &str,
    uri: &str,
    method: &str,
    qop: Option<&str>,
    cnonce: &str,
    nc: &str,
) -> Result<(String, String)> {
    let (algo_token, hash) = digest_hash(algorithm)?;
    let algo_upper = algo_token.to_ascii_uppercase();
    let mut ha1 = hash(format!("{username}:{realm}:{password}").as_bytes());
    if algo_upper.ends_with("-SESS") {
        ha1 = hash(format!("{ha1}:{nonce}:{cnonce}").as_bytes());
    }
    let ha2 = hash(format!("{method}:{uri}").as_bytes());
    let response = match qop {
        Some(qop) => hash(format!("{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}").as_bytes()),
        None => hash(format!("{ha1}:{nonce}:{ha2}").as_bytes()),
    };
    Ok((algo_token.to_string(), response))
}

/// Builds the `Authorization: Digest ...` response header for a 401 challenge.
///
/// Supports `MD5`, `MD5-sess`, `SHA-256`, and `SHA-256-sess` with the `auth`
/// quality of protection (or no qop). MD5 comes from the bundled RFC 1321
/// helper; no new dependencies are introduced.
///
/// # Errors
/// [`ApiError::Auth`] when the challenge is malformed or uses an unsupported
/// algorithm or qop.
pub fn build_digest_auth_header(
    method: &str,
    uri: &str,
    username: &str,
    password: &str,
    www_authenticate: &str,
) -> Result<String> {
    let challenge = parse_digest_challenge(www_authenticate)?;

    let qop_token = match challenge.qop.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => {
            let offered: Vec<&str> = raw.split(',').map(str::trim).collect();
            // Prefer "auth"; "auth-int" is not supported (body hashing).
            if offered.iter().any(|q| q.eq_ignore_ascii_case("auth")) {
                Some("auth")
            } else {
                return Err(ApiError::Auth(format!(
                    "unsupported Digest qop '{raw}' (only 'auth' is supported)"
                )));
            }
        }
    };

    let cnonce = random_cnonce();
    let nc = "00000001";
    let (algorithm, response) = digest_response_values(
        challenge.algorithm.as_deref(),
        username,
        password,
        &challenge.realm,
        &challenge.nonce,
        uri,
        method,
        qop_token,
        &cnonce,
        nc,
    )?;

    let mut header = format!(
        "Digest username={}, realm={}, nonce={}, uri={}, algorithm={algorithm}",
        quote_param(username),
        quote_param(&challenge.realm),
        quote_param(&challenge.nonce),
        quote_param(uri),
    );
    if let Some(qop) = qop_token {
        header.push_str(&format!(", qop={qop}, nc={nc}, cnonce={}", quote_param(&cnonce)));
    }
    header.push_str(&format!(", response={}", quote_param(&response)));
    if let Some(opaque) = challenge.opaque.filter(|o| !o.is_empty()) {
        header.push_str(&format!(", opaque={}", quote_param(&opaque)));
    }
    Ok(header)
}

// ---------------------------------------------------------------------------
// PKCE & OAuth2
// ---------------------------------------------------------------------------

/// Generates an RFC 7636 PKCE pair: a 43-character `code_verifier` and its
/// `S256` `code_challenge` (BASE64URL-UTF8(SHA256(verifier)), no padding).
///
/// # Panics
/// Only if the system RNG is broken (`ring::rand::SystemRandom::fill` fails);
/// there is no secure way to continue without randomness.
#[must_use]
pub fn generate_pkce_pair() -> (String, String) {
    let raw = random_bytes(32).expect("system RNG unavailable for PKCE verifier");
    let verifier = URL_SAFE_NO_PAD.encode(&raw);
    let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
    (verifier, challenge)
}

/// Generates a cryptographically random OAuth2 `state` token (CSRF guard).
#[must_use]
pub fn generate_oauth_state() -> String {
    let raw = random_bytes(24).expect("system RNG unavailable for OAuth2 state");
    URL_SAFE_NO_PAD.encode(&raw)
}

/// `true` when the host is a loopback address (dev/test token endpoints).
fn is_loopback_host(host: &str) -> bool {
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    host == "localhost"
        || host == "::1"
        || host.ends_with(".localhost")
        || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Refuses plaintext `http://` token endpoints unless they target loopback:
/// bearer credentials must not cross an unauthenticated channel.
fn ensure_token_endpoint_secure(token_url: &str) -> Result<Url> {
    let url = Url::parse(token_url)
        .map_err(|err| ApiError::Auth(format!("invalid token URL '{token_url}': {err}")))?;
    if url.scheme() == "http"
        && !url
            .host_str()
            .map(is_loopback_host)
            .unwrap_or(false)
    {
        return Err(ApiError::Auth(
            "refusing to send OAuth2 credentials over plaintext http:// (use https:// or a loopback URL)"
                .into(),
        ));
    }
    Ok(url)
}

#[derive(Debug)]
struct TokenResponse {
    access_token: SecretString,
    refresh_token: Option<SecretString>,
}

/// Shared token-endpoint POST: form body, optional HTTP Basic client auth,
/// bounded timeout, redacted error messages.
async fn post_token_request(
    token_url: &str,
    form: Vec<(String, String)>,
    basic_auth: Option<(String, String)>,
    timeout_ms: u64,
) -> Result<TokenResponse> {
    let url = ensure_token_endpoint_secure(token_url)?;
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_millis(timeout_ms.max(1)))
        .build()
        .map_err(|err| {
            ApiError::Auth(format!(
                "failed building OAuth2 HTTP client: {}",
                crate::error::format_error_chain(&err)
            ))
        })?;

    let mut request = client.post(url).form(&form);
    if let Some((id, secret)) = basic_auth {
        let encoded = BASE64_STANDARD.encode(format!("{id}:{secret}"));
        request = request.header("Authorization", format!("Basic {encoded}"));
    }

    let response = tokio::time::timeout(
        std::time::Duration::from_millis(timeout_ms.max(1)).saturating_add(std::time::Duration::from_millis(500)),
        request.send(),
    )
    .await
    .map_err(|_| ApiError::Auth(format!("OAuth2 token request timed out after {timeout_ms} ms")))?
    .map_err(|err| {
        ApiError::Auth(format!(
            "OAuth2 token request failed: {}",
            crate::error::format_error_chain(&err)
        ))
    })?;

    let status = response.status();
    if status.is_redirection() {
        return Err(ApiError::Auth(format!(
            "OAuth2 token endpoint returned unexpected redirect HTTP {} (refused)",
            status.as_u16()
        )));
    }
    const MAX_TOKEN_RESPONSE_BYTES: usize = 1024 * 1024;
    let mut body_bytes = Vec::new();
    let mut stream = response.bytes_stream();
    use futures::StreamExt as _;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| {
            ApiError::Auth(format!(
                "OAuth2 read error: {}",
                crate::error::format_error_chain(&err)
            ))
        })?;
        if body_bytes.len().saturating_add(chunk.len()) > MAX_TOKEN_RESPONSE_BYTES {
            return Err(ApiError::Auth("OAuth2 token response exceeded 1 MiB limit".into()));
        }
        body_bytes.extend_from_slice(&chunk);
    }
    let body = String::from_utf8_lossy(&body_bytes).into_owned();
    if !status.is_success() {
        // Surface only the endpoint's error codes, never echo the body (it may
        // repeat credentials or contain sensitive tenant data).
        let mut message = format!("OAuth2 token endpoint returned HTTP {}", status.as_u16());
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&body) {
            let error = value.get("error").and_then(|v| v.as_str()).unwrap_or_default();
            let description = value
                .get("error_description")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if !error.is_empty() {
                message.push_str(&format!(" ({error})"));
            }
            if !description.is_empty() {
                message.push_str(&format!(": {description}"));
            }
        }
        return Err(ApiError::Auth(message));
    }

    let value: serde_json::Value = serde_json::from_str(&body).map_err(|_| {
        ApiError::Auth("OAuth2 token endpoint returned a non-JSON response".into())
    })?;
    let access_token = value
        .get("access_token")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| ApiError::Auth("OAuth2 token response is missing access_token".into()))?;
    Ok(TokenResponse {
        access_token: SecretString::new(access_token),
        refresh_token: value
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|t| !t.is_empty())
            .map(SecretString::new),
    })
}

/// OAuth2 **client credentials** grant: exchanges the client id/secret (HTTP
/// Basic auth) for an access token, optionally scoped or audience-bound.
/// Returns `(access_token, refresh_token)`; the refresh token is `None` unless
/// the server issues one.
///
/// # Errors
/// [`ApiError::Auth`] on transport failure, non-2xx, malformed JSON, or a
/// plaintext non-loopback token endpoint.
pub async fn oauth2_client_credentials(
    token_url: &str,
    client_id: &str,
    client_secret: &SecretString,
    scope: Option<&str>,
    audience: Option<&str>,
    timeout_ms: u64,
) -> Result<(SecretString, Option<SecretString>)> {
    let mut form = vec![("grant_type".to_string(), "client_credentials".to_string())];
    if let Some(scope) = scope.map(str::trim).filter(|s| !s.is_empty()) {
        form.push(("scope".to_string(), scope.to_string()));
    }
    if let Some(audience) = audience.map(str::trim).filter(|a| !a.is_empty()) {
        form.push(("audience".to_string(), audience.to_string()));
    }
    let token = post_token_request(
        token_url,
        form,
        Some((client_id.to_string(), client_secret.expose().to_string())),
        timeout_ms,
    )
    .await?;
    Ok((token.access_token, token.refresh_token))
}

/// Builds the authorization-endpoint URL for the **authorization code + PKCE**
/// flow: `response_type=code`, `state`, and (when a challenge is given)
/// `code_challenge` with `code_challenge_method=S256`.
///
/// # Errors
/// [`ApiError::Auth`] when `auth_url` does not parse.
pub fn build_oauth2_authorization_url(
    auth_url: &str,
    client_id: &str,
    redirect_uri: &str,
    scope: Option<&str>,
    state: &str,
    code_challenge: Option<&str>,
    audience: Option<&str>,
) -> Result<String> {
    let mut url = Url::parse(auth_url)
        .map_err(|err| ApiError::Auth(format!("invalid authorization URL '{auth_url}': {err}")))?;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        pairs.append_pair("state", state);
        if let Some(scope) = scope.map(str::trim).filter(|s| !s.is_empty()) {
            pairs.append_pair("scope", scope);
        }
        if let Some(audience) = audience.map(str::trim).filter(|a| !a.is_empty()) {
            pairs.append_pair("audience", audience);
        }
        if let Some(challenge) = code_challenge.map(str::trim).filter(|c| !c.is_empty()) {
            pairs.append_pair("code_challenge", challenge);
            pairs.append_pair("code_challenge_method", "S256");
        }
    }
    Ok(url.to_string())
}

/// Parses the request line + query of an OAuth2 callback GET request.
fn parse_callback_query(request_head: &str) -> Option<(String, String)> {
    let request_line = request_head.lines().next()?;
    let path = request_line.split_whitespace().nth(1)?;
    let url = Url::parse("http://localhost").ok()?.join(path).ok()?;
    let mut code = String::new();
    let mut state = String::new();
    for (key, value) in url.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "code" => code = value.into_owned(),
            "state" => state = value.into_owned(),
            // `error` redirects (e.g. access_denied) simply keep the listener
            // waiting for the legitimate redirect until the deadline.
            _ => {}
        }
    }
    Some((code, state))
}

/// Loopback callback handling shared by the public wrapper and tests: accepts
/// connections until a request carries the expected `state` (compared with
/// [`constant_time_eq`]) and a non-empty `code`, or the deadline expires.
/// Mismatched requests receive HTTP 400 and the listener keeps waiting.
async fn oauth2_callback_on_listener(
    listener: tokio::net::TcpListener,
    expected_state: &str,
    timeout_secs: u64,
) -> Result<String> {
    let deadline = tokio::time::Duration::from_secs(timeout_secs.max(1));
    let accept_loop = async {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                continue;
            };
            let read_head = async {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 2048];
                loop {
                    if window_contains_double_crlf(&buf) {
                        break;
                    }
                    if buf.len() > MAX_CALLBACK_HEAD_BYTES {
                        break;
                    }
                    match tokio::time::timeout(
                        tokio::time::Duration::from_secs(CALLBACK_READ_TIMEOUT_SECS),
                        tokio::io::AsyncReadExt::read(&mut stream, &mut chunk),
                    )
                    .await
                    {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                        Ok(Err(_)) => break,
                    }
                }
                String::from_utf8_lossy(&buf).into_owned()
            };
            let head = read_head.await;
            let (code, state) = parse_callback_query(&head).unwrap_or_default();
            let state_ok = constant_time_eq(state.as_bytes(), expected_state.as_bytes());
            if state_ok && !code.is_empty() {
                let _ = write_http_status(&mut stream, 200, "qdx: authorization received. You can close this tab.").await;
                return Ok(code);
            }
            let _ = write_http_status(
                &mut stream,
                400,
                if state_ok {
                    "qdx: missing authorization code."
                } else {
                    "qdx: state mismatch (possible CSRF) — authorization refused."
                },
            )
            .await;
        }
    };
    tokio::time::timeout(deadline, accept_loop)
        .await
        .map_err(|_| {
            ApiError::Auth(format!(
                "OAuth2 callback listener timed out after {timeout_secs}s without receiving a valid authorization code"
            ))
        })?
}

fn window_contains_double_crlf(buf: &[u8]) -> bool {
    buf.windows(4).any(|w| w == b"\r\n\r\n")
}

async fn write_http_status(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    message: &str,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;
    let body = format!(
        "<html><body><h3>{message}</h3></body></html>"
    );
    let reason = match status {
        200 => "OK",
        _ => "Bad Request",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len(),
    );
    stream.write_all(response.as_bytes()).await?;
    stream.flush().await
}

/// Binds strictly to `127.0.0.1:<port>` and waits (up to `timeout_secs`) for
/// the OAuth2 redirect carrying the expected CSRF `state`, returning the auth
/// `code`. The `state` comparison is constant-time. Every connection is
/// answered locally; mismatched or malformed callbacks get HTTP 400 and the
/// listener keeps waiting until the deadline.
///
/// # Errors
/// [`ApiError::Auth`] on bind failure, timeout, or invalid state traffic only.
pub async fn oauth2_listen_loopback_callback(
    port: u16,
    expected_state: &str,
    timeout_secs: u64,
) -> Result<String> {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port))
        .await
        .map_err(|err| {
            ApiError::Auth(format!(
                "failed binding the OAuth2 callback listener on 127.0.0.1:{port}: {err}"
            ))
        })?;
    oauth2_callback_on_listener(listener, expected_state, timeout_secs).await
}

/// OAuth2 **authorization code** grant completion: exchanges the received
/// `code` (plus the PKCE verifier) for tokens. The client secret is optional
/// (public clients rely on PKCE only).
///
/// # Errors
/// [`ApiError::Auth`] on transport failure, non-2xx, malformed JSON, or a
/// plaintext non-loopback token endpoint.
pub async fn oauth2_exchange_code(
    token_url: &str,
    code: &str,
    redirect_uri: &str,
    client_id: &str,
    client_secret: Option<&SecretString>,
    code_verifier: &str,
    timeout_ms: u64,
) -> Result<(SecretString, Option<SecretString>)> {
    let mut form = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code.to_string()),
        ("redirect_uri".to_string(), redirect_uri.to_string()),
        ("client_id".to_string(), client_id.to_string()),
    ];
    if !code_verifier.trim().is_empty() {
        form.push(("code_verifier".to_string(), code_verifier.to_string()));
    }
    let basic = client_secret.map(|secret| (client_id.to_string(), secret.expose().to_string()));
    let token = post_token_request(token_url, form, basic, timeout_ms).await?;
    Ok((token.access_token, token.refresh_token))
}

// ---------------------------------------------------------------------------
// Auth injection into outgoing requests
// ---------------------------------------------------------------------------

/// Headers and query params injected by the effective auth config.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthInjection {
    pub headers: Vec<(String, String)>,
    pub query_params: Vec<(String, String)>,
}

/// Resolves the effective auth into concrete headers/query params for one
/// request. Credential values are interpolated (`{{var}}`) and vault-backed;
/// they are returned for signing/sending only and are never logged here.
///
/// `Digest` and `OAuth2` inject nothing on the first attempt: Digest replies
/// to a 401 challenge (handled by the HTTP executor) and OAuth2 tokens are
/// attached only when a cached access token exists in the vault.
///
/// # Errors
/// [`ApiError::Auth`] for missing/invalid credentials, [`ApiError::Variable`]
/// for broken templates.
pub fn apply_auth_to_request(
    auth: &AuthConfig,
    method: &str,
    url: &Url,
    body: &[u8],
    secrets: &dyn SecretStore,
    vars: &VariableContext,
) -> Result<AuthInjection> {
    let mut out = AuthInjection::default();
    match auth {
        AuthConfig::Inherit | AuthConfig::NoAuth | AuthConfig::Digest { .. } => {}
        AuthConfig::Bearer { token, vault_ref } => {
            let value = load_auth_secret_templated(secrets, token, vault_ref.as_deref(), vars)?;
            if !value.is_empty() {
                out.headers
                    .push(("Authorization".to_string(), format!("Bearer {value}")));
            }
        }
        AuthConfig::Basic {
            username,
            password,
            vault_ref,
        } => {
            let user = load_auth_secret_templated(secrets, username, None, vars)?;
            let pass = load_auth_secret_templated(secrets, password, vault_ref.as_deref(), vars)?;
            if !user.is_empty() || !pass.is_empty() {
                let encoded = BASE64_STANDARD.encode(format!("{user}:{pass}"));
                out.headers
                    .push(("Authorization".to_string(), format!("Basic {encoded}")));
            }
        }
        AuthConfig::ApiKey {
            key,
            value,
            location,
            vault_ref,
        } => {
            let name = load_auth_secret_templated(secrets, key, None, vars)?;
            let value = load_auth_secret_templated(secrets, value, vault_ref.as_deref(), vars)?;
            if !name.is_empty() && !value.is_empty() {
                match location {
                    ApiKeyLocation::Header => out.headers.push((name, value)),
                    ApiKeyLocation::Query => out.query_params.push((name, value)),
                }
            }
        }
        AuthConfig::AwsSigV4 {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            service,
            secret_vault_ref,
            session_vault_ref,
        } => {
            let secret =
                load_auth_secret_templated(secrets, secret_access_key, secret_vault_ref.as_deref(), vars)?;
            let token = session_token.as_deref().map(|inline| {
                load_auth_secret_templated(secrets, inline, session_vault_ref.as_deref(), vars)
            });
            let token_ref = match &token {
                Some(Ok(t)) if !t.is_empty() => Some(t.as_str()),
                _ => None,
            };
            let headers = sign_aws_sigv4(
                method,
                url,
                body,
                access_key_id,
                &secret,
                token_ref,
                region,
                service,
                Utc::now(),
            )?;
            out.headers.extend(headers);
        }
        AuthConfig::OAuth2 {
            access_token_vault_ref,
            ..
        } => {
            // Attach a previously cached access token when one is stored.
            if let Some(key) = access_token_vault_ref
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                && let Ok(Some(token)) = secrets.get_secret(key)
                && !token.expose().is_empty()
            {
                out.headers.push((
                    "Authorization".to_string(),
                    format!("Bearer {}", token.expose()),
                ));
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::OAuth2GrantType;
    use qdx_core::MemorySecretStore;

    fn folder(name: &str, auth: &AuthConfig) -> Folder {
        Folder {
            name: name.to_string(),
            auth: auth.clone(),
            ..Folder::default()
        }
    }

    #[test]
    fn auth_inheritance_walks_inner_to_outer() {
        let bearer = AuthConfig::Bearer {
            token: "req-token".into(),
            vault_ref: None,
        };
        let no_auth = AuthConfig::NoAuth;
        let collection_bearer = AuthConfig::Bearer {
            token: "col-token".into(),
            vault_ref: None,
        };
        let inherit = AuthConfig::Inherit;

        let inner = folder("inner", &no_auth);
        let outer = folder("outer", &inherit);
        let outermost = folder("outermost", &inherit);

        // Explicit request auth wins over everything.
        let effective = resolve_effective_auth(&bearer, &[&inner, &outer], &collection_bearer);
        assert_eq!(effective, &bearer);

        // Request Inherit: nearest explicit folder wins (inner first).
        let effective = resolve_effective_auth(&inherit, &[&inner, &outer], &collection_bearer);
        assert_eq!(effective, &no_auth);

        // Explicit NoAuth stops inheritance (does not fall through to collection).
        let effective = resolve_effective_auth(&inherit, &[&inner], &collection_bearer);
        assert_eq!(effective, &no_auth);

        // All folders Inherit -> collection auth.
        let effective = resolve_effective_auth(&inherit, &[&outer, &outermost], &collection_bearer);
        assert_eq!(effective, &collection_bearer);

        // Everything Inherit -> NoAuth fallback.
        let effective = resolve_effective_auth(&inherit, &[&outer], &inherit);
        assert_eq!(effective, &AuthConfig::NoAuth);

        // Empty folder list -> collection auth.
        let effective = resolve_effective_auth(&inherit, &[], &collection_bearer);
        assert_eq!(effective, &collection_bearer);
    }

    #[test]
    fn load_auth_secret_prefers_inline_then_vault() {
        let store = MemorySecretStore::new();
        store
            .set_secret("api:auth:test:token", &SecretString::new("vault-token"))
            .unwrap();

        // Inline wins when non-empty.
        assert_eq!(
            load_auth_secret(&store, "inline-token", Some("api:auth:test:token")),
            "inline-token"
        );
        // Empty inline + vault ref -> vault value.
        assert_eq!(
            load_auth_secret(&store, "", Some("api:auth:test:token")),
            "vault-token"
        );
        // Empty inline, no ref -> empty.
        assert_eq!(load_auth_secret(&store, "   ", None), "");
        // Missing vault entry -> empty, never an error.
        assert_eq!(load_auth_secret(&store, "", Some("missing-key")), "");
    }

    #[test]
    fn aws_sigv4_signature_is_deterministic_and_well_formed() {
        let url = Url::parse("https://example-bucket.s3.us-east-1.amazonaws.com/?list-type=2&prefix=photos/2026").unwrap();
        let now = Utc::now();
        let headers = sign_aws_sigv4(
            "GET",
            &url,
            b"",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("session-token-42"),
            "us-east-1",
            "s3",
            now,
        )
        .unwrap();

        assert_eq!(headers.len(), 3);
        assert_eq!(headers[0].0, "Authorization");
        assert_eq!(headers[1].0, "x-amz-date");
        assert_eq!(headers[2].0, "x-amz-security-token");
        assert_eq!(headers[2].1, "session-token-42");

        // Reproducible for a fixed timestamp.
        let again = sign_aws_sigv4(
            "get",
            &url,
            b"",
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some("session-token-42"),
            "us-east-1",
            "s3",
            now,
        )
        .unwrap();
        assert_eq!(headers[0].1, again[0].1);

        // Header format: credential scope, signed headers, 64-hex signature.
        let authz = &headers[0].1;
        let date = now.format("%Y%m%d");
        assert!(
            authz.starts_with(&format!(
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/{date}/us-east-1/s3/aws4_request, "
            )),
            "{authz}"
        );
        assert!(
            authz.contains("SignedHeaders=host;x-amz-date;x-amz-security-token, Signature="),
            "{authz}"
        );
        let signature = authz.rsplit('=').next().unwrap();
        assert_eq!(signature.len(), 64);
        assert!(signature.chars().all(|c| c.is_ascii_hexdigit()));

        // Independently recompute the signature in the test.
        let amz_datetime = now.format("%Y%m%dT%H%M%SZ").to_string();
        let amz_date = date.to_string();
        let canonical_request = format!(
            "GET\n/\nlist-type=2&prefix=photos%2F2026\nhost:example-bucket.s3.us-east-1.amazonaws.com\nx-amz-date:{amz_datetime}\nx-amz-security-token:session-token-42\n\nhost;x-amz-date;x-amz-security-token\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let scope = format!("{amz_date}/us-east-1/s3/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_datetime}\n{scope}\n{}",
            hex::encode(digest(&SHA256, canonical_request.as_bytes()))
        );
        let secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        let k = hmac_sha256(hmac_sha256(hmac_sha256(hmac_sha256(format!("AWS4{secret}").as_bytes(), amz_date.as_bytes()).as_slice(), b"us-east-1").as_slice(), b"s3").as_slice(), b"aws4_request");
        let expected = hex::encode(hmac_sha256(&k, string_to_sign.as_bytes()));
        assert!(authz.contains(&format!("Signature={expected}")), "{authz}");

        // Missing credentials fail closed.
        assert!(
            sign_aws_sigv4("GET", &url, b"", "", "k", None, "r", "s", now).is_err()
        );
        assert!(
            sign_aws_sigv4("GET", &Url::parse("mailto:x@y").unwrap(), b"", "a", "k", None, "r", "s", now)
                .is_err()
        );
    }

    #[test]
    fn pkce_pair_verifier_matches_s256_challenge() {
        let (verifier, challenge) = generate_pkce_pair();
        // RFC 7636 §4.1: 43..128 chars from the unreserved set.
        assert!((43..=128).contains(&verifier.len()), "{verifier}");
        assert!(
            verifier
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' || c == '~'),
            "{verifier}"
        );
        // Independent S256 recomputation.
        let expected = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
        assert_eq!(challenge, expected);
        assert_eq!(challenge.len(), 43);
        // Fresh pairs differ.
        let (v2, c2) = generate_pkce_pair();
        assert_ne!(verifier, v2);
        assert_ne!(challenge, c2);
    }

    #[test]
    fn oauth_state_is_random_and_constant_time_checked() {
        let a = generate_oauth_state();
        let b = generate_oauth_state();
        assert!(!a.is_empty() && a.len() >= 32);
        assert_ne!(a, b);
        assert!(constant_time_eq(a.as_bytes(), a.as_bytes()));
        assert!(!constant_time_eq(a.as_bytes(), b.as_bytes()));
        assert!(!constant_time_eq(a.as_bytes(), &a.as_bytes()[..a.len() - 1]));
    }

    #[test]
    fn md5_matches_rfc_1321_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
        assert_eq!(
            md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
            "c3fcd3d76192e4007dfb496cca67e13b"
        );
        assert_eq!(
            md5_hex(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"),
            "d174ab98d277d9f5a5611c2c9f419d9f"
        );
        assert_eq!(
            md5_hex(b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
    }

    #[test]
    fn digest_header_is_well_formed_and_response_math_is_exact() {
        let challenge = "Digest realm=\"qdx test\", qop=\"auth,auth-int\", nonce=\"abc123\", \
                          opaque=\"xyz987\", algorithm=MD5, stale=FALSE";
        let header = build_digest_auth_header("GET", "/private/index.html", "Mufasa", "Circle Of Life", challenge)
            .unwrap();
        assert!(header.starts_with("Digest "), "{header}");
        for fragment in [
            "username=\"Mufasa\"",
            "realm=\"qdx test\"",
            "nonce=\"abc123\"",
            "uri=\"/private/index.html\"",
            "algorithm=MD5",
            "qop=auth",
            "nc=00000001",
            "opaque=\"xyz987\"",
        ] {
            assert!(header.contains(fragment), "missing '{fragment}' in {header}");
        }

        // Verify the response hash with the exact values we emitted.
        let find_param = |name: &str| -> Option<String> {
            header.split(',').find_map(|part| {
                let (k, v) = part.trim().split_once('=')?;
                if k.trim().eq_ignore_ascii_case(name) {
                    Some(v.trim().trim_matches('"').to_string())
                } else {
                    None
                }
            })
        };
        let cnonce = find_param("cnonce").expect("cnonce present");
        let response = find_param("response").expect("response present");
        let (algo, expected) = digest_response_values(
            Some("MD5"),
            "Mufasa",
            "Circle Of Life",
            "qdx test",
            "abc123",
            "/private/index.html",
            "GET",
            Some("auth"),
            &cnonce,
            "00000001",
        )
        .unwrap();
        assert_eq!(algo, "MD5");
        assert_eq!(response, expected);
        assert_eq!(response.len(), 32);
        assert!(response.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn digest_supports_sha256_and_rejects_bad_challenges() {
        let challenge =
            "Digest realm=\"r\", nonce=\"n1\", qop=auth, algorithm=SHA-256";
        let header =
            build_digest_auth_header("POST", "/api", "user", "pw", challenge).unwrap();
        assert!(header.contains("algorithm=SHA-256"), "{header}");
        let find_param = |name: &str| -> Option<String> {
            header.split(',').find_map(|part| {
                let (k, v) = part.trim().split_once('=')?;
                if k.trim().eq_ignore_ascii_case(name) {
                    Some(v.trim().trim_matches('"').to_string())
                } else {
                    None
                }
            })
        };
        let response = find_param("response").unwrap();
        assert_eq!(response.len(), 64);

        // Missing nonce fails closed.
        assert!(
            build_digest_auth_header("GET", "/api", "u", "p", "Digest realm=\"r\"").is_err()
        );
        // Non-digest challenge rejected.
        assert!(
            build_digest_auth_header("GET", "/api", "u", "p", "Basic realm=\"r\"").is_err()
        );
        // Unsupported algorithm rejected.
        assert!(
            build_digest_auth_header("GET", "/api", "u", "p", "Digest nonce=\"n\", algorithm=QUANTUM")
                .is_err()
        );
        // auth-int-only qop rejected.
        assert!(
            build_digest_auth_header("GET", "/api", "u", "p", "Digest nonce=\"n\", qop=\"auth-int\"")
                .is_err()
        );
    }

    #[test]
    fn apply_auth_injection_covers_bearer_basic_and_api_key() {
        let store = MemorySecretStore::new();
        store
            .set_secret("api:auth:t:vault-token", &SecretString::new("vault-token-1"))
            .unwrap();
        let vars = VariableContext::new().with_environment([("token", "inline-tok")]);

        let bearer = AuthConfig::Bearer {
            token: "{{token}}".into(),
            vault_ref: None,
        };
        let url = Url::parse("https://api.example.com/x").unwrap();
        let inj = apply_auth_to_request(&bearer, "GET", &url, b"", &store, &vars).unwrap();
        assert_eq!(
            inj.headers,
            vec![("Authorization".to_string(), "Bearer inline-tok".to_string())]
        );

        // Empty inline token + vault ref -> vault value.
        let bearer_vault = AuthConfig::Bearer {
            token: String::new(),
            vault_ref: Some("api:auth:t:vault-token".into()),
        };
        let inj = apply_auth_to_request(&bearer_vault, "GET", &url, b"", &store, &vars).unwrap();
        assert_eq!(
            inj.headers,
            vec![("Authorization".to_string(), "Bearer vault-token-1".to_string())]
        );

        let basic = AuthConfig::Basic {
            username: "ada".into(),
            password: "lovelace".into(),
            vault_ref: None,
        };
        let inj = apply_auth_to_request(&basic, "GET", &url, b"", &store, &vars).unwrap();
        use base64::Engine as _;
        let expected = base64::engine::general_purpose::STANDARD.encode("ada:lovelace");
        assert_eq!(
            inj.headers,
            vec![("Authorization".to_string(), format!("Basic {expected}"))]
        );

        let api_key_header = AuthConfig::ApiKey {
            key: "X-Key".into(),
            value: "{{token}}".into(),
            location: ApiKeyLocation::Header,
            vault_ref: None,
        };
        let inj = apply_auth_to_request(&api_key_header, "GET", &url, b"", &store, &vars).unwrap();
        assert_eq!(inj.headers, vec![("X-Key".to_string(), "inline-tok".to_string())]);

        let api_key_query = AuthConfig::ApiKey {
            key: "api_key".into(),
            value: "abc".into(),
            location: ApiKeyLocation::Query,
            vault_ref: None,
        };
        let inj = apply_auth_to_request(&api_key_query, "GET", &url, b"", &store, &vars).unwrap();
        assert!(inj.headers.is_empty());
        assert_eq!(inj.query_params, vec![("api_key".to_string(), "abc".to_string())]);

        // Digest/OAuth2 without cached token inject nothing.
        let digest = AuthConfig::Digest {
            username: "u".into(),
            password: "p".into(),
            algorithm: None,
            vault_ref: None,
        };
        let inj = apply_auth_to_request(&digest, "GET", &url, b"", &store, &vars).unwrap();
        assert!(inj.headers.is_empty() && inj.query_params.is_empty());

        let oauth = AuthConfig::OAuth2 {
            grant_type: OAuth2GrantType::ClientCredentials,
            auth_url: None,
            token_url: "https://idp.example.com/token".into(),
            client_id: "cid".into(),
            client_secret: "csecret".into(),
            scope: None,
            audience: None,
            redirect_port: None,
            client_secret_vault_ref: None,
            access_token_vault_ref: None,
            refresh_token_vault_ref: None,
        };
        let inj = apply_auth_to_request(&oauth, "GET", &url, b"", &store, &vars).unwrap();
        assert!(inj.headers.is_empty());

        // OAuth2 with a cached vault token attaches it as a bearer header.
        store
            .set_secret("api:auth:t:access", &SecretString::new("cached-at"))
            .unwrap();
        let oauth_cached = AuthConfig::OAuth2 {
            grant_type: OAuth2GrantType::ClientCredentials,
            auth_url: None,
            token_url: "https://idp.example.com/token".into(),
            client_id: "cid".into(),
            client_secret: "csecret".into(),
            scope: None,
            audience: None,
            redirect_port: None,
            client_secret_vault_ref: None,
            access_token_vault_ref: Some("api:auth:t:access".into()),
            refresh_token_vault_ref: None,
        };
        let inj = apply_auth_to_request(&oauth_cached, "GET", &url, b"", &store, &vars).unwrap();
        assert_eq!(
            inj.headers,
            vec![("Authorization".to_string(), "Bearer cached-at".to_string())]
        );
    }

    #[test]
    fn authorization_url_carries_pkce_state_and_scope() {
        let (verifier, challenge) = generate_pkce_pair();
        let state = generate_oauth_state();
        let url_text = build_oauth2_authorization_url(
            "https://idp.example.com/authorize?prompt=login",
            "client-1",
            "http://127.0.0.1:28499/callback",
            Some("read write"),
            &state,
            Some(&challenge),
            Some("aud-1"),
        )
        .unwrap();
        let url = Url::parse(&url_text).unwrap();
        let pair = |name: &str| -> Option<String> {
            url.query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
        };
        assert_eq!(url.host_str(), Some("idp.example.com"));
        assert_eq!(pair("prompt").as_deref(), Some("login"));
        assert_eq!(pair("response_type").as_deref(), Some("code"));
        assert_eq!(pair("client_id").as_deref(), Some("client-1"));
        assert_eq!(pair("redirect_uri").as_deref(), Some("http://127.0.0.1:28499/callback"));
        assert_eq!(pair("state").as_deref(), Some(state.as_str()));
        assert_eq!(pair("code_challenge").as_deref(), Some(challenge.as_str()));
        assert_eq!(pair("code_challenge_method").as_deref(), Some("S256"));
        assert_eq!(pair("scope").as_deref(), Some("read write"));
        assert_eq!(pair("audience").as_deref(), Some("aud-1"));
        // The verifier must never leak into the authorization URL.
        assert!(!url_text.contains("code_verifier="), "{url_text}");
        assert!(!url_text.contains(&verifier), "{url_text}");
    }

    #[test]
    fn plaintext_remote_token_endpoints_are_refused() {
        // https is fine anywhere.
        assert!(ensure_token_endpoint_secure("https://idp.example.com/token").is_ok());
        // Plain http is fine only on loopback.
        assert!(ensure_token_endpoint_secure("http://127.0.0.1:9000/token").is_ok());
        assert!(ensure_token_endpoint_secure("http://localhost:9000/token").is_ok());
        assert!(ensure_token_endpoint_secure("http://[::1]:9000/token").is_ok());
        assert!(ensure_token_endpoint_secure("http://idp.example.com/token").is_err());
        assert!(ensure_token_endpoint_secure("not a url").is_err());
    }

    #[tokio::test]
    async fn callback_listener_rejects_state_mismatch_and_accepts_valid_code() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();

        // Attacker traffic with a wrong state first, then the real redirect.
        let client_task = tokio::spawn(async move {
            let bad = send_get(addr, "/callback?code=ATTACKER&state=evil-state").await;
            assert!(bad.starts_with("HTTP/1.1 400"), "{bad}");
            let good = send_get(addr, "/callback?code=real-code-42&state=expected-state").await;
            assert!(good.starts_with("HTTP/1.1 200"), "{good}");
        });

        let code = oauth2_callback_on_listener(listener, "expected-state", 10)
            .await
            .unwrap();
        assert_eq!(code, "real-code-42");
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn callback_listener_times_out_when_no_valid_code_arrives() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let attacker = tokio::spawn(async move {
            let resp = send_get(addr, "/callback?code=stolen&state=wrong").await;
            assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        });
        let err = oauth2_callback_on_listener(listener, "expected-state", 1)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        attacker.await.unwrap();
    }

    async fn send_get(addr: std::net::SocketAddr, path: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn oauth2_client_credentials_posts_grant_and_parses_tokens() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (method, path, headers, body) = read_raw_request(&mut stream).await;
            assert_eq!(method, "POST");
            assert!(path.starts_with("/token"), "{path}");
            let form = String::from_utf8_lossy(&body).into_owned();
            assert!(form.contains("grant_type=client_credentials"), "{form}");
            assert!(form.contains("scope=read"), "{form}");
            assert!(form.contains("audience=aud"), "{form}");
            let authz = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            assert!(authz.starts_with("Basic "), "{authz}");
            let decoded = BASE64_STANDARD
                .decode(authz.trim_start_matches("Basic "))
                .unwrap();
            assert_eq!(String::from_utf8(decoded).unwrap(), "cid:topsecret");
            let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n\
                {\"access_token\":\"at-123\",\"refresh_token\":\"rt-9\",\"token_type\":\"Bearer\",\"expires_in\":3600}";
            tokio::io::AsyncWriteExt::write_all(&mut stream, response.as_bytes())
                .await
                .unwrap();
        });

        let (access, refresh) = oauth2_client_credentials(
            &format!("http://{addr}/token"),
            "cid",
            &SecretString::new("topsecret"),
            Some("read write"),
            Some("aud"),
            5_000,
        )
        .await
        .unwrap();
        assert_eq!(access.expose(), "at-123");
        assert_eq!(refresh.map(|r| r.expose().to_string()), Some("rt-9".to_string()));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oauth2_exchange_code_posts_pkce_verifier() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let (method, _path, headers, body) = read_raw_request(&mut stream).await;
            assert_eq!(method, "POST");
            let form = String::from_utf8_lossy(&body).into_owned();
            assert!(form.contains("grant_type=authorization_code"), "{form}");
            assert!(form.contains("code=abc-123"), "{form}");
            assert!(form.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fcb"), "{form}");
            assert!(form.contains("client_id=pub"), "{form}");
            assert!(form.contains("code_verifier="), "{form}");
            // Public client: no Basic authorization header.
            assert!(
                !headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("authorization") && v.starts_with("Basic")),
                "{headers:?}"
            );
            tokio::io::AsyncWriteExt::write_all(
                &mut stream,
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"access_token\":\"final-at\"}",
            )
            .await
            .unwrap();
        });

        let (access, refresh) = oauth2_exchange_code(
            &format!("http://{addr}/token"),
            "abc-123",
            "http://127.0.0.1:1/cb",
            "pub",
            None,
            "pkce-verifier-43-chars-aaaaaaaaaaaaaaaaaaaaa",
            5_000,
        )
        .await
        .unwrap();
        assert_eq!(access.expose(), "final-at");
        assert!(refresh.is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn oauth2_token_endpoint_errors_are_surfaced_without_echoing_the_body() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_raw_request(&mut stream).await;
            tokio::io::AsyncWriteExt::write_all(
                &mut stream,
                b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\n\r\n{\"error\":\"invalid_client\",\"error_description\":\"client auth failed\"}",
            )
            .await
            .unwrap();
        });
        let err = oauth2_client_credentials(
            &format!("http://{addr}/token"),
            "cid",
            &SecretString::new("wrong"),
            None,
            None,
            5_000,
        )
        .await
        .unwrap_err();
        let message = err.to_string();
        assert!(message.contains("invalid_client"), "{message}");
        assert!(message.contains("client auth failed"), "{message}");
        server.await.unwrap();
    }

    async fn read_raw_request(
        stream: &mut tokio::net::TcpStream,
    ) -> (String, String, Vec<(String, String)>, Vec<u8>) {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = find(&buf, b"\r\n\r\n") {
                break pos + 4;
            }
            let n = stream.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break buf.len();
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
            let n = stream.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_length);
        (method, path, headers, body)
    }

    fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}
