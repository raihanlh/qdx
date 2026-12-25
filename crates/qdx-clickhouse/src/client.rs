//! The HTTP endpoint a profile names, and the deadline, size, decoding and error rules every
//! call runs under.
//!
//! ClickHouse is spoken to over its HTTP interface only. Credentials travel in the
//! `X-ClickHouse-User` and `X-ClickHouse-Key` headers of each request and never in the URL,
//! where a log line or a redirect could show them to someone else; redirects are not followed
//! at all. Every request carries the settings that bound it as URL parameters (`readonly`,
//! `max_execution_time`, `max_result_rows`, `result_overflow_mode`), so the server itself
//! stops a call that outlives or outgrows what the policy allows, and the client then holds
//! the response to the same limits: it is read chunk by chunk up to [`MAX_RESULT_BYTES`], and
//! only what fit is parsed.

use std::time::Duration;

use qdx_core::{
    ColumnMeta, ConnectionProfile, DataValue, DriverKind, QdxError, Result, SecretString,
    TabularResult, TlsMode, parse_connection_uri, redact_secrets,
};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use reqwest::redirect::Policy;
use serde::Deserialize;
use serde_json::Value;
use url::Url;

/// Largest response body kept, before any of it is parsed. It bounds what qdx allocates for
/// a statement, however large a result the server would send: a body that reaches this size
/// is cut off and refused rather than buffered whole.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest `String` or `Json` cell kept; anything larger is cut down to this size.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Deadline, in milliseconds, of the calls that take no policy (`health_check`, schema
/// introspection, ...).
pub const METADATA_TIMEOUT_MS: u64 = 5_000;
/// Most rows a listing of the `system` catalog, or a query plan, asks the server for.
pub const MAX_CATALOG_ROWS: usize = 100_000;

/// Longest error body read from the server before it is cut.
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;
/// Longest error text handed back, so a small statement cannot make qdx allocate a huge
/// message.
const MAX_ERROR_BYTES: usize = 1024;
const TRUNCATED_SUFFIX: &str = "… [truncated]";
/// The ports ClickHouse listens on when the URI names none: plain HTTP, and HTTPS for a URI
/// that encrypts.
const HTTP_PORT: u16 = 8123;
const HTTPS_PORT: u16 = 8443;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The row format every response is asked for, in the URL so that it holds for any statement.
const ROW_FORMAT: &str = "JSONCompact";
const USER_HEADER: &str = "x-clickhouse-user";
const KEY_HEADER: &str = "x-clickhouse-key";

/// Whether a call connects over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls {
    Off,
    On,
}

impl Tls {
    /// How `mode` connects, given the `scheme` the URI was saved with.
    fn resolve(mode: TlsMode, scheme: &str) -> Self {
        match mode {
            TlsMode::Disable => Self::Off,
            TlsMode::Require | TlsMode::VerifyFull => Self::On,
            // `Prefer` keeps whatever the URI says: `clickhouses://` and `https://` encrypt.
            TlsMode::Prefer => match scheme {
                "clickhouses" | "https" => Self::On,
                _ => Self::Off,
            },
        }
    }
}

/// The credentials sent with every request.
struct Credentials {
    user: Option<SecretString>,
    key: Option<SecretString>,
}

impl Credentials {
    /// The credentials of `url`, read from its user information and then from the query
    /// pairs the HTTP interface accepts (`user` / `password`, `x-clickhouse-user` /
    /// `x-clickhouse-key`), which are sent as headers instead. A pair names a later decision
    /// than the user information, so it wins.
    fn from(url: &Url) -> Self {
        let mut credentials = Self {
            user: (!url.username().is_empty())
                .then(|| SecretString::new(url.username().to_string())),
            key: url
                .password()
                .filter(|password| !password.is_empty())
                .map(|password| SecretString::new(password.to_string())),
        };
        for (name, value) in url.query_pairs() {
            if value.is_empty() {
                continue;
            }
            let target = match name.to_ascii_lowercase().as_str() {
                "user" | "username" | "x-clickhouse-user" => &mut credentials.user,
                "password" | "x-clickhouse-key" => &mut credentials.key,
                _ => continue,
            };
            *target = Some(SecretString::new(value.into_owned()));
        }
        credentials
    }
}

/// The HTTP endpoint of one profile: where a statement is sent, how it is encrypted and
/// authenticated, and which secret has to stay out of every error.
pub(crate) struct Endpoint {
    /// `http://host:port/` or `https://host:port/`: an address only, with no path, query,
    /// fragment or user information left in it.
    base: Url,
    http: reqwest::Client,
    credentials: Credentials,
    /// The database the URI names, if any.
    uri_database: Option<String>,
    /// The URI as stored, which is never sent again: it is kept only so that the password in
    /// it can be kept out of an error message.
    secret: SecretString,
}

/// One statement to run, with the bounds of the call it belongs to.
pub(crate) struct Request<'a> {
    pub sql: &'a str,
    /// Sent as the `database` setting: the one unqualified names resolve in.
    pub database: &'a str,
    /// Attaches `readonly=1`, which makes the server refuse every change to data or settings.
    pub readonly: bool,
    pub timeout_ms: u64,
    /// Sent as `max_result_rows`, with `result_overflow_mode=break`.
    pub max_rows: usize,
    /// ClickHouse query parameters of `sql` (`{name:String}`), sent as `param_<name>`.
    pub params: &'a [(&'a str, &'a str)],
}

impl<'a> Request<'a> {
    /// A request that may change whatever the profile's user may change.
    pub(crate) fn new(sql: &'a str, database: &'a str, timeout_ms: u64, max_rows: usize) -> Self {
        Self {
            sql,
            database,
            readonly: false,
            timeout_ms,
            max_rows,
            params: &[],
        }
    }

    /// Makes the request read-only on the server.
    pub(crate) fn readonly(mut self) -> Self {
        self.readonly = true;
        self
    }

    /// Adds ClickHouse query parameters to the request.
    pub(crate) fn with_params(mut self, params: &'a [(&'a str, &'a str)]) -> Self {
        self.params = params;
        self
    }
}

/// What the server answered to a statement that went through.
pub(crate) struct Reply {
    /// The response body, no larger than [`MAX_RESULT_BYTES`].
    pub body: Vec<u8>,
    /// Rows the statement wrote, when it was a write that reports them.
    pub written_rows: Option<u64>,
}

impl Endpoint {
    /// Reads the profile and its URI into an endpoint.
    ///
    /// The URI is read by the rules that accepted it for the profile. Only its host, port and
    /// credentials are used: whether the connection encrypts comes from the profile's
    /// `tls_mode`, and every query pair is dropped, since the pairs an HTTP request accepts
    /// are settings (`readonly`, `max_execution_time`, even `query` itself) that would ride
    /// along with, and possibly against, the ones set here for every call.
    pub(crate) fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let uri = secret_uri.expose().trim();
        let parsed = parse_connection_uri(DriverKind::ClickHouse, uri)?;
        let url = Url::parse(uri).map_err(|err| QdxError::InvalidUri(err.to_string()))?;
        let credentials = Credentials::from(&url);
        let (protocol, default_port) = match Tls::resolve(profile.tls_mode, url.scheme()) {
            Tls::On => ("https", HTTPS_PORT),
            Tls::Off => ("http", HTTP_PORT),
        };
        let port = url.port().or(Some(default_port)).unwrap_or(HTTP_PORT);
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| QdxError::InvalidUri("URI is missing a host".into()))?;
        // An IPv6 address is already reported in its brackets.
        let authority = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
        let base = Url::parse(&format!("{protocol}://{authority}:{port}/"))
            .map_err(|err| QdxError::InvalidUri(err.to_string()))?;

        let mut builder = reqwest::Client::builder()
            .use_rustls_tls()
            .connect_timeout(CONNECT_TIMEOUT)
            // Never follow a redirect: the `X-ClickHouse-*` headers carry the credentials,
            // and a redirect would hand them to whatever host answers next.
            .redirect(Policy::none());
        // `Require` encrypts without authenticating the server (the self-signed deployment),
        // as it does for PostgreSQL and MongoDB; `VerifyFull`, and TLS under `Prefer`, verify
        // the certificate chain and the host name.
        if profile.tls_mode == TlsMode::Require {
            builder = builder.danger_accept_invalid_certs(true);
        }
        let http = builder.build().map_err(|err| {
            QdxError::Connection(format!(
                "the ClickHouse HTTP client could not be built: {}",
                err.without_url()
            ))
        })?;

        Ok(Self {
            base,
            http,
            credentials,
            uri_database: parsed.database,
            secret: SecretString::new(uri.to_string()),
        })
    }

    /// The database the URI names, when the profile does not override it.
    pub(crate) fn uri_database(&self) -> Option<&str> {
        self.uri_database.as_deref()
    }

    /// The URL of `request`: the endpoint plus the settings that bound the call.
    fn url(&self, request: &Request<'_>) -> Url {
        let mut url = self.base.clone();
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("default_format", ROW_FORMAT);
            query.append_pair("database", request.database);
            // Re-asserted on every request, since HTTP keeps no state between them.
            if request.readonly {
                query.append_pair("readonly", "1");
            }
            // The server stops the query itself once the client-side timeout has passed, and
            // stops producing rows at the cap instead of streaming the whole result.
            let seconds = request.timeout_ms.div_ceil(1000).max(1);
            query.append_pair("max_execution_time", &seconds.to_string());
            query.append_pair("max_result_rows", &request.max_rows.to_string());
            query.append_pair("result_overflow_mode", "break");
            for (name, value) in request.params {
                query.append_pair(&format!("param_{name}"), value);
            }
        }
        url
    }

    /// Sends `request` and reads the whole reply, in no more time than the request allows
    /// and with no more bytes than a result may take.
    pub(crate) async fn send(&self, request: &Request<'_>) -> Result<Reply> {
        let timeout = Duration::from_millis(request.timeout_ms);
        match tokio::time::timeout(timeout, self.exchange(request)).await {
            // Dropping the request closes the connection, which is how ClickHouse is told to
            // cancel the query; `max_execution_time` stops it on the server as well.
            Err(_elapsed) => {
                tracing::debug!(
                    timeout_ms = request.timeout_ms,
                    "ClickHouse call outlived its deadline"
                );
                Err(QdxError::Timeout(request.timeout_ms))
            }
            Ok(outcome) => outcome,
        }
    }

    async fn exchange(&self, request: &Request<'_>) -> Result<Reply> {
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        if let Some(user) = &self.credentials.user {
            headers.insert(USER_HEADER, header_value(user)?);
        }
        if let Some(key) = &self.credentials.key {
            headers.insert(KEY_HEADER, header_value(key)?);
        }
        let mut response = self
            .http
            .post(self.url(request))
            .headers(headers)
            .body(request.sql.to_owned())
            .send()
            .await
            .map_err(|err| self.transport(err))?;

        let status = response.status();
        let summary = response
            .headers()
            .get("x-clickhouse-summary")
            .and_then(|value| value.to_str().ok())
            .and_then(|text| serde_json::from_str::<Summary>(text).ok());
        if !status.is_success() {
            let code = response
                .headers()
                .get("x-clickhouse-exception-code")
                .and_then(|value| value.to_str().ok())
                .and_then(|code| code.trim().parse::<u64>().ok());
            let body = read_bounded(&mut response, MAX_ERROR_BODY_BYTES).await?;
            return Err(self.status_error(status, code, &body));
        }
        let body = read_bounded(&mut response, MAX_RESULT_BYTES).await?;
        Ok(Reply {
            body,
            written_rows: summary.as_ref().and_then(Summary::written_rows),
        })
    }

    /// The error for a response with `status`: its body cut to a bounded length and freed of
    /// the credentials and of the URI they came from.
    fn status_error(&self, status: StatusCode, code: Option<u64>, body: &[u8]) -> QdxError {
        let text = truncate_utf8(String::from_utf8_lossy(body).trim(), MAX_ERROR_BYTES);
        let text = redact_secrets(&text, &[self.secret.expose()]);
        let with_code = code.map_or_else(String::new, |code| format!(" (exception code {code})"));
        if status == StatusCode::UNAUTHORIZED {
            return QdxError::Unauthorized(format!(
                "ClickHouse rejected the credentials{with_code}: {text}"
            ));
        }
        QdxError::Query(format!(
            "ClickHouse returned HTTP {status}{with_code}: {text}"
        ))
    }

    /// The error for a request that never got an answer, without the URL the library would
    /// print and without any credential that may have reached the message.
    fn transport(&self, err: reqwest::Error) -> QdxError {
        let unreachable = err.is_connect();
        let text = truncate_utf8(&err.without_url().to_string(), MAX_ERROR_BYTES);
        let text = redact_secrets(&text, &[self.secret.expose()]);
        if unreachable {
            QdxError::Connection(format!("ClickHouse could not be reached: {text}"))
        } else {
            QdxError::Query(format!("ClickHouse did not answer: {text}"))
        }
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Neither the credentials nor the URI are printed: a driver may well end up in a log.
        f.debug_struct("ClickHouseEndpoint")
            .field("base", &self.base.as_str())
            .finish_non_exhaustive()
    }
}

/// A header value holding a credential, built from its bytes so that no copy of it is made.
fn header_value(secret: &SecretString) -> Result<HeaderValue> {
    HeaderValue::from_bytes(secret.expose().as_bytes()).map_err(|_| {
        QdxError::InvalidUri(
            "the ClickHouse credentials contain a character an HTTP header cannot carry".into(),
        )
    })
}

/// The `X-ClickHouse-Summary` header of a response.
#[derive(Deserialize)]
struct Summary {
    #[serde(default)]
    written_rows: Option<Value>,
}

impl Summary {
    fn written_rows(&self) -> Option<u64> {
        self.written_rows.as_ref().and_then(whole_number)
    }
}

/// Reads the body of `response` chunk by chunk until it ends, or stops as soon as it would
/// exceed `limit` bytes: the connection is then dropped, and nothing of the rest is read.
async fn read_bounded(response: &mut reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let too_large = |limit: usize| {
        QdxError::Query(format!(
            "ClickHouse response exceeds the {} MiB limit; narrow the query or lower the row limit",
            limit / (1024 * 1024)
        ))
    };
    // A length that is already too large is refused before a byte of it is read.
    if response
        .content_length()
        .is_some_and(|length| length > limit as u64)
    {
        return Err(too_large(limit));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        QdxError::Query(format!(
            "ClickHouse response could not be read: {}",
            err.without_url()
        ))
    })? {
        if chunk.len() > limit.saturating_sub(body.len()) {
            return Err(too_large(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Cuts `text` to at most `max_bytes`, on a UTF-8 character boundary, and marks it when
/// something was cut.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let kept = max_bytes.saturating_sub(TRUNCATED_SUFFIX.len());
    format!("{}{TRUNCATED_SUFFIX}", &text[..char_boundary(text, kept)])
}

/// The start byte of the character that contains byte `index`: the latest position at or
/// before it where a UTF-8 string may be cut.
fn char_boundary(text: &str, index: usize) -> usize {
    let mut cut = index.min(text.len());
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    cut
}

/// One column of a `JSONCompact` response, as the server describes it.
#[derive(Deserialize)]
struct CompactMeta {
    name: String,
    #[serde(rename = "type")]
    data_type: String,
}

/// A `JSONCompact` response body: `meta` names and types the columns, `data` holds the rows.
#[derive(Deserialize)]
struct Compact {
    #[serde(default)]
    meta: Vec<CompactMeta>,
    #[serde(default)]
    data: Vec<Vec<Value>>,
    /// A lower bound of the rows a `LIMIT` cut off, sent as a number or quoted like a wide
    /// integer.
    #[serde(default)]
    rows_before_limit_at_least: Option<Value>,
}

fn whole_number(value: &Value) -> Option<u64> {
    match value {
        Value::Number(number) => number.as_u64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

/// A response decoded from `JSONCompact`.
pub(crate) struct Decoded {
    pub columns: Vec<ColumnMeta>,
    /// The rows kept: at most the row cap the call asked for.
    pub rows: Vec<Vec<DataValue>>,
    /// Rows the server sent, before the cap was applied.
    pub received: usize,
    /// At least this many rows the statement had to offer before its `LIMIT`, when the
    /// server says so.
    pub before_limit: Option<u64>,
    pub warnings: Vec<String>,
}

impl Decoded {
    /// The result of a call that asked the server for at most `max_rows` rows. The result is
    /// marked truncated whenever the server may have had more: a query stopped at the cap
    /// looks exactly like one that ended on it.
    pub(crate) fn into_result(mut self, max_rows: usize) -> (TabularResult, Vec<String>) {
        self.rows.truncate(max_rows);
        let truncated = self.received >= max_rows;
        let mut warnings = self.warnings;
        if truncated {
            warnings.push(format!("Result truncated at {max_rows} row limit"));
        }
        let total_rows = (!truncated).then(|| u64::try_from(self.rows.len()).unwrap_or(u64::MAX));
        (
            TabularResult {
                columns: self.columns,
                total_rows,
                rows: self.rows,
                truncated,
            },
            warnings,
        )
    }

    /// The result of a browse, which asked the server for one row more than `limit`: only a
    /// row found beyond the limit proves that rows were left behind.
    pub(crate) fn into_browse_result(mut self, limit: usize) -> (TabularResult, Vec<String>) {
        let truncated = self.received > limit;
        self.rows.truncate(limit);
        let mut warnings = self.warnings;
        if let Some(at_least) = self.before_limit.filter(|_| truncated) {
            warnings.push(format!(
                "Result truncated at {limit} row limit: at least {at_least} rows match"
            ));
        } else if truncated {
            warnings.push(format!("Result truncated at {limit} row limit"));
        }
        let total_rows = (!truncated).then(|| u64::try_from(self.rows.len()).unwrap_or(u64::MAX));
        (
            TabularResult {
                columns: self.columns,
                total_rows,
                rows: self.rows,
                truncated,
            },
            warnings,
        )
    }
}

/// Decodes a `JSONCompact` response body, keeping at most `max_rows` rows.
///
/// `Ok(None)` means the body is no result set: a statement that changes something answers
/// `Ok.` in plain text.
pub(crate) fn decode(body: &[u8], max_rows: usize) -> Result<Option<Decoded>> {
    let opens_object = body
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .is_some_and(|at| body[at] == b'{');
    if !opens_object {
        return Ok(None);
    }
    let compact: Compact = match serde_json::from_slice(body) {
        Ok(compact) => compact,
        // ClickHouse writes `inf`, `-inf` and `nan` as bare words, which JSON has no way to
        // write: they are read as strings instead.
        Err(err) => {
            match quote_bare_float_tokens(body)
                .and_then(|repaired| serde_json::from_slice(&repaired).ok())
            {
                Some(compact) => compact,
                None => {
                    return Err(QdxError::Query(format!(
                        "ClickHouse returned a response that is not valid JSONCompact: {}",
                        truncate_utf8(&err.to_string(), 200)
                    )));
                }
            }
        }
    };
    if compact
        .data
        .iter()
        .any(|row| row.len() > compact.meta.len())
    {
        return Err(QdxError::Query(
            "ClickHouse returned a row with more values than it described columns".into(),
        ));
    }

    let mut capped_cells = 0usize;
    let rows = compact
        .data
        .iter()
        .take(max_rows)
        .map(|row| {
            (0..compact.meta.len())
                .map(|ix| cell(row.get(ix), &compact.meta[ix].data_type, &mut capped_cells))
                .collect()
        })
        .collect();
    let mut warnings = Vec::new();
    if capped_cells > 0 {
        warnings.push(format!(
            "{} cell(s) exceeded the {} MiB per-cell limit and were truncated",
            capped_cells,
            MAX_CELL_BYTES / (1024 * 1024)
        ));
    }
    let columns = compact
        .meta
        .into_iter()
        .map(|column| ColumnMeta {
            nullable: is_nullable(&column.data_type),
            data_type: column.data_type,
            name: column.name,
            is_primary_key: false,
        })
        .collect();
    Ok(Some(Decoded {
        columns,
        rows,
        received: compact.data.len(),
        before_limit: compact
            .rows_before_limit_at_least
            .as_ref()
            .and_then(whole_number),
        warnings,
    }))
}

/// What a ClickHouse type holds, named by its outermost type once `Nullable(...)` and
/// `LowCardinality(...)` are taken off.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    Bool,
    Integer,
    Float,
    Decimal,
    DateTime,
    Uuid,
    Text,
    Json,
}

fn family(data_type: &str) -> Family {
    let inner = ["Nullable(", "LowCardinality("]
        .into_iter()
        .find_map(|wrapper| strip_wrapper(data_type.trim(), wrapper))
        .unwrap_or(data_type.trim());
    let lower = inner.to_ascii_lowercase();
    let starts_with_any =
        |prefixes: &[&str]| prefixes.iter().any(|prefix| lower.starts_with(prefix));
    if lower.starts_with("bool") {
        Family::Bool
    } else if lower.starts_with("date") {
        Family::DateTime
    } else if lower.starts_with("uuid") {
        Family::Uuid
    } else if starts_with_any(&["decimal", "bigint"]) {
        Family::Decimal
    } else if ["uint", "int"].into_iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    }) {
        Family::Integer
    } else if lower.starts_with("float") {
        Family::Float
    } else if starts_with_any(&[
        "array", "map", "tuple", "object", "json", "nested", "variant", "dynamic",
    ]) {
        Family::Json
    } else {
        Family::Text
    }
}

/// `Some(inner)` when `data_type` is `wrapper<inner>)`.
fn strip_wrapper<'a>(data_type: &'a str, wrapper: &str) -> Option<&'a str> {
    data_type
        .strip_prefix(wrapper)
        .and_then(|rest| rest.strip_suffix(')'))
}

/// Whether a column may hold `NULL`: its type is `Nullable(...)`, possibly behind a
/// `LowCardinality(...)`.
pub(crate) fn is_nullable(data_type: &str) -> bool {
    let mut inner = data_type.trim();
    while let Some(wrapped) = strip_wrapper(inner, "LowCardinality(") {
        inner = wrapped;
    }
    inner.starts_with("Nullable(")
}

/// One cell of a row, typed by the column the server says it is in. `value` is `None` when
/// the server sent fewer values than it described columns.
fn cell(value: Option<&Value>, data_type: &str, capped_cells: &mut usize) -> DataValue {
    let Some(value) = value else {
        return DataValue::Null;
    };
    if value.is_null() {
        return DataValue::Null;
    }
    match family(data_type) {
        Family::Bool => match value {
            Value::Bool(flag) => DataValue::Bool(*flag),
            Value::Number(number) => DataValue::Bool(number.as_i64().is_some_and(|n| n != 0)),
            Value::String(text) => {
                DataValue::Bool(text.eq_ignore_ascii_case("true") || text == "1")
            }
            other => DataValue::Json(other.clone()),
        },
        Family::Integer => integer(value),
        Family::Float => match value {
            Value::Number(number) => DataValue::Float(number.as_f64().unwrap_or(f64::NAN)),
            Value::String(text) => DataValue::Float(text.parse().unwrap_or(f64::NAN)),
            other => DataValue::Json(other.clone()),
        },
        Family::Decimal => match value {
            Value::Number(number) => DataValue::Decimal(number.to_string()),
            Value::String(text) => DataValue::Decimal(text.clone()),
            other => DataValue::Json(other.clone()),
        },
        Family::DateTime => match value {
            Value::String(text) => DataValue::Timestamp(text.clone()),
            Value::Number(number) => DataValue::Timestamp(number.to_string()),
            other => DataValue::Json(other.clone()),
        },
        Family::Uuid => match value {
            Value::String(text) => DataValue::Uuid(text.clone()),
            other => DataValue::Json(other.clone()),
        },
        Family::Text => text(value, capped_cells),
        Family::Json => json(value, capped_cells),
    }
}

fn integer(value: &Value) -> DataValue {
    match value {
        // 64-bit and wider integers arrive quoted.
        Value::Number(number) => number
            .as_i64()
            .map(DataValue::Int)
            .unwrap_or_else(|| DataValue::Decimal(number.to_string())),
        Value::String(text) => text
            .parse::<i64>()
            .map(DataValue::Int)
            .unwrap_or_else(|_| DataValue::Decimal(text.clone())),
        other => DataValue::Json(other.clone()),
    }
}

/// A string cell, cut to [`MAX_CELL_BYTES`] when it is longer. A value that is not a string
/// is rendered as one, unless it is a structure, which is kept as JSON.
fn text(value: &Value, capped_cells: &mut usize) -> DataValue {
    let rendered = match value {
        Value::String(text) => text.clone(),
        Value::Number(_) | Value::Bool(_) => value.to_string(),
        other => return json(other, capped_cells),
    };
    if rendered.len() > MAX_CELL_BYTES {
        *capped_cells += 1;
    }
    DataValue::String(truncate_utf8(&rendered, MAX_CELL_BYTES))
}

/// A structure cell kept as JSON, unless it is too large: one that would take more than
/// [`MAX_CELL_BYTES`] is replaced by a note of its size.
fn json(value: &Value, capped_cells: &mut usize) -> DataValue {
    if !value.is_array() && !value.is_object() {
        return text(value, capped_cells);
    }
    let size = serde_json::to_string(value).map_or(usize::MAX, |text| text.len());
    if size <= MAX_CELL_BYTES {
        return DataValue::Json(value.clone());
    }
    *capped_cells += 1;
    DataValue::String(format!("<json of {size} bytes>{TRUNCATED_SUFFIX}"))
}

/// `body` with the bare `inf`, `-inf` and `nan` words outside string literals quoted, or
/// `None` when it has none.
fn quote_bare_float_tokens(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len());
    let (mut in_string, mut quoted, mut i) = (false, false, 0);
    while i < body.len() {
        let byte = body[i];
        if in_string {
            out.push(byte);
            if byte == b'\\'
                && let Some(&escaped) = body.get(i + 1)
            {
                out.push(escaped);
                i += 2;
            } else {
                in_string = byte != b'"';
                i += 1;
            }
        } else if byte == b'"' {
            in_string = true;
            out.push(byte);
            i += 1;
        } else {
            let token = [b"-inf".as_slice(), b"inf".as_slice(), b"nan".as_slice()]
                .into_iter()
                .find(|word| body[i..].starts_with(word))
                .filter(|word| {
                    body.get(i + word.len())
                        .is_none_or(|b| b.is_ascii_whitespace() || b",]}".contains(b))
                });
            match token {
                Some(word) => {
                    out.push(b'"');
                    out.extend_from_slice(word);
                    out.push(b'"');
                    i += word.len();
                    quoted = true;
                }
                None => {
                    out.push(byte);
                    i += 1;
                }
            }
        }
    }
    quoted.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(tls_mode: TlsMode) -> ConnectionProfile {
        ConnectionProfile {
            name: "ch".into(),
            driver: DriverKind::ClickHouse,
            env: qdx_core::EnvironmentTag::Local,
            readonly: false,
            show_all_databases: false,
            host: String::new(),
            port: None,
            database: None,
            username: None,
            tls_mode,
            secret_key: String::new(),
            remote: None,
            created_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
            updated_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
        }
    }

    fn endpoint(uri: &str, tls_mode: TlsMode) -> Endpoint {
        Endpoint::connect(&profile(tls_mode), &SecretString::new(uri.to_string())).unwrap()
    }

    #[test]
    fn the_uri_is_reduced_to_an_address_and_the_credentials_go_to_headers() {
        for (uri, tls_mode, base) in [
            (
                "clickhouse://host:8123/analytics",
                TlsMode::Disable,
                "http://host:8123/",
            ),
            (
                "http://host:9000/analytics",
                TlsMode::Disable,
                "http://host:9000/",
            ),
            ("clickhouses://host", TlsMode::Require, "https://host:8443/"),
            ("https://host/db", TlsMode::VerifyFull, "https://host:8443/"),
            (
                "clickhouse://host/db?secure=true",
                TlsMode::Prefer,
                "http://host:8123/",
            ),
            (
                "clickhouses://host/db",
                TlsMode::Prefer,
                "https://host:8443/",
            ),
            (
                "https://[::1]:8443/db",
                TlsMode::VerifyFull,
                "https://[::1]:8443/",
            ),
        ] {
            assert_eq!(endpoint(uri, tls_mode).base.as_str(), base, "{uri}");
        }
        // The mode decides, not the URI: a TLS profile never falls back to plaintext.
        assert_eq!(
            endpoint("http://host:8123", TlsMode::Require).base.as_str(),
            "https://host:8123/"
        );

        let from_userinfo = endpoint("http://alice:s3cr3t@host:8123/analytics", TlsMode::Disable);
        assert_eq!(from_userinfo.uri_database.as_deref(), Some("analytics"));
        assert_eq!(
            from_userinfo.credentials.user.as_ref().map(|s| s.expose()),
            Some("alice")
        );
        assert_eq!(
            from_userinfo.credentials.key.as_ref().map(|s| s.expose()),
            Some("s3cr3t")
        );
        let from_pairs = endpoint("http://host/?user=bob&password=p%40ss", TlsMode::Disable);
        assert_eq!(
            from_pairs.credentials.user.as_ref().map(|s| s.expose()),
            Some("bob")
        );
        assert_eq!(
            from_pairs.credentials.key.as_ref().map(|s| s.expose()),
            Some("p@ss")
        );
        assert!(
            !from_pairs.base.as_str().contains("bob"),
            "{}",
            from_pairs.base
        );
    }

    #[test]
    fn every_request_carries_its_bounds_and_never_a_credential() {
        let endpoint = endpoint(
            "http://alice:s3cr3t@host/analytics?readonly=0&query=DROP+TABLE+x&max_execution_time=0",
            TlsMode::Disable,
        );
        let request = Request::new("SELECT 1", "analytics", 1_501, 250).readonly();
        let url = endpoint.url(&request).to_string();
        assert!(url.starts_with("http://host:8123/?"), "{url}");
        let pairs = Url::parse(&url)
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect::<Vec<_>>();
        for pair in [
            ("default_format", "JSONCompact"),
            ("database", "analytics"),
            ("readonly", "1"),
            ("max_execution_time", "2"),
            ("max_result_rows", "250"),
            ("result_overflow_mode", "break"),
        ] {
            assert!(
                pairs.contains(&(pair.0.to_string(), pair.1.to_string())),
                "{pair:?} missing from {url}"
            );
        }
        assert_eq!(url.matches("readonly=").count(), 1, "{url}");
        for leaked in ["s3cr3t", "alice", "query=", "user=", "password"] {
            assert!(!url.contains(leaked), "{leaked} in {url}");
        }

        // A call that may write is bounded the same way, only without `readonly`.
        let url = endpoint
            .url(&Request::new(
                "INSERT INTO t VALUES (1)",
                "analytics",
                999,
                10,
            ))
            .to_string();
        assert!(!url.contains("readonly="), "{url}");
        assert!(url.contains("max_execution_time=1"), "{url}");

        let params = [("db", "a&b=c")];
        let url = endpoint
            .url(&Request::new("SELECT 1", "default", 1_000, 1).with_params(&params))
            .to_string();
        assert!(url.ends_with("&param_db=a%26b%3Dc"), "{url}");
    }

    #[test]
    fn a_uri_that_is_not_a_clickhouse_one_is_refused() {
        for uri in ["postgres://localhost/app", "clickhouse://", "ftp://host"] {
            assert!(
                Endpoint::connect(
                    &profile(TlsMode::Disable),
                    &SecretString::new(uri.to_string())
                )
                .is_err(),
                "{uri}"
            );
        }
    }

    #[test]
    fn debug_output_and_errors_never_show_the_credentials() {
        let endpoint = endpoint("http://alice:s3cr3t@host/analytics", TlsMode::Disable);
        let shown = format!("{endpoint:?}");
        assert!(shown.contains("http://host:8123/"), "{shown}");
        assert!(
            !shown.contains("s3cr3t") && !shown.contains("alice"),
            "{shown}"
        );

        let body =
            b"Authentication failed: password 's3cr3t' rejected for alice:s3cr3t@host/analytics";
        let err = endpoint
            .status_error(StatusCode::UNAUTHORIZED, Some(516), body)
            .to_string();
        assert!(err.contains("exception code 516"), "{err}");
        for leaked in ["s3cr3t", "[INVALID"] {
            assert!(!err.contains(leaked), "{leaked} in {err}");
        }
    }

    /// A `JSONCompact` body with one column per type and one row per `rows` entry.
    fn compact(meta: &[(&str, &str)], rows: &[&str]) -> Vec<u8> {
        let meta: Vec<Value> = meta
            .iter()
            .map(|(name, data_type)| serde_json::json!({ "name": name, "type": data_type }))
            .collect();
        let data: Vec<Value> = rows
            .iter()
            .map(|row| serde_json::from_str(row).unwrap())
            .collect();
        serde_json::to_vec(&serde_json::json!({ "meta": meta, "data": data, "rows": data.len() }))
            .unwrap()
    }

    #[test]
    fn jsoncompact_rows_are_typed_by_their_column() {
        let body = compact(
            &[
                ("n", "UInt8"),
                ("big", "UInt64"),
                ("wide", "Int256"),
                ("ratio", "Float64"),
                ("name", "Nullable(String)"),
                ("gone", "Nullable(String)"),
                ("at", "LowCardinality(DateTime)"),
                ("id", "UUID"),
                ("amount", "Decimal(18, 4)"),
                ("flag", "Bool"),
                ("tags", "Array(String)"),
                ("attrs", "Map(String, String)"),
                ("pair", "Tuple(UInt8, String)"),
                ("later", "IntervalDay"),
            ],
            &[
                r#"[7, "18446744073709551615", "-170141183460469231731687303715884105728", 2.5, "ann", null, "2024-05-06 07:08:09", "0f8f2a1e-6f2c-4c05-bc1b-3f4b5c6d7e8f", "12.5000", true, ["a", "b"], {"k": "v"}, [1, "x"], "1"]"#,
                r#"[0, "1", 5, -0.125, null, null, "2024-05-06 07:08:09", "0f8f2a1e-6f2c-4c05-bc1b-3f4b5c6d7e8f", 3, "false", [], {}, [2, "y"], "2"]"#,
            ],
        );
        let decoded = decode(&body, 10).unwrap().unwrap();
        assert_eq!(decoded.received, 2);
        let names: Vec<&str> = decoded
            .columns
            .iter()
            .map(|column| column.name.as_str())
            .collect();
        assert_eq!(names[..3], ["n", "big", "wide"]);
        assert_eq!(decoded.columns[0].data_type, "UInt8");
        assert!(!decoded.columns[0].nullable && decoded.columns[4].nullable);
        assert!(decoded.warnings.is_empty(), "{:?}", decoded.warnings);
        assert_eq!(
            decoded.rows[0],
            vec![
                DataValue::Int(7),
                DataValue::Decimal("18446744073709551615".into()),
                DataValue::Decimal("-170141183460469231731687303715884105728".into()),
                DataValue::Float(2.5),
                DataValue::String("ann".into()),
                DataValue::Null,
                DataValue::Timestamp("2024-05-06 07:08:09".into()),
                DataValue::Uuid("0f8f2a1e-6f2c-4c05-bc1b-3f4b5c6d7e8f".into()),
                DataValue::Decimal("12.5000".into()),
                DataValue::Bool(true),
                DataValue::Json(serde_json::json!(["a", "b"])),
                DataValue::Json(serde_json::json!({"k": "v"})),
                DataValue::Json(serde_json::json!([1, "x"])),
                DataValue::String("1".into()),
            ]
        );
        assert_eq!(
            decoded.rows[1][..10],
            vec![
                DataValue::Int(0),
                DataValue::Int(1),
                DataValue::Int(5),
                DataValue::Float(-0.125),
                DataValue::Null,
                DataValue::Null,
                DataValue::Timestamp("2024-05-06 07:08:09".into()),
                DataValue::Uuid("0f8f2a1e-6f2c-4c05-bc1b-3f4b5c6d7e8f".into()),
                DataValue::Decimal("3".into()),
                DataValue::Bool(false),
            ]
        );
    }

    #[test]
    fn cells_are_cut_at_the_cell_limit() {
        let long = "é".repeat(MAX_CELL_BYTES / 2 + 10);
        let structure = serde_json::json!({ "blob": "x".repeat(MAX_CELL_BYTES + 1) });
        let rows = [format!("[\"{long}\"], [{}] ", structure)];
        let body = format!(
            "{{\"meta\":[{{\"name\":\"v\",\"type\":\"String\"}}],\"data\":[{}]}}",
            rows[0]
        );
        let decoded = decode(body.as_bytes(), 10).unwrap().unwrap();
        assert_eq!(decoded.received, 2);
        assert_eq!(decoded.warnings.len(), 1, "{:?}", decoded.warnings);
        assert!(
            decoded.warnings[0].contains("2 cell(s)"),
            "{}",
            decoded.warnings[0]
        );
        for cell in &decoded.rows {
            assert!(cell[0].to_display_string().len() <= MAX_CELL_BYTES);
            assert!(cell[0].to_display_string().ends_with(TRUNCATED_SUFFIX));
        }
    }

    #[test]
    fn a_body_that_is_no_result_set_is_told_apart_from_a_broken_one() {
        assert!(decode(b"Ok.\n", 10).unwrap().is_none());
        assert!(decode(b"", 10).unwrap().is_none());
        assert!(decode(b"{\"meta\": [", 10).is_err());
        assert!(decode(b"{\"meta\": [], \"data\": [[1]]}", 10).is_err());
    }

    #[test]
    fn rows_are_capped_and_a_full_cap_reads_as_truncated() {
        let body = compact(&[("n", "UInt8")], &["[1]", "[2]", "[3]"]);
        let (result, warnings) = decode(&body, 2).unwrap().unwrap().into_result(2);
        assert_eq!(result.rows.len(), 2);
        assert!(result.truncated && result.total_rows.is_none());
        assert_eq!(warnings, ["Result truncated at 2 row limit"]);

        let (result, warnings) = decode(&body, 3).unwrap().unwrap().into_result(3);
        // Exactly the cap: it may be the whole result or the first rows of a longer one.
        assert!(result.truncated && result.total_rows.is_none());
        assert_eq!(warnings.len(), 1);

        let (result, warnings) = decode(&body, 3).unwrap().unwrap().into_result(10);
        assert!(!result.truncated);
        assert_eq!(result.total_rows, Some(3));
        assert!(warnings.is_empty());

        // A browse asked for one row more than its limit and got none: nothing was left.
        let (result, warnings) = decode(&body, 4).unwrap().unwrap().into_browse_result(3);
        assert!(!result.truncated);
        assert_eq!(result.total_rows, Some(3));
        assert!(warnings.is_empty());
        let (result, _) = decode(&body, 4).unwrap().unwrap().into_browse_result(2);
        assert!(result.truncated);
        assert_eq!(result.rows.len(), 2);
    }

    #[test]
    fn a_lower_bound_of_the_cut_off_rows_is_reported() {
        let body = b"{\"meta\":[{\"name\":\"n\",\"type\":\"UInt8\"}],\"data\":[[1],[2],[3]],\"rows_before_limit_at_least\":\"4294967296\"}";
        let decoded = decode(body, 4).unwrap().unwrap();
        assert_eq!(decoded.before_limit, Some(4_294_967_296));
        let (_, warnings) = decoded.into_browse_result(2);
        assert_eq!(
            warnings,
            ["Result truncated at 2 row limit: at least 4294967296 rows match"]
        );

        // With no bound to tell, the plain reason is given.
        let decoded = decode(&compact(&[("n", "UInt8")], &["[1]", "[2]"]), 4)
            .unwrap()
            .unwrap();
        assert!(decoded.before_limit.is_none());
        let (result, warnings) = decoded.into_browse_result(1);
        assert!(result.truncated);
        assert_eq!(warnings, ["Result truncated at 1 row limit"]);
    }

    #[test]
    fn bare_infinity_and_nan_are_still_decoded() {
        let body = b"{\"meta\":[{\"name\":\"x\",\"type\":\"Float64\"}],\"data\":[[inf],[-inf],[nan],[\"nan\"],[1.5]]}";
        let decoded = decode(body, 10).unwrap().unwrap();
        let floats: Vec<f64> = decoded
            .rows
            .iter()
            .map(|row| match &row[0] {
                DataValue::Float(f) => *f,
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(floats[0], f64::INFINITY);
        assert_eq!(floats[1], f64::NEG_INFINITY);
        assert!(floats[2].is_nan() && floats[3].is_nan());
        assert_eq!(floats[4], 1.5);

        // A word that merely starts like one of them is left alone.
        let text =
            b"{\"note\": \"a nan in a string\", \"name\": \"nancy\", \"n\": [-infinity, inf, 1]}";
        let repaired = quote_bare_float_tokens(text).unwrap();
        assert_eq!(
            repaired,
            b"{\"note\": \"a nan in a string\", \"name\": \"nancy\", \"n\": [-infinity, \"inf\", 1]}".to_vec()
        );
        assert!(quote_bare_float_tokens(b"{\"a\": 1, \"b\": [2], \"c\": \"inf\"}").is_none());
    }
}
