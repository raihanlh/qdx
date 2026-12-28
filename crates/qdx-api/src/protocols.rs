//! Multi-protocol API clients: GraphQL introspection, Server-Sent Events,
//! WebSockets and a pure-Rust gRPC unary caller (no `protoc` dependency).
//!
//! Everything here is self-contained: the gRPC caller only needs HTTP/2
//! (reqwest with the `http2` feature) and the five-byte gRPC length-prefixed
//! framing defined by the wire spec.

use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::sync::mpsc::Sender;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderName, HeaderValue, Request};
use tokio_tungstenite::tungstenite::protocol::Message;
use tokio_tungstenite::connect_async;
use url::Url;

use crate::error::{ApiError, Result};
use crate::model::{ApiResponse, KeyValueRow, ResponseTiming};

// ---------------------------------------------------------------------------
// Security & resource bounds
// ---------------------------------------------------------------------------

/// Hard cap on bytes buffered while parsing a single SSE stream (8 MiB).
pub const MAX_SSE_BUFFER_BYTES: usize = 8 * 1024 * 1024;
/// Hard cap on buffered inbound WebSocket log entries kept in the channel.
pub const WS_LOG_CHANNEL_CAPACITY: usize = 512;
/// Maximum size of a single inbound WebSocket message kept in memory (1 MiB).
pub const MAX_WS_MESSAGE_BYTES: usize = 1024 * 1024;
/// Hard cap on a decoded gRPC unary response payload (8 MiB).
pub const MAX_GRPC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// gRPC wire-format compressed-flag byte. Only uncompressed frames are accepted.
const GRPC_FRAME_FLAG_UNCOMPRESSED: u8 = 0;
/// gRPC wire-format trailer flag used by the grpc-web subprotocol.
const GRPC_WEB_FRAME_FLAG_TRAILERS: u8 = 0x80;
/// Length of the gRPC length-prefixed frame header (1 flag byte + 4 length bytes).
const GRPC_FRAME_HEADER_LEN: usize = 5;

// ---------------------------------------------------------------------------
// GraphQL
// ---------------------------------------------------------------------------

/// Standard full introspection query (mirrors graphql-js `getIntrospectionQuery`).
pub const GRAPHQL_INTROSPECTION_QUERY: &str = r#"query IntrospectionQuery {
  __schema {
    description
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types { ...FullType }
    directives { name description locations args { ...InputValue } }
  }
}

fragment FullType on __Type {
  kind
  name
  description
  fields(includeDeprecated: true) {
    name
    description
    args { ...InputValue }
    type { ...TypeRef }
    isDeprecated
    deprecationReason
  }
  inputFields { ...InputValue }
  interfaces { ...TypeRef }
  enumValues(includeDeprecated: true) {
    name
    description
    isDeprecated
    deprecationReason
  }
  possibleTypes { ...TypeRef }
}

fragment InputValue on __InputValue {
  name
  description
  type { ...TypeRef }
  defaultValue
  isDeprecated
  deprecationReason
}

fragment TypeRef on __Type {
  kind
  name
  ofType {
    kind
    name
    ofType {
      kind
      name
      ofType {
        kind
        name
        ofType {
          kind
          name
          ofType {
            kind
            name
            ofType {
              kind
              name
              ofType {
                kind
                name
              }
            }
          }
        }
      }
    }
  }
}"#;

/// Builds the JSON payload POSTed to a GraphQL endpoint.
///
/// `variables_json` must be empty (treated as `{}`) or a JSON **object**;
/// arrays, scalars and malformed JSON are rejected so upstream servers never
/// see a half-formed request.
pub fn build_graphql_payload(
    query: &str,
    variables_json: &str,
    operation_name: Option<&str>,
) -> Result<serde_json::Value> {
    let query = query.trim();
    if query.is_empty() {
        return Err(ApiError::Validation(
            "GraphQL query must not be empty".into(),
        ));
    }

    let trimmed_vars = variables_json.trim();
    let variables = if trimmed_vars.is_empty() {
        serde_json::Map::new()
    } else {
        let parsed: serde_json::Value = serde_json::from_str(trimmed_vars)
            .map_err(|err| ApiError::Validation(format!("invalid GraphQL variables JSON: {err}")))?;
        match parsed {
            serde_json::Value::Object(map) => map,
            other => {
                return Err(ApiError::Validation(format!(
                    "GraphQL variables must be a JSON object, got {}",
                    json_kind_label(&other)
                )));
            }
        }
    };

    let mut payload = serde_json::Map::new();
    payload.insert("query".into(), serde_json::Value::String(query.into()));
    payload.insert(
        "variables".into(),
        serde_json::Value::Object(variables),
    );
    if let Some(op) = operation_name.map(str::trim).filter(|op| !op.is_empty()) {
        payload.insert(
            "operationName".into(),
            serde_json::Value::String(op.into()),
        );
    }
    Ok(serde_json::Value::Object(payload))
}

fn json_kind_label(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "boolean",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

// ---------------------------------------------------------------------------
// Server-Sent Events
// ---------------------------------------------------------------------------

/// One decoded `text/event-stream` event.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: Option<String>,
    pub data: String,
    pub retry_ms: Option<u64>,
    pub timestamp_ms: u64,
}

/// Incremental parser for the SSE wire format (WHATWG `text/event-stream`).
#[derive(Debug, Default)]
struct SseParser {
    event: Option<String>,
    data_lines: Vec<String>,
    id: Option<String>,
    retry_ms: Option<u64>,
    buffer: String,
    first_chunk: bool,
}

impl SseParser {
    fn new() -> Self {
        Self {
            first_chunk: true,
            ..Self::default()
        }
    }

    /// Feeds raw bytes into the buffer and returns every event completed by
    /// the chunk (terminated by a blank line).
    fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        if self.first_chunk {
            self.first_chunk = false;
            // Strip a UTF-8 BOM if the server emitted one.
            if chunk.starts_with(&[0xEF, 0xBB, 0xBF]) {
                self.buffer.push_str(std::str::from_utf8(&chunk[3..]).unwrap_or(""));
            } else {
                self.buffer.push_str(&String::from_utf8_lossy(chunk));
            }
        } else {
            self.buffer.push_str(&String::from_utf8_lossy(chunk));
        }

        let mut events = Vec::new();
        if self.buffer.len() > MAX_SSE_BUFFER_BYTES {
            // Fail closed on pathological servers that never emit line breaks.
            self.buffer.clear();
            return events;
        }
        while let Some(idx) = self.find_line_end() {
            let line = self.buffer[..idx].to_string();
            self.buffer.drain(..self.line_end_len(idx));
            if let Some(event) = self.handle_line(&line) {
                events.push(event);
            }
        }
        events
    }

    /// Flushes any pending event at end-of-stream (a final event without a
    /// trailing blank line is still delivered, matching lenient clients).
    fn finish(&mut self) -> Option<SseEvent> {
        let tail = std::mem::take(&mut self.buffer);
        let mut event = None;
        for line in tail.lines() {
            if let Some(ev) = self.handle_line(line) {
                event = Some(ev);
            }
        }
        if event.is_none() {
            event = self.take_event();
        }
        event
    }

    fn find_line_end(&self) -> Option<usize> {
        self.buffer.find('\n')
    }

    fn line_end_len(&self, idx: usize) -> usize {
        idx + 1
    }

    fn handle_line(&mut self, raw_line: &str) -> Option<SseEvent> {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            return self.take_event();
        }
        if line.starts_with(':') {
            return None; // comment / keep-alive
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "data" => self.data_lines.push(value.to_string()),
            "event" => self.event = Some(value.to_string()),
            "id" => {
                // Per spec, ids containing NUL are ignored.
                if !value.contains('\0') {
                    self.id = Some(value.to_string());
                }
            }
            "retry" => {
                if let Ok(ms) = value.trim().parse::<u64>() {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {} // unknown fields ignored per spec
        }
        None
    }

    fn take_event(&mut self) -> Option<SseEvent> {
        if self.data_lines.is_empty() {
            // An event with no data is discarded (except a bare retry, which
            // is remembered but not delivered).
            self.event = None;
            return None;
        }
        let event = SseEvent {
            id: self.id.clone(),
            event: Some(self.event.take().unwrap_or_else(|| "message".into())),
            data: self.data_lines.join("\n"),
            retry_ms: self.retry_ms,
            timestamp_ms: now_unix_ms(),
        };
        self.data_lines.clear();
        Some(event)
    }
}

/// Streams `text/event-stream` from `url`, forwarding every decoded
/// [`SseEvent`] through `tx`.
///
/// Stops when the server closes the stream, when `max_events` events have been
/// delivered (`0` = unlimited), when `cancel` is set, or when the consumer
/// drops `tx`. TLS certificate verification can be relaxed with
/// `verify_tls = false`.
pub async fn stream_sse(
    url: &str,
    headers: Vec<KeyValueRow>,
    tx: Sender<SseEvent>,
    cancel: Arc<std::sync::atomic::AtomicBool>,
    max_events: usize,
    verify_tls: bool,
) -> Result<()> {
    use std::sync::atomic::Ordering;
    use tokio::time::{Duration, sleep};

    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(30))
        // Deliberately no total timeout: SSE streams are long-lived.
        .danger_accept_invalid_certs(!verify_tls)
        .build()
        .map_err(|err| {
            ApiError::Http(format!(
                "failed to build SSE client: {}",
                crate::error::format_error_chain(&err)
            ))
        })?;

    let mut request = client
        .get(url)
        .header("accept", "text/event-stream")
        .header("cache-control", "no-cache");
    for row in enabled_rows(&headers) {
        if let Ok(name) = HeaderName::try_from(row.key.as_str())
            && let Ok(value) = HeaderValue::from_str(row.value.as_str())
        {
            request = request.header(name, value);
        }
    }

    let response = request.send().await?;
    let status = response.status();
    if !status.is_success() {
        return Err(ApiError::Http(format!(
            "SSE endpoint returned HTTP {} {}",
            status.as_u16(),
            status.canonical_reason().unwrap_or("")
        )));
    }

    let mut stream = Box::pin(response.bytes_stream());
    let mut parser = SseParser::new();
    let mut dispatched: usize = 0;

    loop {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let next = tokio::select! {
            biased;
            item = stream.next() => item,
            _ = sleep(Duration::from_millis(200)) => continue,
        };
        match next {
            None => break, // server closed the stream
            Some(Err(err)) => {
                return Err(ApiError::Http(format!(
                    "SSE stream error: {}",
                    crate::error::format_error_chain(&err)
                )));
            }
            Some(Ok(chunk)) => {
                for event in parser.feed(&chunk) {
                    if tx.send(event).await.is_err() {
                        return Ok(()); // consumer went away; stop quietly
                    }
                    dispatched += 1;
                    if max_events > 0 && dispatched >= max_events {
                        return Ok(());
                    }
                }
            }
        }
    }

    if let Some(event) = parser.finish()
        && tx.send(event).await.is_ok()
    {
        dispatched += 1;
    }
    tracing::debug!(dispatched, "SSE stream finished");
    Ok(())
}

// ---------------------------------------------------------------------------
// WebSocket
// ---------------------------------------------------------------------------

/// Classification of an inbound WebSocket log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsLogKind {
    Sent,
    Received,
    System,
    Error,
}

impl WsLogKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sent => "sent",
            Self::Received => "received",
            Self::System => "system",
            Self::Error => "error",
        }
    }
}

/// One log entry of a WebSocket session. Binary payloads are base64-encoded in
/// `payload` (`is_binary == true`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WsMessageEntry {
    pub kind: WsLogKind,
    pub payload: String,
    pub is_binary: bool,
    pub timestamp_ms: u64,
}

/// Commands forwarded from the session handle to the writer task.
#[derive(Debug)]
enum WsCommand {
    SendText(String),
    SendBinary(Vec<u8>),
    Close,
}

/// Handle over a live WebSocket session. `incoming` (returned separately by
/// [`connect_websocket`]) yields [`WsMessageEntry`] items for sent, received,
/// system and error events.
#[derive(Debug, Clone)]
pub struct WsSessionHandle {
    cmd_tx: Sender<WsCommand>,
    open: Arc<std::sync::atomic::AtomicBool>,
}

impl WsSessionHandle {
    /// Sends a UTF-8 text frame.
    pub async fn send_text(&self, text: impl Into<String>) -> Result<()> {
        self.send_command(WsCommand::SendText(text.into())).await
    }

    /// Sends a binary frame.
    pub async fn send_binary(&self, bytes: Vec<u8>) -> Result<()> {
        self.send_command(WsCommand::SendBinary(bytes)).await
    }

    /// Performs a closing handshake. Idempotent.
    pub async fn close(&self) -> Result<()> {
        self.open.store(false, std::sync::atomic::Ordering::Relaxed);
        self.send_command(WsCommand::Close).await
    }

    /// Whether the session has not been closed locally yet.
    #[must_use]
    pub fn is_open(&self) -> bool {
        self.open.load(std::sync::atomic::Ordering::Relaxed)
    }

    async fn send_command(&self, command: WsCommand) -> Result<()> {
        if !self.is_open()
            && !matches!(command, WsCommand::Close)
        {
            return Err(ApiError::Protocol("websocket session is closed".into()));
        }
        self.cmd_tx
            .send(command)
            .await
            .map_err(|_| ApiError::Protocol("websocket writer task has terminated".into()))
    }
}

/// Headers that must not be overridden by caller-supplied rows: they are part
/// of the WebSocket opening handshake and are set by the client itself.
const WS_RESERVED_HEADERS: &[&str] = &[
    "host",
    "connection",
    "upgrade",
    "sec-websocket-key",
    "sec-websocket-version",
    "sec-websocket-extensions",
    "sec-websocket-protocol",
];

/// Connects to `url` (`ws://` or `wss://`) with optional extra headers and
/// returns a session handle plus a receiver of session log entries.
pub async fn connect_websocket(
    url: &str,
    headers: Vec<KeyValueRow>,
) -> Result<(WsSessionHandle, mpsc::Receiver<WsMessageEntry>)> {
    let mut request: Request<()> = url
        .into_client_request()
        .map_err(|err| ApiError::Protocol(format!("invalid websocket url '{url}': {err}")))?;

    for row in enabled_rows(&headers) {
        let key = row.key.trim();
        if key.is_empty() {
            continue;
        }
        if WS_RESERVED_HEADERS
            .iter()
            .any(|reserved| key.eq_ignore_ascii_case(reserved))
        {
            tracing::warn!(header = %key, "ignoring reserved websocket handshake header");
            continue;
        }
        let name = HeaderName::try_from(key)
            .map_err(|err| ApiError::Validation(format!("invalid header name '{key}': {err}")))?;
        let value = HeaderValue::from_str(row.value.as_str())
            .map_err(|err| ApiError::Validation(format!("invalid header value for '{key}': {err}")))?;
        request.headers_mut().insert(name, value);
    }

    let (stream, _response) = connect_async(request)
        .await
        .map_err(|err| ApiError::Protocol(format!("websocket handshake failed: {err}")))?;

    let (log_tx, log_rx) = mpsc::channel::<WsMessageEntry>(WS_LOG_CHANNEL_CAPACITY);
    let (cmd_tx, cmd_rx) = mpsc::channel::<WsCommand>(WS_LOG_CHANNEL_CAPACITY);
    let open = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let (sink, incoming) = stream.split();
    let mut sink = sink;
    let mut incoming = incoming;

    // Writer task: executes commands and logs outgoing frames.
    let writer_log = log_tx.clone();
    let writer_open = Arc::clone(&open);
    tokio::spawn(async move {
        let mut cmd_rx = cmd_rx;
        while let Some(command) = cmd_rx.recv().await {
            match command {
                WsCommand::SendText(text) => {
                    let entry = |kind, payload| WsMessageEntry {
                        kind,
                        payload,
                        is_binary: false,
                        timestamp_ms: now_unix_ms(),
                    };
                    match sink.send(Message::text(text.clone())).await {
                        Ok(()) => {
                            let _ = writer_log
                                .try_send(entry(WsLogKind::Sent, text));
                        }
                        Err(err) => {
                            let _ = writer_log.try_send(WsMessageEntry {
                                kind: WsLogKind::Error,
                                payload: format!("send failed: {err}"),
                                is_binary: false,
                                timestamp_ms: now_unix_ms(),
                            });
                            break;
                        }
                    }
                }
                WsCommand::SendBinary(bytes) => {
                    let encoded = BASE64_STANDARD.encode(&bytes);
                    match sink.send(Message::binary(bytes)).await {
                        Ok(()) => {
                            let _ = writer_log.try_send(WsMessageEntry {
                                kind: WsLogKind::Sent,
                                payload: encoded,
                                is_binary: true,
                                timestamp_ms: now_unix_ms(),
                            });
                        }
                        Err(err) => {
                            let _ = writer_log.try_send(WsMessageEntry {
                                kind: WsLogKind::Error,
                                payload: format!("send failed: {err}"),
                                is_binary: false,
                                timestamp_ms: now_unix_ms(),
                            });
                            break;
                        }
                    }
                }
                WsCommand::Close => {
                    let _ = sink.close().await;
                    writer_open.store(false, std::sync::atomic::Ordering::Relaxed);
                    let _ = writer_log.try_send(WsMessageEntry {
                        kind: WsLogKind::System,
                        payload: "session closed".into(),
                        is_binary: false,
                        timestamp_ms: now_unix_ms(),
                    });
                    break;
                }
            }
        }
        writer_open.store(false, std::sync::atomic::Ordering::Relaxed);
    });

    // Reader task: logs inbound frames; the channel closing signals the end
    // of the session to the consumer.
    let reader_open = Arc::clone(&open);
    tokio::spawn(async move {
        let reader_log = log_tx;
        while let Some(item) = incoming.next().await {
            let message = match item {
                Ok(message) => message,
                Err(err) => {
                    let _ = reader_log.try_send(WsMessageEntry {
                        kind: WsLogKind::Error,
                        payload: format!("connection error: {err}"),
                        is_binary: false,
                        timestamp_ms: now_unix_ms(),
                    });
                    break;
                }
            };
            let entry = match message {
                Message::Text(text) => {
                    if text.len() > MAX_WS_MESSAGE_BYTES {
                        WsMessageEntry {
                            kind: WsLogKind::Error,
                            payload: format!(
                                "inbound text message of {} bytes exceeded limit",
                                text.len()
                            ),
                            is_binary: false,
                            timestamp_ms: now_unix_ms(),
                        }
                    } else {
                        WsMessageEntry {
                            kind: WsLogKind::Received,
                            payload: text.as_str().to_string(),
                            is_binary: false,
                            timestamp_ms: now_unix_ms(),
                        }
                    }
                }
                Message::Binary(bytes) => {
                    if bytes.len() > MAX_WS_MESSAGE_BYTES {
                        WsMessageEntry {
                            kind: WsLogKind::Error,
                            payload: format!(
                                "inbound binary message of {} bytes exceeded limit",
                                bytes.len()
                            ),
                            is_binary: false,
                            timestamp_ms: now_unix_ms(),
                        }
                    } else {
                        WsMessageEntry {
                            kind: WsLogKind::Received,
                            payload: BASE64_STANDARD.encode(&bytes),
                            is_binary: true,
                            timestamp_ms: now_unix_ms(),
                        }
                    }
                }
                Message::Ping(payload) => WsMessageEntry {
                    kind: WsLogKind::System,
                    payload: format!("ping received ({} bytes)", payload.len()),
                    is_binary: false,
                    timestamp_ms: now_unix_ms(),
                },
                Message::Pong(payload) => WsMessageEntry {
                    kind: WsLogKind::System,
                    payload: format!("pong received ({} bytes)", payload.len()),
                    is_binary: false,
                    timestamp_ms: now_unix_ms(),
                },
                Message::Close(frame) => {
                    let described = frame
                        .map(|frame| format!("close {}: {}", frame.code, frame.reason.as_str()))
                        .unwrap_or_else(|| "close frame".into());
                    let _ = reader_log.try_send(WsMessageEntry {
                        kind: WsLogKind::System,
                        payload: format!("connection closed ({described})"),
                        is_binary: false,
                        timestamp_ms: now_unix_ms(),
                    });
                    break;
                }
                Message::Frame(_) => continue,
            };
            if reader_log.try_send(entry).is_err() {
                break;
            }
        }
        reader_open.store(false, std::sync::atomic::Ordering::Relaxed);
        drop(reader_log);
    });

    Ok((WsSessionHandle { cmd_tx, open }, log_rx))
}

// ---------------------------------------------------------------------------
// gRPC (pure Rust, zero protoc dependency)
// ---------------------------------------------------------------------------

/// A service declared in a `.proto` source with its RPC method names.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ProtoServiceInfo {
    pub name: String,
    pub methods: Vec<String>,
}

/// Options for a unary gRPC call carried over `application/grpc+json` (native
/// HTTP/2) or `application/grpc-web+json`.
#[derive(Debug, Clone)]
pub struct GrpcCallOptions {
    /// Base endpoint, e.g. `http://127.0.0.1:50051` or `https://api.example.com`.
    pub endpoint: String,
    /// Fully-qualified service name, e.g. `pkg.v1.Greeter`.
    pub service: String,
    /// RPC method name, e.g. `SayHello`.
    pub method: String,
    /// JSON request payload (object). Empty string is sent as `{}`.
    pub payload_json: String,
    /// Extra metadata headers.
    pub headers: Vec<KeyValueRow>,
    /// Per-call timeout in milliseconds.
    pub timeout_ms: u64,
    /// Verify TLS certificates.
    pub verify_tls: bool,
    /// Use the grpc-web subprotocol (`application/grpc-web+json`).
    pub use_grpc_web: bool,
}

/// Parses `service` blocks out of `.proto` source text, collecting every
/// `rpc` method name. Comments and string literals are ignored; both
/// `rpc Foo(...) returns (...);` and block-bodied `rpc Foo(...) returns (...) {}`
/// declarations are recognised, including `stream` qualifiers.
#[must_use]
pub fn parse_proto_services(proto_text: &str) -> Vec<ProtoServiceInfo> {
    let cleaned = strip_proto_noise(proto_text);
    let mut services = Vec::new();
    let mut cursor = 0usize;

    while let Some((_kw_start, kw_end)) = find_word(&cleaned, cursor, "service") {
        // The service name must appear before the next structural token;
        // `service "quoted" {}` (unparsable name) is skipped, not misparsed.
        let Some((name_start, name_end)) = next_ident_before(&cleaned, kw_end, b"{;") else {
            cursor = kw_end;
            continue;
        };
        let service_name = cleaned[name_start..name_end].to_string();
        let Some(brace) = cleaned[name_end..].find('{').map(|i| name_end + i) else {
            break;
        };
        let Some(close) = matching_brace(&cleaned, brace) else {
            break;
        };

        let body = &cleaned[brace + 1..close];
        let mut methods = Vec::new();
        let mut body_cursor = 0usize;
        while let Some((_rpc_start, rpc_end)) = find_word(body, body_cursor, "rpc") {
            let Some((m_start, m_end)) = next_ident_before(body, rpc_end, b"{};") else {
                body_cursor = rpc_end;
                continue;
            };
            methods.push(body[m_start..m_end].to_string());
            body_cursor = m_end;
        }

        services.push(ProtoServiceInfo {
            name: service_name,
            methods,
        });
        cursor = close + 1;
    }
    services
}

/// Encodes a payload into the gRPC length-prefixed wire frame:
/// one `compressed = 0` flag byte followed by a 4-byte big-endian length.
#[must_use]
pub fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(GRPC_FRAME_HEADER_LEN + payload.len());
    frame.push(GRPC_FRAME_FLAG_UNCOMPRESSED);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Decodes the first gRPC length-prefixed frame from `bytes`.
///
/// Fails closed when the buffer is shorter than the header, when the
/// compressed flag byte is set (compressed responses are not supported), when
/// the declared length overflows, or when the payload is truncated.
pub fn decode_grpc_frame(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.len() < GRPC_FRAME_HEADER_LEN {
        return Err(ApiError::Protocol(format!(
            "gRPC frame truncated: {} bytes is shorter than the {}-byte header",
            bytes.len(),
            GRPC_FRAME_HEADER_LEN
        )));
    }
    let flag = bytes[0];
    if flag != GRPC_FRAME_FLAG_UNCOMPRESSED {
        return Err(ApiError::Protocol(format!(
            "unsupported gRPC frame flag 0x{flag:02x}: compressed responses are not supported"
        )));
    }
    let mut length_bytes = [0u8; 4];
    length_bytes.copy_from_slice(&bytes[1..GRPC_FRAME_HEADER_LEN]);
    let length = u32::from_be_bytes(length_bytes) as usize;
    let total = GRPC_FRAME_HEADER_LEN.saturating_add(length);
    if total > bytes.len() {
        return Err(ApiError::Protocol(format!(
            "gRPC frame truncated: header declares {length} payload bytes but only {} are present",
            bytes.len() - GRPC_FRAME_HEADER_LEN
        )));
    }
    if total > MAX_GRPC_RESPONSE_BYTES {
        return Err(ApiError::ResponseTooLarge(total));
    }
    Ok(bytes[GRPC_FRAME_HEADER_LEN..total].to_vec())
}

/// Executes a unary gRPC call with JSON payloads and returns the response as
/// an [`ApiResponse`].
///
/// Native gRPC runs over HTTP/2 (`application/grpc+json`): cleartext
/// endpoints use HTTP/2 prior knowledge, TLS endpoints negotiate h2 via ALPN.
/// Because reqwest cannot observe HTTP/2 trailers, a response without an
/// explicit `grpc-status` header is assumed successful when the HTTP status is
/// 200 and a data frame decodes (a warning records this limitation). grpc-web
/// responses embed trailers as a `0x80`-flagged frame, which is parsed
/// exactly.
pub async fn call_grpc_unary(options: &GrpcCallOptions) -> Result<ApiResponse> {
    let started = Instant::now();
    let service = options.service.trim().trim_start_matches('/');
    let method_name = options.method.trim();
    if service.is_empty() || method_name.is_empty() {
        return Err(ApiError::Validation(
            "gRPC call requires both a service and a method".into(),
        ));
    }
    if service.contains('/') || service.contains('{') || method_name.contains('{') {
        return Err(ApiError::Validation(
            "gRPC service/method must not contain path separators or template braces".into(),
        ));
    }

    let payload: serde_json::Value = if options.payload_json.trim().is_empty() {
        serde_json::Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(options.payload_json.trim())
            .map_err(|err| ApiError::Validation(format!("invalid gRPC JSON payload: {err}")))?
    };
    let frame = encode_grpc_frame(payload.to_string().as_bytes());

    let endpoint = options.endpoint.trim().trim_end_matches('/');
    let parsed = Url::parse(endpoint)
        .map_err(|err| ApiError::Validation(format!("invalid gRPC endpoint '{endpoint}': {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::Validation(format!(
            "gRPC endpoint scheme must be http or https, got '{}'",
            parsed.scheme()
        )));
    }
    let path = format!("/{service}.{method_name}");
    let url = format!("{endpoint}{path}");

    let mut builder = reqwest::Client::builder().connect_timeout(std::time::Duration::from_secs(30));
    if !options.verify_tls {
        builder = builder.danger_accept_invalid_certs(true);
    }
    if parsed.scheme() == "http" {
        // Cleartext gRPC always runs h2c with prior knowledge.
        builder = builder.http2_prior_knowledge();
    }
    let client = builder
        .build()
        .map_err(|err| {
            ApiError::Http(format!(
                "failed to build gRPC client: {}",
                crate::error::format_error_chain(&err)
            ))
        })?;

    let content_type = if options.use_grpc_web {
        "application/grpc-web+json"
    } else {
        "application/grpc+json"
    };
    let mut request = client
        .post(&url)
        .header("content-type", content_type)
        .header("grpc-timeout", grpc_timeout_header(options.timeout_ms))
        .timeout(std::time::Duration::from_millis(
            options.timeout_ms.clamp(1, 600_000),
        ));
    if !options.use_grpc_web {
        // Required by native gRPC servers (`missing TE: trailers` otherwise).
        request = request.header("te", "trailers");
    }
    for row in enabled_rows(&options.headers) {
        let key = row.key.trim();
        if key.is_empty()
            || key.eq_ignore_ascii_case("content-type")
            || key.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(key),
            HeaderValue::from_str(row.value.as_str()),
        ) {
            request = request.header(name, value);
        }
    }

    let response = request.body(frame).send().await?;
    let http_status = response.status().as_u16();
    let mut headers = Vec::new();
    for (name, value) in response.headers() {
        if let Ok(text) = value.to_str() {
            headers.push(KeyValueRow::new(name.as_str(), text));
        }
    }
    let content_type_resp = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let mut raw = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if raw.len().saturating_add(chunk.len()) > MAX_GRPC_RESPONSE_BYTES {
            return Err(ApiError::ResponseTooLarge(MAX_GRPC_RESPONSE_BYTES));
        }
        raw.extend_from_slice(&chunk);
    }

    let mut warnings = Vec::new();
    let (grpc_status, grpc_message, payload_bytes) = if options.use_grpc_web {
        parse_grpc_web_body(&raw, &mut warnings)?
    } else {
        let status_header = header_value_i32(&headers, "grpc-status");
        let message_header = header_value_str(&headers, "grpc-message");
        let payload = decode_grpc_frame(&raw)?;
        (status_header, message_header, payload)
    };

    if !options.use_grpc_web && grpc_status.is_none() {
        warnings.push(
            "grpc-status trailer not visible through the HTTP client; assuming success because \
             the HTTP status was 200 and a data frame decoded"
                .into(),
        );
    }
    if let Some(message) = grpc_message.as_deref()
        && grpc_status.unwrap_or(0) != 0
    {
        warnings.push(format!("grpc-message: {message}"));
    }

    let ok = grpc_status.unwrap_or(0) == 0 && http_status == 200;
    let status_code = if ok { 200u16 } else { 500u16 };
    let decoded_message = grpc_message.as_deref().map(percent_decode_lossy);
    let status_text = match (grpc_status, decoded_message.as_deref()) {
        (Some(code), Some(message)) => format!("gRPC {code}: {message} (HTTP {http_status})"),
        (Some(code), None) => format!("gRPC {code} (HTTP {http_status})"),
        (None, _) => format!("gRPC OK (HTTP {http_status})"),
    };

    let body_text = String::from_utf8_lossy(&payload_bytes).to_string();
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    Ok(ApiResponse {
        status_code,
        status_text,
        headers,
        cookies: Vec::new(),
        size_bytes: payload_bytes.len(),
        body: payload_bytes,
        body_text,
        content_type: content_type_resp,
        truncated: false,
        final_url: url,
        timing: ResponseTiming {
            total_ms: elapsed_ms,
            http_version: "HTTP/2".into(),
            ..ResponseTiming::default()
        },
        test_results: Vec::new(),
        console_logs: Vec::new(),
        warnings,
    })
}

/// Maximum bytes accumulated across gRPC-Web `0x80` trailer frames.
const MAX_GRPC_TRAILERS_BYTES: usize = 64 * 1024;

/// Parses a grpc-web response body: a sequence of frames where `0x00` frames
/// carry data and `0x80` frames carry HTTP/1.1-style trailers.
fn parse_grpc_web_body(
    raw: &[u8],
    warnings: &mut Vec<String>,
) -> Result<(Option<i32>, Option<String>, Vec<u8>)> {
    let mut data = Vec::new();
    let mut trailers = String::new();
    let mut offset = 0usize;
    while offset < raw.len() {
        if raw.len() - offset < GRPC_FRAME_HEADER_LEN {
            warnings.push("grpc-web body ended with a truncated frame header".into());
            break;
        }
        let flag = raw[offset];
        let mut length_bytes = [0u8; 4];
        length_bytes.copy_from_slice(&raw[offset + 1..offset + GRPC_FRAME_HEADER_LEN]);
        let length = u32::from_be_bytes(length_bytes) as usize;
        let start = offset + GRPC_FRAME_HEADER_LEN;
        let end = start.saturating_add(length);
        if end > raw.len() {
            warnings.push("grpc-web body ended with a truncated frame payload".into());
            break;
        }
        let payload = &raw[start..end];
        if flag & GRPC_WEB_FRAME_FLAG_TRAILERS != 0 {
            let next_len = trailers.len().saturating_add(payload.len());
            if next_len > MAX_GRPC_TRAILERS_BYTES {
                return Err(ApiError::ResponseTooLarge(next_len));
            }
            trailers.push_str(&String::from_utf8_lossy(payload));
        } else {
            if data.len() + payload.len() > MAX_GRPC_RESPONSE_BYTES {
                return Err(ApiError::ResponseTooLarge(data.len() + payload.len()));
            }
            data.extend_from_slice(payload);
        }
        offset = end;
    }

    let grpc_status = trailers
        .lines()
        .find_map(|line| line.strip_prefix("grpc-status:"))
        .and_then(|v| v.trim().parse::<i32>().ok());
    let grpc_message = trailers
        .lines()
        .find_map(|line| line.strip_prefix("grpc-message:"))
        .map(|v| v.trim().to_string());
    Ok((grpc_status.or(grpc_status_from_trailers_absent(&trailers)), grpc_message, data))
}

fn grpc_status_from_trailers_absent(_trailers: &str) -> Option<i32> {
    // Trailers present but without grpc-status: treat as an explicit failure.
    Some(2)
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

fn enabled_rows(rows: &[KeyValueRow]) -> impl Iterator<Item = &KeyValueRow> {
    rows.iter()
        .filter(|row| row.enabled && !row.key.trim().is_empty())
}

fn header_value_str(headers: &[KeyValueRow], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|row| row.key.eq_ignore_ascii_case(name))
        .map(|row| row.value.clone())
}

fn header_value_i32(headers: &[KeyValueRow], name: &str) -> Option<i32> {
    header_value_str(headers, name)
        .and_then(|value| value.trim().parse::<i32>().ok())
}

/// Formats `timeout_ms` as a grpc-timeout header value (millisecond units).
fn grpc_timeout_header(timeout_ms: u64) -> String {
    format!("{}m", timeout_ms.clamp(1, u64::from(u32::MAX) - 1))
}

fn percent_decode_lossy(text: &str) -> String {
    percent_encoding::percent_decode_str(text)
        .decode_utf8()
        .map(|decoded| decoded.to_string())
        .unwrap_or_else(|_| text.to_string())
}

fn now_unix_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

/// Replaces comment bodies and string literal contents with spaces so the
/// proto parser can operate on structure only.
fn strip_proto_noise(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = bytes.to_vec();
    let mut i = 0usize;
    let n = bytes.len();
    while i < n {
        match bytes[i] {
            b'/' if i + 1 < n && bytes[i + 1] == b'/' => {
                while i < n && bytes[i] != b'\n' {
                    out[i] = b' ';
                    i += 1;
                }
            }
            b'/' if i + 1 < n && bytes[i + 1] == b'*' => {
                out[i] = b' ';
                out[i + 1] = b' ';
                i += 2;
                while i < n {
                    if bytes[i] == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                        out[i] = b' ';
                        out[i + 1] = b' ';
                        i += 2;
                        break;
                    }
                    if bytes[i] != b'\n' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
            b'"' => {
                out[i] = b' ';
                i += 1;
                while i < n {
                    if bytes[i] == b'\\' && i + 1 < n {
                        out[i] = b' ';
                        if bytes[i + 1] != b'\n' {
                            out[i + 1] = b' ';
                        }
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        out[i] = b' ';
                        i += 1;
                        break;
                    }
                    if bytes[i] != b'\n' {
                        out[i] = b' ';
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// Finds `word` as a standalone identifier at or after `from`.
fn find_word(text: &str, from: usize, word: &str) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut start = from;
    while start <= bytes.len() {
        let rel = text[start..].find(word)?;
        let at = start + rel;
        let end = at + word.len();
        let boundary_before = at == 0 || !is_ident_byte(bytes[at - 1]);
        let boundary_after = end >= bytes.len() || !is_ident_byte(bytes[end]);
        if boundary_before && boundary_after {
            return Some((at, end));
        }
        start = at + word.len();
    }
    None
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Next identifier after `from`, skipping whitespace and punctuation, but
/// never crossing one of the `stop` bytes (structural tokens like `{` `;`).
fn next_ident_before(text: &str, from: usize, stop: &[u8]) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut i = from;
    while i < bytes.len() {
        let b = bytes[i];
        if stop.contains(&b) {
            return None;
        }
        if is_ident_byte(b) {
            let start = i;
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            return Some((start, i));
        }
        i += 1;
    }
    None
}

/// Index of the `}` matching the `{` at `open`.
fn matching_brace(text: &str, open: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut depth = 0usize;
    for (i, &b) in bytes.iter().enumerate().skip(open) {
        match b {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    // ------------------------------------------------------------------
    // gRPC frame encode/decode
    // ------------------------------------------------------------------

    #[test]
    fn grpc_frame_roundtrip() {
        let payload = b"{\"name\":\"world\"}";
        let frame = encode_grpc_frame(payload);
        assert_eq!(frame[0], 0);
        assert_eq!(&frame[1..5], &(payload.len() as u32).to_be_bytes());
        assert_eq!(&frame[5..], payload);
        assert_eq!(decode_grpc_frame(&frame).unwrap(), payload.to_vec());
    }

    #[test]
    fn grpc_frame_empty_payload_roundtrip() {
        let frame = encode_grpc_frame(&[]);
        assert_eq!(frame.len(), GRPC_FRAME_HEADER_LEN);
        assert_eq!(decode_grpc_frame(&frame).unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn grpc_frame_decode_rejects_bad_input() {
        // Shorter than the header.
        assert!(decode_grpc_frame(&[0, 0, 0]).is_err());
        // Compressed flag set.
        assert!(decode_grpc_frame(&[1, 0, 0, 0, 0]).is_err());
        // Length declares more bytes than present.
        assert!(decode_grpc_frame(&[0, 0, 0, 0, 99]).is_err());
        // Empty buffer.
        assert!(decode_grpc_frame(&[]).is_err());
    }

    #[test]
    fn grpc_frame_decode_ignores_trailing_bytes_but_requires_first_frame() {
        let payload = b"abc";
        let mut frame = encode_grpc_frame(payload);
        frame.extend_from_slice(b"trailing");
        assert_eq!(decode_grpc_frame(&frame).unwrap(), payload.to_vec());
    }

    // ------------------------------------------------------------------
    // .proto service parser
    // ------------------------------------------------------------------

    #[test]
    fn proto_parser_extracts_services_methods_and_skips_comments() {
        let proto = r#"
        syntax = "proto3";
        // a comment mentioning service Fake { rpc No() returns (No); }
        package greet.v1;
        import "other.proto";

        /* block comment with rpc Bogus() returns (Bogus); */
        message HelloRequest { string name = 1; }

        service Greeter {
          rpc SayHello (HelloRequest) returns (HelloReply);
          rpc StreamGreetings (HelloRequest) returns (stream HelloReply) { option deprecated = true; }
          rpc Chat (stream HelloRequest) returns (stream HelloReply);
        }

        service "quoted-name-should-not-parse" {}

        service Second {
          rpc Ping(google.protobuf.Empty) returns (google.protobuf.Empty);
        }
        "#;
        let services = parse_proto_services(proto);
        assert_eq!(services.len(), 2, "got: {services:?}");
        assert_eq!(services[0].name, "Greeter");
        assert_eq!(services[0].methods, vec!["SayHello", "StreamGreetings", "Chat"]);
        assert_eq!(services[1].name, "Second");
        assert_eq!(services[1].methods, vec!["Ping"]);
    }

    #[test]
    fn proto_parser_empty_and_garbage_inputs() {
        assert!(parse_proto_services("").is_empty());
        assert!(parse_proto_services("not a proto file {}").is_empty());
        // Unterminated service block must not loop forever.
        assert_eq!(
            parse_proto_services("service Broken { rpc A(A) returns (B);").len(),
            0
        );
    }

    // ------------------------------------------------------------------
    // GraphQL payload builder
    // ------------------------------------------------------------------

    #[test]
    fn graphql_payload_builds_with_variables_and_operation() {
        let payload = build_graphql_payload(
            "query Q($id: ID!) { user(id: $id) { name } }",
            r#"{"id": "42"}"#,
            Some("Q"),
        )
        .unwrap();
        assert_eq!(payload["query"], "query Q($id: ID!) { user(id: $id) { name } }");
        assert_eq!(payload["variables"]["id"], "42");
        assert_eq!(payload["operationName"], "Q");
    }

    #[test]
    fn graphql_payload_defaults_variables_to_empty_object() {
        let payload = build_graphql_payload("{ version }", "   ", None).unwrap();
        assert_eq!(payload["variables"], serde_json::json!({}));
        assert!(payload.get("operationName").is_none());
    }

    #[test]
    fn graphql_payload_rejects_bad_input() {
        assert!(build_graphql_payload("   ", "{}", None).is_err());
        assert!(build_graphql_payload("{ x }", "[1,2]", None).is_err());
        assert!(build_graphql_payload("{ x }", "not json", None).is_err());
        assert!(build_graphql_payload("{ x }", "42", None).is_err());
    }

    #[test]
    fn graphql_introspection_query_is_well_formed_enough() {
        assert!(GRAPHQL_INTROSPECTION_QUERY.contains("__schema"));
        assert!(GRAPHQL_INTROSPECTION_QUERY.contains("fragment TypeRef"));
        // Braces balance.
        assert_eq!(
            GRAPHQL_INTROSPECTION_QUERY.matches('{').count(),
            GRAPHQL_INTROSPECTION_QUERY.matches('}').count()
        );
    }

    // ------------------------------------------------------------------
    // grpc-web body parsing
    // ------------------------------------------------------------------

    #[test]
    fn grpc_web_body_parses_data_and_trailer_frames() {
        let mut body = encode_grpc_frame(b"{\"ok\":true}");
        let trailer_text = b"grpc-status:0\r\ngrpc-message:all good\r\n";
        body.push(GRPC_WEB_FRAME_FLAG_TRAILERS);
        body.extend_from_slice(&(trailer_text.len() as u32).to_be_bytes());
        body.extend_from_slice(trailer_text);

        let mut warnings = Vec::new();
        let (status, message, data) = parse_grpc_web_body(&body, &mut warnings).unwrap();
        assert_eq!(status, Some(0));
        assert_eq!(message.as_deref(), Some("all good"));
        assert_eq!(data, b"{\"ok\":true}".to_vec());
        assert!(warnings.is_empty());
    }

    #[test]
    fn grpc_web_body_reports_error_status_from_trailers() {
        let trailer_text = b"grpc-status:5\r\ngrpc-message:not%20found\r\n";
        let mut body = Vec::new();
        body.push(GRPC_WEB_FRAME_FLAG_TRAILERS);
        body.extend_from_slice(&(trailer_text.len() as u32).to_be_bytes());
        body.extend_from_slice(trailer_text);

        let mut warnings = Vec::new();
        let (status, message, data) = parse_grpc_web_body(&body, &mut warnings).unwrap();
        assert_eq!(status, Some(5));
        assert_eq!(message.as_deref(), Some("not%20found"));
        assert!(data.is_empty());
    }

    #[test]
    fn grpc_web_body_rejects_oversized_trailer_frames() {
        let oversized = vec![b'x'; MAX_GRPC_TRAILERS_BYTES + 1];
        let mut body = Vec::with_capacity(GRPC_FRAME_HEADER_LEN + oversized.len());
        body.push(GRPC_WEB_FRAME_FLAG_TRAILERS);
        body.extend_from_slice(&(oversized.len() as u32).to_be_bytes());
        body.extend_from_slice(&oversized);

        let mut warnings = Vec::new();
        let err = parse_grpc_web_body(&body, &mut warnings).unwrap_err();
        assert!(matches!(err, ApiError::ResponseTooLarge(_)));
    }
}
