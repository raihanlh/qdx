//! Local loopback mock server: replays saved request examples as canned
//! HTTP responses so collections can be exercised without a live backend.
//!
//! Security: the server binds **strictly** to `127.0.0.1` — never to a
//! wildcard address — so mock endpoints are unreachable from the network.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Instant;

use axum::extract::State;
use axum::http::{HeaderName, HeaderValue, Method as AxumMethod, StatusCode, Uri};
use axum::response::Response;
use axum::routing::any;
use axum::Router;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::error::{ApiError, Result};
use crate::model::{ApiRequestSpec, CollectionTree, SavedExample};

/// Default request log channel capacity.
pub const MOCK_LOG_CHANNEL_CAPACITY: usize = 256;
/// Hard cap on route table size derived from one collection.
pub const MAX_MOCK_ROUTES: usize = 2_000;
/// Response header names the mock server must never replay verbatim from a
/// saved example because hyper owns them.
const FORBIDDEN_RESPONSE_HEADERS: &[&str] = &[
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "upgrade",
    "date",
];

// ---------------------------------------------------------------------------
// Public surface
// ---------------------------------------------------------------------------

/// One observed request against the mock server.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MockRequestLog {
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub matched_name: Option<String>,
    pub timestamp_ms: u64,
}

/// Handle over a running mock server.
///
/// Dropping the handle does **not** stop the server; call [`Self::stop`] for a
/// clean graceful shutdown.
#[derive(Debug)]
pub struct MockServerHandle {
    pub addr: SocketAddr,
    pub shutdown: Option<oneshot::Sender<()>>,
}

impl MockServerHandle {
    /// Requests a graceful shutdown (idempotent).
    pub fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
    }

    /// Base URL of the mock server, e.g. `http://127.0.0.1:28432`.
    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

/// Starts a loopback-only mock server that replays the first saved example of
/// every request in `tree`.
///
/// Route matching compares the HTTP method (case-insensitive) and the URL path
/// of each `ApiRequestSpec`; path segments named `:param`, `{param}` or
/// `{{var}}` match exactly one arbitrary segment. Requests saved without an
/// example are not mockable. Unmatched requests receive a `404` JSON body
/// listing the available routes.
pub async fn start_mock_server(
    tree: CollectionTree,
    port: u16,
    log_tx: Option<mpsc::Sender<MockRequestLog>>,
) -> Result<MockServerHandle> {
    let routes = Arc::new(build_routes(&tree));
    let state = AppState {
        routes: Arc::clone(&routes),
        log_tx,
        started: Instant::now(),
    };

    let app = Router::new()
        .route("/", any(mock_handler))
        .route("/{*rest}", any(mock_handler))
        .with_state(state);

    // SECURITY: bind strictly to loopback, never 0.0.0.0.
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], port));
    let listener = tokio::net::TcpListener::bind(bind_addr).await.map_err(|err| {
        ApiError::MockServer(format!("failed to bind mock server to {bind_addr}: {err}"))
    })?;
    let bound_addr = listener
        .local_addr()
        .map_err(|err| ApiError::MockServer(format!("mock server has no local address: {err}")))?;

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown_rx.await;
        });
        if let Err(err) = server.await {
            tracing::warn!(error = %err, "mock server terminated with error");
        }
    });

    tracing::debug!(addr = %bound_addr, routes = routes.len(), "mock server started");
    Ok(MockServerHandle {
        addr: bound_addr,
        shutdown: Some(shutdown_tx),
    })
}

// ---------------------------------------------------------------------------
// Route table
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum MockSegment {
    Literal(String),
    Param(String),
}

#[derive(Debug)]
struct MockRoute {
    method: String,
    segments: Vec<MockSegment>,
    display: String,
    spec: ApiRequestSpec,
    example: SavedExample,
}

#[derive(Clone)]
struct AppState {
    routes: Arc<Vec<MockRoute>>,
    log_tx: Option<mpsc::Sender<MockRequestLog>>,
    #[allow(dead_code)]
    started: Instant,
}

/// Builds the sorted route table (more literal segments first so exact routes
/// win over templated ones).
fn build_routes(tree: &CollectionTree) -> Vec<MockRoute> {
    let mut routes = Vec::new();
    for spec in &tree.requests {
        if routes.len() >= MAX_MOCK_ROUTES {
            tracing::warn!("mock route table truncated at MAX_MOCK_ROUTES");
            break;
        }
        let Some(example) = spec.examples.first() else {
            continue;
        };
        let Some(segments) = pattern_segments(&spec.url) else {
            continue;
        };
        let method = spec.method.as_str().trim().to_ascii_uppercase();
        let display = format!("{} /{}", method, render_pattern_display(&segments));
        routes.push(MockRoute {
            method,
            segments,
            display,
            spec: spec.clone(),
            example: example.clone(),
        });
    }
    routes.sort_by_key(|route| {
        std::cmp::Reverse(
            route
                .segments
                .iter()
                .filter(|segment| matches!(segment, MockSegment::Literal(_)))
                .count(),
        )
    });
    routes
}

/// Extracts the path segments from a request URL template. `None` when the
/// URL has no parsable path at all.
fn pattern_segments(url: &str) -> Option<Vec<MockSegment>> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return None;
    }
    let path = if let Ok(parsed) = Url::parse(trimmed) {
        // Preserve the raw template text (e.g. `{{base}}/users/:id`) rather
        // than the percent-encoded form Url would hand back.
        match parsed.path() {
            "" => trimmed.to_string(),
            _ => raw_path_of(trimmed).unwrap_or_else(|| parsed.path().to_string()),
        }
    } else {
        raw_path_of(trimmed).unwrap_or_else(|| trimmed.to_string())
    };

    let mut segments = Vec::new();
    for raw in path.split('/') {
        let segment = raw.trim();
        if segment.is_empty() {
            continue;
        }
        // Strip a query part accidentally left in the URL template.
        let segment = segment.split('?').next().unwrap_or(segment);
        if let Some(name) = param_name(segment) {
            segments.push(MockSegment::Param(name));
        } else {
            segments.push(MockSegment::Literal(segment.to_string()));
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments)
    }
}

/// Returns the substring of a URL template up to `?` or `#`, i.e. the raw path
/// including any `{{var}}` placeholders.
fn raw_path_of(url: &str) -> Option<String> {
    let no_fragment = url.split('#').next()?;
    let no_query = no_fragment.split('?').next()?;
    let start = no_query
        .find("://")
        .map(|scheme_end| {
            no_query[scheme_end + 3..]
                .find('/')
                .map(|slash| scheme_end + 3 + slash)
        })
        .unwrap_or(Some(0));
    start.map(|idx| no_query[idx..].to_string())
}

/// `:name`, `{name}` and `{{name}}` are parameter segments.
fn param_name(segment: &str) -> Option<String> {
    let trimmed = segment.trim();
    if let Some(name) = trimmed.strip_prefix(':') {
        let name = name.trim();
        return (!name.is_empty()).then(|| name.to_string());
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let inner = trimmed.trim_start_matches('{').trim_end_matches('}');
        let name = inner.trim();
        return (!name.is_empty()).then(|| name.to_string());
    }
    None
}

fn render_pattern_display(segments: &[MockSegment]) -> String {
    segments
        .iter()
        .map(|segment| match segment {
            MockSegment::Literal(text) => text.clone(),
            MockSegment::Param(name) => format!(":{name}"),
        })
        .collect::<Vec<_>>()
        .join("/")
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

/// Result of matching one concrete request path against the route table.
struct RouteMatch<'a> {
    route: &'a MockRoute,
}

fn match_route<'a>(
    routes: &'a [MockRoute],
    method: &str,
    path_segments: &[String],
) -> Option<RouteMatch<'a>> {
    for route in routes {
        if !route.method.eq_ignore_ascii_case(method) {
            continue;
        }
        if route.segments.len() != path_segments.len() {
            continue;
        }
        let matched = route
            .segments
            .iter()
            .zip(path_segments.iter())
            .all(|(pattern, actual)| match pattern {
                MockSegment::Literal(text) => text == actual,
                MockSegment::Param(_) => !actual.is_empty(),
            });
        if matched {
            return Some(RouteMatch { route });
        }
    }
    None
}

fn split_path(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| {
            percent_encoding::percent_decode_str(segment)
                .decode_utf8()
                .map(|decoded| decoded.to_string())
                .unwrap_or_else(|_| segment.to_string())
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

async fn mock_handler(
    State(state): State<AppState>,
    method: AxumMethod,
    uri: Uri,
) -> Response {
    let started = Instant::now();
    let path = uri.path().to_string();
    let segments = split_path(&path);
    let method_text = method.as_str().to_string();

    let log = |status_code: u16, matched_name: Option<String>| {
        if let Some(tx) = &state.log_tx {
            let _ = tx.try_send(MockRequestLog {
                method: method_text.clone(),
                path: path.clone(),
                status_code,
                matched_name,
                timestamp_ms: now_unix_ms(),
            });
        }
        tracing::trace!(
            method = %method_text,
            path = %path,
            status = status_code,
            elapsed_us = started.elapsed().as_micros() as u64,
            "mock request served"
        );
    };

    match match_route(&state.routes, method.as_str(), &segments) {
        Some(RouteMatch { route }) => {
            log(example_status(&route.example), Some(route.spec.name.clone()));
            example_response(route)
        }
        None => {
            log(404, None);
            not_found_response(&state.routes, &method_text, &path)
        }
    }
}

fn example_status(example: &SavedExample) -> u16 {
    if example.status_code == 0 {
        200
    } else {
        example.status_code
    }
}

fn example_response(route: &MockRoute) -> Response {
    let example = &route.example;
    let status = StatusCode::from_u16(example_status(example)).unwrap_or(StatusCode::OK);
    let body = example.body.as_bytes().to_vec();

    let mut builder = Response::builder().status(status);
    let mut has_content_type = false;
    for row in &example.headers {
        if !row.enabled || row.key.trim().is_empty() {
            continue;
        }
        if FORBIDDEN_RESPONSE_HEADERS
            .iter()
            .any(|name| row.key.eq_ignore_ascii_case(name))
        {
            continue;
        }
        if row.key.eq_ignore_ascii_case("content-type") {
            has_content_type = true;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(row.key.trim()),
            HeaderValue::from_str(row.value.as_str()),
        ) {
            builder = builder.header(name, value);
        }
    }
    if !has_content_type {
        builder = builder.header(
            "content-type",
            fallback_content_type(&body),
        );
    }
    builder
        .body(axum::body::Body::from(body))
        .unwrap_or_else(|err| plain_response(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()))
}

fn not_found_response(routes: &[MockRoute], method: &str, path: &str) -> Response {
    let available: Vec<String> = routes.iter().map(|route| route.display.clone()).collect();
    let body = serde_json::json!({
        "error": "no matching mock route",
        "method": method,
        "path": path,
        "available_routes": available,
    });
    let text = serde_json::to_string_pretty(&body)
        .unwrap_or_else(|_| "{\"error\":\"no matching mock route\"}".to_string());
    plain_response(StatusCode::NOT_FOUND, &text)
}

fn plain_response(status: StatusCode, text: &str) -> Response {
    Response::builder()
        .status(status)
        .header("content-type", "application/json; charset=utf-8")
        .body(axum::body::Body::from(text.as_bytes().to_vec()))
        .unwrap_or_else(|_| {
            Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(axum::body::Body::empty())
                .expect("static response builder cannot fail")
        })
}

fn fallback_content_type(body: &[u8]) -> &'static str {
    if serde_json::from_slice::<serde_json::Value>(body).is_ok() {
        "application/json; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    }
}

fn now_unix_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Collection, Folder, HttpMethod, KeyValueRow};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn example(status: u16, body: &str) -> SavedExample {
        SavedExample {
            id: format!("ex-{status}"),
            name: "default".into(),
            status_code: status,
            status_text: "OK".into(),
            headers: vec![KeyValueRow::new("content-type", "application/json")],
            body: body.to_string(),
        }
    }

    fn request(method: HttpMethod, url: &str, name: &str, example: Option<SavedExample>) -> ApiRequestSpec {
        ApiRequestSpec {
            name: name.into(),
            method,
            url: url.into(),
            examples: example.into_iter().collect(),
            ..ApiRequestSpec::default()
        }
    }

    fn tree_with(requests: Vec<ApiRequestSpec>) -> CollectionTree {
        CollectionTree {
            collection: Collection::default(),
            folders: Vec::<Folder>::new(),
            requests,
        }
    }

    // ------------------------------------------------------------------
    // Pattern parsing & matching
    // ------------------------------------------------------------------

    #[test]
    fn pattern_segments_handles_params_and_templates() {
        // The host (including `{{base}}` templates) is not part of path matching.
        let segments = pattern_segments("http://{{base}}/api/users/:id/posts/{postId}").unwrap();
        assert_eq!(segments.len(), 5);
        assert_eq!(segments[0], MockSegment::Literal("api".into()));
        assert_eq!(segments[1], MockSegment::Literal("users".into()));
        assert!(matches!(segments[2], MockSegment::Param(ref n) if n == "id"));
        assert_eq!(segments[3], MockSegment::Literal("posts".into()));
        assert!(matches!(segments[4], MockSegment::Param(ref n) if n == "postId"));

        // Relative URLs match their path segments directly.
        let relative = pattern_segments("/healthz").unwrap();
        assert_eq!(relative, vec![MockSegment::Literal("healthz".into())]);
    }

    #[test]
    fn pattern_segments_strips_query_and_fragment() {
        let segments = pattern_segments("https://api.example.com/v1/things?q=1#frag").unwrap();
        assert_eq!(
            segments,
            vec![
                MockSegment::Literal("v1".into()),
                MockSegment::Literal("things".into()),
            ]
        );
    }

    #[test]
    fn pattern_segments_rejects_empty() {
        assert!(pattern_segments("").is_none());
        assert!(pattern_segments("   ").is_none());
    }

    #[test]
    fn match_route_prefers_literal_routes_over_params() {
        let routes = build_routes(&tree_with(vec![
            request(HttpMethod::Get, "/users/:id", "by-id", Some(example(200, "{}"))),
            request(HttpMethod::Get, "/users/admin", "admin", Some(example(200, "{}"))),
        ]));
        let admin = split_path("/users/admin");
        let matched = match_route(&routes, "GET", &admin).expect("admin route must match");
        assert_eq!(matched.route.spec.name, "admin");

        let other = split_path("/users/42");
        let matched = match_route(&routes, "GET", &other).expect("param route must match");
        assert_eq!(matched.route.spec.name, "by-id");
    }

    #[test]
    fn match_route_rejects_method_mismatch_and_wrong_depth() {
        let routes = build_routes(&tree_with(vec![
            request(HttpMethod::Get, "/users", "list", Some(example(200, "{}"))),
            request(HttpMethod::Post, "/users", "create", Some(example(201, "{}"))),
            request(
                HttpMethod::Get,
                "/users/:id/posts",
                "nested",
                Some(example(200, "{}")),
            ),
        ]));
        // Method comparison is case-insensitive.
        assert!(match_route(&routes, "get", &split_path("/users")).is_some());
        assert!(match_route(&routes, "POST", &split_path("/users")).is_some());
        assert!(match_route(&routes, "DELETE", &split_path("/users")).is_none());
        assert!(match_route(&routes, "GET", &split_path("/users/1/posts")).is_some());
        assert!(match_route(&routes, "GET", &split_path("/users/1/posts/extra")).is_none());
    }

    #[test]
    fn routes_without_examples_are_skipped() {
        let routes = build_routes(&tree_with(vec![
            request(HttpMethod::Get, "/no-example", "skip-me", None),
            request(HttpMethod::Get, "/with-example", "keep-me", Some(example(200, "{}"))),
        ]));
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].spec.name, "keep-me");
    }

    // ------------------------------------------------------------------
    // Live loopback server
    // ------------------------------------------------------------------

    async fn start_test_server() -> (MockServerHandle, mpsc::Receiver<MockRequestLog>) {
        let tree = tree_with(vec![
            request(
                HttpMethod::Get,
                "/users/:id",
                "get-user",
                Some(example(200, r#"{"id":"<id>","name":"Ada"}"#)),
            ),
            request(
                HttpMethod::Post,
                "/users",
                "create-user",
                Some(example(201, r#"{"created":true}"#)),
            ),
        ]);
        let (log_tx, log_rx) = mpsc::channel(MOCK_LOG_CHANNEL_CAPACITY);
        let handle = start_mock_server(tree, 0, Some(log_tx)).await.unwrap();
        (handle, log_rx)
    }

    #[tokio::test]
    async fn mock_server_matches_param_route_and_returns_example() {
        let (handle, mut log_rx) = start_test_server().await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/users/42", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 200);
        let content_type = resp
            .headers()
            .get("content-type")
            .expect("content-type header")
            .to_str()
            .unwrap()
            .to_string();
        let body = resp.text().await.unwrap();
        assert_eq!(body, r#"{"id":"<id>","name":"Ada"}"#);
        assert!(content_type.starts_with("application/json"), "got: {content_type}");

        let log = tokio::time::timeout(std::time::Duration::from_secs(2), log_rx.recv())
            .await
            .unwrap()
            .expect("request log entry");
        assert_eq!(log.method, "GET");
        assert_eq!(log.path, "/users/42");
        assert_eq!(log.status_code, 200);
        assert_eq!(log.matched_name.as_deref(), Some("get-user"));

        // POST with a 201 example.
        let resp = client
            .post(format!("{}/users", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 201);

        handle.stop();
    }

    #[tokio::test]
    async fn mock_server_returns_404_listing_routes_for_unknown_path() {
        let (handle, _log_rx) = start_test_server().await;
        let client = reqwest::Client::new();

        let resp = client
            .get(format!("{}/definitely/missing", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 404);
        let body: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(body["error"], "no matching mock route");
        let routes = body["available_routes"].as_array().unwrap();
        assert!(
            routes.iter().any(|r| r.as_str().unwrap().contains("/users/:id")),
            "routes list must contain the param route: {routes:?}"
        );

        // Method mismatch is also a 404 with the route list.
        let resp = client
            .delete(format!("{}/users/42", handle.url()))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status().as_u16(), 404);

        handle.stop();
    }

    #[tokio::test]
    async fn mock_server_stops_cleanly() {
        let (handle, _log_rx) = start_test_server().await;
        let url = handle.url();
        let client = reqwest::Client::new();

        // Warm the server up first so the listener is definitely accepting.
        let _ = client.get(format!("{url}/users/1")).send().await.unwrap();

        let stopped = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stopped);
        handle.stop();
        flag.store(true, Ordering::SeqCst);

        // The port must refuse new connections shortly after stop().
        let mut refused = false;
        for _ in 0..40 {
            match client.get(format!("{url}/users/1")).send().await {
                Ok(_) => tokio::time::sleep(std::time::Duration::from_millis(50)).await,
                Err(_) => {
                    refused = true;
                    break;
                }
            }
        }
        assert!(refused, "mock server must stop accepting connections");
        assert!(stopped.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn mock_server_binds_loopback_only() {
        let (handle, _log_rx) = start_test_server().await;
        assert!(handle.addr.ip().is_loopback());
        assert_eq!(handle.addr.ip().to_string(), "127.0.0.1");
        assert!(handle.url().starts_with("http://127.0.0.1:"));
        handle.stop();
    }
}
