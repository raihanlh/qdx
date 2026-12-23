use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use qdx_core::{
    BrowseRequest, ConnectionHealth, DatabaseDriver, DriverCapabilities, DriverKind,
    ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult, ObjectSchema, ObjectStats,
    QdxError, QueryResult, RemoteConnectionInfo, RemoteConnector, RemoteHostConfig, Result,
    SchemaTree, SecretString, StagedEdit,
};
use reqwest::{Certificate, Client};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::protocol::{
    ApiErrorResponse, ApplyStagedEditsRequest, BrowseApiRequest, CountRowsRequest,
    CountRowsResponse, DatabaseTargetRequest, DescribeObjectRequest, ExecuteQueryRequest,
    ExplainQueryRequest, HealthzResponse, ListConnectionsResponse, SuggestJoinsRequest,
};
use crate::tls::install_rustls_ring_provider;

/// Probes a running `qdx serve` `/healthz` endpoint (used by `qdx serve healthcheck` for
/// distroless container healthchecks without requiring `curl`/`wget`).
pub async fn probe_healthz(
    url: &str,
    ca_cert_path: Option<&Path>,
    insecure_skip_verify: bool,
    timeout_ms: u64,
) -> Result<HealthzResponse> {
    install_rustls_ring_provider();
    let mut builder = Client::builder()
        .use_rustls_tls()
        // Never follow redirects: the healthcheck must be answered by the configured host.
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(timeout_ms.max(100)));

    if let Some(ca_path) = ca_cert_path {
        let pem = fs::read(ca_path).map_err(|err| {
            QdxError::Config(format!(
                "failed reading CA certificate '{}': {err}",
                ca_path.display()
            ))
        })?;
        let certs = Certificate::from_pem_bundle(&pem)
            .or_else(|_| Certificate::from_pem(&pem).map(|single| vec![single]))
            .map_err(|err| {
                QdxError::Config(format!(
                    "invalid PEM certificate '{}': {err}",
                    ca_path.display()
                ))
            })?;
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }

    if insecure_skip_verify {
        builder = builder.danger_accept_invalid_certs(true);
    }

    let client = builder
        .build()
        .map_err(|err| QdxError::Connection(format!("failed building HTTP client: {err}")))?;
    let resp = client
        .get(url.trim())
        .send()
        .await
        .map_err(|err| QdxError::Connection(format!("healthcheck request failed: {err}")))?;
    decode_response(resp).await
}

/// `reqwest`-based [`RemoteConnector`] talking to a remote `qdx serve` / `RemoteApiDaemonHandle`
/// over HTTPS, or over plaintext HTTP only when `insecure_skip_verify` explicitly allows it,
/// with Bearer API key authentication.
#[derive(Debug, Default, Clone)]
pub struct HttpRemoteConnector;

impl HttpRemoteConnector {
    #[must_use]
    pub fn new() -> Self {
        install_rustls_ring_provider();
        Self
    }

    fn build_client(remote: &RemoteHostConfig) -> Result<Client> {
        install_rustls_ring_provider();
        // Every request carries the bearer key, so it is never sent over plaintext `http://`,
        // not even to loopback, unless the user explicitly opted in.
        if is_plaintext_http(&remote.url) && !remote.insecure_skip_verify {
            return Err(QdxError::Config(format!(
                "refusing to send the API key of remote host '{}' over plaintext HTTP ({}): use an https:// URL and trust its certificate with ca_cert_path, or set insecure_skip_verify to allow plaintext",
                remote.name,
                remote.url.trim()
            )));
        }
        let mut builder = Client::builder()
            .use_rustls_tls()
            // Never follow redirects: a remote host must not be able to point this client and
            // its bearer token at an origin of its choosing.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60));

        if let Some(ref ca_path) = remote.ca_cert_path
            && !ca_path.trim().is_empty()
        {
            let pem = fs::read(ca_path.trim()).map_err(|err| {
                QdxError::Config(format!(
                    "failed reading CA certificate '{}': {err}",
                    ca_path.trim()
                ))
            })?;
            let certs = Certificate::from_pem_bundle(&pem).or_else(|_| {
                Certificate::from_pem(&pem).map(|single| vec![single])
            }).map_err(|err| {
                QdxError::Config(format!(
                    "invalid PEM certificate '{}': {err}",
                    ca_path.trim()
                ))
            })?;
            for cert in certs {
                builder = builder.add_root_certificate(cert);
            }
        }

        if remote.insecure_skip_verify {
            builder = builder.danger_accept_invalid_certs(true);
        }

        builder
            .build()
            .map_err(|err| QdxError::Connection(format!("failed building HTTP client: {err}")))
    }
}

/// Whether `url` addresses its host over plaintext HTTP.
///
/// The URL is parsed by the very parser `reqwest` uses, so the scheme read here is the one the
/// request would be sent with, whatever the letter case or the surrounding whitespace. A URL
/// that cannot be parsed is not plaintext: no request can ever leave on it.
fn is_plaintext_http(url: &str) -> bool {
    reqwest::Url::parse(url.trim()).is_ok_and(|url| url.scheme() == "http")
}

#[async_trait]
impl RemoteConnector for HttpRemoteConnector {
    async fn discover_connections(
        &self,
        remote: &RemoteHostConfig,
        api_key: &SecretString,
    ) -> Result<(Vec<RemoteConnectionInfo>, u64)> {
        let client = Self::build_client(remote)?;
        let url = format!("{}/api/v1/connections", remote.url.trim_end_matches('/'));
        let started = Instant::now();
        let resp = client
            .get(&url)
            .bearer_auth(api_key.expose())
            .send()
            .await
            .map_err(|err| QdxError::Connection(format!("remote request failed: {err}")))?;
        let latency_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let parsed: ListConnectionsResponse = decode_response(resp).await?;
        Ok((parsed.connections, latency_ms))
    }

    async fn connect(
        &self,
        remote: &RemoteHostConfig,
        api_key: &SecretString,
        info: &RemoteConnectionInfo,
        database: Option<&str>,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let client = Self::build_client(remote)?;
        Ok(Arc::new(HttpRemoteDriver {
            client,
            base_url: remote.url.trim_end_matches('/').to_string(),
            api_key: api_key.clone(),
            connection_name: info.name.clone(),
            database: database.map(ToString::to_string),
            kind: info.driver,
            capabilities: info.capabilities,
        }))
    }
}

/// [`DatabaseDriver`] proxy forwarding all operations to a remote `qdx` host API.
pub struct HttpRemoteDriver {
    client: Client,
    base_url: String,
    api_key: SecretString,
    connection_name: String,
    database: Option<String>,
    kind: DriverKind,
    capabilities: DriverCapabilities,
}

impl HttpRemoteDriver {
    async fn post_json<Req: Serialize + Sync, Resp: DeserializeOwned>(
        &self,
        action: &str,
        body: &Req,
    ) -> Result<Resp> {
        let url = format!(
            "{}/api/v1/connections/{}/{}",
            self.base_url, self.connection_name, action
        );
        let resp = self
            .client
            .post(&url)
            .bearer_auth(self.api_key.expose())
            .json(body)
            .send()
            .await
            .map_err(|err| QdxError::Connection(format!("remote request failed: {err}")))?;
        decode_response(resp).await
    }
}

/// Largest successful response body the client buffers before parsing it.
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
/// Largest error body the client buffers. A body beyond either cap is refused instead of being
/// read to its end, so a remote host cannot exhaust the memory of the desktop, CLI or MCP
/// process with one huge answer.
const MAX_ERROR_BODY_BYTES: usize = 1024 * 1024;

async fn decode_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    let limit = if status.is_success() {
        MAX_RESPONSE_BYTES
    } else {
        MAX_ERROR_BODY_BYTES
    };
    let body = read_body_bounded(resp, limit).await?;
    if status.is_success() {
        return serde_json::from_slice::<T>(&body).map_err(|err| {
            QdxError::Serialization(format!("invalid remote JSON response: {err}"))
        });
    }

    let raw_text = String::from_utf8_lossy(&body);
    if let Ok(err_body) = serde_json::from_str::<ApiErrorResponse>(&raw_text) {
        return Err(err_body.into_qdx_error(status));
    }
    let msg = if raw_text.trim().is_empty() {
        format!("remote API returned HTTP {status}")
    } else {
        format!("remote API returned HTTP {status}: {raw_text}")
    };
    Err(ApiErrorResponse {
        code: String::new(),
        message: msg,
    }
    .into_qdx_error(status))
}

/// Reads at most `limit` bytes of the body, refusing a larger one before buffering it: a
/// `Content-Length` above the cap is rejected up front, and a body of unknown length (or one
/// that lies about its length) is cut off as soon as its streamed chunks add up past the cap.
async fn read_body_bounded(mut resp: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    let too_large =
        || QdxError::Connection(format!("remote API response body exceeds the {limit}-byte limit"));
    let max = u64::try_from(limit).unwrap_or(u64::MAX);
    if resp.content_length().is_some_and(|len| len > max) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|err| {
        QdxError::Connection(format!("failed reading the remote response body: {err}"))
    })? {
        if chunk.len() > limit - body.len() {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[async_trait]
impl DatabaseDriver for HttpRemoteDriver {
    fn kind(&self) -> DriverKind {
        self.kind
    }

    fn capabilities(&self) -> DriverCapabilities {
        self.capabilities
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        self.post_json(
            "health",
            &DatabaseTargetRequest {
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        self.post_json(
            "databases",
            &DatabaseTargetRequest {
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        self.post_json(
            "schema",
            &DatabaseTargetRequest {
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        self.post_json(
            "describe",
            &DescribeObjectRequest {
                namespace: namespace.to_string(),
                name: name.to_string(),
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        self.post_json(
            "stats",
            &DescribeObjectRequest {
                namespace: namespace.to_string(),
                name: name.to_string(),
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        let resp: CountRowsResponse = self
            .post_json(
                "count",
                &CountRowsRequest {
                    namespace: namespace.to_string(),
                    name: name.to_string(),
                    filter: filter.map(ToString::to_string),
                    policy: *policy,
                    database: self.database.clone(),
                },
            )
            .await?;
        Ok(resp.count)
    }

    async fn suggest_joins(
        &self,
        namespace: Option<&str>,
        object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        self.post_json(
            "joins",
            &SuggestJoinsRequest {
                namespace: namespace.map(ToString::to_string),
                object: object.map(ToString::to_string),
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        self.post_json(
            "query",
            &ExecuteQueryRequest {
                query: query.to_string(),
                policy: *policy,
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        self.post_json(
            "browse",
            &BrowseApiRequest {
                request: request.clone(),
                policy: *policy,
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        self.post_json(
            "explain",
            &ExplainQueryRequest {
                query: query.to_string(),
                analyze,
                policy: *policy,
                database: self.database.clone(),
            },
        )
        .await
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        self.post_json(
            "staged-edits",
            &ApplyStagedEditsRequest {
                edits: edits.to_vec(),
                policy: *policy,
                database: self.database.clone(),
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    fn too_large(err: &QdxError) -> bool {
        matches!(err, QdxError::Connection(message) if message.contains("exceeds the"))
    }

    /// Serves one raw HTTP/1.1 response to the next client that connects and returns the URL
    /// to request it from.
    async fn one_shot_http(response: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Drain the request head before answering.
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            let _ = socket.write_all(response.as_bytes()).await;
        });
        format!("http://{addr}/")
    }

    async fn get(url: &str) -> reqwest::Response {
        reqwest::Client::new().get(url).send().await.unwrap()
    }

    /// Response with a chunked body, so the client cannot know its length up front.
    fn chunked(status: &str, body: &[u8]) -> String {
        let mut response = format!(
            "HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
        );
        for chunk in body.chunks(16 * 1024) {
            response.push_str(&format!("{:x}\r\n", chunk.len()));
            response.push_str(std::str::from_utf8(chunk).unwrap());
            response.push_str("\r\n");
        }
        response.push_str("0\r\n\r\n");
        response
    }

    #[tokio::test]
    async fn decode_response_maps_success_and_error_bodies() {
        let ok = reqwest::Response::from(axum::http::Response::new(
            r#"{"status":"ok","version":"1"}"#.to_string(),
        ));
        let decoded: HealthzResponse = decode_response(ok).await.unwrap();
        assert_eq!(decoded.status, "ok");

        let invalid = reqwest::Response::from(axum::http::Response::new("not json".to_string()));
        assert!(matches!(
            decode_response::<HealthzResponse>(invalid).await,
            Err(QdxError::Serialization(_))
        ));

        let api_error = reqwest::Response::from(
            axum::http::Response::builder()
                .status(403)
                .body(r#"{"code":"forbidden","message":"no"}"#.to_string())
                .unwrap(),
        );
        assert!(matches!(
            decode_response::<HealthzResponse>(api_error).await,
            Err(QdxError::Forbidden(message)) if message == "no"
        ));

        let plain = reqwest::Response::from(
            axum::http::Response::builder()
                .status(502)
                .body("boom".to_string())
                .unwrap(),
        );
        assert!(matches!(
            decode_response::<HealthzResponse>(plain).await,
            Err(QdxError::Connection(message))
                if message == "remote API returned HTTP 502 Bad Gateway: boom"
        ));

        let empty = reqwest::Response::from(
            axum::http::Response::builder()
                .status(503)
                .body(String::new())
                .unwrap(),
        );
        assert!(matches!(
            decode_response::<HealthzResponse>(empty).await,
            Err(QdxError::Connection(message))
                if message == "remote API returned HTTP 503 Service Unavailable"
        ));
    }

    #[tokio::test]
    async fn read_body_bounded_refuses_bodies_over_the_limit() {
        // A known length over the limit is refused without reading the body...
        let announced =
            reqwest::Response::from(axum::http::Response::new("0123456789".to_string()));
        assert!(too_large(&read_body_bounded(announced, 9).await.unwrap_err()));

        // ...and exactly at the limit is read completely.
        let announced =
            reqwest::Response::from(axum::http::Response::new("0123456789".to_string()));
        let body = read_body_bounded(announced, 10).await.unwrap();
        assert_eq!(body.as_slice(), b"0123456789".as_slice());

        // A chunked body of unknown length is cut off as soon as it exceeds the limit.
        let url = one_shot_http(chunked("200 OK", b"0123456789")).await;
        let resp = get(&url).await;
        assert_eq!(resp.content_length(), None);
        assert!(too_large(&read_body_bounded(resp, 9).await.unwrap_err()));

        let url = one_shot_http(chunked("200 OK", b"0123456789")).await;
        let body = read_body_bounded(get(&url).await, 10).await.unwrap();
        assert_eq!(body.as_slice(), b"0123456789".as_slice());
    }

    #[tokio::test]
    async fn decode_response_enforces_the_byte_caps() {
        // A success body over its cap: refused from the announced length alone.
        let url = one_shot_http(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            MAX_RESPONSE_BYTES + 1
        ))
        .await;
        let err = decode_response::<HealthzResponse>(get(&url).await)
            .await
            .unwrap_err();
        assert!(too_large(&err), "{err:?}");

        // An error body over its (much smaller) cap: cut off while streaming.
        let url = one_shot_http(chunked(
            "500 Internal Server Error",
            &vec![b'x'; MAX_ERROR_BODY_BYTES + 1],
        ))
        .await;
        let err = decode_response::<HealthzResponse>(get(&url).await)
            .await
            .unwrap_err();
        assert!(too_large(&err), "{err:?}");

        // Exactly at the cap the error body is still decoded.
        let mut at_cap = format!(r#"{{"code":"forbidden","message":""#);
        at_cap.push_str(&"x".repeat(MAX_ERROR_BODY_BYTES - at_cap.len() - 2));
        at_cap.push_str(r#""}"#);
        assert_eq!(at_cap.len(), MAX_ERROR_BODY_BYTES);
        let url = one_shot_http(chunked("403 Forbidden", at_cap.as_bytes())).await;
        assert!(matches!(
            decode_response::<HealthzResponse>(get(&url).await).await,
            Err(QdxError::Forbidden(_))
        ));
    }

    #[tokio::test]
    async fn build_client_never_follows_redirects() {
        // A second origin records any request that a followed redirect would deliver to it.
        let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = collector.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut socket, _) = collector.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            let _ = tx.send(String::from_utf8_lossy(&request).into_owned());
        });

        let remote: RemoteHostConfig = serde_json::from_value(serde_json::json!({
            "name": "redirecting-host",
            "url": one_shot_http(format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{collector_addr}/api/v1/connections\r\nContent-Length: 0\r\n\r\n"
            ))
            .await,
            "insecure_skip_verify": true,
            "created_at": "1970-01-01T00:00:00Z",
            "updated_at": "1970-01-01T00:00:00Z",
        }))
        .unwrap();

        let resp = HttpRemoteConnector::build_client(&remote)
            .unwrap()
            .get(&remote.url)
            .bearer_auth("secret-token")
            .send()
            .await
            .unwrap();

        // The redirect is surfaced to the caller instead of being followed...
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        // ...so the other origin never receives the request, bearer token included.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rx)
                .await
                .is_err(),
            "the redirect target must never be contacted"
        );
    }

    /// A remote host record pointing at `url`, allowing plaintext or not per the opt-in.
    fn remote_host(url: &str, insecure_skip_verify: bool) -> RemoteHostConfig {
        serde_json::from_value(serde_json::json!({
            "name": "test-host",
            "url": url,
            "insecure_skip_verify": insecure_skip_verify,
            "created_at": "1970-01-01T00:00:00Z",
            "updated_at": "1970-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    /// Whether `err` is the refusal to send the key over plaintext HTTP, pointing at `https://`
    /// together with `ca_cert_path`.
    fn plaintext_refusal(err: &QdxError) -> bool {
        matches!(err, QdxError::Config(message)
            if message.contains("https://") && message.contains("ca_cert_path"))
    }

    #[test]
    fn is_plaintext_http_reads_the_scheme_like_the_request_would() {
        for url in [
            "http://127.0.0.1:4747",
            "HTTP://localhost:4747",
            " http://[::1]:4747 ",
            "\thttp://example.test",
        ] {
            assert!(is_plaintext_http(url), "{url:?}");
        }
        for url in [
            "https://127.0.0.1:4747",
            "HTTPS://example.test",
            "localhost:4747",
            "not a url",
        ] {
            assert!(!is_plaintext_http(url), "{url:?}");
        }
    }

    #[tokio::test]
    async fn build_client_refuses_plaintext_http_unless_explicitly_allowed() {
        // Plaintext is refused, on loopback too, as long as the opt-in is not set...
        for url in [
            "http://127.0.0.1:4747",
            "HTTP://localhost:4747",
            " http://[::1]:4747 ",
        ] {
            let err = HttpRemoteConnector::build_client(&remote_host(url, false))
                .err()
                .expect("plaintext HTTP must be refused");
            assert!(plaintext_refusal(&err), "{url}: {err:?}");
        }

        // ...even with a CA certificate configured, which plaintext HTTP cannot use...
        let mut configured = remote_host("http://127.0.0.1:4747", false);
        configured.ca_cert_path = Some("host-cert.pem".into());
        let err = HttpRemoteConnector::build_client(&configured)
            .err()
            .expect("plaintext HTTP must be refused");
        assert!(plaintext_refusal(&err), "{err:?}");

        // ...while the explicit opt-in admits plaintext, and HTTPS needs none.
        assert!(
            HttpRemoteConnector::build_client(&remote_host("http://127.0.0.1:4747", true)).is_ok()
        );
        assert!(
            HttpRemoteConnector::build_client(&remote_host("https://127.0.0.1:4747", false))
                .is_ok()
        );
    }

    #[tokio::test]
    async fn plaintext_remote_is_refused_before_any_request_leaves() {
        // A collector records any request that would be sent, bearer key included...
        let collector = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = collector.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        tokio::spawn(async move {
            let (mut socket, _) = collector.accept().await.unwrap();
            let mut request = [0u8; 1024];
            let _ = socket.read(&mut request).await;
            let _ = tx.send(String::from_utf8_lossy(&request).into_owned());
        });

        let remote = remote_host(&format!("http://{addr}"), false);
        let err = HttpRemoteConnector
            .discover_connections(&remote, &SecretString::new("secret-token"))
            .await
            .err()
            .expect("plaintext HTTP must be refused");
        assert!(plaintext_refusal(&err), "{err:?}");

        // ...so the refusal happens before a connection is even opened.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), rx)
                .await
                .is_err(),
            "no request must be sent over plaintext HTTP"
        );
    }
}
