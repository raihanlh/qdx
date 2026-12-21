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
/// over HTTP or HTTPS with Bearer API key authentication.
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
        let mut builder = Client::builder()
            .use_rustls_tls()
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

async fn decode_response<T: DeserializeOwned>(resp: reqwest::Response) -> Result<T> {
    let status = resp.status();
    if status.is_success() {
        return resp
            .json::<T>()
            .await
            .map_err(|err| QdxError::Serialization(format!("invalid remote JSON response: {err}")));
    }

    let raw_text = resp.text().await.unwrap_or_default();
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
