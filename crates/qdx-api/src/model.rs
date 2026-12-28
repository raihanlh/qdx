use std::collections::BTreeMap;
use std::fmt;

use chrono::{DateTime, Utc};
use qdx_core::EnvironmentTag;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Security & resource bounds
// ---------------------------------------------------------------------------

/// Default maximum HTTP response body size decoded into memory (16 MiB).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum uncompressed size of any Zstd blob stored in `api.db` (32 MiB).
pub const MAX_UNCOMPRESSED_BLOB_BYTES: usize = 32 * 1024 * 1024;
/// Maximum template nesting depth during `{{var}}` interpolation.
pub const MAX_TEMPLATE_DEPTH: usize = 8;
/// Maximum expanded string size during `{{var}}` interpolation (1 MiB).
pub const MAX_EXPANDED_BYTES: usize = 1024 * 1024;
/// Maximum zip archive entries allowed during Postman bulk import.
pub const MAX_ZIP_ENTRIES: usize = 1_000;
/// Maximum uncompressed size per zip entry (16 MiB).
pub const MAX_ZIP_ENTRY_BYTES: usize = 16 * 1024 * 1024;
/// Maximum total uncompressed bytes across a zip archive (64 MiB).
pub const MAX_ZIP_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Default `rquickjs` heap limit per script execution (32 MiB).
pub const MAX_SCRIPT_HEAP_BYTES: usize = 32 * 1024 * 1024;
/// Default `rquickjs` stack size per script execution (1 MiB).
pub const MAX_SCRIPT_STACK_BYTES: usize = 1024 * 1024;
/// Default script timeout in milliseconds.
pub const DEFAULT_SCRIPT_TIMEOUT_MS: u64 = 5_000;
/// Maximum `pm.sendRequest` calls allowed inside a single script invocation.
pub const MAX_SCRIPT_SUBREQUESTS: usize = 10;
/// Maximum steps allowed inside a Collection Runner execution (`setNextRequest` loop guard).
pub const MAX_RUNNER_STEPS: usize = 10_000;
/// Default maximum VUs for non-loopback load tests without explicit confirmation.
pub const SAFE_EXTERNAL_MAX_VUS: usize = 20;
/// Default maximum RPS for non-loopback load tests without explicit confirmation.
pub const SAFE_EXTERNAL_MAX_RPS: f64 = 100.0;
/// Default local mock server port (unassigned, adjacent to qdx MCP/Remote ports).
pub const DEFAULT_MOCK_PORT: u16 = 28_432;

// ---------------------------------------------------------------------------
// Canonical Vault Key Helpers
// ---------------------------------------------------------------------------

#[must_use]
pub fn vault_key_env_var(env_id: &str, var_key: &str) -> String {
    format!("api:env:{env_id}:{var_key}")
}

#[must_use]
pub fn vault_key_collection_var(collection_id: &str, var_key: &str) -> String {
    format!("api:col:{collection_id}:{var_key}")
}

#[must_use]
pub fn vault_key_auth_field(scope: &str, owner_id: &str, field: &str) -> String {
    format!("api:auth:{scope}:{owner_id}:{field}")
}

#[must_use]
pub fn vault_key_cookie(cookie_id: &str) -> String {
    format!("api:cookie:{cookie_id}")
}

/// Heuristic check for variable names that likely hold credentials or tokens.
#[must_use]
pub fn is_likely_secret_key(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    const MARKERS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "API_KEY",
        "APIKEY",
        "ACCESS_KEY",
        "PRIVATE_KEY",
        "CLIENT_SECRET",
        "AUTH_KEY",
        "BEARER",
        "CREDENTIAL",
    ];
    MARKERS.iter().any(|m| upper.contains(m))
}

// ---------------------------------------------------------------------------
// Protocol & HTTP Primitives
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    #[default]
    Http,
    Graphql,
    Websocket,
    Sse,
    Grpc,
}

impl ProtocolKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Http => "HTTP",
            Self::Graphql => "GQL",
            Self::Websocket => "WS",
            Self::Sse => "SSE",
            Self::Grpc => "gRPC",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    #[default]
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
    Custom(String),
}

impl HttpMethod {
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
            Self::Head => "HEAD",
            Self::Options => "OPTIONS",
            Self::Custom(s) => s.as_str(),
        }
    }

    #[must_use]
    pub fn short_label(&self) -> &str {
        match self {
            Self::Delete => "DEL",
            Self::Options => "OPT",
            other => other.as_str(),
        }
    }

    #[must_use]
    pub fn parse_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_uppercase().as_str() {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "PUT" => Self::Put,
            "PATCH" => Self::Patch,
            "DELETE" => Self::Delete,
            "HEAD" => Self::Head,
            "OPTIONS" => Self::Options,
            other if !other.is_empty() => Self::Custom(other.to_string()),
            _ => Self::Get,
        }
    }
}

impl fmt::Display for HttpMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyValueRow {
    pub key: String,
    pub value: String,
    pub enabled: bool,
    pub description: Option<String>,
    pub secret: bool,
    /// Optional content type (used for multipart form-data rows).
    pub content_type: Option<String>,
    /// True when this multipart row references a local file path.
    pub is_file: bool,
}

impl KeyValueRow {
    #[must_use]
    pub fn new(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            enabled: true,
            description: None,
            secret: false,
            content_type: None,
            is_file: false,
        }
    }
}

// ---------------------------------------------------------------------------
// Auth Configuration (secrets stored in VaultSecretStore, never in SQLite)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiKeyLocation {
    #[default]
    Header,
    Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuth2GrantType {
    #[default]
    ClientCredentials,
    AuthorizationCodePkce,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuthConfig {
    #[default]
    Inherit,
    NoAuth,
    Bearer {
        /// Plaintext template (e.g. `{{token}}`) or empty when stored in vault.
        token: String,
        #[serde(default)]
        vault_ref: Option<String>,
    },
    Basic {
        username: String,
        /// Empty when stored in vault.
        password: String,
        #[serde(default)]
        vault_ref: Option<String>,
    },
    ApiKey {
        key: String,
        value: String,
        #[serde(default)]
        location: ApiKeyLocation,
        #[serde(default)]
        vault_ref: Option<String>,
    },
    Digest {
        username: String,
        password: String,
        #[serde(default)]
        algorithm: Option<String>,
        #[serde(default)]
        vault_ref: Option<String>,
    },
    AwsSigV4 {
        access_key_id: String,
        secret_access_key: String,
        #[serde(default)]
        session_token: Option<String>,
        region: String,
        service: String,
        #[serde(default)]
        secret_vault_ref: Option<String>,
        #[serde(default)]
        session_vault_ref: Option<String>,
    },
    OAuth2 {
        grant_type: OAuth2GrantType,
        auth_url: Option<String>,
        token_url: String,
        client_id: String,
        client_secret: String,
        scope: Option<String>,
        audience: Option<String>,
        redirect_port: Option<u16>,
        #[serde(default)]
        client_secret_vault_ref: Option<String>,
        #[serde(default)]
        access_token_vault_ref: Option<String>,
        #[serde(default)]
        refresh_token_vault_ref: Option<String>,
    },
}

// ---------------------------------------------------------------------------
// Request Body, Scripts, Examples, Settings, Hybrid DB Assertions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawBodyLanguage {
    #[default]
    Json,
    Text,
    Xml,
    Html,
    Javascript,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BodySpec {
    #[default]
    None,
    Raw {
        content: String,
        #[serde(default)]
        language: RawBodyLanguage,
    },
    FormUrlEncoded {
        items: Vec<KeyValueRow>,
    },
    MultipartFormData {
        items: Vec<KeyValueRow>,
    },
    Graphql {
        query: String,
        #[serde(default)]
        variables: String,
        #[serde(default)]
        operation_name: Option<String>,
    },
    Binary {
        file_path: String,
        #[serde(default)]
        content_type: Option<String>,
    },
    Grpc {
        proto_path: Option<String>,
        service: String,
        method: String,
        payload_json: String,
        #[serde(default)]
        use_grpc_web: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScriptBlock {
    pub pre_request: String,
    pub post_response: String,
}

impl ScriptBlock {
    #[must_use]
    pub fn has_pre(&self) -> bool {
        !self.pre_request.trim().is_empty()
    }

    #[must_use]
    pub fn has_post(&self) -> bool {
        !self.post_response.trim().is_empty()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.has_pre() && !self.has_post()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RequestSettings {
    pub follow_redirects: bool,
    pub max_redirects: usize,
    pub timeout_ms: u64,
    pub max_response_bytes: usize,
    pub verify_tls: bool,
    pub ca_cert_path: Option<String>,
    pub client_cert_path: Option<String>,
    pub client_key_path: Option<String>,
    pub proxy_url: Option<String>,
    pub use_cookie_jar: bool,
}

impl Default for RequestSettings {
    fn default() -> Self {
        Self {
            follow_redirects: true,
            max_redirects: 10,
            timeout_ms: 30_000,
            max_response_bytes: MAX_RESPONSE_BYTES,
            verify_tls: true,
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
            proxy_url: None,
            use_cookie_jar: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct SavedExample {
    pub id: String,
    pub name: String,
    pub status_code: u16,
    pub status_text: String,
    pub headers: Vec<KeyValueRow>,
    pub body: String,
}

/// Optional read-only database assertion run after an HTTP request inside `qdx`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DbAssertionSpec {
    pub enabled: bool,
    pub label: String,
    pub profile_name: String,
    pub database: Option<String>,
    pub query: String,
    pub expected_min_rows: Option<usize>,
    pub expected_max_rows: Option<usize>,
    pub expected_value_contains: Option<String>,
}

impl Default for DbAssertionSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            label: String::new(),
            profile_name: String::new(),
            database: None,
            query: String::new(),
            expected_min_rows: Some(1),
            expected_max_rows: None,
            expected_value_contains: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Declarative Extractors & Assertions (for zero-JS high-RPS load tests)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclarativeExtractor {
    JsonPath { path: String, target_var: String },
    Header { name: String, target_var: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeclarativeAssertion {
    StatusEq { expected: u16 },
    StatusInRange { min: u16, max: u16 },
    DurationLtMs { max_ms: u64 },
    BodyContains { needle: String },
    JsonPathEq { path: String, expected_json: String },
}

// ---------------------------------------------------------------------------
// Collection Hierarchy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EnvVariable {
    pub key: String,
    /// Empty when `secret == true` (value lives in `VaultSecretStore`).
    pub value: String,
    #[serde(default)]
    pub initial_value: Option<String>,
    pub enabled: bool,
    pub secret: bool,
    #[serde(default)]
    pub vault_ref: Option<String>,
    pub description: Option<String>,
}

impl EnvVariable {
    #[must_use]
    pub fn plain(key: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: value.into(),
            initial_value: None,
            enabled: true,
            secret: false,
            vault_ref: None,
            description: None,
        }
    }
}

impl Default for EnvVariable {
    fn default() -> Self {
        Self {
            key: String::new(),
            value: String::new(),
            initial_value: None,
            enabled: true,
            secret: false,
            vault_ref: None,
            description: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Collection {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    pub auth: AuthConfig,
    pub variables: Vec<EnvVariable>,
    pub scripts: ScriptBlock,
    pub sort_order: i64,
    #[serde(default)]
    pub pinned: bool,
    pub updated_at: DateTime<Utc>,
}

impl Default for Collection {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: "New collection".into(),
            description: None,
            auth: AuthConfig::NoAuth,
            variables: Vec::new(),
            scripts: ScriptBlock::default(),
            sort_order: 0,
            pinned: false,
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Folder {
    pub id: String,
    pub collection_id: String,
    pub parent_folder_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub auth: AuthConfig,
    pub scripts: ScriptBlock,
    pub sort_order: i64,
    pub updated_at: DateTime<Utc>,
}

impl Default for Folder {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            collection_id: String::new(),
            parent_folder_id: None,
            name: "New folder".into(),
            description: None,
            auth: AuthConfig::Inherit,
            scripts: ScriptBlock::default(),
            sort_order: 0,
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiRequestSpec {
    pub id: String,
    pub collection_id: String,
    pub folder_id: Option<String>,
    pub name: String,
    pub description: Option<String>,
    pub protocol: ProtocolKind,
    pub method: HttpMethod,
    pub url: String,
    pub params: Vec<KeyValueRow>,
    pub headers: Vec<KeyValueRow>,
    pub auth: AuthConfig,
    pub body: BodySpec,
    pub scripts: ScriptBlock,
    pub settings: RequestSettings,
    pub examples: Vec<SavedExample>,
    pub db_assertions: Vec<DbAssertionSpec>,
    pub extractors: Vec<DeclarativeExtractor>,
    pub assertions: Vec<DeclarativeAssertion>,
    pub sort_order: i64,
    pub updated_at: DateTime<Utc>,
}

impl Default for ApiRequestSpec {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            collection_id: String::new(),
            folder_id: None,
            name: "New request".into(),
            description: None,
            protocol: ProtocolKind::Http,
            method: HttpMethod::Get,
            url: String::new(),
            params: Vec::new(),
            headers: Vec::new(),
            auth: AuthConfig::Inherit,
            body: BodySpec::None,
            scripts: ScriptBlock::default(),
            settings: RequestSettings::default(),
            examples: Vec::new(),
            db_assertions: Vec::new(),
            extractors: Vec::new(),
            assertions: Vec::new(),
            sort_order: 0,
            updated_at: Utc::now(),
        }
    }
}

/// Full hydrated collection tree returned by storage for sidebar rendering and runners.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectionTree {
    pub collection: Collection,
    pub folders: Vec<Folder>,
    pub requests: Vec<ApiRequestSpec>,
}

// ---------------------------------------------------------------------------
// Environments & Cookies
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Environment {
    pub id: String,
    pub name: String,
    pub env_tag: EnvironmentTag,
    pub is_globals: bool,
    pub variables: Vec<EnvVariable>,
    pub updated_at: DateTime<Utc>,
}

impl Default for Environment {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            name: "Local".into(),
            env_tag: EnvironmentTag::Local,
            is_globals: false,
            variables: Vec::new(),
            updated_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CookieRecord {
    pub id: String,
    pub domain: String,
    pub path: String,
    pub name: String,
    /// Empty in SQLite; stored in `VaultSecretStore` under `api:cookie:<id>`.
    pub value: String,
    #[serde(default)]
    pub vault_ref: Option<String>,
    pub secure: bool,
    pub http_only: bool,
    pub expires_at: Option<DateTime<Utc>>,
    pub updated_at: DateTime<Utc>,
}

impl Default for CookieRecord {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            domain: String::new(),
            path: "/".into(),
            name: String::new(),
            value: String::new(),
            vault_ref: None,
            secure: false,
            http_only: false,
            expires_at: None,
            updated_at: Utc::now(),
        }
    }
}

// ---------------------------------------------------------------------------
// HTTP Response, Timing, Test Results, Console & History
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ResponseTiming {
    pub total_ms: u64,
    pub ttfb_ms: u64,
    pub download_ms: u64,
    pub http_version: String,
    pub tls_used: bool,
    pub remote_addr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScriptTestResult {
    pub name: String,
    pub passed: bool,
    pub error: Option<String>,
    pub source: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsoleLevel {
    Log,
    Info,
    Warn,
    Error,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleEntry {
    pub level: ConsoleLevel,
    pub message: String,
    pub timestamp_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiResponse {
    pub status_code: u16,
    pub status_text: String,
    pub headers: Vec<KeyValueRow>,
    pub cookies: Vec<CookieRecord>,
    pub body: Vec<u8>,
    pub body_text: String,
    pub content_type: Option<String>,
    pub size_bytes: usize,
    pub truncated: bool,
    pub final_url: String,
    pub timing: ResponseTiming,
    pub test_results: Vec<ScriptTestResult>,
    pub console_logs: Vec<ConsoleEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiHistoryEntry {
    pub id: String,
    pub request_id: Option<String>,
    pub request_name: String,
    pub protocol: ProtocolKind,
    pub method: HttpMethod,
    pub url_redacted: String,
    pub status_code: Option<u16>,
    pub elapsed_ms: u64,
    pub response_bytes: usize,
    pub error: Option<String>,
    pub response_preview_redacted: Option<String>,
    pub executed_at: DateTime<Utc>,
}

impl Default for ApiHistoryEntry {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            request_id: None,
            request_name: String::new(),
            protocol: ProtocolKind::Http,
            method: HttpMethod::Get,
            url_redacted: String::new(),
            status_code: None,
            elapsed_ms: 0,
            response_bytes: 0,
            error: None,
            response_preview_redacted: None,
            executed_at: Utc::now(),
        }
    }
}

// ---------------------------------------------------------------------------
// Variable Resolution Metadata (for UI highlights & popovers)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VariableScope {
    Dynamic,
    Local,
    IterationData,
    Environment,
    Collection,
    Globals,
    Unresolved,
}

impl VariableScope {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dynamic => "Dynamic",
            Self::Local => "Local",
            Self::IterationData => "Data",
            Self::Environment => "Environment",
            Self::Collection => "Collection",
            Self::Globals => "Globals",
            Self::Unresolved => "Unresolved",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedVariableSpan {
    pub key: String,
    pub scope: VariableScope,
    pub is_secret: bool,
    pub resolved_preview: String,
}

// ---------------------------------------------------------------------------
// Collection Runner
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunnerConfig {
    pub collection_id: String,
    pub folder_id: Option<String>,
    pub environment_id: Option<String>,
    pub iterations: usize,
    pub delay_ms: u64,
    pub bail_on_failure: bool,
    pub iteration_data: Vec<BTreeMap<String, String>>,
    pub max_steps: usize,
}

impl Default for RunnerConfig {
    fn default() -> Self {
        Self {
            collection_id: String::new(),
            folder_id: None,
            environment_id: None,
            iterations: 1,
            delay_ms: 0,
            bail_on_failure: false,
            iteration_data: Vec::new(),
            max_steps: MAX_RUNNER_STEPS,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerStepResult {
    pub iteration: usize,
    pub request_id: String,
    pub request_name: String,
    pub method: HttpMethod,
    pub url_redacted: String,
    pub status_code: Option<u16>,
    pub elapsed_ms: u64,
    pub error: Option<String>,
    pub tests: Vec<ScriptTestResult>,
    pub console_logs: Vec<ConsoleEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunnerReport {
    pub collection_name: String,
    pub environment_name: Option<String>,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub total_requests: usize,
    pub failed_requests: usize,
    pub total_tests: usize,
    pub passed_tests: usize,
    pub failed_tests: usize,
    pub steps: Vec<RunnerStepResult>,
}

// ---------------------------------------------------------------------------
// Load Testing
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RampStage {
    pub duration_secs: u64,
    pub target: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RpsStage {
    pub duration_secs: u64,
    pub target_rps: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LoadTestMode {
    FixedVus {
        vus: usize,
        duration_secs: u64,
    },
    StagedRamp {
        stages: Vec<RampStage>,
    },
    TargetRps {
        target_rps: f64,
        duration_secs: u64,
        #[serde(default)]
        stages: Vec<RpsStage>,
        max_vus: usize,
    },
}

impl Default for LoadTestMode {
    fn default() -> Self {
        Self::FixedVus {
            vus: 10,
            duration_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThresholdMetric {
    P50Ms,
    P90Ms,
    P95Ms,
    P99Ms,
    ErrorRatePct,
    MinRps,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LoadThreshold {
    pub metric: ThresholdMetric,
    pub limit: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThresholdOutcome {
    pub metric: ThresholdMetric,
    pub limit: f64,
    pub actual: f64,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadTestConfig {
    pub target_name: String,
    pub target_id: Option<String>,
    pub environment_id: Option<String>,
    pub mode: LoadTestMode,
    pub think_time_ms: u64,
    pub timeout_ms: u64,
    pub use_scripts: bool,
    pub js_workers: usize,
    pub thresholds: Vec<LoadThreshold>,
    pub iteration_data: Vec<BTreeMap<String, String>>,
    /// Explicit operator confirmation string matching target host when `prod`/high-load guard fires.
    pub confirmed_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EndpointMetrics {
    pub name: String,
    pub method: String,
    pub total_requests: u64,
    pub error_count: u64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub rps: f64,
    pub status_counts: BTreeMap<u16, u64>,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadTickSnapshot {
    pub elapsed_secs: f64,
    pub active_vus: usize,
    pub total_requests: u64,
    pub error_count: u64,
    pub current_rps: f64,
    pub avg_rps: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub bytes_received: u64,
    pub status_counts: BTreeMap<u16, u64>,
    pub recent_errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoadRunRecord {
    pub id: String,
    pub target_name: String,
    pub target_id: Option<String>,
    pub env_name: Option<String>,
    pub started_at: DateTime<Utc>,
    pub duration_ms: u64,
    pub total_requests: u64,
    pub error_count: u64,
    pub bytes_received: u64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub mean_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub rps: f64,
    pub passed: bool,
    pub status_counts: BTreeMap<u16, u64>,
    pub endpoint_metrics: Vec<EndpointMetrics>,
    pub timeline: Vec<LoadTickSnapshot>,
    pub thresholds: Vec<ThresholdOutcome>,
    pub error_samples: Vec<String>,
}

impl Default for LoadRunRecord {
    fn default() -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            target_name: String::new(),
            target_id: None,
            env_name: None,
            started_at: Utc::now(),
            duration_ms: 0,
            total_requests: 0,
            error_count: 0,
            bytes_received: 0,
            p50_ms: 0.0,
            p90_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            p999_ms: 0.0,
            mean_ms: 0.0,
            min_ms: 0.0,
            max_ms: 0.0,
            rps: 0.0,
            passed: true,
            status_counts: BTreeMap::new(),
            endpoint_metrics: Vec::new(),
            timeline: Vec::new(),
            thresholds: Vec::new(),
            error_samples: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// MCP Drafts (read-only/draft-only surface)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiDraftStatus {
    #[default]
    Pending,
    Opened,
    Dismissed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiDraft {
    pub id: String,
    pub title: String,
    pub rationale: String,
    pub request: ApiRequestSpec,
    pub status: ApiDraftStatus,
    pub created_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Importer Models
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictStrategy {
    Skip,
    Replace,
    #[default]
    KeepBoth,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportCompatibilityWarning {
    pub item_name: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportPreview {
    pub source_label: String,
    pub collections: Vec<String>,
    pub environments: Vec<String>,
    pub has_globals: bool,
    pub total_folders: usize,
    pub total_requests: usize,
    pub total_scripts: usize,
    pub secret_count: usize,
    pub conflicts: Vec<String>,
    pub compatibility_warnings: Vec<ImportCompatibilityWarning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ImportReport {
    pub imported_collections: Vec<String>,
    pub imported_environments: Vec<String>,
    pub imported_globals: bool,
    pub imported_requests: usize,
    pub secrets_stored: usize,
    pub skipped: Vec<String>,
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Codegen Languages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodegenLanguage {
    Curl,
    Httpie,
    JsFetch,
    RustReqwest,
    GoNetHttp,
    PythonRequests,
}

impl CodegenLanguage {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Curl => "cURL",
            Self::Httpie => "HTTPie",
            Self::JsFetch => "JavaScript (fetch)",
            Self::RustReqwest => "Rust (reqwest)",
            Self::GoNetHttp => "Go (net/http)",
            Self::PythonRequests => "Python (requests)",
        }
    }
}
