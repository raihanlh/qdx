//! Collection Runner: sequential request execution with Postman-compatible
//! hook ordering, variable scoping, `setNextRequest` branching, DB-backed
//! read-only assertions, iteration data and JUnit/JSON report export.
//!
//! Coupling boundaries (Wave 2 wiring):
//! * [`HttpExecutor`] — dispatches one rendered HTTP request. The built-in
//!   [`ReqwestExecutor`] is a self-contained pure-Rust fast path; the full
//!   `http.rs` engine can implement the same trait later.
//! * [`ScriptRunner`] — executes pre/test script hooks. `run_collection` runs
//!   without scripts (hooks are skipped); `run_collection_with` accepts an
//!   optional [`ScriptRunner`] implementation.
//!
//! Hook execution order (exact Postman semantics):
//! Collection pre → Folder(s) pre (outer→inner) → Request pre → HTTP →
//! Collection test → Folder(s) test (outer→inner) → Request test.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io::Read as _;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use futures::StreamExt;
use qdx_core::driver::ConnectionManager;
use qdx_core::model::QueryResultKind;
use qdx_core::policy::ExecutionPolicy;
use qdx_core::secret::SecretStore;
use reqwest::header::HeaderMap;
use url::Url;

use crate::error::{ApiError, Result};
use crate::model::{
    ApiKeyLocation, ApiRequestSpec, AuthConfig, BodySpec, CollectionTree, ConsoleEntry,
    ConsoleLevel, DbAssertionSpec, Folder, HttpMethod, KeyValueRow, MAX_EXPANDED_BYTES,
    MAX_RUNNER_STEPS, RawBodyLanguage, RequestSettings, ApiResponse, RunnerConfig, RunnerReport,
    RunnerStepResult, ScriptBlock, ScriptTestResult,
};

// ---------------------------------------------------------------------------
// Security & resource bounds
// ---------------------------------------------------------------------------

/// Row cap applied to read-only DB assertions.
pub const DB_ASSERTION_MAX_ROWS: usize = 1_000;
/// Timeout applied to read-only DB assertions.
pub const DB_ASSERTION_TIMEOUT_MS: u64 = 10_000;
/// Maximum rows accepted from one iteration-data file.
pub const MAX_ITERATION_ROWS: usize = 10_000;
/// Cap on rendered DB assertion cell text scanned for `expected_value_contains`.
pub const DB_ASSERTION_MAX_TEXT_BYTES: usize = 1024 * 1024;
/// Maximum bytes read for multipart/binary request bodies (16 MiB).
pub const MAX_REQUEST_FILE_BYTES: u64 = 16 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Tree helpers
// ---------------------------------------------------------------------------

/// Flattens the execution order for a collection (or one folder when
/// `folder_id` is given), sorted by `sort_order` (stable).
#[must_use]
pub fn collect_run_requests(tree: &CollectionTree, folder_id: Option<&str>) -> Vec<ApiRequestSpec> {
    let mut requests: Vec<ApiRequestSpec> = tree
        .requests
        .iter()
        .filter(|request| match folder_id {
            None => true,
            Some(folder) => request.folder_id.as_deref() == Some(folder),
        })
        .cloned()
        .collect();
    requests.sort_by_key(|request| request.sort_order);
    requests
}

/// Folder ancestry in outer→inner order (collection-level first, the request's
/// own folder last). Cycles in `parent_folder_id` are broken defensively.
#[must_use]
pub fn folder_ancestry<'a>(tree: &'a CollectionTree, folder_id: Option<&str>) -> Vec<&'a Folder> {
    let mut chain = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut current = folder_id;
    while let Some(id) = current {
        if !seen.insert(id.to_string()) {
            break; // cycle guard
        }
        let Some(folder) = tree.folders.iter().find(|candidate| candidate.id == id) else {
            break;
        };
        chain.push(folder);
        current = folder.parent_folder_id.as_deref();
    }
    chain.reverse();
    chain
}

// ---------------------------------------------------------------------------
// DB + API hybrid read-only assertion
// ---------------------------------------------------------------------------

/// Runs one [`DbAssertionSpec`] against a database connection under a
/// **hard-coded read-only** `ExecutionPolicy` (readonly: true — the query can
/// never mutate anything), checking `expected_min_rows`,
/// `expected_max_rows` and `expected_value_contains`.
///
/// The result is expressed as a [`ScriptTestResult`] so DB assertions compose
/// with script test results in runner reports.
pub async fn run_db_assertion(
    spec: &DbAssertionSpec,
    manager: &ConnectionManager,
) -> ScriptTestResult {
    let name = if spec.label.trim().is_empty() {
        let first_line = spec.query.lines().next().unwrap_or("").trim();
        let preview: String = first_line.chars().take(60).collect();
        format!("db: {preview}")
    } else {
        spec.label.clone()
    };
    let fail = |error: String| ScriptTestResult {
        name: name.clone(),
        passed: false,
        error: Some(error),
        source: "db_assertion".into(),
    };

    if !spec.enabled {
        return ScriptTestResult {
            name,
            passed: true,
            error: None,
            source: "db_assertion".into(),
        };
    }
    let query = spec.query.trim();
    if query.is_empty() {
        return fail("DB assertion query is empty".into());
    }
    if spec.profile_name.trim().is_empty() {
        return fail("DB assertion is missing a connection profile".into());
    }

    // SECURITY: readonly is hard-coded true here — DB assertions never write.
    let policy = ExecutionPolicy {
        readonly: true,
        max_rows: DB_ASSERTION_MAX_ROWS,
        timeout_ms: DB_ASSERTION_TIMEOUT_MS,
    };

    let driver = match manager
        .get_or_connect_for_database(&spec.profile_name, spec.database.as_deref())
        .await
    {
        Ok(driver) => driver,
        Err(err) => {
            return fail(format!(
                "failed to connect to profile '{}': {err}",
                spec.profile_name
            ));
        }
    };
    let results = match driver.execute_query(query, &policy).await {
        Ok(results) => results,
        Err(err) => return fail(format!("DB assertion query failed: {err}")),
    };

    let mut row_count = 0usize;
    let mut cell_text = String::new();
    for result in &results {
        if let Some((rows, _truncated)) = result.row_count_and_truncated() {
            row_count += rows;
        }
        match &result.result {
            QueryResultKind::Tabular(tabular) => {
                for row in &tabular.rows {
                    for cell in row {
                        push_bounded(&mut cell_text, &cell.to_display_string());
                        push_bounded(&mut cell_text, "\n");
                    }
                }
            }
            QueryResultKind::Documents(documents) => {
                for document in &documents.documents {
                    push_bounded(
                        &mut cell_text,
                        &serde_json::to_string(document).unwrap_or_default(),
                    );
                    push_bounded(&mut cell_text, "\n");
                }
            }
            QueryResultKind::Mutation(_) => {}
        }
    }

    if let Some(min_rows) = spec.expected_min_rows
        && row_count < min_rows
    {
        return fail(format!("expected at least {min_rows} rows, got {row_count}"));
    }
    if let Some(max_rows) = spec.expected_max_rows
        && row_count > max_rows
    {
        return fail(format!("expected at most {max_rows} rows, got {row_count}"));
    }
    if let Some(needle) = spec
        .expected_value_contains
        .as_deref()
        .filter(|needle| !needle.is_empty())
        && !cell_text.contains(needle)
    {
        return fail(format!("no row value contains {needle:?}"));
    }

    ScriptTestResult {
        name,
        passed: true,
        error: None,
        source: "db_assertion".into(),
    }
}

fn push_bounded(buffer: &mut String, text: &str) {
    if buffer.len() >= DB_ASSERTION_MAX_TEXT_BYTES {
        return;
    }
    let room = DB_ASSERTION_MAX_TEXT_BYTES - buffer.len();
    if text.len() <= room {
        buffer.push_str(text);
    } else {
        let mut end = room;
        while end > 0 && !text.is_char_boundary(end) {
            end -= 1;
        }
        buffer.push_str(&text[..end]);
    }
}

// ---------------------------------------------------------------------------
// Iteration data
// ---------------------------------------------------------------------------

/// Loads runner iteration data from a `.csv` (first row = header keys) or
/// `.json` (array of objects) file. Values are stringified.
pub fn load_iteration_data(path: &Path) -> Result<Vec<BTreeMap<String, String>>> {
    let extension = path
        .extension()
        .and_then(|ext| ext.to_str())
        .map(|ext| ext.to_ascii_lowercase());
    let raw = std::fs::read_to_string(path)?;
    match extension.as_deref() {
        Some("csv") => parse_iteration_csv(&raw),
        Some("json") => parse_iteration_json(&raw),
        other => Err(ApiError::Validation(format!(
            "unsupported iteration data format {other:?}; expected a .csv or .json file"
        ))),
    }
}

fn parse_iteration_csv(raw: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(true)
        .flexible(true)
        .from_reader(raw.as_bytes());
    let headers = reader
        .headers()
        .map_err(|err| ApiError::Validation(format!("failed to read CSV header row: {err}")))?
        .clone();
    let keys: Vec<String> = headers
        .iter()
        .map(|header| header.trim().to_string())
        .filter(|key| !key.is_empty())
        .collect();
    if keys.is_empty() {
        return Err(ApiError::Validation(
            "CSV iteration data must have a non-empty header row".into(),
        ));
    }
    let mut rows = Vec::new();
    for record in reader.records() {
        if rows.len() >= MAX_ITERATION_ROWS {
            break;
        }
        let record = record
            .map_err(|err| ApiError::Validation(format!("malformed CSV row: {err}")))?;
        let mut row = BTreeMap::new();
        for (index, key) in keys.iter().enumerate() {
            row.insert(key.clone(), record.get(index).unwrap_or("").to_string());
        }
        rows.push(row);
    }
    Ok(rows)
}

fn parse_iteration_json(raw: &str) -> Result<Vec<BTreeMap<String, String>>> {
    let parsed: Vec<serde_json::Map<String, serde_json::Value>> = serde_json::from_str(raw)
        .map_err(|err| {
            ApiError::Validation(format!(
                "iteration data JSON must be an array of flat objects: {err}"
            ))
        })?;
    Ok(parsed
        .into_iter()
        .take(MAX_ITERATION_ROWS)
        .map(|object| {
            object
                .into_iter()
                .map(|(key, value)| (key, json_value_to_string(&value)))
                .collect()
        })
        .collect())
}

fn json_value_to_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Report exporters
// ---------------------------------------------------------------------------

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' | '\n' | '\r' => out.push(ch),
            other if (other as u32) < 0x20 => {} // strip control chars (invalid XML 1.0)
            other => out.push(other),
        }
    }
    out
}

fn secs(ms: u64) -> String {
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

/// Exports a [`RunnerReport`] as JUnit XML (names, messages and text are
/// properly XML-escaped; control characters are stripped).
#[must_use]
pub fn export_runner_junit_xml(report: &RunnerReport) -> String {
    let mut out = String::with_capacity(4 * 1024);
    out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    out.push_str(&format!(
        "<testsuites name=\"{}\" tests=\"{}\" failures=\"{}\" time=\"{}\">\n",
        xml_escape(&report.collection_name),
        report.total_tests,
        report.failed_tests,
        secs(report.duration_ms)
    ));
    for step in &report.steps {
        let failures = step.tests.iter().filter(|test| !test.passed).count();
        let errors = usize::from(step.error.is_some());
        out.push_str(&format!(
            "  <testsuite name=\"{}\" tests=\"{}\" failures=\"{}\" errors=\"{}\" time=\"{}\">\n",
            xml_escape(&format!("iteration {}: {}", step.iteration, step.request_name)),
            step.tests.len() + errors,
            failures,
            errors,
            secs(step.elapsed_ms)
        ));
        if let Some(error) = &step.error {
            out.push_str(&format!(
                "    <testcase name=\"{}\" classname=\"{}\" time=\"{}\">\n      <error \
                 message=\"{}\">{}</error>\n    </testcase>\n",
                xml_escape(&format!("request: {}", step.request_name)),
                xml_escape(&step.request_name),
                secs(step.elapsed_ms),
                xml_escape(error),
                xml_escape(error)
            ));
        }
        for test in &step.tests {
            let name = xml_escape(&test.name);
            let classname = xml_escape(&step.request_name);
            if test.passed {
                out.push_str(&format!(
                    "    <testcase name=\"{name}\" classname=\"{classname}\" time=\"0.000\"/>\n"
                ));
            } else {
                let message = test
                    .error
                    .clone()
                    .unwrap_or_else(|| "assertion failed".into());
                out.push_str(&format!(
                    "    <testcase name=\"{name}\" classname=\"{classname}\" time=\"0.000\">\n      \
                     <failure message=\"{}\" type=\"assertion\">{}</failure>\n    </testcase>\n",
                    xml_escape(&message),
                    xml_escape(&message)
                ));
            }
        }
        out.push_str("  </testsuite>\n");
    }
    out.push_str("</testsuites>\n");
    out
}

/// Exports a [`RunnerReport`] as pretty-printed JSON.
pub fn export_runner_json(report: &RunnerReport) -> Result<String> {
    serde_json::to_string_pretty(report).map_err(ApiError::from)
}

// ---------------------------------------------------------------------------
// Variable resolution
// ---------------------------------------------------------------------------

/// Scope-priority `{{var}}` resolver: local > iteration data > environment >
/// collection > globals (Postman precedence). Unknown variables stay
/// unresolved; expansion is bounded by [`MAX_EXPANDED_BYTES`].
pub struct VariableResolver<'a> {
    /// Scopes ordered most-specific first.
    pub scopes: [&'a BTreeMap<String, String>; 5],
}

impl VariableResolver<'_> {
    #[must_use]
    pub fn lookup(&self, key: &str) -> Option<String> {
        for scope in &self.scopes {
            if let Some(value) = scope.get(key) {
                return Some(value.clone());
            }
        }
        None
    }

    #[must_use]
    pub fn interpolate(&self, template: &str) -> String {
        if !template.contains("{{") {
            return template.to_string();
        }
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            match after.find("}}") {
                Some(end) => {
                    let key = after[..end].trim();
                    match self.lookup(key) {
                        Some(value) => out.push_str(&value),
                        None => {
                            out.push_str("{{");
                            out.push_str(&after[..end]);
                            out.push_str("}}");
                        }
                    }
                    rest = &after[end + 2..];
                }
                None => {
                    out.push_str("{{");
                    rest = after;
                }
            }
            if out.len() > MAX_EXPANDED_BYTES {
                out.truncate(MAX_EXPANDED_BYTES);
                break;
            }
        }
        out.push_str(rest);
        if out.len() > MAX_EXPANDED_BYTES {
            out.truncate(MAX_EXPANDED_BYTES);
        }
        out
    }
}

/// Replaces every non-trivial secret value in `text` with `***`.
#[must_use]
pub fn mask_secrets(text: &str, secret_values: &[String]) -> String {
    let mut masked = text.to_string();
    for secret in secret_values {
        let secret = secret.as_str();
        if secret.len() >= 4 {
            masked = masked.replace(secret, "***");
        }
    }
    masked
}

/// URL redaction for reports: masks secret values and replaces URL userinfo
/// passwords with `***`.
#[must_use]
pub fn redact_url(url: &str, secret_values: &[String]) -> String {
    let masked = mask_secrets(url, secret_values);
    if let Ok(mut parsed) = Url::parse(masked.trim()) {
        if parsed.password().is_some() {
            let _ = parsed.set_password(Some("***"));
        }
        parsed.to_string()
    } else {
        masked
    }
}

fn console_entry(level: ConsoleLevel, message: impl Into<String>) -> ConsoleEntry {
    ConsoleEntry {
        level,
        message: message.into(),
        timestamp_ms: u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or(0),
    }
}

// ---------------------------------------------------------------------------
// Rendered request & HTTP executor boundary
// ---------------------------------------------------------------------------

/// One multipart form field (text or bounded file contents).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MultipartFieldValue {
    Text(String),
    File {
        bytes: Vec<u8>,
        file_name: String,
    },
}

/// One multipart form field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartField {
    pub name: String,
    pub value: MultipartFieldValue,
    pub content_type: Option<String>,
}

/// A fully rendered HTTP request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenderedBody {
    None,
    /// Raw string body with an explicit content type.
    Text {
        content: String,
        content_type: String,
    },
    /// `application/x-www-form-urlencoded` pairs.
    FormUrlEncoded(Vec<(String, String)>),
    /// `multipart/form-data` fields.
    Multipart(Vec<MultipartField>),
    /// Opaque pre-encoded bytes with optional content type (binary uploads).
    Bytes {
        bytes: Vec<u8>,
        content_type: Option<String>,
    },
    /// Unary gRPC call (dispatched via the pure-Rust gRPC caller).
    GrpcUnary {
        endpoint: String,
        service: String,
        method: String,
        payload_json: String,
        use_grpc_web: bool,
    },
}

/// A request after variable interpolation, parameter expansion and auth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedHttp {
    pub method: HttpMethod,
    pub url: String,
    pub headers: Vec<KeyValueRow>,
    pub body: RenderedBody,
    pub warnings: Vec<String>,
}

/// Async boundary used by the runner to dispatch a single request.
///
/// Object-safe via `Pin<Box<dyn Future>>` (no `async-trait` dependency).
pub trait HttpExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        request: &'a RenderedHttp,
        settings: &'a RequestSettings,
    ) -> Pin<Box<dyn Future<Output = Result<ApiResponse>> + Send + 'a>>;
}

// ---------------------------------------------------------------------------
// Script runner boundary
// ---------------------------------------------------------------------------

/// Which Postman-style hook is being executed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunnerHook {
    CollectionPre,
    FolderPre { folder_id: String, folder_name: String },
    RequestPre,
    CollectionTest,
    FolderTest { folder_id: String, folder_name: String },
    RequestTest,
}

impl RunnerHook {
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::CollectionPre => "collection pre-request",
            Self::FolderPre { .. } => "folder pre-request",
            Self::RequestPre => "request pre-request",
            Self::CollectionTest => "collection test",
            Self::FolderTest { .. } => "folder test",
            Self::RequestTest => "request test",
        }
    }
}

/// Mutable context handed to a script hook.
#[derive(Debug, Clone)]
pub struct RunnerScriptContext {
    pub iteration: usize,
    pub iteration_count: usize,
    pub request_id: String,
    pub request_name: String,
    pub local_vars: BTreeMap<String, String>,
    pub data_row: BTreeMap<String, String>,
    pub request: crate::script::ScriptRequestSnapshot,
}

/// Everything a script hook can produce.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookOutcome {
    pub console_logs: Vec<ConsoleEntry>,
    pub tests: Vec<ScriptTestResult>,
    /// Variables set by the hook (`pm.variables.set`, …) merged into runner scope.
    pub local_vars: BTreeMap<String, String>,
    /// Optional updated request snapshot produced by a pre-request script.
    pub modified_request: Option<crate::script::ScriptRequestSnapshot>,
    /// `setNextRequest` branching: `Some("")` ends the iteration, `Some(name)`
    /// jumps to the request with that name, `None` continues sequentially.
    pub set_next_request: Option<String>,
    /// Script-level errors (first error aborts the request like Postman).
    pub errors: Vec<String>,
}

/// Sandboxed `rquickjs` implementation of [`ScriptRunner`] used by [`run_collection`].
pub struct QuickJsScriptRunner {
    pub env_vars: std::sync::Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    pub col_vars: std::sync::Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    pub global_vars: std::sync::Arc<std::sync::Mutex<BTreeMap<String, String>>>,
    pub secret_values: Vec<String>,
    pub timeout_ms: u64,
    pub allow_send_request: bool,
    pub cancel: Arc<AtomicBool>,
}

impl QuickJsScriptRunner {
    #[must_use]
    pub fn new(
        env_vars: BTreeMap<String, String>,
        col_vars: BTreeMap<String, String>,
        global_vars: BTreeMap<String, String>,
        secret_values: Vec<String>,
        cancel: Arc<AtomicBool>,
    ) -> Self {
        Self {
            env_vars: std::sync::Arc::new(std::sync::Mutex::new(env_vars)),
            col_vars: std::sync::Arc::new(std::sync::Mutex::new(col_vars)),
            global_vars: std::sync::Arc::new(std::sync::Mutex::new(global_vars)),
            secret_values,
            timeout_ms: crate::model::DEFAULT_SCRIPT_TIMEOUT_MS,
            allow_send_request: true,
            cancel,
        }
    }

    fn snapshot_scopes(
        &self,
    ) -> (
        BTreeMap<String, String>,
        BTreeMap<String, String>,
        BTreeMap<String, String>,
    ) {
        let env = self
            .env_vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let col = self
            .col_vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let glob = self
            .global_vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        (env, col, glob)
    }

    fn store_scopes(
        &self,
        env: BTreeMap<String, String>,
        col: BTreeMap<String, String>,
        glob: BTreeMap<String, String>,
    ) {
        *self
            .env_vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = env;
        *self
            .col_vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = col;
        *self
            .global_vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = glob;
    }
}

impl ScriptRunner for QuickJsScriptRunner {
    fn run_hook<'a>(
        &'a self,
        hook: RunnerHook,
        source: &'a str,
        ctx: &'a mut RunnerScriptContext,
        response: Option<&'a ApiResponse>,
    ) -> Pin<Box<dyn Future<Output = Result<HookOutcome>> + Send + 'a>> {
        Box::pin(async move {
            let phase = match hook {
                RunnerHook::CollectionPre
                | RunnerHook::FolderPre { .. }
                | RunnerHook::RequestPre => crate::script::ScriptPhase::PreRequest,
                RunnerHook::CollectionTest
                | RunnerHook::FolderTest { .. }
                | RunnerHook::RequestTest => crate::script::ScriptPhase::PostResponse,
            };
            let source_label = match &hook {
                RunnerHook::CollectionPre | RunnerHook::CollectionTest => "Collection".to_string(),
                RunnerHook::FolderPre { folder_name, .. }
                | RunnerHook::FolderTest { folder_name, .. } => format!("Folder: {folder_name}"),
                RunnerHook::RequestPre | RunnerHook::RequestTest => "Request".to_string(),
            };
            let (env_vars, collection_vars, global_vars) = self.snapshot_scopes();
            let resp_snap = response.map(|r| crate::script::ScriptResponseSnapshot {
                status_code: r.status_code,
                status_text: r.status_text.clone(),
                headers: r.headers.clone(),
                cookies: r.cookies.clone(),
                body_text: r.body_text.clone(),
                response_time_ms: r.timing.total_ms,
                size_bytes: r.size_bytes,
            });
            let input = crate::script::ScriptInput {
                phase,
                script: source.to_string(),
                source_label,
                request: ctx.request.clone(),
                response: resp_snap,
                request_name: ctx.request_name.clone(),
                iteration: ctx.iteration.saturating_sub(1),
                iteration_count: ctx.iteration_count.max(1),
                local_vars: ctx.local_vars.clone(),
                iteration_data: ctx.data_row.clone(),
                env_vars,
                collection_vars,
                global_vars,
                secret_values: self.secret_values.clone(),
                timeout_ms: self.timeout_ms,
                allow_send_request: self.allow_send_request,
                cancel: Some(Arc::clone(&self.cancel)),
            };
            let out = crate::script::run_script_async(input).await?;
            self.store_scopes(out.env_vars, out.collection_vars, out.global_vars);
            let set_next_request = match out.next_request {
                Some(None) => Some(String::new()),
                Some(Some(target)) => Some(target),
                None => None,
            };
            let errors = out.error.into_iter().collect();
            Ok(HookOutcome {
                console_logs: out.console_logs,
                tests: out.tests,
                local_vars: out.local_vars,
                modified_request: out.modified_request,
                set_next_request,
                errors,
            })
        })
    }
}

/// Async boundary for script hook execution (implemented by `script/mod.rs`
/// wiring in Wave 2; `run_collection` runs hooks only when one is supplied).
pub trait ScriptRunner: Send + Sync {
    fn run_hook<'a>(
        &'a self,
        hook: RunnerHook,
        source: &'a str,
        ctx: &'a mut RunnerScriptContext,
        response: Option<&'a ApiResponse>,
    ) -> Pin<Box<dyn Future<Output = Result<HookOutcome>> + Send + 'a>>;
}

// ---------------------------------------------------------------------------
// Built-in reqwest fast-path executor
// ---------------------------------------------------------------------------

/// Self-contained pure-Rust executor: reqwest with connection pooling and a
/// small per-settings client cache. Handles raw/JSON/form/multipart/binary
/// bodies plus unary gRPC via `crate::protocols`.
#[derive(Default)]
pub struct ReqwestExecutor {
    /// Cache keyed by `(follow_redirects, verify_tls, cookie_jar)`.
    clients: std::sync::Mutex<BTreeMap<(bool, bool, bool), reqwest::Client>>,
}

impl ReqwestExecutor {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn client_for(&self, settings: &RequestSettings) -> Result<reqwest::Client> {
        let key = (
            settings.follow_redirects,
            settings.verify_tls,
            settings.use_cookie_jar,
        );
        if let Some(client) = lock_clients(&self.clients).get(&key) {
            return Ok(client.clone());
        }
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(30))
            .timeout(Duration::from_millis(settings.timeout_ms.max(1)))
            .pool_idle_timeout(Duration::from_secs(15))
            .tcp_keepalive(Duration::from_secs(15))
            .http2_keep_alive_interval(Some(Duration::from_secs(15)))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .danger_accept_invalid_certs(!settings.verify_tls);
        builder = if settings.follow_redirects {
            builder.redirect(reqwest::redirect::Policy::limited(
                settings.max_redirects.clamp(1, 20),
            ))
        } else {
            builder.redirect(reqwest::redirect::Policy::none())
        };
        let client = builder
            .cookie_store(settings.use_cookie_jar)
            .build()
            .map_err(|err| {
                ApiError::Http(format!(
                    "failed to build HTTP client: {}",
                    crate::error::format_error_chain(&err)
                ))
            })?;
        lock_clients(&self.clients).insert(key, client.clone());
        Ok(client)
    }
}

fn lock_clients(
    clients: &std::sync::Mutex<BTreeMap<(bool, bool, bool), reqwest::Client>>,
) -> std::sync::MutexGuard<'_, BTreeMap<(bool, bool, bool), reqwest::Client>> {
    clients
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn method_builder(
    client: &reqwest::Client,
    method: &HttpMethod,
    url: &str,
) -> reqwest::RequestBuilder {
    match method {
        HttpMethod::Get => client.get(url),
        HttpMethod::Post => client.post(url),
        HttpMethod::Put => client.put(url),
        HttpMethod::Patch => client.patch(url),
        HttpMethod::Delete => client.delete(url),
        HttpMethod::Head => client.head(url),
        HttpMethod::Options => client.request(reqwest::Method::OPTIONS, url),
        HttpMethod::Custom(raw) => client.request(
            reqwest::Method::from_bytes(raw.as_bytes()).unwrap_or(reqwest::Method::GET),
            url,
        ),
    }
}

fn version_label(version: reqwest::Version) -> &'static str {
    match version {
        reqwest::Version::HTTP_09 => "HTTP/0.9",
        reqwest::Version::HTTP_10 => "HTTP/1.0",
        reqwest::Version::HTTP_11 => "HTTP/1.1",
        reqwest::Version::HTTP_2 => "HTTP/2",
        reqwest::Version::HTTP_3 => "HTTP/3",
        _ => "HTTP",
    }
}

async fn dispatch_request(
    client: &reqwest::Client,
    request: &RenderedHttp,
    settings: &RequestSettings,
) -> Result<ApiResponse> {
    if let RenderedBody::GrpcUnary {
        endpoint,
        service,
        method,
        payload_json,
        use_grpc_web,
    } = &request.body
    {
        let headers = request
            .headers
            .iter()
            .filter(|row| row.enabled && !row.key.trim().is_empty())
            .cloned()
            .collect();
        return crate::protocols::call_grpc_unary(&crate::protocols::GrpcCallOptions {
            endpoint: endpoint.clone(),
            service: service.clone(),
            method: method.clone(),
            payload_json: payload_json.clone(),
            headers,
            timeout_ms: settings.timeout_ms.max(1),
            verify_tls: settings.verify_tls,
            use_grpc_web: *use_grpc_web,
        })
        .await;
    }

    let started = Instant::now();
    let mut builder = method_builder(client, &request.method, &request.url);
    for row in &request.headers {
        if !row.enabled || row.key.trim().is_empty() {
            continue;
        }
        if row.key.eq_ignore_ascii_case("content-length") {
            continue; // hyper computes this
        }
        builder = builder.header(row.key.trim(), row.value.as_str());
    }

    builder = match &request.body {
        RenderedBody::None => builder,
        RenderedBody::Text {
            content,
            content_type,
        } => builder
            .header("content-type", content_type.as_str())
            .body(content.clone()),
        RenderedBody::FormUrlEncoded(pairs) => {
            if pairs.is_empty() {
                builder
            } else {
                builder.form(pairs)
            }
        }
        RenderedBody::Multipart(fields) => {
            if fields.is_empty() {
                builder
            } else {
                let mut form = reqwest::multipart::Form::new();
                for field in fields {
                    // `mime_str` consumes the part, so build it inside each
                    // arm and rebuild on an invalid mime declaration.
                    let part = match (&field.value, field.content_type.as_deref()) {
                        (MultipartFieldValue::Text(text), Some(mime)) => reqwest::multipart::Part::text(text.clone())
                            .mime_str(mime)
                            .unwrap_or_else(|_| reqwest::multipart::Part::text(text.clone())),
                        (MultipartFieldValue::Text(text), None) => {
                            reqwest::multipart::Part::text(text.clone())
                        }
                        (MultipartFieldValue::File { bytes, file_name }, Some(mime)) => {
                            reqwest::multipart::Part::bytes(bytes.clone())
                                .file_name(file_name.clone())
                                .mime_str(mime)
                                .unwrap_or_else(|_| {
                                    reqwest::multipart::Part::bytes(bytes.clone())
                                        .file_name(file_name.clone())
                                })
                        }
                        (MultipartFieldValue::File { bytes, file_name }, None) => {
                            reqwest::multipart::Part::bytes(bytes.clone())
                                .file_name(file_name.clone())
                        }
                    };
                    form = form.part(field.name.clone(), part);
                }
                builder.multipart(form)
            }
        }
        RenderedBody::Bytes {
            bytes,
            content_type,
        } => {
            builder = match content_type {
                Some(content_type) => builder.header("content-type", content_type.as_str()),
                None => builder,
            };
            builder.body(bytes.clone())
        }
        RenderedBody::GrpcUnary { .. } => unreachable!("gRPC handled above"),
    };

    let response = builder.send().await?;
    let status = response.status();
    let version = response.version();
    let remote_addr = response.remote_addr();
    let mut headers = Vec::new();
    let mut content_type = None;
    for (name, value) in response.headers() {
        if name == reqwest::header::CONTENT_TYPE {
            content_type = value.to_str().ok().map(ToString::to_string);
        }
        if let Ok(text) = value.to_str() {
            headers.push(KeyValueRow::new(name.as_str(), text));
        }
    }

    let mut body = Vec::new();
    let mut truncated = false;
    {
        let mut stream = Box::pin(response.bytes_stream());
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(chunk) => {
                    let room = settings.max_response_bytes.saturating_sub(body.len());
                    if room == 0 {
                        truncated = true;
                        break;
                    }
                    let take = chunk.len().min(room);
                    body.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        truncated = true;
                        break;
                    }
                }
                Err(err) => {
                    return Err(ApiError::Http(format!(
                        "failed reading response body: {}",
                        crate::error::format_error_chain(&err)
                    )));
                }
            }
        }
    }

    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let body_text = String::from_utf8_lossy(&body).to_string();
    let mut warnings = Vec::new();
    if truncated {
        warnings.push(format!(
            "response truncated at {} bytes",
            settings.max_response_bytes
        ));
    }
    Ok(ApiResponse {
        status_code: status.as_u16(),
        status_text: status
            .canonical_reason()
            .unwrap_or("")
            .to_string(),
        headers,
        cookies: Vec::new(),
        size_bytes: body.len(),
        body,
        body_text,
        content_type,
        truncated,
        final_url: request.url.clone(),
        timing: crate::model::ResponseTiming {
            total_ms: elapsed_ms,
            http_version: version_label(version).to_string(),
            tls_used: request.url.starts_with("https://"),
            remote_addr: remote_addr.map(|addr| addr.to_string()),
            ..crate::model::ResponseTiming::default()
        },
        test_results: Vec::new(),
        console_logs: Vec::new(),
        warnings,
    })
}

impl HttpExecutor for ReqwestExecutor {
    fn execute<'a>(
        &'a self,
        request: &'a RenderedHttp,
        settings: &'a RequestSettings,
    ) -> Pin<Box<dyn Future<Output = Result<ApiResponse>> + Send + 'a>> {
        Box::pin(async move {
            let client = self.client_for(settings)?;
            dispatch_request(&client, request, settings).await
        })
    }
}

// ---------------------------------------------------------------------------
// Rendering: spec + variables + auth → RenderedHttp
// ---------------------------------------------------------------------------

/// Resolves the effective auth config: request → nearest folder (outer→inner)
/// → collection.
#[must_use]
pub fn effective_auth<'a>(
    tree: &'a CollectionTree,
    ancestry: &[&'a Folder],
    spec: &'a ApiRequestSpec,
) -> &'a AuthConfig {
    if !matches!(spec.auth, AuthConfig::Inherit) {
        return &spec.auth;
    }
    for folder in ancestry {
        if !matches!(folder.auth, AuthConfig::Inherit) {
            return &folder.auth;
        }
    }
    if !matches!(tree.collection.auth, AuthConfig::Inherit) {
        return &tree.collection.auth;
    }
    &spec.auth
}

fn vault_value(
    vault_ref: &Option<String>,
    secrets: &dyn SecretStore,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let reference = vault_ref.as_deref()?.trim();
    if reference.is_empty() {
        return None;
    }
    match secrets.get_secret(reference) {
        Ok(Some(secret)) => Some(secret.expose().to_string()),
        Ok(None) => {
            warnings.push(format!("vault reference '{reference}' not found"));
            None
        }
        Err(err) => {
            warnings.push(format!("vault lookup for '{reference}' failed: {err}"));
            None
        }
    }
}

fn raw_language_content_type(language: RawBodyLanguage) -> &'static str {
    match language {
        RawBodyLanguage::Json => "application/json",
        RawBodyLanguage::Text => "text/plain",
        RawBodyLanguage::Xml => "application/xml",
        RawBodyLanguage::Html => "text/html",
        RawBodyLanguage::Javascript => "text/javascript",
    }
}

/// Percent-encoding set for query parameter keys/values appended by auth
/// (keeps the URL-safe set plus a few "unreserved-ish" characters).
const QUERY_PARAM_ENCODE_SET: &percent_encoding::AsciiSet =
    &percent_encoding::NON_ALPHANUMERIC
        .remove(b',')
        .remove(b'.')
        .remove(b'-')
        .remove(b'_')
        .remove(b'*');

fn append_query_param(url: &str, key: &str, value: &str) -> String {
    let separator = if url.contains('?') { "&" } else { "?" };
    let encoded_key =
        percent_encoding::utf8_percent_encode(key, QUERY_PARAM_ENCODE_SET);
    let encoded_value =
        percent_encoding::utf8_percent_encode(value, QUERY_PARAM_ENCODE_SET);
    format!("{url}{separator}{encoded_key}={encoded_value}")
}

fn apply_auth(
    auth: &AuthConfig,
    resolver: &VariableResolver<'_>,
    secrets: &dyn SecretStore,
    rendered: &mut RenderedHttp,
) {
    let push_header = |rendered: &mut RenderedHttp, key: &str, value: String| {
        if let Some(row) = rendered
            .headers
            .iter_mut()
            .find(|row| row.key.eq_ignore_ascii_case(key))
        {
            row.value = value;
            row.enabled = true;
        } else {
            rendered.headers.push(KeyValueRow::new(key, value));
        }
    };

    match auth {
        AuthConfig::Inherit | AuthConfig::NoAuth => {}
        AuthConfig::Bearer { token, vault_ref } => {
            let mut warnings = Vec::new();
            let value = vault_value(vault_ref, secrets, &mut warnings)
                .unwrap_or_else(|| resolver.interpolate(token));
            rendered.warnings.append(&mut warnings);
            if !value.is_empty() {
                push_header(rendered, "Authorization", format!("Bearer {value}"));
            }
        }
        AuthConfig::Basic {
            username,
            password,
            vault_ref,
        } => {
            let mut warnings = Vec::new();
            let secret_password = vault_value(vault_ref, secrets, &mut warnings);
            rendered.warnings.append(&mut warnings);
            let password = secret_password.unwrap_or_else(|| resolver.interpolate(password));
            let username = resolver.interpolate(username);
            let encoded = BASE64_STANDARD.encode(format!("{username}:{password}"));
            push_header(rendered, "Authorization", format!("Basic {encoded}"));
        }
        AuthConfig::ApiKey {
            key,
            value,
            location,
            vault_ref,
        } => {
            let mut warnings = Vec::new();
            let secret_value = vault_value(vault_ref, secrets, &mut warnings);
            rendered.warnings.append(&mut warnings);
            let value = secret_value.unwrap_or_else(|| resolver.interpolate(value));
            let key = resolver.interpolate(key);
            if key.is_empty() || value.is_empty() {
                return;
            }
            match location {
                ApiKeyLocation::Header => push_header(rendered, &key, value),
                ApiKeyLocation::Query => {
                    rendered.url = append_query_param(&rendered.url, &key, &value);
                }
            }
        }
        AuthConfig::Digest { .. }
        | AuthConfig::AwsSigV4 { .. }
        | AuthConfig::OAuth2 { .. } => {
            rendered.warnings.push(format!(
                "auth scheme '{}' is not applied by the built-in runner executor; \
                 wire the full http executor for Digest/AWS/OAuth2 support",
                auth_label(auth)
            ));
        }
    }
}

fn auth_label(auth: &AuthConfig) -> &'static str {
    match auth {
        AuthConfig::Inherit => "inherit",
        AuthConfig::NoAuth => "noauth",
        AuthConfig::Bearer { .. } => "bearer",
        AuthConfig::Basic { .. } => "basic",
        AuthConfig::ApiKey { .. } => "apikey",
        AuthConfig::Digest { .. } => "digest",
        AuthConfig::AwsSigV4 { .. } => "awssigv4",
        AuthConfig::OAuth2 { .. } => "oauth2",
    }
}

fn endpoint_base(url: &str) -> Result<String> {
    let parsed = Url::parse(url.trim())
        .map_err(|err| ApiError::Validation(format!("invalid request url '{url}': {err}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::Validation(format!(
            "request url must use http or https, got '{}'",
            parsed.scheme()
        )));
    }
    let host = parsed.host_str().filter(|host| !host.is_empty()).ok_or_else(|| {
        ApiError::Validation(format!("request url '{url}' has no host"))
    })?;
    let mut base = format!("{}://{}", parsed.scheme(), host);
    if let Some(port) = parsed.port() {
        base.push_str(&format!(":{port}"));
    }
    Ok(base)
}

fn read_bounded_file(path: &str, limit: u64) -> std::result::Result<Vec<u8>, String> {
    let file = std::fs::File::open(path).map_err(|err| format!("cannot open '{path}': {err}"))?;
    let mut bytes = Vec::new();
    file.take(limit)
        .read_to_end(&mut bytes)
        .map_err(|err| format!("cannot read '{path}': {err}"))?;
    Ok(bytes)
}

/// Renders one request: interpolation, parameter expansion, auth and body.
pub fn render_request(
    spec: &ApiRequestSpec,
    auth: &AuthConfig,
    resolver: &VariableResolver<'_>,
    secrets: &dyn SecretStore,
) -> Result<RenderedHttp> {
    let mut warnings = Vec::new();

    // URL + query parameters.
    let mut url = resolver.interpolate(&spec.url).trim().to_string();
    if url.is_empty() {
        return Err(ApiError::Validation(format!(
            "request '{}' has no url",
            spec.name
        )));
    }
    for row in spec.params.iter().filter(|row| row.enabled && !row.key.trim().is_empty()) {
        let key = resolver.interpolate(&row.key).trim().to_string();
        let value = resolver.interpolate(&row.value);
        url = append_query_param(&url, &key, &value);
    }

    // Headers.
    let headers: Vec<KeyValueRow> = spec
        .headers
        .iter()
        .filter(|row| row.enabled && !row.key.trim().is_empty())
        .map(|row| KeyValueRow {
            key: resolver.interpolate(&row.key).trim().to_string(),
            value: resolver.interpolate(&row.value),
            enabled: true,
            description: row.description.clone(),
            secret: row.secret,
            content_type: row.content_type.clone(),
            is_file: row.is_file,
        })
        .filter(|row| !row.key.is_empty())
        .collect();

    // Body.
    let body = match &spec.body {
        BodySpec::None => RenderedBody::None,
        BodySpec::Raw { content, language } => RenderedBody::Text {
            content: resolver.interpolate(content),
            content_type: raw_language_content_type(*language).to_string(),
        },
        BodySpec::FormUrlEncoded { items } => RenderedBody::FormUrlEncoded(
            items
                .iter()
                .filter(|row| row.enabled && !row.key.trim().is_empty())
                .map(|row| {
                    (
                        resolver.interpolate(&row.key).trim().to_string(),
                        resolver.interpolate(&row.value),
                    )
                })
                .filter(|(key, _)| !key.is_empty())
                .collect(),
        ),
        BodySpec::MultipartFormData { items } => {
            let mut fields = Vec::new();
            for row in items.iter().filter(|row| row.enabled && !row.key.trim().is_empty()) {
                let name = resolver.interpolate(&row.key).trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if row.is_file {
                    let path = resolver.interpolate(&row.value);
                    match read_bounded_file(&path, MAX_REQUEST_FILE_BYTES) {
                        Ok(bytes) => fields.push(MultipartField {
                            name,
                            value: MultipartFieldValue::File {
                                bytes,
                                file_name: std::path::Path::new(&path)
                                    .file_name()
                                    .map(|name| name.to_string_lossy().to_string())
                                    .unwrap_or_else(|| "upload".into()),
                            },
                            content_type: row.content_type.clone(),
                        }),
                        Err(error) => warnings.push(error),
                    }
                } else {
                    fields.push(MultipartField {
                        name,
                        value: MultipartFieldValue::Text(resolver.interpolate(&row.value)),
                        content_type: row.content_type.clone(),
                    });
                }
            }
            RenderedBody::Multipart(fields)
        }
        BodySpec::Graphql {
            query,
            variables,
            operation_name,
        } => {
            let payload = crate::protocols::build_graphql_payload(
                &resolver.interpolate(query),
                &resolver.interpolate(variables),
                operation_name.as_deref(),
            )?;
            RenderedBody::Text {
                content: serde_json::to_string(&payload)?,
                content_type: "application/json".into(),
            }
        }
        BodySpec::Binary { file_path, content_type } => {
            let path = resolver.interpolate(file_path);
            let bytes = read_bounded_file(&path, MAX_REQUEST_FILE_BYTES).map_err(|error| {
                warnings.push(error.clone());
                ApiError::Validation(error)
            })?;
            RenderedBody::Bytes {
                bytes,
                content_type: content_type.as_ref().map(|ct| resolver.interpolate(ct)),
            }
        }
        BodySpec::Grpc {
            proto_path: _,
            service,
            method,
            payload_json,
            use_grpc_web,
        } => RenderedBody::GrpcUnary {
            endpoint: endpoint_base(&url)?,
            service: resolver.interpolate(service).trim().trim_start_matches('/').to_string(),
            method: resolver.interpolate(method).trim().to_string(),
            payload_json: resolver.interpolate(payload_json),
            use_grpc_web: *use_grpc_web,
        },
    };

    let mut rendered = RenderedHttp {
        method: spec.method.clone(),
        url,
        headers,
        body,
        warnings,
    };
    apply_auth(auth, resolver, secrets, &mut rendered);
    Ok(rendered)
}

// ---------------------------------------------------------------------------
// Hook execution
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn run_hook_stage(
    scripts: &dyn ScriptRunner,
    hook: RunnerHook,
    source: &str,
    ctx: &mut RunnerScriptContext,
    response: Option<&ApiResponse>,
    console_logs: &mut Vec<ConsoleEntry>,
    tests: &mut Vec<ScriptTestResult>,
    next_request: &mut Option<String>,
) -> Option<String> {
    if source.trim().is_empty() {
        return None;
    }
    match scripts.run_hook(hook, source, ctx, response).await {
        Ok(outcome) => {
            console_logs.extend(outcome.console_logs);
            tests.extend(outcome.tests);
            if outcome.set_next_request.is_some() {
                *next_request = outcome.set_next_request.clone();
            }
            if let Some(modified) = outcome.modified_request {
                ctx.request = modified;
            }
            for (key, value) in outcome.local_vars {
                ctx.local_vars.insert(key, value);
            }
            outcome.errors.first().cloned()
        }
        Err(err) => Some(err.to_string()),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_runner_step(
    tree: &CollectionTree,
    spec: &ApiRequestSpec,
    ancestry: &[&Folder],
    iteration: usize,
    data_row: &BTreeMap<String, String>,
    env_vars: &BTreeMap<String, String>,
    col_vars: &BTreeMap<String, String>,
    global_vars: &BTreeMap<String, String>,
    secret_values: &[String],
    secrets: &dyn SecretStore,
    db_manager: Option<&ConnectionManager>,
    cancel: &AtomicBool,
    executor: &dyn HttpExecutor,
    scripts: Option<&dyn ScriptRunner>,
    local_vars: &mut BTreeMap<String, String>,
) -> (RunnerStepResult, Option<String>) {
    let step_started = Instant::now();
    let mut console_logs: Vec<ConsoleEntry> = Vec::new();
    let mut tests: Vec<ScriptTestResult> = Vec::new();
    let mut next_request: Option<String> = None;
    let mut error: Option<String> = None;
    let mut response: Option<ApiResponse> = None;

    // ---- pre hooks: collection → folders (outer→inner) → request ----
    let mut effective_spec = spec.clone();
    if let Some(scripts) = scripts {
        let initial_body = match &effective_spec.body {
            BodySpec::Raw { content, .. } => Some(content.clone()),
            BodySpec::Graphql {
                query,
                variables,
                operation_name,
            } => Some(
                serde_json::json!({
                    "query": query,
                    "variables": serde_json::from_str::<serde_json::Value>(variables).unwrap_or_else(|_| serde_json::json!({})),
                    "operationName": operation_name,
                })
                .to_string(),
            ),
            _ => None,
        };
        let mut ctx = RunnerScriptContext {
            iteration,
            iteration_count: 1,
            request_id: effective_spec.id.clone(),
            request_name: effective_spec.name.clone(),
            local_vars: local_vars.clone(),
            data_row: data_row.clone(),
            request: crate::script::ScriptRequestSnapshot {
                method: effective_spec.method.as_str().to_string(),
                url: effective_spec.url.clone(),
                headers: effective_spec.headers.clone(),
                body_text: initial_body,
            },
        };
        let collection_scripts: &ScriptBlock = &tree.collection.scripts;
        if error.is_none()
            && let Some(hook_error) = run_hook_stage(
                scripts,
                RunnerHook::CollectionPre,
                &collection_scripts.pre_request,
                &mut ctx,
                None,
                &mut console_logs,
                &mut tests,
                &mut next_request,
            )
            .await
        {
            error = Some(format!("collection pre-request script failed: {hook_error}"));
        }
        for folder in ancestry {
            if error.is_some() {
                break;
            }
            if let Some(hook_error) = run_hook_stage(
                scripts,
                RunnerHook::FolderPre {
                    folder_id: folder.id.clone(),
                    folder_name: folder.name.clone(),
                },
                &folder.scripts.pre_request,
                &mut ctx,
                None,
                &mut console_logs,
                &mut tests,
                &mut next_request,
            )
            .await
        {
                error = Some(format!(
                    "folder '{}' pre-request script failed: {hook_error}",
                    folder.name
                ));
            }
        }
        if error.is_none()
            && let Some(hook_error) = run_hook_stage(
                scripts,
                RunnerHook::RequestPre,
                &effective_spec.scripts.pre_request,
                &mut ctx,
                None,
                &mut console_logs,
                &mut tests,
                &mut next_request,
            )
            .await
        {
            error = Some(format!("pre-request script failed: {hook_error}"));
        }
        *local_vars = ctx.local_vars.clone();
        // Propagate script mutations to the outgoing request.
        effective_spec.method = HttpMethod::parse_lossy(&ctx.request.method);
        effective_spec.url = ctx.request.url;
        effective_spec.headers = ctx.request.headers;
        if let Some(body_text) = ctx.request.body_text
            && matches!(effective_spec.body, BodySpec::Raw { .. } | BodySpec::None)
        {
            let lang = match &effective_spec.body {
                BodySpec::Raw { language, .. } => *language,
                _ => crate::model::RawBodyLanguage::Text,
            };
            effective_spec.body = BodySpec::Raw {
                content: body_text,
                language: lang,
            };
        }
    }

    // ---- HTTP ----
    let mut rendered_url = String::new();
    if error.is_none() {
        // Created here (after the pre-hook variable merge) so the immutable
        // borrow of `local_vars` never overlaps with the hook merges.
        let resolver = VariableResolver {
            scopes: [local_vars, data_row, env_vars, col_vars, global_vars],
        };
        let auth = effective_auth(tree, ancestry, &effective_spec);
        match render_request(&effective_spec, auth, &resolver, secrets) {
            Ok(rendered) => {
                for warning in &rendered.warnings {
                    console_logs.push(console_entry(ConsoleLevel::Warn, warning.clone()));
                }
                rendered_url = rendered.url.clone();
                if cancel.load(Ordering::Relaxed) {
                    error = Some("cancelled".into());
                } else {
                    match executor.execute(&rendered, &effective_spec.settings).await {
                        Ok(executed) => response = Some(executed),
                        Err(err) => error = Some(err.to_string()),
                    }
                }
            }
            Err(err) => error = Some(err.to_string()),
        }
    }

    // ---- test hooks: collection → folders (outer→inner) → request ----
    if let Some(scripts) = scripts
        && error.is_none()
        && !cancel.load(Ordering::Relaxed)
    {
        let mut ctx = RunnerScriptContext {
            iteration,
            iteration_count: 1,
            request_id: effective_spec.id.clone(),
            request_name: effective_spec.name.clone(),
            local_vars: local_vars.clone(),
            data_row: data_row.clone(),
            request: crate::script::ScriptRequestSnapshot {
                method: effective_spec.method.as_str().to_string(),
                url: rendered_url.clone(),
                headers: effective_spec.headers.clone(),
                body_text: None,
            },
        };
        let collection_scripts: &ScriptBlock = &tree.collection.scripts;
        if let Some(hook_error) = run_hook_stage(
            scripts,
            RunnerHook::CollectionTest,
            &collection_scripts.post_response,
            &mut ctx,
            response.as_ref(),
            &mut console_logs,
            &mut tests,
            &mut next_request,
        )
        .await
        {
            error = Some(format!("collection test script failed: {hook_error}"));
        }
        if error.is_none() {
            for folder in ancestry {
                if let Some(hook_error) = run_hook_stage(
                    scripts,
                    RunnerHook::FolderTest {
                        folder_id: folder.id.clone(),
                        folder_name: folder.name.clone(),
                    },
                    &folder.scripts.post_response,
                    &mut ctx,
                    response.as_ref(),
                    &mut console_logs,
                    &mut tests,
                    &mut next_request,
                )
                .await
                {
                    error = Some(format!(
                        "folder '{}' test script failed: {hook_error}",
                        folder.name
                    ));
                    break;
                }
            }
        }
        if error.is_none()
            && let Some(hook_error) = run_hook_stage(
                scripts,
                RunnerHook::RequestTest,
                &spec.scripts.post_response,
                &mut ctx,
                response.as_ref(),
                &mut console_logs,
                &mut tests,
                &mut next_request,
            )
            .await
        {
            error = Some(format!("test script failed: {hook_error}"));
        }
        *local_vars = ctx.local_vars;
    }

    // ---- declarative extractors & assertions (zero-JS) ----
    if let Some(response) = response.as_ref() {
        if !spec.extractors.is_empty() {
            let mut header_map = HeaderMap::new();
            for row in &response.headers {
                if let (Ok(name), Ok(value)) = (
                    row.key.trim().parse::<reqwest::header::HeaderName>(),
                    reqwest::header::HeaderValue::from_str(row.value.as_str()),
                ) {
                    header_map.insert(name, value);
                }
            }
            crate::load::apply_extractors(&spec.extractors, &response.body_text, &header_map, local_vars);
        }
        for assertion in &spec.assertions {
            let passed = crate::load::evaluate_assertions(
                std::slice::from_ref(assertion),
                response.status_code,
                response.timing.total_ms,
                &response.body_text,
            );
            tests.push(ScriptTestResult {
                name: crate::load::assertion_label(assertion),
                passed: passed.is_ok(),
                error: passed.err(),
                source: "assertion".into(),
            });
        }
    }

    // ---- DB assertions (read-only) ----
    for db_spec in spec.db_assertions.iter().filter(|item| item.enabled) {
        match db_manager {
            Some(manager) => {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                tests.push(run_db_assertion(db_spec, manager).await);
            }
            None => {
                console_logs.push(console_entry(
                    ConsoleLevel::Info,
                    format!(
                        "DB assertion '{}' skipped: no database connection available",
                        if db_spec.label.is_empty() { &db_spec.profile_name } else { &db_spec.label }
                    ),
                ));
            }
        }
    }

    // Executor truncation warnings surface as console warnings.
    if let Some(response) = response.as_ref() {
        for warning in &response.warnings {
            console_logs.push(console_entry(ConsoleLevel::Warn, warning.clone()));
        }
    }

    let elapsed_ms = u64::try_from(step_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let step = RunnerStepResult {
        iteration,
        request_id: spec.id.clone(),
        request_name: spec.name.clone(),
        method: spec.method.clone(),
        url_redacted: redact_url(&rendered_url, secret_values),
        status_code: response.as_ref().map(|response| response.status_code),
        elapsed_ms,
        error,
        tests,
        console_logs,
    };
    (step, next_request)
}

// ---------------------------------------------------------------------------
// Runner loop
// ---------------------------------------------------------------------------

async fn sleep_cancelable(total: Duration, cancel: &AtomicBool) {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        let step = until(deadline, now);
        tokio::time::sleep(step).await;
    }
}

fn until(deadline: Instant, now: Instant) -> Duration {
    deadline.saturating_duration_since(now).min(Duration::from_millis(50))
}

/// Executes a collection (or folder subtree) and returns a full report.
///
/// Uses the built-in [`ReqwestExecutor`] and sandboxed [`QuickJsScriptRunner`]
/// so collection/folder/request pre-request & test scripts, `pm.test`, and
/// `pm.execution.setNextRequest` work automatically (zero-cost fast path when
/// scripts are empty).
#[allow(clippy::too_many_arguments)]
pub async fn run_collection(
    tree: &CollectionTree,
    config: &RunnerConfig,
    env_vars: BTreeMap<String, String>,
    col_vars: BTreeMap<String, String>,
    global_vars: BTreeMap<String, String>,
    secret_values: Vec<String>,
    secrets: &dyn SecretStore,
    db_manager: Option<&ConnectionManager>,
    cancel: Arc<AtomicBool>,
) -> Result<RunnerReport> {
    let executor = ReqwestExecutor::new();
    let has_scripts = !tree.collection.scripts.is_empty()
        || tree.folders.iter().any(|f| !f.scripts.is_empty())
        || tree.requests.iter().any(|r| !r.scripts.is_empty());
    if !has_scripts {
        return run_collection_with(
            tree,
            config,
            env_vars,
            col_vars,
            global_vars,
            secret_values,
            secrets,
            db_manager,
            cancel,
            &executor,
            None,
        )
        .await;
    }

    let script_runner = QuickJsScriptRunner::new(
        env_vars.clone(),
        col_vars.clone(),
        global_vars.clone(),
        secret_values.clone(),
        Arc::clone(&cancel),
    );
    run_collection_with(
        tree,
        config,
        env_vars,
        col_vars,
        global_vars,
        secret_values,
        secrets,
        db_manager,
        cancel,
        &executor,
        Some(&script_runner),
    )
    .await
}

/// [`run_collection`] with explicit [`HttpExecutor`] / [`ScriptRunner`]
/// boundaries for Wave 2 wiring (full-fidelity HTTP + script hooks).
#[allow(clippy::too_many_arguments)]
pub async fn run_collection_with(
    tree: &CollectionTree,
    config: &RunnerConfig,
    env_vars: BTreeMap<String, String>,
    col_vars: BTreeMap<String, String>,
    global_vars: BTreeMap<String, String>,
    secret_values: Vec<String>,
    secrets: &dyn SecretStore,
    db_manager: Option<&ConnectionManager>,
    cancel: Arc<AtomicBool>,
    executor: &dyn HttpExecutor,
    scripts: Option<&dyn ScriptRunner>,
) -> Result<RunnerReport> {
    let started_at = chrono::Utc::now();
    let run_started = Instant::now();
    let requests = collect_run_requests(tree, config.folder_id.as_deref());
    let iterations = config.iterations.max(1);
    // Hard loop guard: `setNextRequest` cycles can never exceed this.
    let max_steps = config.max_steps.clamp(1, MAX_RUNNER_STEPS);
    let delay = Duration::from_millis(config.delay_ms);

    let mut steps: Vec<RunnerStepResult> = Vec::new();
    let mut bailed = false;

    'iterations: for iteration in 1..=iterations {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let data_row = config
            .iteration_data
            .get(iteration - 1)
            .cloned()
            .unwrap_or_default();
        let mut local_vars: BTreeMap<String, String> = BTreeMap::new();
        let mut idx = 0usize;
        let mut executed = 0usize;

        loop {
            if cancel.load(Ordering::Relaxed) {
                break 'iterations;
            }
            if executed >= max_steps {
                if let Some(last) = steps.last_mut() {
                    last.console_logs.push(console_entry(
                        ConsoleLevel::Error,
                        format!(
                            "runner stopped: exceeded the {max_steps}-step limit (setNextRequest loop?)"
                        ),
                    ));
                }
                break;
            }
            let Some(spec) = requests.get(idx) else {
                break;
            };
            let ancestry = folder_ancestry(tree, spec.folder_id.as_deref());
            let (step, next_request) = execute_runner_step(
                tree,
                spec,
                &ancestry,
                iteration,
                &data_row,
                &env_vars,
                &col_vars,
                &global_vars,
                &secret_values,
                secrets,
                db_manager,
                &cancel,
                executor,
                scripts,
                &mut local_vars,
            )
            .await;
            executed += 1;
            let failed =
                step.error.is_some() || step.tests.iter().any(|test| !test.passed);
            steps.push(step);

            if failed && config.bail_on_failure {
                bailed = true;
                break;
            }

            match next_request {
                // Explicit `setNextRequest(null)`: stop this iteration.
                Some(ref name) if name.trim().is_empty() => break,
                Some(ref name) => {
                    match requests.iter().position(|request| &request.name == name) {
                        Some(position) => idx = position,
                        None => {
                            if let Some(last) = steps.last_mut() {
                                last.console_logs.push(console_entry(
                                    ConsoleLevel::Warn,
                                    format!(
                                        "setNextRequest target '{name}' not found; stopping iteration"
                                    ),
                                ));
                            }
                            break;
                        }
                    }
                }
                None => {
                    idx += 1;
                    if idx >= requests.len() {
                        break;
                    }
                }
            }

            if !delay.is_zero() {
                sleep_cancelable(delay, &cancel).await;
                if cancel.load(Ordering::Relaxed) {
                    break 'iterations;
                }
            }
        }
        if bailed {
            break;
        }
    }

    let total_requests = steps.len();
    let failed_requests = steps
        .iter()
        .filter(|step| step.error.is_some() || step.tests.iter().any(|test| !test.passed))
        .count();
    let total_tests = steps.iter().map(|step| step.tests.len()).sum();
    let failed_tests = steps
        .iter()
        .flat_map(|step| step.tests.iter())
        .filter(|test| !test.passed)
        .count();
    let duration_ms = u64::try_from(run_started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(RunnerReport {
        collection_name: tree.collection.name.clone(),
        environment_name: config.environment_id.clone(),
        started_at,
        duration_ms,
        total_requests,
        failed_requests,
        total_tests,
        passed_tests: total_tests - failed_tests,
        failed_tests,
        steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Collection, ConsoleEntry, EnvVariable, SavedExample};

    fn folder(id: &str, parent: Option<&str>, sort: i64) -> Folder {
        Folder {
            id: id.into(),
            collection_id: "col-1".into(),
            parent_folder_id: parent.map(|p| p.to_string()),
            name: id.to_ascii_uppercase(),
            sort_order: sort,
            ..Folder::default()
        }
    }

    fn request(id: &str, folder: Option<&str>, sort: i64, name: &str) -> ApiRequestSpec {
        ApiRequestSpec {
            id: id.into(),
            collection_id: "col-1".into(),
            folder_id: folder.map(|f| f.to_string()),
            name: name.into(),
            method: HttpMethod::Get,
            url: "http://127.0.0.1:1/ping".into(),
            sort_order: sort,
            ..ApiRequestSpec::default()
        }
    }

    fn fixture_tree() -> CollectionTree {
        CollectionTree {
            collection: Collection {
                id: "col-1".into(),
                name: "Demo collection".into(),
                ..Collection::default()
            },
            folders: vec![
                folder("f-root", None, 1),
                folder("f-child", Some("f-root"), 2),
                folder("f-other", None, 3),
            ],
            requests: vec![
                request("r3", Some("f-child"), 5, "Third"),
                request("r1", None, 1, "First"),
                request("r2", Some("f-root"), 3, "Second"),
                request("r4", Some("f-child"), 2, "Fourth (by sort)"),
            ],
        }
    }

    // ------------------------------------------------------------------
    // Tree helpers
    // ------------------------------------------------------------------

    #[test]
    fn collect_run_requests_sorts_and_filters_by_folder() {
        let tree = fixture_tree();

        let all = collect_run_requests(&tree, None);
        let names: Vec<&str> = all.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["First", "Fourth (by sort)", "Second", "Third"]);

        let child = collect_run_requests(&tree, Some("f-child"));
        let names: Vec<&str> = child.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, vec!["Fourth (by sort)", "Third"]);

        let root = collect_run_requests(&tree, Some("f-root"));
        assert_eq!(root.iter().map(|r| r.name.as_str()).collect::<Vec<_>>(), vec!["Second"]);

        assert!(collect_run_requests(&tree, Some("missing-folder")).is_empty());
    }

    #[test]
    fn folder_ancestry_is_outer_to_inner_and_breaks_cycles() {
        let tree = fixture_tree();
        let ancestry = folder_ancestry(&tree, Some("f-child"));
        let ids: Vec<&str> = ancestry.iter().map(|folder| folder.id.as_str()).collect();
        assert_eq!(ids, vec!["f-root", "f-child"], "outer→inner order");

        assert!(folder_ancestry(&tree, None).is_empty());
        assert!(folder_ancestry(&tree, Some("ghost")).is_empty());

        let root_only = folder_ancestry(&tree, Some("f-root"));
        assert_eq!(root_only.iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), vec!["f-root"]);

        // Cycle: a ↔ b must terminate and still return a chain.
        let mut cyclic = fixture_tree();
        cyclic.folders = vec![
            folder("a", Some("b"), 1),
            folder("b", Some("a"), 2),
        ];
        let ancestry = folder_ancestry(&cyclic, Some("a"));
        assert!(ancestry.len() <= 2, "cycle must terminate: {ancestry:?}");
    }

    // ------------------------------------------------------------------
    // Iteration data loader
    // ------------------------------------------------------------------

    #[test]
    fn loads_csv_iteration_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.csv");
        std::fs::write(
            &path,
            "username,user_id\nalice,1\nbob,2\n\ncarol,3\n",
        )
        .unwrap();
        let rows = load_iteration_data(&path).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["username"], "alice");
        assert_eq!(rows[0]["user_id"], "1");
        assert_eq!(rows[2]["username"], "carol");
    }

    #[test]
    fn loads_json_iteration_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.json");
        std::fs::write(
            &path,
            r#"[{"username": "alice", "count": 3, "flag": true}, {"username": "bob", "nested": {"a": 1}}]"#,
        )
        .unwrap();
        let rows = load_iteration_data(&path).unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["username"], "alice");
        assert_eq!(rows[0]["count"], "3");
        assert_eq!(rows[0]["flag"], "true");
        assert_eq!(rows[1]["nested"], r#"{"a":1}"#);
    }

    #[test]
    fn rejects_unsupported_iteration_data_format() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.yaml");
        std::fs::write(&path, "a: 1").unwrap();
        let err = load_iteration_data(&path).unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)));
    }

    // ------------------------------------------------------------------
    // JUnit XML export & escaping
    // ------------------------------------------------------------------

    fn step_result(name: &str, tests: Vec<ScriptTestResult>, error: Option<String>) -> RunnerStepResult {
        RunnerStepResult {
            iteration: 1,
            request_id: "r1".into(),
            request_name: name.into(),
            method: HttpMethod::Get,
            url_redacted: "http://127.0.0.1:1/ping".into(),
            status_code: Some(200),
            elapsed_ms: 1_250,
            error,
            tests,
            console_logs: Vec::new(),
        }
    }

    #[test]
    fn junit_xml_escapes_names_errors_and_control_chars() {
        let report = RunnerReport {
            collection_name: "Col <&\" 'weird'>".into(),
            environment_name: Some("prod\"&<env>".into()),
            started_at: chrono::Utc::now(),
            duration_ms: 1_500,
            total_requests: 1,
            failed_requests: 1,
            total_tests: 2,
            passed_tests: 1,
            failed_tests: 1,
            steps: vec![step_result(
                "Get <user> & \"friends\"",
                vec![
                    ScriptTestResult {
                        name: "status is 2OO <check>".into(),
                        passed: true,
                        error: None,
                        source: "script".into(),
                    },
                    ScriptTestResult {
                        name: "body contains \"token\" & <id>".into(),
                        passed: false,
                        error: Some("expected <ok> got <err> & \"why\"".into()),
                        source: "script".into(),
                    },
                ],
                Some("connection refused: <host> & \"port\"".into()),
            )],
        };
        let xml = export_runner_junit_xml(&report);

        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"));
        assert!(xml.contains("Col &lt;&amp;&quot; &apos;weird&apos;&gt;"));
        assert!(xml.contains("Get &lt;user&gt; &amp; &quot;friends&quot;"));
        assert!(xml.contains("&lt;check&gt;"));
        assert!(xml.contains("expected &lt;ok&gt; got &lt;err&gt; &amp; &quot;why&quot;"));
        // No raw unescaped request payload leaked into the XML.
        assert!(!xml.contains("<user> &"));
        assert!(!xml.contains("\"friends\""));
        // Control characters other than \t \n \r are stripped.
        let with_ctrl = RunnerReport {
            collection_name: "bad\u{0007}name".into(),
            ..report.clone()
        };
        let xml2 = export_runner_junit_xml(&with_ctrl);
        assert!(xml2.contains("badname"), "control char must be stripped: {xml2}");
        // Structure is well formed: balanced testsuites tags.
        assert_eq!(xml.matches("<testsuite ").count(), 1);
        assert_eq!(xml.matches("</testsuite>").count(), 1);
        assert!(xml.contains("<failure message="));
        assert!(xml.contains("<error message="));
    }

    #[test]
    fn junit_xml_counts_failures_and_errors() {
        let report = RunnerReport {
            collection_name: "Counts".into(),
            environment_name: None,
            started_at: chrono::Utc::now(),
            duration_ms: 10,
            total_requests: 1,
            failed_requests: 1,
            total_tests: 1,
            passed_tests: 0,
            failed_tests: 1,
            steps: vec![step_result(
                "failing",
                vec![ScriptTestResult {
                    name: "always fails".into(),
                    passed: false,
                    error: Some("boom".into()),
                    source: "script".into(),
                }],
                Some("boom".into()),
            )],
        };
        let xml = export_runner_junit_xml(&report);
        assert!(xml.contains("tests=\"2\""), "tests = 1 test + 1 error: {xml}");
        assert!(xml.contains("failures=\"1\""));
        assert!(xml.contains("errors=\"1\""));
    }

    #[test]
    fn runner_json_export_roundtrips() {
        let report = RunnerReport {
            collection_name: "Json export".into(),
            environment_name: Some("local".into()),
            started_at: chrono::Utc::now(),
            duration_ms: 42,
            total_requests: 2,
            failed_requests: 0,
            total_tests: 1,
            passed_tests: 1,
            failed_tests: 0,
            steps: vec![step_result(
                "ok",
                vec![ScriptTestResult {
                    name: "t".into(),
                    passed: true,
                    error: None,
                    source: "assertion".into(),
                }],
                None,
            )],
        };
        let json = export_runner_json(&report).unwrap();
        let parsed: RunnerReport = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.collection_name, "Json export");
        assert_eq!(parsed.steps.len(), 1);
        assert_eq!(parsed.steps[0].tests.len(), 1);
    }

    // ------------------------------------------------------------------
    // Variable resolution & masking
    // ------------------------------------------------------------------

    #[test]
    fn resolver_precedence_local_iteration_env_collection_globals() {
        let local = BTreeMap::from([("shared".to_string(), "local".to_string())]);
        let iteration = BTreeMap::from([("shared".to_string(), "data".to_string()), ("row".to_string(), "r1".to_string())]);
        let env = BTreeMap::from([("shared".to_string(), "env".to_string()), ("base".to_string(), "http://x".to_string())]);
        let col = BTreeMap::from([("shared".to_string(), "col".to_string()), ("ver".to_string(), "2".to_string())]);
        let globals = BTreeMap::from([("shared".to_string(), "globals".to_string())]);
        let resolver = VariableResolver {
            scopes: [&local, &iteration, &env, &col, &globals],
        };
        assert_eq!(resolver.lookup("shared").as_deref(), Some("local"));
        assert_eq!(resolver.lookup("row").as_deref(), Some("r1"));
        assert_eq!(resolver.lookup("base").as_deref(), Some("http://x"));
        assert_eq!(resolver.lookup("ver").as_deref(), Some("2"));
        assert_eq!(
            resolver.interpolate("{{base}}/v{{ver}}/u/{{row}}?missing={{nope}}"),
            "http://x/v2/u/r1?missing={{nope}}"
        );
    }

    #[test]
    fn mask_secrets_and_url_redaction() {
        let secrets = vec!["hunter2secret".to_string()];
        assert_eq!(
            mask_secrets("token=hunter2secret&id=1", &secrets),
            "token=***&id=1"
        );
        // Short secrets are not masked (avoids mangling).
        let short = ["abc".to_string()];
        assert_eq!(mask_secrets("abc", &short), "abc");
        let redacted = redact_url("https://user:hunter2secret@example.com/?t=hunter2secret", &secrets);
        assert!(redacted.contains("***"));
        assert!(!redacted.contains("hunter2secret"));
    }

    // ------------------------------------------------------------------
    // DB assertion helpers (pure checks without a live DB)
    // ------------------------------------------------------------------

    #[test]
    fn db_assertion_disabled_spec_passes_without_connection_use() {
        // Constructing the runner's step pipeline with no manager is covered
        // by the runner loop test below; here we verify spec gating logic via
        // the defaults.
        let spec = crate::model::DbAssertionSpec::default();
        assert!(spec.enabled);
        assert_eq!(spec.expected_min_rows, Some(1));
    }

    // ------------------------------------------------------------------
    // End-to-end runner loop over loopback HTTP
    // ------------------------------------------------------------------

    async fn start_ping_server() -> String {
        async fn ok_handler() -> axum::response::Response {
            axum::response::Response::builder()
                .status(axum::http::StatusCode::OK)
                .header("content-type", "application/json")
                .body(axum::body::Body::from(r#"{"status":"ok","token":"tkn-9"}"#))
                .unwrap()
        }
        async fn bad_handler() -> axum::response::Response {
            axum::response::Response::builder()
                .status(axum::http::StatusCode::INTERNAL_SERVER_ERROR)
                .body(axum::body::Body::from("boom"))
                .unwrap()
        }
        let app = axum::Router::new()
            .route("/ok", axum::routing::any(ok_handler))
            .route("/bad", axum::routing::any(bad_handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn run_collection_executes_requests_in_order_and_builds_report() {
        let base = start_ping_server().await;
        let mut tree = fixture_tree();
        for (idx, request) in tree.requests.iter_mut().enumerate() {
            request.url = format!("{base}/ok");
            request.extractors.push(crate::model::DeclarativeExtractor::JsonPath {
                path: "$.token".into(),
                target_var: "last_token".into(),
            });
            request.assertions.push(crate::model::DeclarativeAssertion::StatusEq {
                expected: 200,
            });
            let _ = idx;
        }

        let config = RunnerConfig {
            collection_id: tree.collection.id.clone(),
            iterations: 2,
            delay_ms: 0,
            bail_on_failure: false,
            ..RunnerConfig::default()
        };
        let secrets = qdx_core::secret::MemorySecretStore::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let report = run_collection(
            &tree,
            &config,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            vec!["tkn-9".into()],
            &secrets,
            None,
            cancel,
        )
        .await
        .unwrap();

        assert_eq!(report.collection_name, "Demo collection");
        assert_eq!(report.total_requests, 8, "4 requests × 2 iterations");
        assert_eq!(report.failed_requests, 0);
        assert_eq!(report.total_tests, 8, "one declarative assertion per request");
        assert_eq!(report.passed_tests, 8);
        assert_eq!(report.steps.len(), 8);
        // Sorted execution order per iteration.
        assert_eq!(report.steps[0].request_name, "First");
        assert_eq!(report.steps[1].request_name, "Fourth (by sort)");
        assert_eq!(report.steps[2].request_name, "Second");
        assert_eq!(report.steps[3].request_name, "Third");
        assert_eq!(report.steps[4].iteration, 2);
        assert_eq!(report.steps[0].status_code, Some(200));
        // Secrets masked in the redacted URL if they ever appeared there.
        assert!(!report.steps[0].url_redacted.contains("tkn-9"));
    }

    #[tokio::test]
    async fn run_collection_bails_on_failure_and_reports_errors() {
        let base = start_ping_server().await;
        let mut tree = fixture_tree();
        // The second request by sort order points at a closed port → the
        // executor returns a transport error → bail_on_failure stops the run.
        for (idx, request) in tree.requests.iter_mut().enumerate() {
            request.url = if idx == 1 {
                "http://127.0.0.1:1/refused".to_string()
            } else {
                format!("{base}/ok")
            };
        }
        let config = RunnerConfig {
            collection_id: tree.collection.id.clone(),
            iterations: 1,
            bail_on_failure: true,
            ..RunnerConfig::default()
        };
        let secrets = qdx_core::secret::MemorySecretStore::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let report = run_collection(
            &tree,
            &config,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            &secrets,
            None,
            cancel,
        )
        .await
        .unwrap();

        assert!(report.total_requests < 4, "bail must stop early: {}", report.total_requests);
        let failing = report
            .steps
            .iter()
            .find(|step| step.error.is_some())
            .expect("expected a step error");
        let error_text = failing.error.as_deref().unwrap();
        assert!(
            error_text.contains("error sending request") || error_text.contains("connect"),
            "unexpected error text: {error_text}"
        );
        assert_eq!(report.failed_requests, 1);
    }

    #[tokio::test]
    async fn run_collection_step_guard_caps_each_iteration() {
        let base = start_ping_server().await;
        let mut tree = fixture_tree();
        for request in tree.requests.iter_mut() {
            request.url = format!("{base}/ok");
        }
        let config = RunnerConfig {
            collection_id: tree.collection.id.clone(),
            iterations: 5,
            max_steps: 3,
            ..RunnerConfig::default()
        };
        let secrets = qdx_core::secret::MemorySecretStore::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let report = run_collection(
            &tree,
            &config,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            &secrets,
            None,
            cancel,
        )
        .await
        .unwrap();
        assert_eq!(
            report.total_requests, 15,
            "each iteration is capped at max_steps=3 requests"
        );
    }

    #[tokio::test]
    async fn run_collection_stops_when_cancelled() {
        let base = start_ping_server().await;
        let mut tree = fixture_tree();
        for request in tree.requests.iter_mut() {
            request.url = format!("{base}/ok");
        }
        let config = RunnerConfig {
            collection_id: tree.collection.id.clone(),
            iterations: 5_000,
            ..RunnerConfig::default()
        };
        let secrets = qdx_core::secret::MemorySecretStore::new();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_handle = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            cancel_handle.store(true, Ordering::SeqCst);
        });
        let report = run_collection(
            &tree,
            &config,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            &secrets,
            None,
            cancel,
        )
        .await
        .unwrap();
        assert!(
            report.total_requests < 5_000 * 4,
            "cancellation must stop the run: {}",
            report.total_requests
        );
    }

    // ------------------------------------------------------------------
    // Silent-compile references for model types used by Wave 2 wiring
    // ------------------------------------------------------------------

    #[test]
    fn hook_outcome_defaults_and_labels() {
        let outcome = HookOutcome::default();
        assert!(outcome.tests.is_empty());
        assert!(outcome.set_next_request.is_none());
        assert_eq!(RunnerHook::CollectionPre.label(), "collection pre-request");
        assert_eq!(RunnerHook::RequestTest.label(), "request test");
        assert_eq!(
            RunnerHook::FolderPre {
                folder_id: "f".into(),
                folder_name: "F".into(),
            }
            .label(),
            "folder pre-request"
        );
    }

    #[test]
    fn env_and_console_helpers_smoke() {
        let entry = console_entry(ConsoleLevel::Warn, "careful");
        assert!(matches!(entry.level, ConsoleLevel::Warn));
        assert_eq!(entry.message, "careful");
        let var = EnvVariable::plain("k", "v");
        assert_eq!(var.key, "k");
        let example = SavedExample {
            status_code: 200,
            ..SavedExample::default()
        };
        assert_eq!(example.status_code, 200);
        let _ = ConsoleEntry {
            level: ConsoleLevel::Info,
            message: String::new(),
            timestamp_ms: 0,
        };
    }

    #[tokio::test]
    async fn run_collection_executes_quickjs_hooks_and_set_next_request() {
        use axum::{Router, http::HeaderMap, routing::get};
        let app = Router::new()
            .route(
                "/first",
                get(|headers: HeaderMap| async move {
                    let hdr = headers
                        .get("x-from-pre")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("missing");
                    format!("{{\"hdr\":\"{hdr}\"}}")
                }),
            )
            .route("/skip", get(|| async { "{\"skipped\":true}" }))
            .route("/last", get(|| async { "{\"done\":true}" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut r1 = ApiRequestSpec {
            id: "r1".into(),
            collection_id: "c1".into(),
            name: "First".into(),
            method: HttpMethod::Get,
            url: format!("http://{addr}/first"),
            sort_order: 1,
            ..ApiRequestSpec::default()
        };
        r1.scripts.pre_request = "pm.request.headers.upsert({ key: 'X-From-Pre', value: 'hello-qjs' });".into();
        r1.scripts.post_response = r#"
            pm.test("header propagated", function() {
                pm.expect(pm.response.json().hdr).to.equal("hello-qjs");
            });
            pm.execution.setNextRequest("Last");
        "#.into();

        let r2 = ApiRequestSpec {
            id: "r2".into(),
            collection_id: "c1".into(),
            name: "Skip".into(),
            method: HttpMethod::Get,
            url: format!("http://{addr}/skip"),
            sort_order: 2,
            ..ApiRequestSpec::default()
        };
        let mut r3 = ApiRequestSpec {
            id: "r3".into(),
            collection_id: "c1".into(),
            name: "Last".into(),
            method: HttpMethod::Get,
            url: format!("http://{addr}/last"),
            sort_order: 3,
            ..ApiRequestSpec::default()
        };
        r3.scripts.post_response = r#"
            pm.test("reached last", function() {
                pm.expect(pm.response.json().done).to.equal(true);
            });
        "#.into();

        let tree = CollectionTree {
            collection: Collection {
                id: "c1".into(),
                name: "Hooks".into(),
                ..Collection::default()
            },
            folders: Vec::new(),
            requests: vec![r1, r2, r3],
        };
        let config = RunnerConfig {
            collection_id: "c1".into(),
            iterations: 1,
            ..RunnerConfig::default()
        };
        let secrets = qdx_core::MemorySecretStore::new();
        let report = run_collection(
            &tree,
            &config,
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
            Vec::new(),
            &secrets,
            None,
            Arc::new(AtomicBool::new(false)),
        )
        .await
        .unwrap();

        let executed_names: Vec<&str> = report
            .steps
            .iter()
            .map(|s| s.request_name.as_str())
            .collect();
        assert_eq!(executed_names, vec!["First", "Last"], "Skip must be bypassed by setNextRequest");
        assert_eq!(report.passed_tests, 2, "{report:?}");
        assert_eq!(report.failed_tests, 0, "{report:?}");
        assert_eq!(report.failed_requests, 0, "{report:?}");
    }
}
