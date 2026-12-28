//! Sandboxed `rquickjs` JavaScript scripting runtime for Postman-compatible
//! `pm.*` pre-request and post-response scripts.
//!
//! # Security model
//!
//! * **Zero host escape.** The QuickJS context exposes no filesystem, environment,
//!   process, exec, or socket access. The only native bridges are the explicitly
//!   registered `__qdx_*` functions in this module, all of which are bounded.
//! * **Hard caps on every run.** Every runtime gets a heap limit
//!   ([`MAX_SCRIPT_HEAP_BYTES`]), a stack limit ([`MAX_SCRIPT_STACK_BYTES`]) and an
//!   interrupt handler that enforces both the wall-clock deadline (`timeout_ms`) and
//!   an optional [`Arc<AtomicBool>`] cancel flag.
//! * **Tokio safety.** `rquickjs::Runtime` is `!Send`; [`run_script_async`] runs the
//!   whole engine inside [`tokio::task::spawn_blocking`] so it never crosses `.await`.
//! * **Secret redaction.** Every console line and every surfaced script error is
//!   passed through [`qdx_core::redact_secrets`] against `ScriptInput::secret_values`.
//! * **Bounded subrequests.** `pm.sendRequest` is bridged synchronously through
//!   `__qdx_send_request`, capped at [`MAX_SCRIPT_SUBREQUESTS`] calls per execution,
//!   with a strict TLS-verified client and a hard response size cap
//!   ([`MAX_RESPONSE_BYTES`]).
//!
//! Script-level failures (syntax errors, thrown exceptions, timeouts, OOM) are
//! captured in [`ScriptOutput::error`] instead of failing the [`Result`]; only
//! infrastructure failures (runtime construction, spawn join errors, oversized
//! input) return `Err`.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
use qdx_core::redact_secrets;
use rquickjs::{CatchResultExt, CaughtError, Context, FromJs, Function, Runtime};
use serde_json::{json, Value};

use crate::error::{ApiError, Result};
use crate::model::{
    ConsoleEntry, ConsoleLevel, DEFAULT_SCRIPT_TIMEOUT_MS, KeyValueRow, MAX_RESPONSE_BYTES,
    MAX_SCRIPT_HEAP_BYTES, MAX_SCRIPT_STACK_BYTES, MAX_SCRIPT_SUBREQUESTS, ScriptTestResult,
};

// ---------------------------------------------------------------------------
// Limits
// ---------------------------------------------------------------------------

// The crate-wide script limits (heap, stack, default timeout, subrequest cap and
// response size cap) are declared once in `model.rs` and imported above so every
// consumer sees a single source of truth.

/// Maximum number of console entries buffered per script execution.
pub const MAX_CONSOLE_LOG_ENTRIES: usize = 500;

/// Maximum byte length of a single console message after truncation (16 KiB).
pub const MAX_LOG_MESSAGE_BYTES: usize = 16 * 1024;

/// Maximum byte length of the script source accepted for execution (1 MiB).
pub const MAX_SCRIPT_SOURCE_BYTES: usize = 1024 * 1024;

/// Maximum byte length of a serialized `pm.sendRequest` spec (1 MiB).
pub const MAX_SUBREQUEST_SPEC_BYTES: usize = 1024 * 1024;

/// Maximum number of headers forwarded on a subrequest.
pub const MAX_SUBREQUEST_HEADERS: usize = 64;

/// Maximum byte length of a single subrequest header name or value (16 KiB).
pub const MAX_SUBREQUEST_HEADER_BYTES: usize = 16 * 1024;

/// Per-subrequest wall-clock budget; also clamped by the remaining script deadline.
pub const SUBREQUEST_TIMEOUT_MS: u64 = 30_000;

/// Maximum byte length of the surfaced script error message (64 KiB).
pub const MAX_SCRIPT_ERROR_BYTES: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

/// Which script phase is being executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptPhase {
    /// Runs before the request is sent; may modify the outgoing request.
    PreRequest,
    /// Runs after the response is received; may run tests and set variables.
    PostResponse,
}

impl ScriptPhase {
    /// Event name surfaced through `pm.info.eventName` and the boot payload.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreRequest => "prerequest",
            Self::PostResponse => "test",
        }
    }
}

/// Immutable view of the outgoing request handed to the script engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptRequestSnapshot {
    /// HTTP method (e.g. `GET`).
    pub method: String,
    /// Absolute request URL.
    pub url: String,
    /// Header rows (disabled rows included).
    pub headers: Vec<KeyValueRow>,
    /// Raw body text when a body is present.
    pub body_text: Option<String>,
}

/// Immutable view of the received response handed to post-response scripts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptResponseSnapshot {
    /// HTTP status code (e.g. `200`).
    pub status_code: u16,
    /// HTTP status text (e.g. `OK`).
    pub status_text: String,
    /// Header rows as received.
    pub headers: Vec<KeyValueRow>,
    /// Cookie records visible to the request domain.
    pub cookies: Vec<crate::model::CookieRecord>,
    /// Decoded response body text.
    pub body_text: String,
    /// Measured response time in milliseconds.
    pub response_time_ms: u64,
    /// Response body size in bytes.
    pub size_bytes: usize,
}

/// Everything a script run needs: phase, source, variables and limits.
#[derive(Debug, Clone)]
pub struct ScriptInput {
    /// Pre-request or post-response phase.
    pub phase: ScriptPhase,
    /// Raw user script source.
    pub script: String,
    /// Human-readable origin, e.g. `"Collection"`, `"Folder: Auth"`, `"Request"`.
    pub source_label: String,
    /// Snapshot of the outgoing request.
    pub request: ScriptRequestSnapshot,
    /// Snapshot of the response; only present for [`ScriptPhase::PostResponse`].
    pub response: Option<ScriptResponseSnapshot>,
    /// Request display name surfaced via `pm.info.requestName`.
    pub request_name: String,
    /// Current data iteration index (0-based).
    pub iteration: usize,
    /// Total number of data iterations.
    pub iteration_count: usize,
    /// Request-local variables (`pm.variables`, highest precedence).
    pub local_vars: BTreeMap<String, String>,
    /// Current iteration data row (`pm.iterationData`, read-only for the caller).
    pub iteration_data: BTreeMap<String, String>,
    /// Environment variables (`pm.environment`).
    pub env_vars: BTreeMap<String, String>,
    /// Collection variables (`pm.collectionVariables`).
    pub collection_vars: BTreeMap<String, String>,
    /// Global variables (`pm.globals`).
    pub global_vars: BTreeMap<String, String>,
    /// Secret values redacted from console logs and surfaced errors.
    pub secret_values: Vec<String>,
    /// Wall-clock budget for this run; `0` selects [`DEFAULT_SCRIPT_TIMEOUT_MS`].
    pub timeout_ms: u64,
    /// Whether `pm.sendRequest` may issue subrequests.
    pub allow_send_request: bool,
    /// Cooperative cancellation flag checked by the runtime interrupt handler.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl ScriptInput {
    /// Effective wall-clock timeout in milliseconds.
    #[must_use]
    pub fn effective_timeout_ms(&self) -> u64 {
        if self.timeout_ms == 0 {
            DEFAULT_SCRIPT_TIMEOUT_MS
        } else {
            self.timeout_ms
        }
    }
}

/// Everything a script run produced.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScriptOutput {
    /// The request as modified by a pre-request script; `None` when untouched.
    pub modified_request: Option<ScriptRequestSnapshot>,
    /// Final environment variables (input map merged with script writes).
    pub env_vars: BTreeMap<String, String>,
    /// Final collection variables.
    pub collection_vars: BTreeMap<String, String>,
    /// Final global variables.
    pub global_vars: BTreeMap<String, String>,
    /// Final request-local variables.
    pub local_vars: BTreeMap<String, String>,
    /// `pm.test` outcomes in execution order.
    pub tests: Vec<ScriptTestResult>,
    /// Redacted console entries (`console.log/info/warn/error`).
    pub console_logs: Vec<ConsoleEntry>,
    /// `Some(None)` when `setNextRequest(null)` stops the run;
    /// `Some(Some(name))` when the next request was named; `None` when unset.
    pub next_request: Option<Option<String>>,
    /// Redacted script failure message (syntax error, exception, timeout, OOM).
    pub error: Option<String>,
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Async entry point: runs the script on the blocking thread pool.
///
/// `rquickjs::Runtime` is `!Send`, so the engine must never cross an `.await`;
/// this wrapper keeps the entire runtime inside [`tokio::task::spawn_blocking`]
/// and only ships the `Send` [`ScriptOutput`] across.
///
/// # Errors
///
/// Returns [`ApiError::Script`] when the blocking task panics or the input is
/// invalid. Script-level failures are reported through [`ScriptOutput::error`].
pub async fn run_script_async(input: ScriptInput) -> Result<ScriptOutput> {
    // Zero-cost fast path: skip the spawn entirely for empty scripts.
    if input.script.trim().is_empty() {
        return Ok(passthrough_output(&input));
    }
    if input.script.len() > MAX_SCRIPT_SOURCE_BYTES {
        return Err(ApiError::Validation(format!(
            "script exceeds maximum size of {MAX_SCRIPT_SOURCE_BYTES} bytes"
        )));
    }
    // Capture the handle before entering the blocking task; blocking threads are
    // not guaranteed to have the runtime context entered.
    let handle = tokio::runtime::Handle::try_current().ok();
    tokio::task::spawn_blocking(move || run_script_blocking(input, handle))
        .await
        .map_err(|join| ApiError::Script(format!("script execution task failed: {join}")))?
}

/// Blocking entry point: creates a fresh sandboxed runtime and executes the script.
///
/// `handle` is the tokio runtime handle used by the `pm.sendRequest` bridge; pass
/// `None` (or call from outside a runtime) to disable subrequests.
///
/// # Errors
///
/// Returns [`ApiError::Script`] when the sandbox itself cannot be created and
/// [`ApiError::Validation`] when the input violates hard limits. Script-level
/// failures are reported through [`ScriptOutput::error`].
pub fn run_script_blocking(input: ScriptInput, handle: Option<tokio::runtime::Handle>) -> Result<ScriptOutput> {
    // Zero-cost fast path: return before creating a Runtime.
    if input.script.trim().is_empty() {
        return Ok(passthrough_output(&input));
    }
    if input.script.len() > MAX_SCRIPT_SOURCE_BYTES {
        return Err(ApiError::Validation(format!(
            "script exceeds maximum size of {MAX_SCRIPT_SOURCE_BYTES} bytes"
        )));
    }

    let effective_timeout_ms = input.effective_timeout_ms();
    let deadline = Instant::now() + Duration::from_millis(effective_timeout_ms);
    let cancel = Arc::clone(&input.cancel.clone().unwrap_or_default());
    let cancel_present = input.cancel.is_some();
    let allow_send_request = input.allow_send_request;

    // Shared state handed to the native bridges. Native closures must be
    // `'static` (the `ctx.with` callback is higher-ranked over the context
    // lifetime), so the bridges own `Rc`/`Arc` clones instead of borrows.
    let logs: Rc<RefCell<Vec<ConsoleEntry>>> = Rc::new(RefCell::new(Vec::new()));
    let subrequests: Rc<Cell<usize>> = Rc::new(Cell::new(0));
    let secret_values = Arc::new(input.secret_values.clone());

    let runtime = Runtime::new()
        .map_err(|e| ApiError::Script(format!("failed to initialize script runtime: {e}")))?;
    runtime.set_memory_limit(MAX_SCRIPT_HEAP_BYTES);
    runtime.set_max_stack_size(MAX_SCRIPT_STACK_BYTES);
    runtime.set_interrupt_handler(Some(Box::new(move || {
        Instant::now() >= deadline || cancel.load(Ordering::Relaxed)
    })));

    let context = Context::full(&runtime)
        .map_err(|e| ApiError::Script(format!("failed to initialize script context: {e}")))?;

    let boot_json = build_boot_json(&input);

    let mut user_error: Option<String> = None;
    let mut raw_result: Option<String> = None;
    let mut suspected_oom = false;
    context.with(|ctx| -> bool {
        let globals = ctx.globals();

        let log_fn = Function::new(
            ctx.clone(),
            {
                let logs = Rc::clone(&logs);
                let secret_values = Arc::clone(&secret_values);
                move |level: String, message: String| {
                    push_console_log(&logs, &secret_values[..], &level, &message);
                }
            },
        );
        let uuid_fn = Function::new(ctx.clone(), || uuid::Uuid::new_v4().to_string());
        let hash_fn = Function::new(ctx.clone(), |algo: String, data: String| {
            crypto_hash_hex(&algo, data.as_bytes())
                .map_err(|message| rquickjs::Error::FromJs {
                    from: "string",
                    to: "digest",
                    message: Some(message),
                })
        });
        let hmac_fn = Function::new(ctx.clone(), |algo: String, key: String, data: String| {
            crypto_hmac_hex(&algo, key.as_bytes(), data.as_bytes())
                .map_err(|message| rquickjs::Error::FromJs {
                    from: "string",
                    to: "digest",
                    message: Some(message),
                })
        });
        let b64_encode_fn = Function::new(ctx.clone(), |data: String| {
            BASE64_STANDARD.encode(data.as_bytes())
        });
        let b64_decode_fn = Function::new(ctx.clone(), |data: String| {
            BASE64_STANDARD
                .decode(data.trim())
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
                .map_err(|message| rquickjs::Error::FromJs {
                    from: "string",
                    to: "base64",
                    message: Some(message.to_string()),
                })
        });
        let send_request_fn = Function::new(
            ctx.clone(),
            {
                let subrequests = Rc::clone(&subrequests);
                let handle = handle.clone();
                move |spec_json: String| {
                    execute_subrequest(
                        &spec_json,
                        allow_send_request,
                        &subrequests,
                        deadline,
                        handle.as_ref(),
                    )
                }
            },
        );

        for (name, func) in [
            ("__qdx_log", log_fn),
            ("__qdx_uuid", uuid_fn),
            ("__qdx_crypto_hash", hash_fn),
            ("__qdx_crypto_hmac", hmac_fn),
            ("__qdx_base64_encode", b64_encode_fn),
            ("__qdx_base64_decode", b64_decode_fn),
            ("__qdx_send_request", send_request_fn),
        ] {
            let Ok(func) = func else {
                user_error = Some(format!("failed to register native bridge {name}"));
                return false;
            };
            if globals.set(name, func).is_err() {
                user_error = Some(format!("failed to register native bridge {name}"));
                return false;
            }
        }

        // Boot payload (plain JSON object for the shim).
        let boot_source = format!(
            "globalThis.__qdx_boot = JSON.parse({});",
            js_string_literal(&boot_json)
        );
        if let Err(message) = eval_unit(&ctx, &boot_source) {
            user_error = Some(format!("script bootstrap failed: {message}"));
            return false;
        }

        // Postman `pm.*` shim.
        if let Err(message) = eval_unit(&ctx, PM_SHIM_JS) {
            user_error = Some(format!("script shim failed: {message}"));
            return false;
        }

        // The user script itself.
        if let Err(message) = eval_unit(&ctx, &input.script) {
            // QuickJS cannot always allocate an Error object once the heap limit
            // is exhausted; a null/empty exception message after a hard failure
            // is treated as a suspected out-of-memory condition below.
            suspected_oom = matches!(message.as_str(), "" | "null" | "undefined");
            user_error = Some(message);
        }

        // Collect partial results even when the script failed, so tests and
        // variable writes that happened before the throw are not lost. On a
        // suspected heap exhaustion this is deferred so a GC can run first
        // (`run_gc` must not be called while the context lock is held).
        if !suspected_oom {
            collect_result(&ctx, &mut raw_result, &mut user_error);
        }
        true
    });

    if suspected_oom {
        runtime.run_gc();
        context.with(|ctx| collect_result(&ctx, &mut raw_result, &mut user_error));
    }

    // Snapshot heap usage before the context is dropped (dropping frees the
    // JS heap, which would make the out-of-memory heuristic unreliable).
    let heap_near_limit = {
        let usage = runtime.memory_usage();
        usage.malloc_limit > 0 && usage.malloc_size * 4 >= usage.malloc_limit * 3
    };

    // The context owns the native closures; drop it before draining the log
    // buffer so the `Rc` strong count reaches one and the buffer can be moved out.
    drop(context);
    let console_logs = match Rc::try_unwrap(logs) {
        Ok(cell) => cell.into_inner(),
        Err(rc) => rc.borrow().clone(),
    };
    let raw = raw_result
        .as_deref()
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok());

    let mut output = build_output(&input, raw.as_ref(), console_logs);
    if output.error.is_none() {
        output.error = user_error.take();
    }

    // Distinguish hard timeouts, cancellation and heap exhaustion from
    // ordinary script errors.
    if let Some(error) = output.error.take() {
        let timed_out = Instant::now() >= deadline;
        let cancelled = cancel_present && input.cancel.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed));
        let error = if timed_out {
            format!("script timed out after {effective_timeout_ms} ms: {error}")
        } else if cancelled {
            format!("script cancelled: {error}")
        } else if suspected_oom && heap_near_limit {
            format!(
                "script likely exhausted its memory budget (heap limit of {MAX_SCRIPT_HEAP_BYTES} bytes exceeded): {error}"
            )
        } else {
            error
        };
        let secrets = secret_refs(&input.secret_values);
        output.error = Some(redact_secrets(
            &truncate_utf8(&error, MAX_SCRIPT_ERROR_BYTES),
            &secrets,
        ));
    }

    Ok(output)
}

// ---------------------------------------------------------------------------
// Internal: context execution helpers
// ---------------------------------------------------------------------------

const PM_SHIM_JS: &str = include_str!("pm_shim.js");

/// Evaluates `source` expecting no meaningful completion value, converting any
/// exception into a plain (unredacted) message for later redaction.
fn eval_unit(ctx: &rquickjs::Ctx<'_>, source: &str) -> std::result::Result<(), String> {
    ctx.eval::<(), _>(source.as_bytes())
        .catch(ctx)
        .map(|_| ())
        .map_err(caught_to_string)
}

/// Runs the shim's result collector and records the serialized JSON, salvaging
/// partial results after script failures.
fn collect_result(
    ctx: &rquickjs::Ctx<'_>,
    raw_result: &mut Option<String>,
    user_error: &mut Option<String>,
) {
    match ctx
        .eval::<String, _>("JSON.stringify(globalThis.__qdx_collect_result())")
        .catch(ctx)
    {
        Ok(raw) => *raw_result = Some(raw),
        Err(error) => {
            if user_error.is_none() {
                *user_error = Some(caught_to_string(error));
            }
        }
    }
}

/// Formats a caught exception (or engine error) into a bounded message string.
fn caught_to_string(error: CaughtError<'_>) -> String {
    match error {
        CaughtError::Error(err) => err.to_string(),
        CaughtError::Exception(exception) => {
            let mut message = exception
                .message()
                .unwrap_or_else(|| "script exception".to_string());
            if let Some(stack) = exception.stack() {
                let stack = stack.trim();
                if !stack.is_empty() {
                    message.push('\n');
                    message.push_str(stack);
                }
            }
            message
        }
        CaughtError::Value(value) => {
            if let Some(text) = value.as_string() {
                text.to_string()
                    .unwrap_or_else(|_| "script threw a non-string value".to_string())
            } else {
                // Non-Error throw (or an engine-internal value such as the OOM
                // marker): fall back to JavaScript string coercion, which turns
                // e.g. `InternalError: out of memory` into a useful message.
                rquickjs::Coerced::<String>::from_js(value.ctx(), value.clone())
                    .map(|coerced| coerced.0)
                    .unwrap_or_else(|_| "script threw a non-string value".to_string())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Internal: boot payload
// ---------------------------------------------------------------------------

/// Serializes [`ScriptInput`] into the JSON payload consumed by `pm_shim.js`.
fn build_boot_json(input: &ScriptInput) -> String {
    let request_body = input.request.body_text.as_ref().map(|raw| {
        json!({
            "mode": "raw",
            "raw": raw,
        })
    });

    let headers: Vec<Value> = input
        .request
        .headers
        .iter()
        .map(|row| {
            json!({
                "key": row.key,
                "value": row.value,
                "enabled": row.enabled,
            })
        })
        .collect();

    let response = input.response.as_ref().map(|response| {
        json!({
            "code": response.status_code,
            "status": response.status_text,
            "responseTime": response.response_time_ms,
            "responseSize": response.size_bytes,
            "headers": response
                .headers
                .iter()
                .map(|row| json!({"key": row.key, "value": row.value, "enabled": row.enabled}))
                .collect::<Vec<Value>>(),
            "cookies": response
                .cookies
                .iter()
                .map(|cookie| {
                    json!({
                        "name": cookie.name,
                        "value": cookie.value,
                        "domain": cookie.domain,
                        "path": cookie.path,
                        "secure": cookie.secure,
                        "httpOnly": cookie.http_only,
                    })
                })
                .collect::<Vec<Value>>(),
            "body": response.body_text,
        })
    });

    json!({
        "phase": input.phase.as_str(),
        "requestName": input.request_name,
        "requestId": uuid::Uuid::new_v4().to_string(),
        "iteration": input.iteration,
        "iterationCount": input.iteration_count,
        "sourceLabel": input.source_label,
        "allowSendRequest": input.allow_send_request,
        "request": {
            "method": input.request.method,
            "url": input.request.url,
            "headers": headers,
            "body": request_body,
        },
        "response": response,
        "scopes": {
            "local": input.local_vars,
            "iterationData": input.iteration_data,
            "environment": input.env_vars,
            "collectionVariables": input.collection_vars,
            "globals": input.global_vars,
        },
    })
    .to_string()
}

// ---------------------------------------------------------------------------
// Internal: native bridges
// ---------------------------------------------------------------------------

/// Borrows `secret_values` as `&[&str]` for [`redact_secrets`].
fn secret_refs(secret_values: &[String]) -> Vec<&str> {
    secret_values.iter().map(String::as_str).collect()
}

/// Appends a redacted, truncated console entry; drops entries past the cap.
fn push_console_log(
    logs: &RefCell<Vec<ConsoleEntry>>,
    secret_values: &[String],
    level: &str,
    message: &str,
) {
    let secrets = secret_refs(secret_values);
    let redacted = redact_secrets(message, &secrets);
    let truncated = truncate_utf8(&redacted, MAX_LOG_MESSAGE_BYTES);
    let entry = ConsoleEntry {
        level: match level {
            "info" => ConsoleLevel::Info,
            "warn" => ConsoleLevel::Warn,
            "error" => ConsoleLevel::Error,
            _ => ConsoleLevel::Log,
        },
        message: truncated,
        timestamp_ms: now_ms(),
    };
    if let Ok(mut buffer) = logs.try_borrow_mut()
        && buffer.len() < MAX_CONSOLE_LOG_ENTRIES
    {
        buffer.push(entry);
    }
}

/// `ring::digest` hex digest for the Postman `CryptoJS`-style algorithm names.
fn crypto_hash_hex(algo: &str, data: &[u8]) -> std::result::Result<String, String> {
    let normalized = algo.trim().to_ascii_uppercase().replace('-', "");
    match normalized.as_str() {
        "SHA256" => Ok(hex::encode(ring::digest::digest(&ring::digest::SHA256, data))),
        "SHA384" => Ok(hex::encode(ring::digest::digest(&ring::digest::SHA384, data))),
        "SHA512" => Ok(hex::encode(ring::digest::digest(&ring::digest::SHA512, data))),
        "SHA1" => Ok(hex::encode(ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data))),
        "MD5" => Ok(md5_hex(data)),
        other => Err(format!("unsupported hash algorithm: {other}")),
    }
}

/// `ring::hmac` hex digest for the Postman `CryptoJS`-style algorithm names.
fn crypto_hmac_hex(algo: &str, key: &[u8], data: &[u8]) -> std::result::Result<String, String> {
    use ring::hmac::{sign, Key};
    let normalized = algo.trim().to_ascii_uppercase().replace('-', "");
    let algorithm = match normalized.as_str() {
        "SHA256" | "HMACSHA256" => ring::hmac::HMAC_SHA256,
        "SHA512" | "HMACSHA512" => ring::hmac::HMAC_SHA512,
        "SHA1" | "HMACSHA1" => ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        other => return Err(format!("unsupported hmac algorithm: {other}")),
    };
    let key = Key::new(algorithm, key);
    Ok(hex::encode(sign(&key, data)))
}

/// Result envelope for a refused/failed subrequest.
fn subrequest_error(message: &str) -> String {
    json!({"ok": false, "error": message}).to_string()
}

/// Handles one `__qdx_send_request` call: cap, policy, parse, then HTTP.
fn execute_subrequest(
    spec_json: &str,
    allow_send_request: bool,
    counter: &Cell<usize>,
    deadline: Instant,
    handle: Option<&tokio::runtime::Handle>,
) -> String {
    // The cap is checked before anything else so hostile scripts can never
    // extract more work than `MAX_SCRIPT_SUBREQUESTS` from the bridge.
    let next = counter.get() + 1;
    counter.set(next);
    if next > MAX_SCRIPT_SUBREQUESTS {
        return subrequest_error(&format!(
            "pm.sendRequest limit exceeded: max {MAX_SCRIPT_SUBREQUESTS} subrequests per script execution"
        ));
    }
    if !allow_send_request {
        return subrequest_error("pm.sendRequest is disabled for this script");
    }
    let Some(handle) = handle else {
        return subrequest_error("pm.sendRequest unavailable: no async runtime handle");
    };
    if spec_json.len() > MAX_SUBREQUEST_SPEC_BYTES {
        return subrequest_error(&format!(
            "pm.sendRequest spec exceeds maximum size of {MAX_SUBREQUEST_SPEC_BYTES} bytes"
        ));
    }

    #[derive(serde::Deserialize)]
    struct SendSpec {
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        headers: Option<BTreeMap<String, String>>,
        #[serde(default)]
        body: Option<String>,
    }

    let spec: SendSpec = match serde_json::from_str(spec_json) {
        Ok(spec) => spec,
        Err(err) => return subrequest_error(&format!("invalid pm.sendRequest spec: {err}")),
    };

    let method = spec.method.as_deref().unwrap_or("GET").to_ascii_uppercase();
    match method.as_str() {
        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS" => {}
        other => return subrequest_error(&format!("pm.sendRequest method not allowed: {other}")),
    }

    let parsed_url = match url::Url::parse(spec.url.as_deref().unwrap_or("")) {
        Ok(parsed) if matches!(parsed.scheme(), "http" | "https") => parsed,
        Ok(parsed) => {
            return subrequest_error(&format!(
                "pm.sendRequest url scheme not allowed: {}",
                parsed.scheme()
            ))
        }
        Err(err) => return subrequest_error(&format!("pm.sendRequest url invalid: {err}")),
    };

    let now = Instant::now();
    if now >= deadline {
        return subrequest_error("pm.sendRequest refused: script deadline exceeded");
    }
    let remaining = deadline - now;
    let timeout = remaining.min(Duration::from_millis(SUBREQUEST_TIMEOUT_MS));

    match run_subrequest(
        handle,
        &method,
        parsed_url,
        spec.headers.unwrap_or_default(),
        spec.body,
        timeout,
    ) {
        Ok(response) => json!({ "ok": true, "response": response }).to_string(),
        Err(err) => subrequest_error(&err),
    }
}

/// Executes one bounded HTTP subrequest on the tokio runtime.
fn run_subrequest(
    handle: &tokio::runtime::Handle,
    method: &str,
    url: url::Url,
    headers: BTreeMap<String, String>,
    body: Option<String>,
    timeout: Duration,
) -> std::result::Result<Value, String> {
    handle.block_on(async move {
        let method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|err| format!("pm.sendRequest invalid method: {err}"))?;

        // TLS verification stays strictly on (this is the reqwest default; the
        // explicit flags pin the policy against future builder changes).
        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(false)
            .danger_accept_invalid_hostnames(false)
            .timeout(timeout)
            .connect_timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| {
                format!(
                    "pm.sendRequest failed to build http client: {}",
                    crate::error::format_error_chain(&err)
                )
            })?;

        let mut request = client.request(method, url);
        let mut forwarded = 0usize;
        for (name, value) in &headers {
            if forwarded >= MAX_SUBREQUEST_HEADERS {
                break;
            }
            if name.len() > MAX_SUBREQUEST_HEADER_BYTES || value.len() > MAX_SUBREQUEST_HEADER_BYTES {
                continue;
            }
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
                .map_err(|err| format!("pm.sendRequest invalid header name: {err}"))?;
            let value = reqwest::header::HeaderValue::from_str(value)
                .map_err(|err| format!("pm.sendRequest invalid header value: {err}"))?;
            request = request.header(name, value);
            forwarded += 1;
        }
        if let Some(body) = body {
            request = request.body(body);
        }

        let start = Instant::now();
        let response = request
            .send()
            .await
            .map_err(|err| {
                format!(
                    "pm.sendRequest failed: {}",
                    crate::error::format_error_chain(&err)
                )
            })?;

        let status = response.status();
        let status_text = status.canonical_reason().unwrap_or("").to_string();
        let mut out_headers = Vec::new();
        for (name, value) in response.headers().iter() {
            if out_headers.len() >= MAX_SUBREQUEST_HEADERS * 4 {
                break;
            }
            out_headers.push(json!([name.as_str(), value.to_str().unwrap_or("")]));
        }

        if let Some(content_length) = response.content_length()
            && content_length > MAX_RESPONSE_BYTES as u64
        {
            return Err(format!(
                "pm.sendRequest response exceeded maximum size of {MAX_RESPONSE_BYTES} bytes"
            ));
        }

        // Stream the body so a lying (or chunked) sender cannot balloon memory.
        let mut response = response;
        let mut body_bytes: Vec<u8> = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|err| {
                format!(
                    "pm.sendRequest body read failed: {}",
                    crate::error::format_error_chain(&err)
                )
            })?
        {
            if body_bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(format!(
                    "pm.sendRequest response exceeded maximum size of {MAX_RESPONSE_BYTES} bytes"
                ));
            }
            body_bytes.extend_from_slice(&chunk);
        }
        let elapsed_ms = start.elapsed().as_millis() as u64;

        Ok(json!({
            "status": status.as_u16(),
            "statusText": status_text,
            "headers": out_headers,
            "body": String::from_utf8_lossy(&body_bytes),
            "responseTimeMs": elapsed_ms,
        }))
    })
}

// ---------------------------------------------------------------------------
// Internal: result assembly
// ---------------------------------------------------------------------------

/// Builds [`ScriptOutput`] from the collected raw JSON plus captured console logs.
fn build_output(
    input: &ScriptInput,
    raw: Option<&Value>,
    console_logs: Vec<ConsoleEntry>,
) -> ScriptOutput {
    let mut output = passthrough_output(input);
    output.console_logs = console_logs;

    let Some(raw) = raw else {
        // The shim never ran (or collection failed): scope maps pass through
        // untouched and the failure message is attached by the caller.
        return output;
    };

    // Variable scopes (full final maps; callers merge or diff as needed).
    if let Some(scopes) = raw.get("scopes").and_then(Value::as_object) {
        if let Some(value) = scopes.get("environment") {
            output.env_vars = string_map(value);
        }
        if let Some(value) = scopes.get("collectionVariables") {
            output.collection_vars = string_map(value);
        }
        if let Some(value) = scopes.get("globals") {
            output.global_vars = string_map(value);
        }
        if let Some(value) = scopes.get("local") {
            output.local_vars = string_map(value);
        }
    }

    // Tests (error text redacted against the input secrets).
    if let Some(tests) = raw.get("tests").and_then(Value::as_array) {
        for test in tests {
            let name = test
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let passed = test.get("passed").and_then(Value::as_bool).unwrap_or(false);
            let error = test
                .get("error")
                .and_then(Value::as_str)
                .map(|message| {
                    let secrets = secret_refs(&input.secret_values);
                    redact_secrets(&truncate_utf8(message, MAX_LOG_MESSAGE_BYTES), &secrets)
                });
            output.tests.push(ScriptTestResult {
                name,
                passed,
                error,
                source: input.source_label.clone(),
            });
        }
    }

    // setNextRequest.
    if let Some(next) = raw.get("nextRequest").and_then(Value::as_object)
        && next.get("set").and_then(Value::as_bool).unwrap_or(false)
    {
        output.next_request = Some(next.get("target").and_then(Value::as_str).map(str::to_string));
    }

    // Request modifications (pre-request phase only, mirroring Postman
    // semantics where post-response request edits are not applied).
    if input.phase == ScriptPhase::PreRequest
        && raw.get("requestTouched").and_then(Value::as_bool).unwrap_or(false)
        && let Some(request) = raw.get("request").and_then(Value::as_object)
    {
        let method = request
            .get("method")
            .and_then(Value::as_str)
            .filter(|method| !method.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| input.request.method.clone());
        let url = request
            .get("url")
            .and_then(Value::as_str)
            .filter(|url| !url.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| input.request.url.clone());
        let mut headers = input.request.headers.clone();
        if let Some(rows) = request.get("headers").and_then(Value::as_array) {
            headers = rows
                .iter()
                .filter_map(|row| {
                    let key = row.get("key").and_then(Value::as_str)?;
                    let value = row
                        .get("value")
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_string();
                    let enabled = row.get("enabled").and_then(Value::as_bool).unwrap_or(true);
                    let mut mapped = KeyValueRow::new(key, value);
                    mapped.enabled = enabled;
                    Some(mapped)
                })
                .collect();
        }
        let body_mode = request
            .get("body")
            .and_then(Value::as_object)
            .and_then(|body| body.get("mode"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let body_text = if body_mode == "raw" {
            request
                .get("body")
                .and_then(Value::as_object)
                .and_then(|body| body.get("raw"))
                .and_then(Value::as_str)
                .map(str::to_string)
        } else {
            None
        };
        output.modified_request = Some(ScriptRequestSnapshot {
            method,
            url,
            headers,
            body_text,
        });
    }

    // Script error (redacted here only when the caller did not already handle it;
    // the timeout/cancel prefixes are applied by `run_script_blocking`).
    if let Some(error) = raw.get("scriptError").and_then(Value::as_str) {
        let secrets = secret_refs(&input.secret_values);
        output.error = Some(redact_secrets(
            &truncate_utf8(error, MAX_SCRIPT_ERROR_BYTES),
            &secrets,
        ));
    }

    output
}

/// Output for an empty (or failed-bootstrap) run: scope maps pass through.
fn passthrough_output(input: &ScriptInput) -> ScriptOutput {
    ScriptOutput {
        modified_request: None,
        env_vars: input.env_vars.clone(),
        collection_vars: input.collection_vars.clone(),
        global_vars: input.global_vars.clone(),
        local_vars: input.local_vars.clone(),
        tests: Vec::new(),
        console_logs: Vec::new(),
        next_request: None,
        error: None,
    }
}

/// Extracts a string-only map from a collected scope value, coercing scalars.
fn string_map(value: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(object) = value.as_object() {
        for (key, item) in object {
            match item {
                Value::String(text) => {
                    out.insert(key.clone(), text.clone());
                }
                Value::Null => {}
                other => {
                    out.insert(key.clone(), other.to_string());
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Internal: small shared helpers
// ---------------------------------------------------------------------------

/// Current unix epoch milliseconds (clamped at zero for pre-epoch clocks).
fn now_ms() -> u64 {
    let millis = chrono::Utc::now().timestamp_millis();
    millis.clamp(0, i64::MAX) as u64
}

/// Truncates a string to `max` bytes on a UTF-8 character boundary.
fn truncate_utf8(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_string();
    }
    let mut end = max;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// Renders a string as a double-quoted JavaScript string literal.
fn js_string_literal(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0C}' => out.push_str("\\f"),
            '\0' => out.push_str("\\0"),
            control if (control as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", control as u32));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

// ---------------------------------------------------------------------------
// MD5 (pure-Rust, RFC 1321) — legacy CryptoJS.MD5 compatibility, no new crates
// ---------------------------------------------------------------------------

/// Computes the MD5 digest of `data` and returns it as lowercase hex.
///
/// A dependency-free RFC 1321 implementation kept for legacy Postman scripts
/// that use `CryptoJS.MD5`; ring does not ship MD5.
#[must_use]
pub fn md5_hex(data: &[u8]) -> String {
    const SHIFTS: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6,
        10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    // floor(abs(sin(i + 1)) * 2^32), RFC 1321 table T[1..64].
    const SINE_TABLE: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut state = [0x67452301u32, 0xefcdab89, 0x98badcfe, 0x10325476];

    let mut message = data.to_vec();
    let bit_len = (data.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in message.as_chunks::<64>().0 {
        let mut words = [0u32; 16];
        for (index, word) in words.iter_mut().enumerate() {
            let base = index * 4;
            *word = u32::from_le_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }

        let (mut a, mut b, mut c, mut d) = (state[0], state[1], state[2], state[3]);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let sum = a
                .wrapping_add(f)
                .wrapping_add(SINE_TABLE[i])
                .wrapping_add(words[g]);
            let shifted = sum.rotate_left(SHIFTS[i]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(shifted);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&state[0].to_le_bytes());
    digest[4..8].copy_from_slice(&state[1].to_le_bytes());
    digest[8..12].copy_from_slice(&state[2].to_le_bytes());
    digest[12..16].copy_from_slice(&state[3].to_le_bytes());
    hex::encode(digest)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::CookieRecord;

    fn default_request() -> ScriptRequestSnapshot {
        ScriptRequestSnapshot {
            method: "GET".to_string(),
            url: "https://example.com/api".to_string(),
            headers: vec![KeyValueRow::new("Accept", "application/json")],
            body_text: Some("{\"a\":1}".to_string()),
        }
    }

    fn default_response() -> ScriptResponseSnapshot {
        ScriptResponseSnapshot {
            status_code: 200,
            status_text: "OK".to_string(),
            headers: vec![KeyValueRow::new("Content-Type", "application/json")],
            cookies: Vec::new(),
            body_text: "{\"ok\":true}".to_string(),
            response_time_ms: 42,
            size_bytes: 12,
        }
    }

    fn input_with(phase: ScriptPhase, script: &str) -> ScriptInput {
        ScriptInput {
            phase,
            script: script.to_string(),
            source_label: "Request".to_string(),
            request: default_request(),
            response: if phase == ScriptPhase::PostResponse {
                Some(default_response())
            } else {
                None
            },
            request_name: "Demo Request".to_string(),
            iteration: 0,
            iteration_count: 1,
            local_vars: BTreeMap::new(),
            iteration_data: BTreeMap::new(),
            env_vars: BTreeMap::new(),
            collection_vars: BTreeMap::new(),
            global_vars: BTreeMap::new(),
            secret_values: Vec::new(),
            timeout_ms: DEFAULT_SCRIPT_TIMEOUT_MS,
            allow_send_request: false,
            cancel: None,
        }
    }

    fn run(input: ScriptInput) -> ScriptOutput {
        run_script_blocking(input, None).expect("script run should not fail at the infra level")
    }

    // -----------------------------------------------------------------------
    // Pre-request modifications
    // -----------------------------------------------------------------------

    #[test]
    fn pre_request_modifies_header_and_sets_env_var() {
        let script = r#"
            pm.request.headers.upsert({ key: "X-Test", value: "abc" });
            pm.request.method = "POST";
            pm.request.body.raw = '{"b":2}';
            pm.request.url = "https://example.com/api/v2";
            pm.environment.set("token", "t-123");
            pm.collectionVariables.set("cv", "cv-1");
            pm.globals.set("g", "g-1");
            pm.variables.set("lv", "lv-1");
        "#;
        let mut input = input_with(ScriptPhase::PreRequest, script);
        input.env_vars.insert("pre".to_string(), "existing".to_string());

        let output = run(input);

        assert!(
            output.error.is_none(),
            "unexpected script error: {:?}",
            output.error
        );
        let modified = output
            .modified_request
            .as_ref()
            .expect("pre-request script modified the request");
        assert_eq!(modified.method, "POST");
        assert_eq!(modified.url, "https://example.com/api/v2");
        assert_eq!(modified.body_text.as_deref(), Some("{\"b\":2}"));
        assert!(modified
            .headers
            .iter()
            .any(|row| row.key == "X-Test" && row.value == "abc"));
        assert!(modified
            .headers
            .iter()
            .any(|row| row.key == "Accept" && row.value == "application/json"));
        assert_eq!(output.env_vars.get("token").map(String::as_str), Some("t-123"));
        // Untouched scope entries survive.
        assert_eq!(output.env_vars.get("pre").map(String::as_str), Some("existing"));
        assert_eq!(output.collection_vars.get("cv").map(String::as_str), Some("cv-1"));
        assert_eq!(output.global_vars.get("g").map(String::as_str), Some("g-1"));
        assert_eq!(output.local_vars.get("lv").map(String::as_str), Some("lv-1"));
        assert!(output.next_request.is_none());
    }

    #[test]
    fn empty_script_is_a_zero_cost_passthrough() {
        let mut input = input_with(ScriptPhase::PreRequest, "   \n\t  ");
        input.env_vars.insert("k".to_string(), "v".to_string());
        let started = Instant::now();
        let output = run(input);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(output.error.is_none());
        assert!(output.modified_request.is_none());
        assert!(output.console_logs.is_empty());
        assert_eq!(output.env_vars.get("k").map(String::as_str), Some("v"));
    }

    // -----------------------------------------------------------------------
    // Post-response tests
    // -----------------------------------------------------------------------

    #[test]
    fn post_response_pm_test_pass_and_fail() {
        let script = r#"
            pm.test("status is 200", function () {
                pm.response.to.have.status(200);
            });
            pm.test("json body ok flag", function () {
                pm.expect(pm.response.json().ok).to.be.true;
            });
            pm.test("intentional failure", function () {
                pm.expect(1).to.equal(2);
            });
            pm.test("negated assertion passes", function () {
                pm.expect(1).to.not.equal(2);
            });
            pm.test("done callback passes", function (done) {
                done();
            });
            pm.test("done callback failure", function (done) {
                done(new Error("async boom"));
            });
        "#;
        let output = run(input_with(ScriptPhase::PostResponse, script));

        assert!(
            output.error.is_none(),
            "unexpected script error: {:?}",
            output.error
        );
        assert_eq!(output.tests.len(), 6);
        assert!(output.tests[0].passed, "status test should pass");
        assert_eq!(output.tests[0].source, "Request");
        assert!(output.tests[1].passed, "json test should pass");
        assert!(!output.tests[2].passed, "failing test should be recorded");
        assert!(
            output.tests[2]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("to equal"),
            "failing test should carry the assertion message"
        );
        assert!(output.tests[3].passed, "negated assertion should pass");
        assert!(output.tests[4].passed, "done-callback test should pass");
        assert!(!output.tests[5].passed, "done-callback failure should be recorded");
        assert!(
            output.tests[5]
                .error
                .as_deref()
                .unwrap_or_default()
                .contains("async boom"),
            "done(err) message must be captured"
        );
        // Post-response request edits are not applied (Postman semantics).
        assert!(output.modified_request.is_none());
    }

    #[test]
    fn response_assertions_ok_json_header() {
        let script = r#"
            pm.test("response shape", function () {
                pm.response.to.be.ok;
                pm.response.to.be.json;
                pm.response.to.have.header("Content-Type");
                pm.response.to.have.header("content-type", "application/json");
            });
        "#;
        let output = run(input_with(ScriptPhase::PostResponse, script));
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 1);
        assert!(output.tests[0].passed, "error: {:?}", output.tests[0].error);
    }

    // -----------------------------------------------------------------------
    // setNextRequest
    // -----------------------------------------------------------------------

    #[test]
    fn set_next_request_jump_and_stop() {
        let jump = run(input_with(
            ScriptPhase::PreRequest,
            "pm.execution.setNextRequest(\"Next Request\");",
        ));
        assert_eq!(
            jump.next_request,
            Some(Some("Next Request".to_string())),
            "pm.execution.setNextRequest should record a jump"
        );

        let jump_alias = run(input_with(
            ScriptPhase::PreRequest,
            "postman.setNextRequest(\"Other\");",
        ));
        assert_eq!(jump_alias.next_request, Some(Some("Other".to_string())));

        let stop = run(input_with(
            ScriptPhase::PreRequest,
            "postman.setNextRequest(null);",
        ));
        assert_eq!(
            stop.next_request,
            Some(None),
            "setNextRequest(null) must surface as Some(None)"
        );
    }

    // -----------------------------------------------------------------------
    // require("crypto-js")
    // -----------------------------------------------------------------------

    #[test]
    fn require_crypto_js_hmac_and_base64_match_known_vectors() {
        let script = r#"
            const CryptoJS = require("crypto-js");
            const digest = CryptoJS.HmacSHA256("what do ya want for nothing?", "Jefe");
            pm.globals.set("hmac_hex", digest.toString(CryptoJS.enc.Hex));
            pm.globals.set("hmac_b64", digest.toString(CryptoJS.enc.Base64));
            pm.globals.set("hmac512_hex", CryptoJS.HmacSHA512("what do ya want for nothing?", "Jefe").toString(CryptoJS.enc.Hex));
            pm.globals.set("sha256_abc", CryptoJS.SHA256("abc").toString(CryptoJS.enc.Hex));
            pm.globals.set("md5_abc", CryptoJS.MD5("abc").toString(CryptoJS.enc.Hex));
            pm.test("hmac matches RFC 4231 vector", function () {
                pm.expect(pm.globals.get("hmac_hex")).to.equal(
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
                );
            });
        "#;
        let output = run(input_with(ScriptPhase::PreRequest, script));
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(
            output.global_vars.get("hmac_hex").map(String::as_str),
            Some("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(
            output.global_vars.get("hmac_b64").map(String::as_str),
            Some("W9zBRr9gdU5qBCQmCJV1x1oAPwidJzmDnexYuWTsOEM=")
        );
        assert_eq!(
            output.global_vars.get("hmac512_hex").map(String::as_str),
            Some("164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
        );
        assert_eq!(
            output.global_vars.get("sha256_abc").map(String::as_str),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            output.global_vars.get("md5_abc").map(String::as_str),
            Some("900150983cd24fb0d6963f7d28e17f72")
        );
        assert_eq!(output.tests.len(), 1);
        assert!(output.tests[0].passed, "error: {:?}", output.tests[0].error);
    }

    #[test]
    fn md5_known_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[test]
    fn atob_btoa_roundtrip() {
        let script = r#"
            pm.globals.set("encoded", btoa("qdx"));
            pm.globals.set("decoded", atob("cWR4"));
        "#;
        let output = run(input_with(ScriptPhase::PreRequest, script));
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.global_vars.get("encoded").map(String::as_str), Some("cWR4"));
        assert_eq!(output.global_vars.get("decoded").map(String::as_str), Some("qdx"));
    }

    // -----------------------------------------------------------------------
    // Console redaction
    // -----------------------------------------------------------------------

    #[test]
    fn console_logs_redact_secret_values() {
        let script = r#"
            console.log("bearer token is s3cr3t-token-value");
            console.info("info line");
            console.warn("warn line", { a: 1 });
            console.error("error line");
        "#;
        let mut input = input_with(ScriptPhase::PreRequest, script);
        input.secret_values = vec!["s3cr3t-token-value".to_string()];

        let output = run(input);

        assert_eq!(output.console_logs.len(), 4);
        let first = &output.console_logs[0];
        assert_eq!(first.level, ConsoleLevel::Log);
        assert!(
            first.message.contains("[REDACTED]"),
            "log must be redacted: {}",
            first.message
        );
        assert!(
            !first.message.contains("s3cr3t-token-value"),
            "log must not contain the secret: {}",
            first.message
        );
        assert_eq!(output.console_logs[1].level, ConsoleLevel::Info);
        assert_eq!(output.console_logs[2].level, ConsoleLevel::Warn);
        assert_eq!(output.console_logs[3].level, ConsoleLevel::Error);
        // Test error messages are redacted too.
        let mut failing = input_with(
            ScriptPhase::PostResponse,
            r#"pm.test("leaky", function () { throw new Error("secret is s3cr3t-token-value"); });"#,
        );
        failing.secret_values = vec!["s3cr3t-token-value".to_string()];
        let output = run(failing);
        assert_eq!(output.tests.len(), 1);
        let error = output.tests[0].error.as_deref().unwrap_or_default();
        assert!(error.contains("[REDACTED]"), "test error must be redacted");
        assert!(!error.contains("s3cr3t-token-value"));
    }

    // -----------------------------------------------------------------------
    // Timeout / cancel / memory limits
    // -----------------------------------------------------------------------

    #[test]
    fn infinite_loop_is_terminated_by_timeout() {
        let mut input = input_with(ScriptPhase::PreRequest, "while (true) {}");
        input.timeout_ms = 250;

        let started = Instant::now();
        let output = run(input);
        let elapsed = started.elapsed();

        assert!(elapsed < Duration::from_secs(5), "run took {elapsed:?}");
        let error = output.error.as_deref().unwrap_or_default();
        assert!(
            error.contains("timed out"),
            "error must mention the timeout: {error}"
        );
    }

    #[test]
    fn cancelled_flag_terminates_the_run() {
        let cancel = Arc::new(AtomicBool::new(true));
        let mut input = input_with(ScriptPhase::PreRequest, "while (true) {}");
        input.timeout_ms = 5_000;
        input.cancel = Some(Arc::clone(&cancel));

        let started = Instant::now();
        let output = run(input);
        let elapsed = started.elapsed();

        assert!(elapsed < Duration::from_secs(5), "run took {elapsed:?}");
        let error = output.error.as_deref().unwrap_or_default();
        assert!(
            error.contains("cancelled"),
            "error must mention cancellation: {error}"
        );
    }

    #[test]
    fn memory_exhaustion_is_terminated_by_memory_limit() {
        // Grow the heap with many small allocations so the malloc-level limit
        // (not the engine's max string length) is what fails first.
        let script = r#"
            let bags = [];
            for (;;) {
                bags.push(new Array(1000).fill(0));
            }
        "#;
        let output = run(input_with(ScriptPhase::PreRequest, script));
        let error = output.error.as_deref().unwrap_or_default().to_lowercase();
        assert!(
            error.contains("out of memory") || error.contains("memory"),
            "error must report memory exhaustion: {error}"
        );
    }

    // -----------------------------------------------------------------------
    // pm.sendRequest cap
    // -----------------------------------------------------------------------

    #[test]
    fn send_request_cap_refuses_more_than_ten_calls() {
        let script = r#"
            const errors = [];
            for (let i = 0; i < 12; i++) {
                pm.sendRequest("https://example.invalid/ping", function (err, response) {
                    if (err) { errors.push(String(err.message || err)); }
                });
            }
            pm.test("cap exceeded", function () {
                pm.expect(errors.length).to.be.above(0);
                pm.expect(errors.some(function (e) { return e.indexOf("limit exceeded") !== -1; })).to.be.true;
            });
        "#;
        let mut input = input_with(ScriptPhase::PreRequest, script);
        input.allow_send_request = true;

        let output = run(input);
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 1);
        assert!(
            output.tests[0].passed,
            "cap test failed: {:?}",
            output.tests[0].error
        );
    }

    #[test]
    fn send_request_disabled_reports_policy_error() {
        let script = r#"
            let lastError = null;
            pm.sendRequest("https://example.invalid/ping", function (err) {
                lastError = err ? String(err.message || err) : null;
            });
            pm.test("policy error", function () {
                pm.expect(lastError).to.contain("disabled");
            });
        "#;
        let mut input = input_with(ScriptPhase::PreRequest, script);
        input.allow_send_request = false;

        let output = run(input);
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 1);
        assert!(
            output.tests[0].passed,
            "policy test failed: {:?}",
            output.tests[0].error
        );
    }

    // -----------------------------------------------------------------------
    // Async wrapper
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn run_script_async_executes_on_the_blocking_pool() {
        let script = r#"
            pm.environment.set("async", "yes");
            console.log("hello from a blocking thread");
        "#;
        let output = run_script_async(input_with(ScriptPhase::PreRequest, script))
            .await
            .expect("async run should succeed");
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.env_vars.get("async").map(String::as_str), Some("yes"));
        assert_eq!(output.console_logs.len(), 1);
    }

    #[tokio::test]
    async fn run_script_async_empty_script_fast_path() {
        let output = run_script_async(input_with(ScriptPhase::PreRequest, ""))
            .await
            .expect("empty script should succeed");
        assert!(output.modified_request.is_none());
        assert!(output.error.is_none());
    }

    // -----------------------------------------------------------------------
    // Shim behavior details
    // -----------------------------------------------------------------------

    #[test]
    fn pm_info_and_variables_precedence() {
        let script = r#"
            pm.globals.set("name", "global");
            pm.environment.set("name", "env");
            pm.variables.set("name", "local");
            pm.test("precedence", function () {
                pm.expect(pm.variables.get("name")).to.equal("local");
                pm.expect(pm.environment.get("name")).to.equal("env");
                pm.expect(pm.variables.has("missing")).to.be.false;
            });
        "#;
        let output = run(input_with(ScriptPhase::PreRequest, script));
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 1);
        assert!(
            output.tests[0].passed,
            "precedence failed: {:?}",
            output.tests[0].error
        );
    }

    #[test]
    fn iteration_data_is_exposed_and_replace_in_works() {
        let script = r#"
            pm.globals.set("greeting", "hello {{who}}");
            pm.test("template", function () {
                pm.expect(pm.variables.replaceIn("hello {{who}}")).to.equal("hello world");
                pm.expect(pm.globals.replaceIn(pm.globals.get("greeting"))).to.equal("hello world");
            });
        "#;
        let mut input = input_with(ScriptPhase::PreRequest, script);
        input.iteration_data.insert("who".to_string(), "world".to_string());
        input.iteration = 2;
        input.iteration_count = 4;

        let output = run(input);
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 1);
        assert!(
            output.tests[0].passed,
            "template failed: {:?}",
            output.tests[0].error
        );
    }

    #[test]
    fn post_response_cookies_are_exposed() {
        let mut input = input_with(ScriptPhase::PostResponse, "");
        let cookie = CookieRecord {
            name: "session".to_string(),
            value: "abc123".to_string(),
            domain: "example.com".to_string(),
            ..CookieRecord::default()
        };
        input.response.as_mut().unwrap().cookies = vec![cookie];
        input.script = r#"
            pm.test("cookies", function () {
                pm.expect(pm.cookies.has("session")).to.be.true;
                pm.expect(pm.cookies.get("session")).to.equal("abc123");
                pm.expect(pm.cookies.toObject().session).to.equal("abc123");
            });
        "#
        .to_string();

        let output = run(input);
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 1);
        assert!(
            output.tests[0].passed,
            "cookies failed: {:?}",
            output.tests[0].error
        );
    }

    #[test]
    fn console_log_entries_are_capped_and_truncated() {
        let mut script = String::new();
        for index in 0..600 {
            script.push_str(&format!("console.log(\"line-{index}\");\n"));
        }
        let output = run(input_with(ScriptPhase::PreRequest, &script));
        assert_eq!(output.console_logs.len(), MAX_CONSOLE_LOG_ENTRIES);
        assert_eq!(
            output.console_logs[499].message, "line-499",
            "entries must stay in order until the cap"
        );

        let long = "x".repeat(MAX_LOG_MESSAGE_BYTES + 128);
        let script = format!("console.log({});", js_string_literal(&long));
        let output = run(input_with(ScriptPhase::PreRequest, &script));
        assert_eq!(output.console_logs.len(), 1);
        assert_eq!(output.console_logs[0].message.len(), MAX_LOG_MESSAGE_BYTES);
    }

    #[test]
    fn script_syntax_error_is_captured_not_raised() {
        let output = run(input_with(ScriptPhase::PreRequest, "function oops( {"));
        let error = output.error.as_deref().unwrap_or_default();
        let lowered = error.to_lowercase();
        assert!(!error.is_empty(), "syntax error must be surfaced");
        assert!(
            lowered.contains("syntax")
                || lowered.contains("invalid")
                || lowered.contains("expected")
                || lowered.contains("unexpected"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn uncaught_throw_is_captured_not_raised() {
        let output = run(input_with(ScriptPhase::PreRequest, "throw new Error(\"boom\");"));
        let error = output.error.as_deref().unwrap_or_default();
        assert!(error.contains("boom"), "unexpected error: {error}");
    }

    #[test]
    fn unknown_require_module_is_rejected() {
        let output = run(
            input_with(ScriptPhase::PreRequest, "require(\"fs\");"),
        );
        let error = output.error.as_deref().unwrap_or_default();
        assert!(
            error.contains("not available"),
            "unknown module must be refused: {error}"
        );
    }

    #[test]
    fn require_lodash_and_uuid_and_chai_work() {
        let script = r#"
            const _ = require("lodash");
            const { v4 } = require("uuid");
            const { expect } = require("chai");
            pm.globals.set("uuid_value", v4());
            pm.test("lodash", function () {
                pm.expect(_.get({ a: { b: 7 } }, "a.b")).to.equal(7);
                pm.expect(_.isEmpty({})).to.be.true;
                pm.expect(_.uniq([1, 1, 2])).to.eql([1, 2]);
                pm.expect(_.cloneDeep({ a: { b: 1 } })).to.eql({ a: { b: 1 } });
                expect(1).to.be.above(0);
            });
            pm.test("uuid shape", function () {
                pm.expect(pm.globals.get("uuid_value")).to.match(/^[0-9a-f-]{36}$/);
            });
        "#;
        let output = run(input_with(ScriptPhase::PreRequest, script));
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 2);
        assert!(output.tests.iter().all(|test| test.passed));
        assert!(output
            .global_vars
            .get("uuid_value")
            .map(String::as_str)
            .unwrap_or_default()
            .contains('-'));
    }

    #[test]
    fn ajv_and_xml2js_and_querystring_modules_work() {
        let script = r#"
            const Ajv = require("ajv");
            const ajv = new Ajv();
            const validate = ajv.compile({ type: "object", required: ["id"], properties: { id: { type: "number" } } });
            pm.test("ajv", function () {
                pm.expect(validate({ id: 3 })).to.be.true;
                pm.expect(validate({ id: "nope" })).to.be.false;
            });
            const xml2js = require("xml2js");
            xml2js.parseString("<root><a>1</a><a>2</a><b>x</b></root>", function (err, result) {
                pm.test("xml2js", function () {
                    pm.expect(err).to.be.null;
                    pm.expect(result.root.a).to.eql(["1", "2"]);
                    pm.expect(result.root.b).to.equal("x");
                });
            });
            const qs = require("querystring");
            pm.test("querystring", function () {
                pm.expect(qs.parse("a=1&b=2").b).to.equal("2");
                pm.expect(qs.stringify({ a: "1", b: "2" })).to.equal("a=1&b=2");
            });
        "#;
        let output = run(input_with(ScriptPhase::PreRequest, script));
        assert!(output.error.is_none(), "error: {:?}", output.error);
        assert_eq!(output.tests.len(), 3);
        for test in &output.tests {
            assert!(test.passed, "test '{}' failed: {:?}", test.name, test.error);
        }
    }

    #[test]
    fn js_string_literal_escapes_correctly() {
        let literal = js_string_literal("a\"b\\c\nd\te\u{1}f");
        assert_eq!(literal, "\"a\\\"b\\\\c\\nd\\te\\u0001f\"");
        let roundtrip: Value = serde_json::from_str(&literal).expect("literal must stay valid JSON");
        assert_eq!(roundtrip.as_str(), Some("a\"b\\c\nd\te\u{1}f"));
    }

    #[test]
    fn oversized_script_source_is_refused() {
        let script = "x".repeat(MAX_SCRIPT_SOURCE_BYTES + 1);
        let result = run_script_blocking(input_with(ScriptPhase::PreRequest, &script), None);
        let error = result.expect_err("oversized script must be refused");
        assert!(error.to_string().contains("maximum size"));
    }

    #[test]
    fn phase_event_names_match_postman() {
        assert_eq!(ScriptPhase::PreRequest.as_str(), "prerequest");
        assert_eq!(ScriptPhase::PostResponse.as_str(), "test");
    }
}
