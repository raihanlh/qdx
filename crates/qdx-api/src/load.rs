//! High-throughput load testing engine.
//!
//! Pure-Rust `reqwest` fast path (no JavaScript) with three scheduling modes:
//! closed-loop fixed VUs, closed-loop staged ramps, and an open-model paced
//! arrival-rate scheduler (target RPS) that avoids coordinated omission and is
//! bounded by a `max_vus` semaphore. Latency is recorded into bounded,
//! O(1)-memory HDR histograms with microsecond precision, one per endpoint
//! plus an aggregate, and live snapshots stream out every second.
//!
//! Safety: production or high-intensity runs against non-loopback hosts
//! require the operator to type the target host name (see
//! [`requires_load_confirmation`]).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use futures::StreamExt;
use hdrhistogram::Histogram;
use qdx_core::EnvironmentTag;
use tokio::sync::{Semaphore, mpsc::Sender};
use tokio::task::JoinSet;
use url::Url;

use crate::error::{ApiError, Result};
use crate::model::{
    DeclarativeAssertion, DeclarativeExtractor, EndpointMetrics, KeyValueRow, LoadRunRecord,
    LoadTestConfig, LoadTestMode, LoadThreshold, LoadTickSnapshot, RpsStage, ThresholdMetric,
    ThresholdOutcome, SAFE_EXTERNAL_MAX_RPS, SAFE_EXTERNAL_MAX_VUS,
};

// ---------------------------------------------------------------------------
// Security & resource bounds
// ---------------------------------------------------------------------------

/// Maximum latency recorded by the HDR histograms (600 s, in microseconds).
pub const LOAD_HISTOGRAM_MAX_US: u64 = 600_000_000;
/// HDR histogram significant figures (3 → ≤0.1% error, bounded memory).
pub const LOAD_HISTOGRAM_SIG_FIGS: u8 = 3;
/// Interval between live [`LoadTickSnapshot`] emissions.
pub const LOAD_TICK_INTERVAL_MS: u64 = 1_000;
/// Interval between VU-count controller updates (closed-loop ramping).
pub const LOAD_CONTROLLER_INTERVAL_MS: u64 = 100;
/// Arrival scheduler batching interval (open-loop mode).
pub const LOAD_SCHEDULER_INTERVAL_MS: u64 = 50;
/// Maximum request body bytes kept as a sample for extractors/assertions.
pub const LOAD_MAX_BODY_SAMPLE_BYTES: usize = 256 * 1024;
/// Maximum snapshots retained on the run timeline.
pub const LOAD_MAX_TIMELINE_TICKS: usize = 100_000;
/// Maximum distinct error strings retained as samples.
pub const LOAD_MAX_ERROR_SAMPLES: usize = 8;
/// Default per-request timeout when `config.timeout_ms` is zero.
pub const LOAD_DEFAULT_TIMEOUT_MS: u64 = 30_000;
/// Absolute cap on virtual users; protects the operator's machine.
pub const LOAD_MAX_VUS: usize = 100_000;

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

/// One endpoint exercised by a load test.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LoadTarget {
    pub name: String,
    pub method: String,
    pub url: String,
    pub headers: Vec<KeyValueRow>,
    pub body: Option<String>,
    /// Zero-JS extractors run on every response (values feed `{{var}}` templates).
    pub extractors: Vec<DeclarativeExtractor>,
    /// Zero-JS assertions; a failed assertion counts the request as an error.
    pub assertions: Vec<DeclarativeAssertion>,
    /// Optional Postman-style pre-request script (executed only when `config.use_scripts`).
    pub pre_request: String,
    /// Optional Postman-style post-response script (executed only when `config.use_scripts`).
    pub post_response: String,
    /// Secret values redacted from script console logs and errors.
    pub secret_values: Vec<String>,
}

impl LoadTarget {
    #[must_use]
    pub fn new(name: impl Into<String>, method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: None,
            extractors: Vec::new(),
            assertions: Vec::new(),
            pre_request: String::new(),
            post_response: String::new(),
            secret_values: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Loopback detection & confirmation gate
// ---------------------------------------------------------------------------

fn parse_lenient_url(raw: &str) -> Option<Url> {
    crate::vars::parse_request_url(raw).ok()
}

/// True when `raw_url` targets the local machine: `localhost` (including
/// `*.localhost`), the IPv4 loopback range `127.0.0.0/8`, or `::1`.
///
/// Unparsable URLs return `false` so callers treat unknown targets as
/// external (fail-closed). Bare `host[:port]` forms like `localhost:8080`
/// (which the URL parser reads as a scheme) are still recognized.
#[must_use]
pub fn is_loopback_url(raw_url: &str) -> bool {
    let Some(host) = loose_host(raw_url) else {
        return false;
    };
    if host == "localhost" || host.ends_with(".localhost") {
        return true;
    }
    host.parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Best-effort hostname extraction from a URL *or* a loose `host[:port]`
/// string, lowercased.
fn loose_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(url) = Url::parse(trimmed)
        && let Some(host) = url.host_str()
    {
        // IPv6 hosts keep their brackets in `host_str()`.
        let host = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_ascii_lowercase();
        if !host.is_empty() {
            return Some(host);
        }
    }
    // Loose form: `host[:port][/path]`, `user@host`, `[v6]:port`.
    let no_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host_part = no_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(no_scheme);
    let host_part = host_part
        .rsplit_once('@')
        .map_or(host_part, |(_, host)| host);
    if let Some(inner) = host_part.strip_prefix('[') {
        return inner
            .split(']')
            .next()
            .map(|host| host.to_ascii_lowercase());
    }
    let host = host_part.split(':').next().unwrap_or(host_part);
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Normalized (lowercased, bracket-free) host of a target URL; the raw input
/// when unparsable.
#[must_use]
pub fn load_target_host(raw_url: &str) -> String {
    match parse_lenient_url(raw_url) {
        Some(url) => url
            .host_str()
            .map(|host| {
                host.trim_start_matches('[')
                    .trim_end_matches(']')
                    .to_ascii_lowercase()
            })
            .filter(|host| !host.is_empty())
            .unwrap_or_else(|| raw_url.trim().to_ascii_lowercase()),
        None => raw_url.trim().to_ascii_lowercase(),
    }
}

/// Peak concurrent virtual users implied by `mode`.
#[must_use]
pub fn peak_load_vus(mode: &LoadTestMode) -> usize {
    match mode {
        LoadTestMode::FixedVus { vus, .. } => *vus,
        LoadTestMode::StagedRamp { stages } => {
            stages.iter().map(|stage| stage.target).max().unwrap_or(0)
        }
        LoadTestMode::TargetRps { max_vus, .. } => *max_vus,
    }
}

/// Peak requests-per-second implied by `mode` (`None` for VU-driven modes,
/// where the achieved rate is not known up front).
#[must_use]
pub fn peak_load_rps(mode: &LoadTestMode) -> Option<f64> {
    match mode {
        LoadTestMode::TargetRps { target_rps, stages, .. } => Some(
            stages
                .iter()
                .map(|stage: &RpsStage| stage.target_rps)
                .fold(*target_rps, f64::max),
        ),
        LoadTestMode::FixedVus { .. } | LoadTestMode::StagedRamp { .. } => None,
    }
}

/// Total scheduled duration of `mode` in seconds.
#[must_use]
pub fn load_mode_duration_secs(mode: &LoadTestMode) -> u64 {
    match mode {
        LoadTestMode::FixedVus { duration_secs, .. } => *duration_secs,
        LoadTestMode::StagedRamp { stages } => {
            stages.iter().map(|stage| stage.duration_secs).sum()
        }
        LoadTestMode::TargetRps {
            duration_secs, stages, ..
        } => {
            let staged: u64 = stages.iter().map(|stage| stage.duration_secs).sum();
            if staged > 0 {
                staged
            } else {
                *duration_secs
            }
        }
    }
}

/// Returns every distinct non-loopback target host (sorted, deduplicated) that
/// must be confirmed before starting a run, or an empty vector when the
/// production / high-load guard does not fire.
///
/// The guard triggers whenever the selected environment is tagged `prod`,
/// **or** the peak VU count exceeds [`SAFE_EXTERNAL_MAX_VUS`], **or** the peak
/// RPS exceeds [`SAFE_EXTERNAL_MAX_RPS`]. Loopback-only runs never require
/// confirmation; unparsable targets count as non-loopback (fail-closed).
#[must_use]
pub fn required_load_confirmation_hosts(
    env_tag: Option<EnvironmentTag>,
    target_urls: &[String],
    mode: &LoadTestMode,
) -> Vec<String> {
    let mut external_hosts: Vec<String> = Vec::new();
    for url in target_urls {
        if is_loopback_url(url) {
            continue;
        }
        let host = load_target_host(url);
        if !host.is_empty() && !external_hosts.contains(&host) {
            external_hosts.push(host);
        }
    }
    if external_hosts.is_empty() {
        return Vec::new();
    }

    let prod = env_tag == Some(EnvironmentTag::Prod);
    let high_vus = peak_load_vus(mode) > SAFE_EXTERNAL_MAX_VUS;
    let high_rps = peak_load_rps(mode).is_some_and(|rps| rps > SAFE_EXTERNAL_MAX_RPS);
    if prod || high_vus || high_rps {
        external_hosts.sort();
        external_hosts.dedup();
        external_hosts
    } else {
        Vec::new()
    }
}

/// Checks whether a comma-separated operator confirmation string covers every
/// required external host.
#[must_use]
pub fn confirmation_matches_hosts(confirmed: Option<&str>, required: &[String]) -> bool {
    if required.is_empty() {
        return true;
    }
    let Some(raw) = confirmed else {
        return false;
    };
    let provided: std::collections::HashSet<&str> = raw
        .split(',')
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .collect();
    required.iter().all(|host| provided.contains(host.as_str()))
}

/// Production / high-load safety guard.
///
/// Returns `Some(hosts)` — a single host name for single-host runs, or a
/// sorted comma-separated list of all distinct non-loopback target hosts for
/// multi-host runs — when the operator must explicitly confirm the run.
#[must_use]
pub fn requires_load_confirmation(
    env_tag: Option<EnvironmentTag>,
    target_urls: &[String],
    mode: &LoadTestMode,
) -> Option<String> {
    let hosts = required_load_confirmation_hosts(env_tag, target_urls, mode);
    (!hosts.is_empty()).then(|| hosts.join(","))
}

// ---------------------------------------------------------------------------
// Declarative (zero-JS) extractors & assertions
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonPathSegment {
    Key(String),
    Index(usize),
}

/// Parses a simple dotted JSON path: `$.a.b[0].c`, `a.b.c`, `$[2]`,
/// `a["quoted key"]`. Returns `None` for unsupported syntax (deep scans
/// like `..`, wildcards, filters).
fn parse_json_path(path: &str) -> Option<Vec<JsonPathSegment>> {
    let trimmed = path.trim();
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0usize;
    if chars.first() == Some(&'$') {
        i = 1;
    }
    let mut segments = Vec::new();
    while i < chars.len() {
        match chars[i] {
            '.' => {
                i += 1;
                if i >= chars.len() {
                    return None; // trailing dot
                }
                if chars[i] == '.' {
                    return None; // `..` deep-scan is unsupported
                }
            }
            '[' => {
                i += 1;
                if i < chars.len() && chars[i] == '"' {
                    // Quoted object key: `$["key"]`.
                    i += 1;
                    let mut key = String::new();
                    while i < chars.len() && chars[i] != '"' {
                        key.push(chars[i]);
                        i += 1;
                    }
                    if i >= chars.len() {
                        return None; // unterminated quoted key
                    }
                    i += 1;
                    if i >= chars.len() || chars[i] != ']' {
                        return None;
                    }
                    i += 1;
                    segments.push(JsonPathSegment::Key(key));
                } else {
                    // Numeric array index.
                    let mut digits = String::new();
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        digits.push(chars[i]);
                        i += 1;
                    }
                    if digits.is_empty() || i >= chars.len() || chars[i] != ']' {
                        return None;
                    }
                    i += 1;
                    segments.push(JsonPathSegment::Index(digits.parse::<usize>().ok()?));
                }
            }
            '"' => {
                i += 1;
                let mut key = String::new();
                while i < chars.len() && chars[i] != '"' {
                    key.push(chars[i]);
                    i += 1;
                }
                if i >= chars.len() {
                    return None; // unterminated quoted key
                }
                i += 1;
                segments.push(JsonPathSegment::Key(key));
            }
            _ => {
                let mut key = String::new();
                while i < chars.len() && chars[i] != '.' && chars[i] != '[' {
                    key.push(chars[i]);
                    i += 1;
                }
                if key.is_empty() {
                    return None;
                }
                segments.push(JsonPathSegment::Key(key));
            }
        }
    }
    Some(segments)
}

fn render_json_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => "null".into(),
        other => other.to_string(),
    }
}

/// Extracts a value at a simple JSON path (`$.a.b[0].c` or `a.b.c`) and
/// renders it as a string (strings unquoted, everything else via its JSON
/// serialization). Returns `None` when the path does not resolve.
#[must_use]
pub fn extract_json_path(json: &serde_json::Value, path: &str) -> Option<String> {
    let segments = parse_json_path(path)?;
    let mut current = json;
    for segment in &segments {
        current = match segment {
            JsonPathSegment::Key(key) => current.get(key.as_str())?,
            JsonPathSegment::Index(idx) => current.get(*idx)?,
        };
    }
    Some(render_json_value(current))
}

/// Runs declarative extractors against one response, writing any resolved
/// values into `local_vars`. Extraction failures (invalid JSON, missing
/// path/header) are skipped silently — load traffic must not stall.
pub fn apply_extractors(
    extractors: &[DeclarativeExtractor],
    body_text: &str,
    headers: &reqwest::header::HeaderMap,
    local_vars: &mut BTreeMap<String, String>,
) {
    for extractor in extractors {
        match extractor {
            DeclarativeExtractor::JsonPath { path, target_var } => {
                let target_var = target_var.trim();
                if target_var.is_empty() {
                    continue;
                }
                let Ok(json) = serde_json::from_str::<serde_json::Value>(body_text) else {
                    continue;
                };
                if let Some(value) = extract_json_path(&json, path) {
                    local_vars.insert(target_var.to_string(), value);
                }
            }
            DeclarativeExtractor::Header { name, target_var } => {
                let target_var = target_var.trim();
                if target_var.is_empty() {
                    continue;
                }
                if let Some(value) = headers.get(name).and_then(|value| value.to_str().ok()) {
                    local_vars.insert(target_var.to_string(), value.to_string());
                }
            }
        }
    }
}

/// Evaluates every declarative assertion; `Ok(())` when all pass, otherwise a
/// joined description of all failures.
pub fn evaluate_assertions(
    assertions: &[DeclarativeAssertion],
    status: u16,
    elapsed_ms: u64,
    body_text: &str,
) -> std::result::Result<(), String> {
    let mut failures = Vec::new();
    for assertion in assertions {
        if let Some(message) = check_assertion(assertion, status, elapsed_ms, body_text) {
            failures.push(message);
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

fn check_assertion(
    assertion: &DeclarativeAssertion,
    status: u16,
    elapsed_ms: u64,
    body_text: &str,
) -> Option<String> {
    match assertion {
        DeclarativeAssertion::StatusEq { expected } => (status != *expected)
            .then(|| format!("status {status} != expected {expected}")),
        DeclarativeAssertion::StatusInRange { min, max } => (status < *min || status > *max)
            .then(|| format!("status {status} outside range [{min}, {max}]")),
        DeclarativeAssertion::DurationLtMs { max_ms } => (elapsed_ms >= *max_ms)
            .then(|| format!("duration {elapsed_ms}ms not < {max_ms}ms")),
        DeclarativeAssertion::BodyContains { needle } => (!body_text.contains(needle.as_str()))
            .then(|| format!("body does not contain {needle:?}")),
        DeclarativeAssertion::JsonPathEq {
            path,
            expected_json,
        } => {
            let Ok(json) = serde_json::from_str::<serde_json::Value>(body_text) else {
                return Some(format!("body is not valid JSON (asserting path '{path}')"));
            };
            let Some(actual) = extract_json_path(&json, path) else {
                return Some(format!("path '{path}' not found in response body"));
            };
            let expected: serde_json::Value = serde_json::from_str(expected_json)
                .unwrap_or_else(|_| serde_json::Value::String(expected_json.clone()));
            let actual_value = serde_json::from_str::<serde_json::Value>(&actual)
                .unwrap_or_else(|_| serde_json::Value::String(actual.clone()));
            (actual_value != expected)
                .then(|| format!("path '{path}' = {actual} != expected {expected_json}"))
        }
    }
}

/// Human-readable label for one declarative assertion (used by reports).
#[must_use]
pub fn assertion_label(assertion: &DeclarativeAssertion) -> String {
    match assertion {
        DeclarativeAssertion::StatusEq { expected } => format!("status == {expected}"),
        DeclarativeAssertion::StatusInRange { min, max } => {
            format!("status in [{min}, {max}]")
        }
        DeclarativeAssertion::DurationLtMs { max_ms } => format!("duration < {max_ms}ms"),
        DeclarativeAssertion::BodyContains { needle } => format!("body contains {needle:?}"),
        DeclarativeAssertion::JsonPathEq { path, expected_json } => {
            format!("{path} == {expected_json}")
        }
    }
}

// ---------------------------------------------------------------------------
// Scheduling profiles (piecewise-linear interpolation)
// ---------------------------------------------------------------------------

/// Piecewise-linear value profile; `value_at` interpolates smoothly between
/// stage boundaries and holds the final value afterwards (k6-style ramps).
#[derive(Debug, Clone)]
pub struct PiecewiseProfile {
    points: Vec<(f64, f64)>,
    peak: f64,
}

impl PiecewiseProfile {
    #[must_use]
    pub fn constant(value: f64) -> Self {
        Self {
            points: vec![(0.0, value)],
            peak: value,
        }
    }

    /// k6-style staged ramp: during each stage the value ramps linearly from
    /// the previous stage's target to this stage's target (stage 1 ramps from
    /// zero).
    #[must_use]
    pub fn from_stages(stages: &[(u64, f64)]) -> Self {
        let mut points = Vec::new();
        let mut t = 0.0f64;
        let mut previous = 0.0f64;
        for &(duration_secs, target) in stages {
            let duration = duration_secs.max(1) as f64;
            points.push((t, previous));
            t += duration;
            points.push((t, target));
            previous = target;
        }
        points.push((t, previous));
        let peak = points
            .iter()
            .map(|(_, value)| *value)
            .fold(f64::MIN, f64::max);
        Self { points, peak }
    }

    #[must_use]
    pub fn value_at(&self, elapsed_secs: f64) -> f64 {
        let Some(first) = self.points.first() else {
            return 0.0;
        };
        if elapsed_secs <= first.0 {
            return first.1;
        }
        for window in self.points.windows(2) {
            let (start, start_value) = window[0];
            let (end, end_value) = window[1];
            if elapsed_secs <= end {
                let span = (end - start).max(f64::MIN_POSITIVE);
                let progress = ((elapsed_secs - start) / span).clamp(0.0, 1.0);
                return start_value + (end_value - start_value) * progress;
            }
        }
        self.points.last().map_or(0.0, |(_, value)| *value)
    }

    #[must_use]
    pub fn peak(&self) -> f64 {
        self.peak
    }

    #[must_use]
    pub fn total_secs(&self) -> f64 {
        self.points.last().map_or(0.0, |(t, _)| *t)
    }
}

fn vus_profile(mode: &LoadTestMode) -> (f64, PiecewiseProfile) {
    match mode {
        LoadTestMode::FixedVus { vus, duration_secs } => {
            (*duration_secs as f64, PiecewiseProfile::constant((*vus).max(1) as f64))
        }
        LoadTestMode::StagedRamp { stages } => {
            let stages: Vec<(u64, f64)> = stages
                .iter()
                .map(|stage| (stage.duration_secs, stage.target as f64))
                .collect();
            let profile = PiecewiseProfile::from_stages(&stages);
            (profile.total_secs(), profile)
        }
        LoadTestMode::TargetRps { .. } => unreachable!("VU profile requested for open-loop mode"),
    }
}

fn rps_profile(mode: &LoadTestMode) -> (f64, PiecewiseProfile) {
    match mode {
        LoadTestMode::TargetRps {
            target_rps, stages, ..
        } => {
            if stages.is_empty() {
                (
                    duration_secs_of(mode) as f64,
                    PiecewiseProfile::constant(*target_rps),
                )
            } else {
                let stages: Vec<(u64, f64)> = stages
                    .iter()
                    .map(|stage| (stage.duration_secs, stage.target_rps))
                    .collect();
                let profile = PiecewiseProfile::from_stages(&stages);
                (profile.total_secs(), profile)
            }
        }
        _ => unreachable!("RPS profile requested for closed-loop mode"),
    }
}

fn duration_secs_of(mode: &LoadTestMode) -> u64 {
    match mode {
        LoadTestMode::TargetRps { duration_secs, .. } => *duration_secs,
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// Shared run state
// ---------------------------------------------------------------------------

struct EndpointState {
    name: String,
    method: String,
    histogram: Mutex<Histogram<u64>>,
    requests: AtomicU64,
    errors: AtomicU64,
    status_counts: Mutex<BTreeMap<u16, u64>>,
}

struct SharedState {
    aggregate: Mutex<Histogram<u64>>,
    endpoints: Vec<EndpointState>,
    total_requests: AtomicU64,
    error_count: AtomicU64,
    bytes_received: AtomicU64,
    inflight: AtomicUsize,
    dispatched: AtomicU64,
    status_counts: Mutex<BTreeMap<u16, u64>>,
    recent_errors: Mutex<Vec<String>>,
}

impl SharedState {
    fn new(targets: &[LoadTarget]) -> Result<Self> {
        let aggregate = new_histogram()?;
        let endpoints = targets
            .iter()
            .map(|target| {
                Ok(EndpointState {
                    name: target.name.clone(),
                    method: target.method.to_ascii_uppercase(),
                    histogram: Mutex::new(new_histogram()?),
                    requests: AtomicU64::new(0),
                    errors: AtomicU64::new(0),
                    status_counts: Mutex::new(BTreeMap::new()),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            aggregate: Mutex::new(aggregate),
            endpoints,
            total_requests: AtomicU64::new(0),
            error_count: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            inflight: AtomicUsize::new(0),
            dispatched: AtomicU64::new(0),
            status_counts: Mutex::new(BTreeMap::new()),
            recent_errors: Mutex::new(Vec::new()),
        })
    }
}

fn new_histogram() -> Result<Histogram<u64>> {
    Histogram::<u64>::new_with_bounds(1, LOAD_HISTOGRAM_MAX_US, LOAD_HISTOGRAM_SIG_FIGS)
        .map_err(|err| ApiError::LoadTest(format!("failed to create latency histogram: {err}")))
}

/// Lock helper that recovers from poisoning (a panic in one worker must not
/// take down the whole run).
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn push_error_sample(state: &SharedState, message: &str) {
    let mut guard = lock(&state.recent_errors);
    if guard.last().is_some_and(|last| last == message) {
        return;
    }
    guard.push(message.to_string());
    if guard.len() > LOAD_MAX_ERROR_SAMPLES {
        let excess = guard.len() - LOAD_MAX_ERROR_SAMPLES;
        guard.drain(..excess);
    }
}

/// Records one finished (or dropped) request.
fn record_outcome(
    state: &SharedState,
    endpoint_idx: usize,
    latency_us: Option<u64>,
    status: Option<u16>,
    is_error: bool,
    error_message: Option<&str>,
    bytes: u64,
) {
    if let Some(latency_us) = latency_us {
        let latency_us = latency_us.clamp(1, LOAD_HISTOGRAM_MAX_US);
        {
            let mut aggregate = lock(&state.aggregate);
            let _ = aggregate.record(latency_us);
        }
        let endpoint = &state.endpoints[endpoint_idx];
        {
            let mut histogram = lock(&endpoint.histogram);
            let _ = histogram.record(latency_us);
        }
    }
    state.total_requests.fetch_add(1, Ordering::Relaxed);
    let endpoint = &state.endpoints[endpoint_idx];
    endpoint.requests.fetch_add(1, Ordering::Relaxed);
    if is_error {
        state.error_count.fetch_add(1, Ordering::Relaxed);
        endpoint.errors.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(status) = status {
        {
            let mut counts = lock(&state.status_counts);
            *counts.entry(status).or_insert(0) += 1;
        }
        let mut counts = lock(&endpoint.status_counts);
        *counts.entry(status).or_insert(0) += 1;
    }
    state.bytes_received.fetch_add(bytes, Ordering::Relaxed);
    if let Some(message) = error_message {
        push_error_sample(state, message);
    }
}

#[derive(Debug, Default, Clone)]
struct PrevTick {
    elapsed_secs: f64,
    total_requests: u64,
}

fn recent_errors_snapshot(state: &SharedState) -> Vec<String> {
    let guard = lock(&state.recent_errors);
    guard.iter().rev().take(5).rev().cloned().collect()
}

fn build_snapshot(state: &SharedState, start: Instant, previous: &mut PrevTick) -> LoadTickSnapshot {
    let elapsed_secs = start.elapsed().as_secs_f64();
    let total = state.total_requests.load(Ordering::Relaxed);
    let delta_secs = (elapsed_secs - previous.elapsed_secs).max(0.001);
    let current_rps = total.saturating_sub(previous.total_requests) as f64 / delta_secs;
    let avg_rps = if elapsed_secs > 0.0 {
        total as f64 / elapsed_secs
    } else {
        0.0
    };
    let us_to_ms = |us: u64| us as f64 / 1000.0;
    let (p50, p90, p95, p99) = {
        let aggregate = lock(&state.aggregate);
        (
            us_to_ms(aggregate.value_at_percentile(50.0)),
            us_to_ms(aggregate.value_at_percentile(90.0)),
            us_to_ms(aggregate.value_at_percentile(95.0)),
            us_to_ms(aggregate.value_at_percentile(99.0)),
        )
    };
    previous.elapsed_secs = elapsed_secs;
    previous.total_requests = total;
    LoadTickSnapshot {
        elapsed_secs,
        active_vus: state.inflight.load(Ordering::Relaxed),
        total_requests: total,
        error_count: state.error_count.load(Ordering::Relaxed),
        current_rps,
        avg_rps,
        p50_ms: p50,
        p90_ms: p90,
        p95_ms: p95,
        p99_ms: p99,
        bytes_received: state.bytes_received.load(Ordering::Relaxed),
        status_counts: lock(&state.status_counts).clone(),
        recent_errors: recent_errors_snapshot(state),
    }
}

// ---------------------------------------------------------------------------
// Request rendering & execution
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RenderedLoadRequest {
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

/// Bounded single-pass `{{var}}` interpolation (same semantics as the runner).
fn interpolate_template(template: &str, vars: &BTreeMap<String, String>) -> String {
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
                match vars.get(key) {
                    Some(value) => out.push_str(value),
                    None => {
                        // Unknown variables stay unresolved, Postman-style.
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
        if out.len() > crate::model::MAX_EXPANDED_BYTES {
            out.truncate(crate::model::MAX_EXPANDED_BYTES);
            break;
        }
    }
    out.push_str(rest);
    if out.len() > crate::model::MAX_EXPANDED_BYTES {
        out.truncate(crate::model::MAX_EXPANDED_BYTES);
    }
    out
}

fn merged_vars(
    local: &BTreeMap<String, String>,
    iteration_row: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut merged = BTreeMap::new();
    if let Some(row) = iteration_row {
        merged.extend(row.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    merged.extend(local.iter().map(|(k, v)| (k.clone(), v.clone())));
    merged
}

fn render_target(target: &LoadTarget, vars: &BTreeMap<String, String>) -> RenderedLoadRequest {
    let headers = target
        .headers
        .iter()
        .filter(|row| row.enabled && !row.key.trim().is_empty())
        .map(|row| {
            (
                interpolate_template(&row.key, vars).trim().to_string(),
                interpolate_template(&row.value, vars),
            )
        })
        .filter(|(key, _)| !key.is_empty())
        .collect();
    RenderedLoadRequest {
        url: interpolate_template(&target.url, vars),
        headers,
        body: target
            .body
            .as_ref()
            .filter(|body| !body.is_empty())
            .map(|body| interpolate_template(body, vars)),
    }
}

fn build_load_client(timeout: Duration) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout.min(Duration::from_secs(30)))
        .pool_max_idle_per_host(512)
        .pool_idle_timeout(Duration::from_secs(90))
        .build()
        .map_err(|err| {
            ApiError::LoadTest(format!(
                "failed to build load-test HTTP client: {}",
                crate::error::format_error_chain(&err)
            ))
        })
}

fn method_builder(
    client: &reqwest::Client,
    method: &str,
    url: &str,
) -> reqwest::RequestBuilder {
    match method.to_ascii_uppercase().as_str() {
        "POST" => client.post(url),
        "PUT" => client.put(url),
        "PATCH" => client.patch(url),
        "DELETE" => client.delete(url),
        "HEAD" => client.head(url),
        "OPTIONS" => client.request(reqwest::Method::OPTIONS, url),
        other => client.request(
            reqwest::Method::from_bytes(other.as_bytes()).unwrap_or(reqwest::Method::GET),
            url,
        ),
    }
}

struct LoadExecCtx<'a> {
    client: &'a reqwest::Client,
    state: &'a SharedState,
    timeout: Duration,
    js_permits: Option<&'a Arc<Semaphore>>,
    cancel: &'a Arc<AtomicBool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoadRequestOutcome {
    Normal,
    BuilderError,
}

/// Executes one rendered request, records latency/status/errors, runs
/// declarative assertions (failures count as errors) and applies extractors
/// into `local_vars`.
async fn execute_load_request(
    ctx: LoadExecCtx<'_>,
    target: &LoadTarget,
    rendered: &RenderedLoadRequest,
    endpoint_idx: usize,
    local_vars: &mut BTreeMap<String, String>,
) -> LoadRequestOutcome {
    let LoadExecCtx {
        client,
        state,
        timeout,
        js_permits,
        cancel,
    } = ctx;
    let mut url = rendered.url.clone();
    let mut req_headers = rendered.headers.clone();
    let mut req_body = rendered.body.clone();
    let mut script_error: Option<String> = None;

    // Optional sandboxed pre-request script gated by bounded JS worker semaphore.
    if let Some(permits) = js_permits
        && !target.pre_request.trim().is_empty()
        && let Ok(_permit) = Arc::clone(permits).acquire_owned().await
    {
        let snap = crate::script::ScriptRequestSnapshot {
            method: target.method.clone(),
            url: url.clone(),
            headers: req_headers
                .iter()
                .map(|(k, v)| KeyValueRow::new(k.clone(), v.clone()))
                .collect(),
            body_text: req_body.clone(),
        };
        let input = crate::script::ScriptInput {
            phase: crate::script::ScriptPhase::PreRequest,
            script: target.pre_request.clone(),
            source_label: format!("Load: {}", target.name),
            request: snap,
            response: None,
            request_name: target.name.clone(),
            iteration: 0,
            iteration_count: 1,
            local_vars: local_vars.clone(),
            iteration_data: BTreeMap::new(),
            env_vars: BTreeMap::new(),
            collection_vars: BTreeMap::new(),
            global_vars: BTreeMap::new(),
            secret_values: target.secret_values.clone(),
            timeout_ms: timeout.as_millis().min(5_000) as u64,
            allow_send_request: false,
            cancel: Some(Arc::clone(cancel)),
        };
        match crate::script::run_script_async(input).await {
            Ok(out) => {
                for (k, v) in out.local_vars {
                    local_vars.insert(k, v);
                }
                if let Some(mod_req) = out.modified_request {
                    if mod_req.url != url
                        && !is_loopback_url(&mod_req.url)
                        && load_target_host(&mod_req.url) != load_target_host(&url)
                    {
                        script_error = Some(format!(
                            "{}: pre-request script tried to redirect load to unconfirmed host '{}'",
                            target.name,
                            load_target_host(&mod_req.url)
                        ));
                    } else {
                        url = mod_req.url;
                    }
                    req_headers = mod_req
                        .headers
                        .into_iter()
                        .filter(|h| h.enabled && !h.key.trim().is_empty())
                        .map(|h| (h.key, h.value))
                        .collect();
                    req_body = mod_req.body_text;
                }
                if let Some(err) = out.error {
                    script_error = Some(format!("{}: pre-request failed: {err}", target.name));
                }
            }
            Err(err) => {
                script_error = Some(format!("{}: pre-request failed: {err}", target.name));
            }
        }
    }

    if let Some(err) = script_error {
        record_outcome(state, endpoint_idx, None, None, true, Some(&err), 0);
        return LoadRequestOutcome::Normal;
    }

    let started = Instant::now();
    let mut builder = method_builder(client, &target.method, &url);
    for (key, value) in &req_headers {
        builder = builder.header(key.as_str(), value.as_str());
    }
    if let Some(body) = &req_body {
        builder = builder.body(body.clone());
    }
    builder = builder.timeout(timeout);

    let request = match builder.build() {
        Ok(request) => request,
        Err(err) => {
            let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            record_outcome(
                state,
                endpoint_idx,
                Some(latency_us),
                None,
                true,
                Some(&format!(
                    "{}: request failed: {}",
                    target.name,
                    crate::error::format_error_chain(&err)
                )),
                0,
            );
            return LoadRequestOutcome::BuilderError;
        }
    };

    let response = match client.execute(request).await {
        Ok(response) => response,
        Err(err) => {
            let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            record_outcome(
                state,
                endpoint_idx,
                Some(latency_us),
                None,
                true,
                Some(&format!(
                    "{}: request failed: {}",
                    target.name,
                    crate::error::format_error_chain(&err)
                )),
                0,
            );
            return LoadRequestOutcome::Normal;
        }
    };

    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let mut bytes: u64 = 0;
    let mut sample: Vec<u8> = Vec::new();
    let mut transport_error: Option<String> = None;
    {
        let mut stream = Box::pin(response.bytes_stream());
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(chunk) => {
                    bytes = bytes.saturating_add(chunk.len() as u64);
                    if sample.len() < LOAD_MAX_BODY_SAMPLE_BYTES {
                        let room = LOAD_MAX_BODY_SAMPLE_BYTES - sample.len();
                        sample.extend_from_slice(&chunk[..chunk.len().min(room)]);
                    }
                }
                Err(err) => {
                    transport_error = Some(format!(
                        "{}: body read failed: {}",
                        target.name,
                        crate::error::format_error_chain(&err)
                    ));
                    break;
                }
            }
        }
    }
    let latency_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
    let elapsed_ms = latency_us / 1000;
    let body_text = String::from_utf8_lossy(&sample).to_string();

    let assertion_failure = if target.assertions.is_empty() {
        None
    } else {
        evaluate_assertions(&target.assertions, status, elapsed_ms, &body_text)
            .err()
            .map(|message| format!("{}: assertion failed: {message}", target.name))
    };

    // Optional sandboxed post-response script gated by bounded JS worker semaphore.
    let mut post_script_failure: Option<String> = None;
    if let Some(permits) = js_permits
        && !target.post_response.trim().is_empty()
        && transport_error.is_none()
        && let Ok(_permit) = Arc::clone(permits).acquire_owned().await
    {
        let resp_headers: Vec<KeyValueRow> = headers
            .iter()
            .filter_map(|(k, v)| {
                v.to_str()
                    .ok()
                    .map(|val| KeyValueRow::new(k.as_str().to_string(), val.to_string()))
            })
            .collect();
        let input = crate::script::ScriptInput {
            phase: crate::script::ScriptPhase::PostResponse,
            script: target.post_response.clone(),
            source_label: format!("Load: {}", target.name),
            request: crate::script::ScriptRequestSnapshot {
                method: target.method.clone(),
                url,
                headers: req_headers
                    .iter()
                    .map(|(k, v)| KeyValueRow::new(k.clone(), v.clone()))
                    .collect(),
                body_text: req_body,
            },
            response: Some(crate::script::ScriptResponseSnapshot {
                status_code: status,
                status_text: reqwest::StatusCode::from_u16(status)
                    .ok()
                    .and_then(|s| s.canonical_reason())
                    .unwrap_or("")
                    .to_string(),
                headers: resp_headers,
                cookies: Vec::new(),
                body_text: body_text.clone(),
                response_time_ms: elapsed_ms,
                size_bytes: usize::try_from(bytes).unwrap_or(usize::MAX),
            }),
            request_name: target.name.clone(),
            iteration: 0,
            iteration_count: 1,
            local_vars: local_vars.clone(),
            iteration_data: BTreeMap::new(),
            env_vars: BTreeMap::new(),
            collection_vars: BTreeMap::new(),
            global_vars: BTreeMap::new(),
            secret_values: target.secret_values.clone(),
            timeout_ms: timeout.as_millis().min(5_000) as u64,
            allow_send_request: false,
            cancel: Some(Arc::clone(cancel)),
        };
        match crate::script::run_script_async(input).await {
            Ok(out) => {
                for (k, v) in out.local_vars {
                    local_vars.insert(k, v);
                }
                if let Some(err) = out.error {
                    post_script_failure = Some(format!("{}: test script failed: {err}", target.name));
                } else if let Some(failed) = out.tests.iter().find(|t| !t.passed) {
                    post_script_failure = Some(format!(
                        "{}: test '{}' failed{}",
                        target.name,
                        failed.name,
                        failed
                            .error
                            .as_deref()
                            .map(|e| format!(": {e}"))
                            .unwrap_or_default()
                    ));
                }
            }
            Err(err) => {
                post_script_failure = Some(format!("{}: test script failed: {err}", target.name));
            }
        }
    }

    let error_message = transport_error
        .or(assertion_failure)
        .or(post_script_failure)
        .or_else(|| (status >= 400).then(|| format!("{}: HTTP {}", target.name, status)));
    let is_error = error_message.is_some();

    record_outcome(
        state,
        endpoint_idx,
        Some(latency_us),
        Some(status),
        is_error,
        error_message.as_deref(),
        bytes,
    );

    if !target.extractors.is_empty() {
        apply_extractors(&target.extractors, &body_text, &headers, local_vars);
    }
    LoadRequestOutcome::Normal
}

/// Sleep helper that returns early when `cancel` is raised.
async fn sleep_cancelable(until: Instant, cancel: &AtomicBool) {
    while Instant::now() < until {
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let now = Instant::now();
        let step = until.saturating_duration_since(now).min(Duration::from_millis(100));
        tokio::time::sleep(step).await;
    }
}

// ---------------------------------------------------------------------------
// Closed-loop workers
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn closed_loop_worker(
    worker_idx: usize,
    client: Arc<reqwest::Client>,
    targets: Arc<Vec<LoadTarget>>,
    state: Arc<SharedState>,
    cancel: Arc<AtomicBool>,
    desired: Arc<AtomicUsize>,
    deadline: Instant,
    timeout: Duration,
    think_time: Duration,
    iteration_rows: Arc<Vec<BTreeMap<String, String>>>,
    js_permits: Option<Arc<Semaphore>>,
) {
    let mut request_counter: u64 = 0;
    let mut local_vars: BTreeMap<String, String> = BTreeMap::new();
    loop {
        if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
            break;
        }
        if worker_idx >= desired.load(Ordering::Relaxed) {
            // Parked: this worker sits above the interpolated target count.
            sleep_cancelable(
                Instant::now() + Duration::from_millis(LOAD_CONTROLLER_INTERVAL_MS),
                &cancel,
            )
            .await;
            continue;
        }
        let endpoint_idx = (request_counter as usize) % targets.len();
        let target = &targets[endpoint_idx];
        let row = if iteration_rows.is_empty() {
            None
        } else {
            iteration_rows
                .get((request_counter as usize + worker_idx) % iteration_rows.len())
        };
        let vars = merged_vars(&local_vars, row);
        let rendered = render_target(target, &vars);
        state.inflight.fetch_add(1, Ordering::Relaxed);
        let req_started = Instant::now();
        let outcome = execute_load_request(
            LoadExecCtx {
                client: &client,
                state: &state,
                timeout,
                js_permits: js_permits.as_ref(),
                cancel: &cancel,
            },
            target,
            &rendered,
            endpoint_idx,
            &mut local_vars,
        )
        .await;
        state.inflight.fetch_sub(1, Ordering::Relaxed);
        request_counter = request_counter.wrapping_add(1);

        if outcome == LoadRequestOutcome::BuilderError {
            sleep_cancelable(Instant::now() + Duration::from_millis(10), &cancel).await;
        } else if !think_time.is_zero() {
            sleep_cancelable(Instant::now() + think_time, &cancel).await;
        } else if req_started.elapsed() < Duration::from_millis(1) {
            // Prevent tight synchronous error/loopback loops from starving `ticker_task`.
            tokio::task::yield_now().await;
        }
    }
}

async fn vus_controller(
    desired: Arc<AtomicUsize>,
    profile: Arc<PiecewiseProfile>,
    start: Instant,
    total: Duration,
    cancel: Arc<AtomicBool>,
) {
    let mut ticker = tokio::time::interval(Duration::from_millis(LOAD_CONTROLLER_INTERVAL_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        if cancel.load(Ordering::Relaxed) || start.elapsed() >= total {
            break;
        }
        let target = profile.value_at(start.elapsed().as_secs_f64());
        desired.store(target.round().max(0.0) as usize, Ordering::Relaxed);
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_closed_loop(
    client: Arc<reqwest::Client>,
    targets: Arc<Vec<LoadTarget>>,
    state: Arc<SharedState>,
    cancel: Arc<AtomicBool>,
    iteration_rows: Arc<Vec<BTreeMap<String, String>>>,
    profile: PiecewiseProfile,
    total: Duration,
    timeout: Duration,
    think_time: Duration,
    start: Instant,
    js_permits: Option<Arc<Semaphore>>,
) {
    let peak = (profile.peak().round().max(1.0) as usize).min(LOAD_MAX_VUS);
    let desired = Arc::new(AtomicUsize::new(
        profile.value_at(0.0).round().max(1.0) as usize
    ));
    let profile = Arc::new(profile);
    if profile.points.len() > 1 {
        tokio::spawn(vus_controller(
            Arc::clone(&desired),
            Arc::clone(&profile),
            start,
            total,
            Arc::clone(&cancel),
        ));
    }
    let deadline = start + total;
    let mut workers = JoinSet::new();
    for worker_idx in 0..peak {
        workers.spawn(closed_loop_worker(
            worker_idx,
            Arc::clone(&client),
            Arc::clone(&targets),
            Arc::clone(&state),
            Arc::clone(&cancel),
            Arc::clone(&desired),
            deadline,
            timeout,
            think_time,
            Arc::clone(&iteration_rows),
            js_permits.clone(),
        ));
    }
    while workers.join_next().await.is_some() {}
}

// ---------------------------------------------------------------------------
// Open-model arrival scheduler (target RPS)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn run_open_loop(
    client: Arc<reqwest::Client>,
    targets: Arc<Vec<LoadTarget>>,
    state: Arc<SharedState>,
    cancel: Arc<AtomicBool>,
    iteration_rows: Arc<Vec<BTreeMap<String, String>>>,
    extracted: Arc<Mutex<BTreeMap<String, String>>>,
    profile: PiecewiseProfile,
    total: Duration,
    max_vus: usize,
    timeout: Duration,
    start: Instant,
    js_permits: Option<Arc<Semaphore>>,
) {
    let permits = Arc::new(Semaphore::new(max_vus.max(1)));
    let profile = Arc::new(profile);
    let deadline = start + total;
    let mut arrivals = JoinSet::new();
    let mut accrual = 0.0f64;
    let mut slice_start = Instant::now();

    loop {
        let now = Instant::now();
        if cancel.load(Ordering::Relaxed) || now >= deadline {
            break;
        }
        let dt = now.duration_since(slice_start).as_secs_f64().max(0.0);
        slice_start = now;
        let elapsed = now.duration_since(start).as_secs_f64();
        let rps = profile.value_at(elapsed);
        accrual += rps * dt;

        while accrual >= 1.0 {
            accrual -= 1.0;
            if Instant::now() >= deadline || cancel.load(Ordering::Relaxed) {
                break;
            }
            let dispatched = state.dispatched.fetch_add(1, Ordering::Relaxed);
            let endpoint_idx = (dispatched as usize) % targets.len();

            let permit = match Arc::clone(&permits).try_acquire_owned() {
                Ok(permit) => permit,
                Err(_) => {
                    // Bounded by max_vus: excess arrivals are dropped and
                    // counted as errors (never queued without bound).
                    record_outcome(
                        &state,
                        endpoint_idx,
                        None,
                        None,
                        true,
                        Some(&format!(
                            "{}: arrival dropped, {} VU limit reached",
                            targets[endpoint_idx].name, max_vus
                        )),
                        0,
                    );
                    continue;
                }
            };

            let task_client = Arc::clone(&client);
            let task_targets = Arc::clone(&targets);
            let task_state = Arc::clone(&state);
            let task_rows = Arc::clone(&iteration_rows);
            let task_extracted = Arc::clone(&extracted);
            let task_js_permits = js_permits.clone();
            let task_cancel = Arc::clone(&cancel);
            let row = if task_rows.is_empty() {
                None
            } else {
                task_rows.get((dispatched as usize) % task_rows.len())
            };
            let mut local_vars = lock(&task_extracted).clone();
            if let Some(row) = row {
                for (key, value) in row {
                    local_vars.insert(key.clone(), value.clone());
                }
            }
            let target = &task_targets[endpoint_idx];
            let rendered = render_target(target, &local_vars);
            task_state.inflight.fetch_add(1, Ordering::Relaxed);
            arrivals.spawn(async move {
                let _ = execute_load_request(
                    LoadExecCtx {
                        client: &task_client,
                        state: &task_state,
                        timeout,
                        js_permits: task_js_permits.as_ref(),
                        cancel: &task_cancel,
                    },
                    &task_targets[endpoint_idx],
                    &rendered,
                    endpoint_idx,
                    &mut local_vars,
                )
                .await;
                task_state.inflight.fetch_sub(1, Ordering::Relaxed);
                {
                    let mut shared = lock(&task_extracted);
                    for (key, value) in local_vars {
                        shared.insert(key, value);
                    }
                }
                drop(permit);
            });
        }

        let next_slice = slice_start + Duration::from_millis(LOAD_SCHEDULER_INTERVAL_MS);
        sleep_cancelable(next_slice, &cancel).await;
    }
    // Drain in-flight arrival tasks (each is bounded by the request timeout).
    while arrivals.join_next().await.is_some() {}
}

// ---------------------------------------------------------------------------
// Live tick stream & timeline
// ---------------------------------------------------------------------------

async fn ticker_task(
    state: Arc<SharedState>,
    timeline: Arc<Mutex<Vec<LoadTickSnapshot>>>,
    start: Instant,
    tick_tx: Option<Sender<LoadTickSnapshot>>,
    cancel: Arc<AtomicBool>,
    mut finished: tokio::sync::watch::Receiver<bool>,
) {
    let mut previous = PrevTick::default();
    let mut ticker = tokio::time::interval(Duration::from_millis(LOAD_TICK_INTERVAL_MS));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            changed = finished.changed() => {
                if changed.is_err() {
                    break; // sender dropped: run is over
                }
                if *finished.borrow() {
                    break;
                }
            }
        }
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let snapshot = build_snapshot(&state, start, &mut previous);
        {
            let mut guard = lock(&timeline);
            if guard.len() < LOAD_MAX_TIMELINE_TICKS {
                guard.push(snapshot.clone());
            }
        }
        if let Some(tx) = &tick_tx {
            let _ = tx.send(snapshot).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Finalization
// ---------------------------------------------------------------------------

fn endpoint_metrics(state: &SharedState, duration_secs: f64) -> Vec<EndpointMetrics> {
    state
        .endpoints
        .iter()
        .map(|endpoint| {
            let requests = endpoint.requests.load(Ordering::Relaxed);
            let errors = endpoint.errors.load(Ordering::Relaxed);
            let us_to_ms = |us: u64| us as f64 / 1000.0;
            let histogram = lock(&endpoint.histogram);
            let (min_ms, max_ms, mean_ms) = if requests == 0 {
                (0.0, 0.0, 0.0)
            } else {
                (
                    us_to_ms(histogram.min()),
                    us_to_ms(histogram.max()),
                    histogram.mean(),
                )
            };
            EndpointMetrics {
                name: endpoint.name.clone(),
                method: endpoint.method.clone(),
                total_requests: requests,
                error_count: errors,
                min_ms,
                max_ms,
                mean_ms,
                p50_ms: us_to_ms(histogram.value_at_percentile(50.0)),
                p90_ms: us_to_ms(histogram.value_at_percentile(90.0)),
                p95_ms: us_to_ms(histogram.value_at_percentile(95.0)),
                p99_ms: us_to_ms(histogram.value_at_percentile(99.0)),
                p999_ms: us_to_ms(histogram.value_at_percentile(99.9)),
                rps: if duration_secs > 0.0 {
                    requests as f64 / duration_secs
                } else {
                    0.0
                },
                status_counts: lock(&endpoint.status_counts).clone(),
            }
        })
        .collect()
}

fn evaluate_thresholds(record: &LoadRunRecord, thresholds: &[LoadThreshold]) -> Vec<ThresholdOutcome> {
    thresholds
        .iter()
        .map(|threshold| {
            let actual = match threshold.metric {
                ThresholdMetric::P50Ms => record.p50_ms,
                ThresholdMetric::P90Ms => record.p90_ms,
                ThresholdMetric::P95Ms => record.p95_ms,
                ThresholdMetric::P99Ms => record.p99_ms,
                ThresholdMetric::ErrorRatePct => {
                    if record.total_requests > 0 {
                        record.error_count as f64 / record.total_requests as f64 * 100.0
                    } else {
                        0.0
                    }
                }
                ThresholdMetric::MinRps => record.rps,
            };
            let passed = match threshold.metric {
                ThresholdMetric::MinRps => actual >= threshold.limit,
                _ => actual <= threshold.limit,
            };
            ThresholdOutcome {
                metric: threshold.metric,
                limit: threshold.limit,
                actual,
                passed,
            }
        })
        .collect()
}

fn finalize_record(
    state: &SharedState,
    timeline: Arc<Mutex<Vec<LoadTickSnapshot>>>,
    start: Instant,
    started_at: chrono::DateTime<chrono::Utc>,
    config: &LoadTestConfig,
) -> LoadRunRecord {
    let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let duration_secs = duration_ms as f64 / 1000.0;
    let total = state.total_requests.load(Ordering::Relaxed);
    let errors = state.error_count.load(Ordering::Relaxed);
    let us_to_ms = |us: u64| us as f64 / 1000.0;
    let (p50, p90, p95, p99, p999, mean, min, max) = {
        let aggregate = lock(&state.aggregate);
        if total == 0 {
            (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
        } else {
            (
                us_to_ms(aggregate.value_at_percentile(50.0)),
                us_to_ms(aggregate.value_at_percentile(90.0)),
                us_to_ms(aggregate.value_at_percentile(95.0)),
                us_to_ms(aggregate.value_at_percentile(99.0)),
                us_to_ms(aggregate.value_at_percentile(99.9)),
                aggregate.mean(),
                us_to_ms(aggregate.min()),
                us_to_ms(aggregate.max()),
            )
        }
    };
    let rps = if duration_secs > 0.0 {
        total as f64 / duration_secs
    } else {
        0.0
    };

    let mut record = LoadRunRecord {
        target_name: config.target_name.clone(),
        target_id: config.target_id.clone(),
        started_at,
        duration_ms,
        total_requests: total,
        error_count: errors,
        bytes_received: state.bytes_received.load(Ordering::Relaxed),
        p50_ms: p50,
        p90_ms: p90,
        p95_ms: p95,
        p99_ms: p99,
        p999_ms: p999,
        mean_ms: mean,
        min_ms: min,
        max_ms: max,
        rps,
        status_counts: lock(&state.status_counts).clone(),
        endpoint_metrics: endpoint_metrics(state, duration_secs),
        timeline: lock(&timeline).clone(),
        error_samples: recent_errors_snapshot(state),
        ..LoadRunRecord::default()
    };
    record.thresholds = evaluate_thresholds(&record, &config.thresholds);
    record.passed = total > 0 && record.thresholds.iter().all(|outcome| outcome.passed);
    record
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn validate_config_and_targets(
    config: &LoadTestConfig,
    targets: &[LoadTarget],
) -> Result<Vec<LoadTarget>> {
    if targets.is_empty() {
        return Err(ApiError::Validation(
            "load test requires at least one target".into(),
        ));
    }
    let mut normalized_targets = Vec::with_capacity(targets.len());
    for target in targets {
        let Ok((normalized_url, url)) = crate::vars::normalize_request_url(&target.url) else {
            return Err(ApiError::Validation(format!(
                "target '{}' has an unparsable url: {}",
                target.name, target.url
            )));
        };
        if !matches!(url.scheme(), "http" | "https") {
            return Err(ApiError::Validation(format!(
                "target '{}' url must use http or https, got '{}'",
                target.name,
                url.scheme()
            )));
        }
        if target.method.trim().is_empty() {
            return Err(ApiError::Validation(format!(
                "target '{}' is missing an HTTP method",
                target.name
            )));
        }
        let mut normalized = target.clone();
        normalized.url = normalized_url;
        normalized_targets.push(normalized);
    }
    match &config.mode {
        LoadTestMode::FixedVus { vus, duration_secs } => {
            if *vus == 0 || *vus > LOAD_MAX_VUS {
                return Err(ApiError::Validation(format!(
                    "fixed VUs must be between 1 and {LOAD_MAX_VUS}, got {vus}"
                )));
            }
            if *duration_secs == 0 {
                return Err(ApiError::Validation(
                    "fixed-VU duration must be at least one second".into(),
                ));
            }
        }
        LoadTestMode::StagedRamp { stages } => {
            if stages.is_empty() {
                return Err(ApiError::Validation(
                    "staged ramp requires at least one stage".into(),
                ));
            }
            for stage in stages {
                if stage.duration_secs == 0 {
                    return Err(ApiError::Validation(
                        "staged ramp stages need a duration of at least one second".into(),
                    ));
                }
                if stage.target > LOAD_MAX_VUS {
                    return Err(ApiError::Validation(format!(
                        "staged ramp target {} exceeds the {} VU cap",
                        stage.target, LOAD_MAX_VUS
                    )));
                }
            }
        }
        LoadTestMode::TargetRps {
            target_rps,
            duration_secs,
            stages,
            max_vus,
        } => {
            if !target_rps.is_finite() || *target_rps <= 0.0 {
                return Err(ApiError::Validation(
                    "target RPS must be a positive finite number".into(),
                ));
            }
            if *max_vus == 0 || *max_vus > LOAD_MAX_VUS {
                return Err(ApiError::Validation(format!(
                    "max_vus must be between 1 and {LOAD_MAX_VUS}, got {max_vus}"
                )));
            }
            if *duration_secs == 0 && stages.is_empty() {
                return Err(ApiError::Validation(
                    "target-RPS runs need a duration of at least one second".into(),
                ));
            }
            for stage in stages {
                if stage.duration_secs == 0 {
                    return Err(ApiError::Validation(
                        "RPS stages need a duration of at least one second".into(),
                    ));
                }
                if !stage.target_rps.is_finite() || stage.target_rps < 0.0 {
                    return Err(ApiError::Validation(
                        "RPS stage targets must be non-negative finite numbers".into(),
                    ));
                }
            }
        }
    }
    Ok(normalized_targets)
}

fn preflight_static_targets(
    client: &reqwest::Client,
    config: &LoadTestConfig,
    targets: &[LoadTarget],
    timeout: Duration,
) -> Result<()> {
    let empty_vars = BTreeMap::new();
    for target in targets {
        if config.use_scripts && !target.pre_request.trim().is_empty() {
            continue;
        }
        if target.url.contains("{{") {
            continue;
        }
        let has_template_header = target
            .headers
            .iter()
            .any(|row| row.enabled && (row.key.contains("{{") || row.value.contains("{{")));
        if has_template_header {
            continue;
        }
        let rendered = render_target(target, &empty_vars);
        let mut builder = method_builder(client, &target.method, &rendered.url);
        for (key, value) in &rendered.headers {
            builder = builder.header(key.as_str(), value.as_str());
        }
        builder = builder.timeout(timeout);
        if let Err(err) = builder.build() {
            return Err(ApiError::Validation(format!(
                "target '{}' failed to build request: {}",
                target.name,
                crate::error::format_error_chain(&err)
            )));
        }
    }
    Ok(())
}

/// Runs a load test according to `config` against `targets`.
///
/// * Enforces the production/high-load confirmation gate before any traffic
///   is sent (see [`requires_load_confirmation`]).
/// * Emits [`LoadTickSnapshot`]s every second through `tick_tx` (when present)
///   and keeps the full timeline on the returned record.
/// * Stops promptly when `cancel` is raised; in-flight requests are awaited
///   (each bounded by `config.timeout_ms`).
/// * `env_tag` feeds the confirmation gate; the pure-Rust `reqwest` fast path
///   is always used (`config.use_scripts` selects the Wave-2 scripted engine).
pub async fn run_load_test(
    config: &LoadTestConfig,
    targets: &[LoadTarget],
    env_tag: Option<EnvironmentTag>,
    cancel: Arc<AtomicBool>,
    tick_tx: Option<Sender<LoadTickSnapshot>>,
) -> Result<LoadRunRecord> {
    let normalized_targets = validate_config_and_targets(config, targets)?;

    // Confirmation gate — before a single request is spawned.
    let target_urls: Vec<String> = normalized_targets
        .iter()
        .map(|target| target.url.clone())
        .collect();
    let required_hosts = required_load_confirmation_hosts(env_tag, &target_urls, &config.mode);
    if !confirmation_matches_hosts(config.confirmed_host.as_deref(), &required_hosts) {
        let joined = required_hosts.join(",");
        return Err(ApiError::ConfirmationRequired(format!(
            "load test targets external host(s) '{joined}'; re-run with confirmed_host set to \
             all required hosts to proceed"
        )));
    }

    let timeout = Duration::from_millis(if config.timeout_ms == 0 {
        LOAD_DEFAULT_TIMEOUT_MS
    } else {
        config.timeout_ms
    });
    let client = Arc::new(build_load_client(timeout)?);
    preflight_static_targets(&client, config, &normalized_targets, timeout)?;
    let targets = Arc::new(normalized_targets);
    let state = Arc::new(SharedState::new(&targets)?);
    let iteration_rows = Arc::new(config.iteration_data.clone());
    let extracted = Arc::new(Mutex::new(BTreeMap::new()));
    let timeline = Arc::new(Mutex::new(Vec::new()));

    let started_at = chrono::Utc::now();
    let start = Instant::now();
    let (finished_tx, finished_rx) = tokio::sync::watch::channel(false);
    let ticker = tokio::spawn(ticker_task(
        Arc::clone(&state),
        Arc::clone(&timeline),
        start,
        tick_tx,
        Arc::clone(&cancel),
        finished_rx,
    ));

    let js_permits = if config.use_scripts
        && targets
            .iter()
            .any(|t| !t.pre_request.trim().is_empty() || !t.post_response.trim().is_empty())
    {
        let workers = config.js_workers.clamp(1, 32);
        Some(Arc::new(Semaphore::new(workers)))
    } else {
        None
    };

    match &config.mode {
        LoadTestMode::FixedVus { .. } | LoadTestMode::StagedRamp { .. } => {
            let (total_secs, profile) = vus_profile(&config.mode);
            run_closed_loop(
                client,
                targets,
                state.clone(),
                Arc::clone(&cancel),
                iteration_rows,
                profile,
                Duration::from_secs_f64(total_secs.max(0.001)),
                timeout,
                Duration::from_millis(config.think_time_ms),
                start,
                js_permits,
            )
            .await;
        }
        LoadTestMode::TargetRps {
            max_vus, ..
        } => {
            let (total_secs, profile) = rps_profile(&config.mode);
            run_open_loop(
                client,
                targets,
                state.clone(),
                Arc::clone(&cancel),
                iteration_rows,
                extracted,
                profile,
                Duration::from_secs_f64(total_secs.max(0.001)),
                *max_vus,
                timeout,
                start,
                js_permits,
            )
            .await;
        }
    }

    // Wake the ticker immediately and close out the timeline.
    let _ = finished_tx.send(true);
    drop(finished_tx);
    let _ = ticker.await;

    // Final snapshot closes the timeline with exact end-of-run numbers.
    let mut previous = lock(&timeline)
        .last()
        .map(|snapshot| PrevTick {
            elapsed_secs: snapshot.elapsed_secs,
            total_requests: snapshot.total_requests,
        })
        .unwrap_or_default();
    let final_snapshot = build_snapshot(&state, start, &mut previous);
    {
        let mut guard = lock(&timeline);
        if guard.len() < LOAD_MAX_TIMELINE_TICKS {
            guard.push(final_snapshot);
        }
    }

    Ok(finalize_record(&state, timeline, start, started_at, config))
}

/// Convenience wrapper: extracts the remote peer (when known) so callers can
/// log which server served a load run. Returns `None` for connection reuse.
#[must_use]
pub fn remote_addr_label(addr: Option<SocketAddr>) -> Option<String> {
    addr.map(|addr| addr.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RampStage, ThresholdMetric};
    use axum::routing::any;
    use tokio::sync::mpsc;

    // ------------------------------------------------------------------
    // is_loopback_url
    // ------------------------------------------------------------------

    #[test]
    fn loopback_detection() {
        assert!(is_loopback_url("http://localhost:3000/api"));
        assert!(is_loopback_url("https://localhost"));
        assert!(is_loopback_url("http://127.0.0.1:8080"));
        assert!(is_loopback_url("http://127.9.9.9/any"));
        assert!(is_loopback_url("http://[::1]:9000/ws"));
        assert!(is_loopback_url("localhost:8080"));
        assert!(is_loopback_url("http://api.localhost/v1"));
        assert!(!is_loopback_url("http://example.com"));
        assert!(!is_loopback_url("http://10.0.0.5"));
        assert!(!is_loopback_url("http://192.168.1.1"));
        assert!(!is_loopback_url("https://api.production.example"));
        assert!(!is_loopback_url(""));
        assert!(!is_loopback_url("::1")); // no scheme, not a URL → treated external
        assert!(!is_loopback_url("http://localhost.evil.com.attacker.example/x"));
    }

    // ------------------------------------------------------------------
    // requires_load_confirmation
    // ------------------------------------------------------------------

    fn urls(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn confirmation_required_for_prod_tag_on_external_host() {
        let mode = LoadTestMode::FixedVus {
            vus: 5,
            duration_secs: 10,
        };
        let host = requires_load_confirmation(
            Some(EnvironmentTag::Prod),
            &urls(&["https://api.example.com"]),
            &mode,
        );
        assert_eq!(host.as_deref(), Some("api.example.com"));
    }

    #[test]
    fn confirmation_required_for_high_vus_external_only() {
        let mode = LoadTestMode::FixedVus {
            vus: SAFE_EXTERNAL_MAX_VUS + 1,
            duration_secs: 10,
        };
        let host = requires_load_confirmation(
            Some(EnvironmentTag::Local),
            &urls(&["https://api.example.com"]),
            &mode,
        );
        assert_eq!(host.as_deref(), Some("api.example.com"));
    }

    #[test]
    fn confirmation_required_for_high_rps_target_mode() {
        let mode = LoadTestMode::TargetRps {
            target_rps: SAFE_EXTERNAL_MAX_RPS + 1.0,
            duration_secs: 10,
            stages: Vec::new(),
            max_vus: 10,
        };
        let host = requires_load_confirmation(
            Some(EnvironmentTag::Local),
            &urls(&["http://staging.example.com"]),
            &mode,
        );
        assert_eq!(host.as_deref(), Some("staging.example.com"));
    }

    #[test]
    fn no_confirmation_for_modest_local_run_on_external_dev_host() {
        let mode = LoadTestMode::FixedVus {
            vus: 5,
            duration_secs: 10,
        };
        let host = requires_load_confirmation(
            Some(EnvironmentTag::Development),
            &urls(&["https://api.example.com"]),
            &mode,
        );
        assert_eq!(host, None);
    }

    #[test]
    fn loopback_targets_never_require_confirmation_even_for_prod() {
        let mode = LoadTestMode::TargetRps {
            target_rps: 100_000.0,
            duration_secs: 60,
            stages: Vec::new(),
            max_vus: 5_000,
        };
        assert_eq!(
            requires_load_confirmation(
                Some(EnvironmentTag::Prod),
                &urls(&["http://127.0.0.1:8080", "http://localhost:9999"]),
                &mode
            ),
            None
        );
    }

    #[test]
    fn staged_ramp_peak_vus_drive_confirmation() {
        let mode = LoadTestMode::StagedRamp {
            stages: vec![
                RampStage {
                    duration_secs: 10,
                    target: 10,
                },
                RampStage {
                    duration_secs: 10,
                    target: SAFE_EXTERNAL_MAX_VUS * 2,
                },
            ],
        };
        let host = requires_load_confirmation(
            Some(EnvironmentTag::Local),
            &urls(&["https://api.example.com"]),
            &mode,
        );
        assert_eq!(host.as_deref(), Some("api.example.com"));
    }

    // ------------------------------------------------------------------
    // JSON path extraction
    // ------------------------------------------------------------------

    #[test]
    fn json_path_extraction() {
        let json: serde_json::Value = serde_json::json!({
            "data": {
                "items": [
                    { "id": 1, "name": "first" },
                    { "id": 2, "name": "second", "meta": { "ok": true } }
                ]
            },
            "token": "abc-123"
        });
        assert_eq!(
            extract_json_path(&json, "$.data.items[1].name").as_deref(),
            Some("second")
        );
        assert_eq!(
            extract_json_path(&json, "data.items[0].id").as_deref(),
            Some("1")
        );
        assert_eq!(extract_json_path(&json, "$.token").as_deref(), Some("abc-123"));
        assert_eq!(
            extract_json_path(&json, "$.data.items[1].meta.ok").as_deref(),
            Some("true")
        );
        assert_eq!(extract_json_path(&json, "$[0]"), None);
        assert_eq!(extract_json_path(&json, "$.missing"), None);
        assert_eq!(extract_json_path(&json, "$.data.items[9]"), None);
        assert_eq!(extract_json_path(&json, "$.data..items"), None);
        // Objects serialize back to JSON.
        assert_eq!(
            extract_json_path(&json, "$.data.items[1].meta").as_deref(),
            Some(r#"{"ok":true}"#)
        );
    }

    #[test]
    fn json_path_handles_root_and_quoted_keys() {
        let json = serde_json::json!({ "weird key": 7, "list": [10, 20] });
        let root: serde_json::Value =
            serde_json::from_str(&extract_json_path(&json, "$").unwrap()).unwrap();
        assert_eq!(root, json);
        assert_eq!(
            extract_json_path(&json, r#"$["weird key"]"#).as_deref(),
            Some("7")
        );
        assert_eq!(extract_json_path(&json, "list[1]").as_deref(), Some("20"));
    }

    #[test]
    fn multi_host_confirmation_requires_all_external_hosts() {
        let mode = LoadTestMode::FixedVus {
            vus: SAFE_EXTERNAL_MAX_VUS + 1,
            duration_secs: 5,
        };
        let target_urls = urls(&[
            "https://b.example.com/one",
            "http://127.0.0.1:8080/local",
            "https://a.example.com/two",
            "https://b.example.com/three",
        ]);
        let hosts = required_load_confirmation_hosts(None, &target_urls, &mode);
        assert_eq!(
            hosts,
            vec!["a.example.com".to_string(), "b.example.com".to_string()]
        );
        assert_eq!(
            requires_load_confirmation(None, &target_urls, &mode).as_deref(),
            Some("a.example.com,b.example.com")
        );
        assert!(!confirmation_matches_hosts(Some("a.example.com"), &hosts));
        assert!(confirmation_matches_hosts(
            Some("b.example.com, a.example.com"),
            &hosts
        ));
    }

    #[tokio::test]
    async fn run_load_test_rejects_partial_multi_host_confirmation() {
        let targets = vec![
            LoadTarget::new("one", "GET", "https://a.example.com/1"),
            LoadTarget::new("two", "GET", "https://b.example.com/2"),
        ];
        let config = LoadTestConfig {
            target_name: "multi".into(),
            mode: LoadTestMode::FixedVus {
                vus: 1,
                duration_secs: 1,
            },
            confirmed_host: Some("a.example.com".into()),
            ..LoadTestConfig::default()
        };
        let err = run_load_test(
            &config,
            &targets,
            Some(EnvironmentTag::Prod),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ApiError::ConfirmationRequired(_)));
        let msg = err.to_string();
        assert!(msg.contains("a.example.com") && msg.contains("b.example.com"), "{msg}");
    }

    // ------------------------------------------------------------------
    // Declarative extractors & assertions
    // ------------------------------------------------------------------

    #[test]
    fn extractors_populate_local_vars() {
        let extractors = vec![
            DeclarativeExtractor::JsonPath {
                path: "$.token".into(),
                target_var: "auth_token".into(),
            },
            DeclarativeExtractor::Header {
                name: "x-request-id".into(),
                target_var: "request_id".into(),
            },
            DeclarativeExtractor::JsonPath {
                path: "$.nope".into(),
                target_var: "should_not_exist".into(),
            },
        ];
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-request-id", "req-42".parse().unwrap());
        let mut vars = BTreeMap::new();
        apply_extractors(&extractors, r#"{"token":"tkn-1"}"#, &headers, &mut vars);
        assert_eq!(vars.get("auth_token").map(String::as_str), Some("tkn-1"));
        assert_eq!(vars.get("request_id").map(String::as_str), Some("req-42"));
        assert!(!vars.contains_key("should_not_exist"));
        // Invalid JSON body: the JSON extractor is skipped silently while
        // the header extractor still applies.
        let mut vars2 = BTreeMap::new();
        apply_extractors(&extractors, "<not json>", &headers, &mut vars2);
        assert_eq!(vars2.get("request_id").map(String::as_str), Some("req-42"));
        assert!(!vars2.contains_key("auth_token"));
    }

    #[test]
    fn declarative_assertions_pass_and_fail() {
        let assertions = vec![
            DeclarativeAssertion::StatusEq { expected: 200 },
            DeclarativeAssertion::DurationLtMs { max_ms: 1_000 },
            DeclarativeAssertion::BodyContains {
                needle: "welcome".into(),
            },
            DeclarativeAssertion::JsonPathEq {
                path: "$.user.id".into(),
                expected_json: "42".into(),
            },
        ];
        let body = r#"{"user":{"id":42},"msg":"welcome aboard"}"#;
        assert!(evaluate_assertions(&assertions, 200, 120, body).is_ok());

        let err = evaluate_assertions(&assertions, 500, 120, body).unwrap_err();
        assert!(err.contains("status 500 != expected 200"), "got: {err}");

        let err = evaluate_assertions(&assertions, 200, 5_000, r#"{"user":{"id":41}}"#)
            .unwrap_err();
        assert!(err.contains("duration"), "got: {err}");
        assert!(err.contains("$.user.id"), "got: {err}");
        assert!(err.contains("welcome"), "body-contains failure: {err}");
    }

    #[test]
    fn assertion_range_and_status_helpers() {
        let ok = vec![DeclarativeAssertion::StatusInRange { min: 200, max: 299 }];
        assert!(evaluate_assertions(&ok, 204, 0, "").is_ok());
        assert!(evaluate_assertions(&ok, 302, 0, "").is_err());
        assert_eq!(
            assertion_label(&DeclarativeAssertion::DurationLtMs { max_ms: 250 }),
            "duration < 250ms"
        );
    }

    // ------------------------------------------------------------------
    // Piecewise profile
    // ------------------------------------------------------------------

    #[test]
    fn piecewise_profile_interpolates_smoothly() {
        let profile = PiecewiseProfile::from_stages(&[(10, 100.0), (10, 200.0)]);
        assert_eq!(profile.value_at(0.0), 0.0);
        assert_eq!(profile.value_at(5.0), 50.0);
        assert_eq!(profile.value_at(10.0), 100.0);
        assert_eq!(profile.value_at(15.0), 150.0);
        assert_eq!(profile.value_at(20.0), 200.0);
        assert_eq!(profile.value_at(25.0), 200.0, "holds final value");
        assert_eq!(profile.peak(), 200.0);
        let constant = PiecewiseProfile::constant(42.0);
        assert_eq!(constant.value_at(100.0), 42.0);
    }

    // ------------------------------------------------------------------
    // Confirmation gate inside run_load_test (no network traffic)
    // ------------------------------------------------------------------

    #[tokio::test]
    async fn run_load_test_refuses_unconfirmed_prod_target() {
        let config = LoadTestConfig {
            target_name: "prod-api".into(),
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 1,
            },
            confirmed_host: None,
            ..LoadTestConfig::default()
        };
        let targets = vec![LoadTarget::new("ping", "GET", "https://api.example.com/ping")];
        let cancel = Arc::new(AtomicBool::new(false));
        let err = run_load_test(&config, &targets, Some(EnvironmentTag::Prod), cancel, None)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::ConfirmationRequired(ref host) if host.contains("api.example.com")));
    }

    #[tokio::test]
    async fn run_load_test_rejects_wrong_confirmation_host() {
        let config = LoadTestConfig {
            target_name: "prod-api".into(),
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 1,
            },
            confirmed_host: Some("other.example.com".into()),
            ..LoadTestConfig::default()
        };
        let targets = vec![LoadTarget::new("ping", "GET", "https://api.example.com/ping")];
        let cancel = Arc::new(AtomicBool::new(false));
        let err = run_load_test(&config, &targets, Some(EnvironmentTag::Prod), cancel, None)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::ConfirmationRequired(_)));
    }

    #[tokio::test]
    async fn run_load_test_validates_targets_before_running() {
        let config = LoadTestConfig::default();
        let cancel = Arc::new(AtomicBool::new(false));
        // Empty target list.
        let err = run_load_test(&config, &[], Some(EnvironmentTag::Local), cancel.clone(), None)
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)));
        // Zero VUs.
        let config = LoadTestConfig {
            mode: LoadTestMode::FixedVus {
                vus: 0,
                duration_secs: 1,
            },
            ..LoadTestConfig::default()
        };
        let targets = vec![LoadTarget::new("x", "GET", "http://127.0.0.1:1/")];
        let err = run_load_test(&config, &targets, None, cancel, None).await.unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)));
    }

    // ------------------------------------------------------------------
    // Live loopback load tests (closed & open loop)
    // ------------------------------------------------------------------

    async fn start_loopback_fixture() -> String {
        async fn ping_handler() -> axum::response::Response {
            tokio::time::sleep(Duration::from_millis(2)).await;
            axum::response::Response::builder()
                .status(axum::http::StatusCode::OK)
                .header("content-type", "application/json")
                .header("x-request-id", "req-1")
                .body(axum::body::Body::from(r#"{"token":"abc-123","user":{"id":42}}"#))
                .unwrap()
        }
        let app = axum::Router::new().route("/ping", any(ping_handler));
        let listener = tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn closed_loop_run_reports_percentiles_and_thresholds() {
        let base = start_loopback_fixture().await;
        let mut target = LoadTarget::new("ping", "GET", format!("{base}/ping"));
        target.extractors.push(DeclarativeExtractor::JsonPath {
            path: "$.token".into(),
            target_var: "token".into(),
        });
        target.assertions.push(DeclarativeAssertion::StatusEq {
            expected: 200,
        });
        let config = LoadTestConfig {
            target_name: "local-ping".into(),
            mode: LoadTestMode::FixedVus {
                vus: 3,
                duration_secs: 1,
            },
            timeout_ms: 2_000,
            thresholds: vec![
                LoadThreshold {
                    metric: ThresholdMetric::P95Ms,
                    limit: 5_000.0,
                },
                LoadThreshold {
                    metric: ThresholdMetric::MinRps,
                    limit: 1.0,
                },
                LoadThreshold {
                    metric: ThresholdMetric::ErrorRatePct,
                    limit: 100.0,
                },
            ],
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(&config, &[target], Some(EnvironmentTag::Local), cancel, None)
            .await
            .unwrap();

        assert!(record.total_requests > 0, "expected traffic");
        assert!(record.error_count == 0, "errors: {:?}", record.error_samples);
        assert!(record.p50_ms > 0.0);
        assert!(
            record.p50_ms <= record.p90_ms
                && record.p90_ms <= record.p95_ms
                && record.p95_ms <= record.p99_ms,
            "percentiles must be monotonic: {p50}/{p90}/{p95}/{p99}",
            p50 = record.p50_ms,
            p90 = record.p90_ms,
            p95 = record.p95_ms,
            p99 = record.p99_ms
        );
        assert!(record.p99_ms <= 5_000.0);
        assert!(record.rps > 0.0);
        assert!(record.passed, "thresholds: {:?}", record.thresholds);
        assert_eq!(record.thresholds.len(), 3);
        assert!(record.thresholds.iter().all(|t| t.passed));
        assert_eq!(record.endpoint_metrics.len(), 1);
        assert_eq!(record.endpoint_metrics[0].total_requests, record.total_requests);
        assert_eq!(
            record.endpoint_metrics[0].status_counts.get(&200),
            Some(&record.total_requests)
        );
        assert!(!record.timeline.is_empty(), "timeline must have ticks");
        assert!(record.duration_ms >= 900);
        assert!(record.bytes_received > 0);
        assert!(record.error_samples.is_empty());
    }

    #[tokio::test]
    async fn open_loop_target_rps_is_paced_and_bounded() {
        let base = start_loopback_fixture().await;
        let target = LoadTarget::new("ping", "GET", format!("{base}/ping"));
        let config = LoadTestConfig {
            target_name: "open-loop".into(),
            mode: LoadTestMode::TargetRps {
                target_rps: 50.0,
                duration_secs: 1,
                stages: Vec::new(),
                max_vus: 5,
            },
            timeout_ms: 2_000,
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(&config, &[target], Some(EnvironmentTag::Local), cancel, None)
            .await
            .unwrap();

        // Pacing: ~50 arrivals scheduled in one second (allow scheduler slack),
        // but bounded well below un-throttled closed-loop throughput.
        assert!(
            record.total_requests >= 20,
            "expected at least ~20 paced arrivals, got {}",
            record.total_requests
        );
        assert!(
            record.total_requests <= 120,
            "pacing exceeded: {} requests in 1s at 50 rps",
            record.total_requests
        );
        assert!(record.passed, "errors: {:?}", record.error_samples);
    }

    #[tokio::test]
    async fn staged_ramp_run_and_cancel_stops_promptly() {
        let base = start_loopback_fixture().await;
        let target = LoadTarget::new("ping", "GET", format!("{base}/ping"));
        let config = LoadTestConfig {
            target_name: "ramp".into(),
            mode: LoadTestMode::StagedRamp {
                stages: vec![
                    RampStage {
                        duration_secs: 1,
                        target: 2,
                    },
                    RampStage {
                        duration_secs: 1,
                        target: 4,
                    },
                ],
            },
            timeout_ms: 2_000,
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_handle = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            cancel_handle.store(true, Ordering::SeqCst);
        });
        let record = run_load_test(&config, &[target], Some(EnvironmentTag::Local), cancel, None)
            .await
            .unwrap();
        // Cancelled after ~0.4s: traffic happened, but the run ended early.
        assert!(
            record.duration_ms < 1_600,
            "cancel must stop the run promptly, took {}ms",
            record.duration_ms
        );
        assert!(record.total_requests > 0);
    }

    #[tokio::test]
    async fn tick_snapshots_stream_every_second() {
        let base = start_loopback_fixture().await;
        let target = LoadTarget::new("ping", "GET", format!("{base}/ping"));
        let config = LoadTestConfig {
            target_name: "ticks".into(),
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 2,
            },
            timeout_ms: 2_000,
            ..LoadTestConfig::default()
        };
        let (tx, mut rx) = mpsc::channel(16);
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(&config, &[target], Some(EnvironmentTag::Local), cancel, Some(tx))
            .await
            .unwrap();
        let mut received = 0;
        while rx.try_recv().is_ok() {
            received += 1;
        }
        assert!(received >= 1, "expected live ticks, got {received}");
        assert!(!record.timeline.is_empty());
    }

    #[tokio::test]
    async fn failing_thresholds_mark_run_failed() {
        let base = start_loopback_fixture().await;
        let target = LoadTarget::new("ping", "GET", format!("{base}/ping"));
        let config = LoadTestConfig {
            target_name: "strict".into(),
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 1,
            },
            timeout_ms: 2_000,
            thresholds: vec![LoadThreshold {
                metric: ThresholdMetric::P99Ms,
                limit: 0.0001, // impossible
            }],
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(&config, &[target], Some(EnvironmentTag::Local), cancel, None)
            .await
            .unwrap();
        assert!(record.total_requests > 0);
        assert!(!record.passed);
        let outcome = &record.thresholds[0];
        assert!(!outcome.passed);
        assert!(outcome.actual > outcome.limit);
    }

    // ------------------------------------------------------------------
    // Remote address helper
    // ------------------------------------------------------------------

    #[test]
    fn remote_addr_label_formats() {
        let addr: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        assert_eq!(
            remote_addr_label(Some(addr)).as_deref(),
            Some("127.0.0.1:8080")
        );
        assert_eq!(remote_addr_label(None), None);
    }

    #[tokio::test]
    async fn scripted_load_test_runs_pre_and_post_scripts() {
        let app = axum::Router::new().route(
            "/scripted",
            axum::routing::get(|headers: axum::http::HeaderMap| async move {
                let ok = headers
                    .get("x-load-pre")
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v == "1");
                if ok {
                    (axum::http::StatusCode::OK, "{\"ok\":true}")
                } else {
                    (axum::http::StatusCode::BAD_REQUEST, "{\"ok\":false}")
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut target = LoadTarget::new("scripted", "GET", format!("http://{addr}/scripted"));
        target.pre_request = "pm.request.headers.upsert({ key: 'X-Load-Pre', value: '1' });".into();
        target.post_response =
            "pm.test('ok', () => pm.expect(pm.response.json().ok).to.equal(true));".into();

        let config = LoadTestConfig {
            target_name: "scripted".into(),
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 1,
            },
            use_scripts: true,
            js_workers: 2,
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(&config, &[target], Some(EnvironmentTag::Local), cancel, None)
            .await
            .unwrap();
        assert!(record.total_requests > 0);
        assert_eq!(record.error_count, 0, "{:?}", record.error_samples);
        assert!(record.passed);
    }

    #[test]
    fn normalize_request_url_defaults_scheme_and_preserves_templates() {
        let (https_url, parsed) =
            crate::vars::normalize_request_url("auth.example.com/api/jwt/public").unwrap();
        assert_eq!(https_url, "https://auth.example.com/api/jwt/public");
        assert_eq!(parsed.scheme(), "https");

        let (http_url, parsed) =
            crate::vars::normalize_request_url("localhost:8080/health").unwrap();
        assert_eq!(http_url, "http://localhost:8080/health");
        assert_eq!(parsed.scheme(), "http");

        let (templated, _) =
            crate::vars::normalize_request_url("http://127.0.0.1:8080/{{path}}").unwrap();
        assert_eq!(templated, "http://127.0.0.1:8080/{{path}}");

        assert!(crate::vars::normalize_request_url("/api/jwt/public").is_err());
        assert!(crate::vars::normalize_request_url("{{missing}}/api").is_err());
    }

    #[tokio::test]
    async fn run_load_test_fails_fast_on_relative_url_and_bad_header() {
        let config = LoadTestConfig {
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 5,
            },
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let err = run_load_test(
            &config,
            &[LoadTarget::new("rel", "GET", "/api/jwt/public")],
            Some(EnvironmentTag::Local),
            cancel.clone(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)));

        let err = run_load_test(
            &config,
            &[LoadTarget::new("unresolved", "GET", "{{base}}/api/jwt/public")],
            Some(EnvironmentTag::Local),
            cancel.clone(),
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)));

        let mut bad_header = LoadTarget::new("hdr", "GET", "http://127.0.0.1:1/ping");
        bad_header
            .headers
            .push(KeyValueRow::new("X-Bad", "line1\nline2"));
        let err = run_load_test(
            &config,
            &[bad_header],
            Some(EnvironmentTag::Local),
            cancel,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, ApiError::Validation(_)));
    }

    #[tokio::test]
    async fn run_load_test_normalizes_schemeless_loopback_target() {
        let base = start_loopback_fixture().await;
        let schemeless = base.strip_prefix("http://").unwrap().to_string() + "/ping";
        let config = LoadTestConfig {
            mode: LoadTestMode::FixedVus {
                vus: 2,
                duration_secs: 1,
            },
            timeout_ms: 2_000,
            ..LoadTestConfig::default()
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(
            &config,
            &[LoadTarget::new("loopback", "GET", schemeless)],
            Some(EnvironmentTag::Local),
            cancel,
            None,
        )
        .await
        .unwrap();
        assert!(record.total_requests > 0);
        assert_eq!(record.error_count, 0, "{:?}", record.error_samples);
    }

    #[tokio::test]
    async fn failing_requests_still_stream_live_ticks() {
        let config = LoadTestConfig {
            mode: LoadTestMode::FixedVus {
                vus: 10,
                duration_secs: 2,
            },
            timeout_ms: 500,
            ..LoadTestConfig::default()
        };
        let (tx, mut rx) = mpsc::channel(32);
        let cancel = Arc::new(AtomicBool::new(false));
        let record = run_load_test(
            &config,
            &[LoadTarget::new("refused", "GET", "http://127.0.0.1:1/ping")],
            Some(EnvironmentTag::Local),
            cancel,
            Some(tx),
        )
        .await
        .unwrap();
        let mut ticks = Vec::new();
        while let Ok(tick) = rx.try_recv() {
            ticks.push(tick);
        }
        assert!(
            ticks.len() >= 2,
            "expected live ticks every second even when failing, got {}",
            ticks.len()
        );
        assert!(ticks.iter().any(|t| t.error_count > 0 && !t.recent_errors.is_empty()));
        assert!(record.error_count > 0);
    }
}
