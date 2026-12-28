use std::collections::{BTreeMap, HashSet};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use clap::{Args, Subcommand, ValueEnum};
use qdx_api::auth::resolve_effective_auth;
use qdx_api::error::ApiError;
use qdx_api::http::HttpExecutor;
use qdx_api::import::{
    ImportBundle, build_preview, fetch_postman_workspace_via_api, parse_curl, parse_openapi_str,
    parse_postman_path,
};
use qdx_api::load::{LoadTarget, run_load_test};
use qdx_api::mock::start_mock_server;
use qdx_api::model::{
    ApiHistoryEntry, ApiRequestSpec, BodySpec, Collection, CollectionTree, ConflictStrategy,
    DEFAULT_MOCK_PORT, DEFAULT_SCRIPT_TIMEOUT_MS, Environment, ImportReport, LoadTestConfig,
    LoadTestMode, LoadThreshold, RampStage, RunnerConfig, ThresholdMetric,
};
use qdx_api::runner::{
    collect_run_requests, export_runner_json, export_runner_junit_xml, folder_ancestry,
    load_iteration_data, run_collection,
};
use qdx_api::script::{
    ScriptInput, ScriptPhase, ScriptRequestSnapshot, ScriptResponseSnapshot, run_script_async,
};
use qdx_api::store::ApiStore;
use qdx_api::vars::VariableContext;
use qdx_core::{
    ConnectionManager, EnvironmentTag, ProfileStore, QdxError, Result, SecretString,
    sanitize_uri,
};

use crate::format::{SimpleFormat, sanitize_terminal_text};

#[derive(Debug, Args)]
pub struct ApiArgs {
    #[command(subcommand)]
    pub action: ApiCmd,
}

#[derive(Debug, Subcommand)]
pub enum ApiCmd {
    /// Import Postman collections/environments/.zip, cURL, OpenAPI 3.x, or YAML directories.
    Import {
        #[command(subcommand)]
        source: ApiImportCmd,
    },
    /// List stored API collections, environments, request history, or load test runs.
    List {
        #[arg(value_enum)]
        kind: ApiListKind,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long, value_enum, default_value_t = SimpleFormat::Table)]
        format: SimpleFormat,
    },
    /// Send a single saved API request by ID, name, or `collection/request`.
    Send {
        target: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long = "var")]
        vars: Vec<String>,
        #[arg(long, value_enum, default_value_t = ApiBodyFormat::Pretty)]
        format: ApiBodyFormat,
    },
    /// Run a collection or folder sequentially with Postman scripts and tests (Newman replacement).
    Run {
        collection: String,
        #[arg(long)]
        folder: Option<String>,
        #[arg(long)]
        env: Option<String>,
        #[arg(long)]
        data: Option<PathBuf>,
        #[arg(long, default_value_t = 1)]
        iterations: usize,
        #[arg(long, default_value_t = 0)]
        delay_ms: u64,
        #[arg(long)]
        bail: bool,
        #[arg(long)]
        junit: Option<PathBuf>,
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Run a native Rust load test with HDR histogram percentiles and thresholds.
    Load {
        target: String,
        #[arg(long)]
        env: Option<String>,
        #[arg(long, default_value_t = 10)]
        vus: usize,
        #[arg(long, default_value = "30s")]
        duration: String,
        #[arg(long)]
        rps: Option<f64>,
        #[arg(long)]
        stage: Option<String>,
        #[arg(long = "threshold")]
        thresholds: Vec<String>,
        #[arg(long, default_value_t = 200)]
        max_vus: usize,
        #[arg(long, default_value_t = 0)]
        think_ms: u64,
        #[arg(long)]
        use_scripts: bool,
        #[arg(long)]
        data: Option<PathBuf>,
        #[arg(long)]
        confirm_target: Option<String>,
        #[arg(long)]
        json: Option<PathBuf>,
    },
    /// Manage API environments and Vault-backed secret variables.
    Env {
        #[command(subcommand)]
        action: ApiEnvCmd,
    },
    /// Start a local loopback-only (127.0.0.1) mock server for a collection's saved examples.
    Mock {
        collection: String,
        #[arg(long, default_value_t = DEFAULT_MOCK_PORT)]
        port: u16,
    },
    /// Export collections and non-secret environments as Git-friendly YAML files.
    ExportDir { output: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum ApiImportCmd {
    Postman {
        path: Option<PathBuf>,
        /// Scan local Postman backups and exports without importing.
        #[arg(long)]
        discover: bool,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_enum, default_value_t = ConflictArg::KeepBoth)]
        conflict: ConflictArg,
        /// Env var holding a Postman API key (`POSTMAN_API_KEY` or `QDX_POSTMAN_*`; generate at https://web.postman.co/settings/me/api-keys).
        #[arg(long)]
        api_key_env: Option<String>,
        #[arg(long)]
        workspace: Option<String>,
    },
    Curl {
        input: String,
        #[arg(long, default_value = "Imported cURL")]
        collection: String,
        #[arg(long)]
        name: Option<String>,
    },
    Openapi {
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_enum, default_value_t = ConflictArg::KeepBoth)]
        conflict: ConflictArg,
    },
    Dir {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = ConflictArg::KeepBoth)]
        conflict: ConflictArg,
    },
    /// Import a `.env` (dotenv) file into a qdx environment (secrets stored in Vault).
    #[command(visible_alias = "env")]
    Dotenv {
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_enum, default_value_t = ConflictArg::KeepBoth)]
        conflict: ConflictArg,
    },
}

#[derive(Debug, Subcommand)]
pub enum ApiEnvCmd {
    List {
        #[arg(long, value_enum, default_value_t = SimpleFormat::Table)]
        format: SimpleFormat,
    },
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = EnvTagArg::Local)]
        tag: EnvTagArg,
    },
    Set {
        env: String,
        key: String,
        value: String,
        #[arg(long)]
        secret: bool,
    },
    Unset { env: String, key: String },
    Delete { env: String },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ApiListKind {
    Collections,
    Environments,
    History,
    LoadRuns,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ApiBodyFormat {
    Pretty,
    Json,
    Raw,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ConflictArg {
    Skip,
    Replace,
    KeepBoth,
}

impl From<ConflictArg> for ConflictStrategy {
    fn from(value: ConflictArg) -> Self {
        match value {
            ConflictArg::Skip => Self::Skip,
            ConflictArg::Replace => Self::Replace,
            ConflictArg::KeepBoth => Self::KeepBoth,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum EnvTagArg {
    Local,
    Dev,
    Staging,
    Prod,
}

impl From<EnvTagArg> for EnvironmentTag {
    fn from(value: EnvTagArg) -> Self {
        match value {
            EnvTagArg::Local => Self::Local,
            EnvTagArg::Dev => Self::Development,
            EnvTagArg::Staging => Self::Staging,
            EnvTagArg::Prod => Self::Prod,
        }
    }
}

fn map_api_err(err: ApiError) -> QdxError {
    match err {
        ApiError::ConfirmationRequired(msg) => QdxError::Forbidden(msg),
        ApiError::Validation(msg)
        | ApiError::NotFound(msg)
        | ApiError::Conflict(msg)
        | ApiError::Import(msg) => QdxError::Config(msg),
        ApiError::Core(e) => e,
        other => QdxError::Query(other.to_string()),
    }
}

fn is_allowed_postman_env(name: &str) -> bool {
    name == "POSTMAN_API_KEY"
        || (name.starts_with("QDX_POSTMAN_")
            && name.len() > "QDX_POSTMAN_".len()
            && name["QDX_POSTMAN_".len()..]
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_'))
}

pub fn parse_duration_secs(raw: &str) -> Result<u64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(v) = s.strip_suffix("ms") {
        let ms: u64 = v
            .parse()
            .map_err(|_| QdxError::Config(format!("invalid duration '{raw}'")))?;
        return Ok((ms.saturating_add(999)) / 1000).map(|secs| secs.max(1));
    }
    if let Some(v) = s.strip_suffix('m') {
        let mins: u64 = v
            .parse()
            .map_err(|_| QdxError::Config(format!("invalid duration '{raw}'")))?;
        return Ok(mins.saturating_mul(60).max(1));
    }
    let v = s.strip_suffix('s').unwrap_or(&s);
    let secs: u64 = v
        .parse()
        .map_err(|_| QdxError::Config(format!("invalid duration '{raw}'")))?;
    Ok(secs.max(1))
}

pub fn parse_stages(raw: &str) -> Result<Vec<RampStage>> {
    let mut out = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (dur_str, target_str) = part
            .split_once(':')
            .ok_or_else(|| QdxError::Config(format!("invalid stage '{part}', expected '<dur>:<vus>'")))?;
        let duration_secs = parse_duration_secs(dur_str)?;
        let target: usize = target_str
            .trim()
            .parse()
            .map_err(|_| QdxError::Config(format!("invalid VU target in stage '{part}'")))?;
        out.push(RampStage {
            duration_secs,
            target,
        });
    }
    if out.is_empty() {
        return Err(QdxError::Config("stage list cannot be empty".into()));
    }
    Ok(out)
}

pub fn parse_threshold(raw: &str) -> Result<LoadThreshold> {
    let s = raw.trim().to_ascii_lowercase();
    let (lhs, rhs) = if let Some(pair) = s.split_once(">=") {
        pair
    } else if let Some(pair) = s.split_once("<=") {
        pair
    } else if let Some(pair) = s.split_once('<') {
        pair
    } else if let Some(pair) = s.split_once('>') {
        pair
    } else {
        return Err(QdxError::Config(format!(
            "invalid threshold '{raw}', expected e.g. 'p95<200ms', 'error_rate<1%', 'rps>=50'"
        )));
    };
    let metric = match lhs.trim() {
        "p50" | "p50_ms" => ThresholdMetric::P50Ms,
        "p90" | "p90_ms" => ThresholdMetric::P90Ms,
        "p95" | "p95_ms" => ThresholdMetric::P95Ms,
        "p99" | "p99_ms" => ThresholdMetric::P99Ms,
        "err" | "error_rate" | "error_rate_pct" => ThresholdMetric::ErrorRatePct,
        "rps" | "min_rps" => ThresholdMetric::MinRps,
        other => {
            return Err(QdxError::Config(format!("unknown threshold metric '{other}'")));
        }
    };
    let clean_rhs = rhs
        .trim()
        .trim_end_matches("ms")
        .trim_end_matches('%')
        .trim();
    let limit: f64 = clean_rhs
        .parse()
        .map_err(|_| QdxError::Config(format!("invalid threshold value in '{raw}'")))?;
    Ok(LoadThreshold { metric, limit })
}

fn persist_bundle(
    api: &ApiStore,
    bundle: ImportBundle,
    conflict: ConflictStrategy,
) -> Result<ImportReport> {
    let mut report = ImportReport::default();

    let existing_cols: std::collections::HashMap<String, String> = api
        .list_collections()
        .map_err(map_api_err)?
        .into_iter()
        .map(|c| (c.name, c.id))
        .collect();
    let existing_envs: std::collections::HashMap<String, String> = api
        .list_environments()
        .map_err(map_api_err)?
        .into_iter()
        .map(|e| (e.name, e.id))
        .collect();

    let mut skipped_collections = std::collections::HashSet::new();
    let mut skipped_folders = std::collections::HashSet::new();
    let mut skipped_requests = std::collections::HashSet::new();
    let mut skipped_envs = std::collections::HashSet::new();

    if matches!(conflict, ConflictStrategy::Skip) {
        for tree in &bundle.collections {
            if existing_cols.contains_key(&tree.collection.name) {
                skipped_collections.insert(tree.collection.id.clone());
                for f in &tree.folders {
                    skipped_folders.insert(f.id.clone());
                }
                for r in &tree.requests {
                    skipped_requests.insert(r.id.clone());
                }
            }
        }
        for env in &bundle.environments {
            if existing_envs.contains_key(&env.name) {
                skipped_envs.insert(env.id.clone());
            }
        }
    }

    for (k, v) in &bundle.extracted_secrets {
        if qdx_api::import::secret_key_belongs_to_skipped(
            k,
            &skipped_collections,
            &skipped_folders,
            &skipped_requests,
            &skipped_envs,
        ) {
            continue;
        }
        api.secret_store()
            .set_secret(k, v)
            .map_err(|e| QdxError::Keychain(e.to_string()))?;
        report.secrets_stored += 1;
    }

    for mut tree in bundle.collections {
        let name = tree.collection.name.clone();
        if let Some(eid) = existing_cols.get(&name) {
            match conflict {
                ConflictStrategy::Skip => {
                    report.skipped.push(name);
                    continue;
                }
                ConflictStrategy::Replace => {
                    let was_pinned = api
                        .get_collection(eid)
                        .map(|c| c.pinned)
                        .unwrap_or(false);
                    tree.collection.pinned |= was_pinned;
                    api.delete_collection(eid).map_err(map_api_err)?;
                }
                ConflictStrategy::KeepBoth => {
                    tree.collection.name = format!("{name} (imported)");
                }
            }
        }
        api.upsert_collection(&tree.collection).map_err(map_api_err)?;
        for f in &tree.folders {
            api.upsert_folder(f).map_err(map_api_err)?;
        }
        for r in &tree.requests {
            api.upsert_request(r).map_err(map_api_err)?;
            report.imported_requests += 1;
        }
        report.imported_collections.push(tree.collection.name);
    }

    for mut env in bundle.environments {
        let name = env.name.clone();
        if let Some(eid) = existing_envs.get(&name) {
            match conflict {
                ConflictStrategy::Skip => {
                    report.skipped.push(format!("env:{name}"));
                    continue;
                }
                ConflictStrategy::Replace => {
                    api.delete_environment(eid).map_err(map_api_err)?;
                }
                ConflictStrategy::KeepBoth => {
                    env.name = format!("{name} (imported)");
                }
            }
        }
        api.upsert_environment(&env).map_err(map_api_err)?;
        report.imported_environments.push(env.name);
    }
    if let Some(g) = bundle.globals {
        api.upsert_environment(&g).map_err(map_api_err)?;
        report.imported_globals = true;
    }
    Ok(report)
}

fn find_collection_tree(api: &ApiStore, target: &str) -> Result<CollectionTree> {
    let trees = api.list_collection_trees().map_err(map_api_err)?;
    trees
        .into_iter()
        .find(|t| t.collection.id == target || t.collection.name.eq_ignore_ascii_case(target))
        .ok_or_else(|| QdxError::Config(format!("collection '{target}' not found")))
}

fn find_request_in_trees(
    trees: &[CollectionTree],
    target: &str,
) -> Option<(CollectionTree, ApiRequestSpec)> {
    if let Some((col_name, req_name)) = target.split_once('/') {
        for tree in trees {
            if tree.collection.name.eq_ignore_ascii_case(col_name.trim())
                && let Some(r) = tree
                    .requests
                    .iter()
                    .find(|r| r.name.eq_ignore_ascii_case(req_name.trim()))
            {
                return Some((tree.clone(), r.clone()));
            }
        }
    }
    for tree in trees {
        if let Some(r) = tree
            .requests
            .iter()
            .find(|r| r.id == target || r.name.eq_ignore_ascii_case(target))
        {
            return Some((tree.clone(), r.clone()));
        }
    }
    None
}

fn build_vars(
    api: &ApiStore,
    env_name: Option<&str>,
    tree: Option<&CollectionTree>,
    overrides: &[String],
) -> Result<(Option<Environment>, VariableContext)> {
    let mut env_obj = None;
    let mut environment = BTreeMap::new();
    let mut secret_keys = HashSet::new();
    if let Some(name) = env_name {
        let env = api
            .get_environment_by_name(name)
            .map_err(map_api_err)?
            .ok_or_else(|| QdxError::Config(format!("environment '{name}' not found")))?;
        let (hydrated, map, keys) = api
            .resolve_environment_vars(&env.id)
            .map_err(map_api_err)?;
        secret_keys.extend(keys);
        environment = map;
        env_obj = Some(hydrated);
    }
    let mut globals = BTreeMap::new();
    if let Some(g) = api.get_globals().map_err(map_api_err)? {
        let (_, map, keys) = api
            .resolve_environment_vars(&g.id)
            .map_err(map_api_err)?;
        secret_keys.extend(keys);
        globals = map;
    }
    let mut collection = BTreeMap::new();
    if let Some(tree) = tree {
        for v in &tree.collection.variables {
            if !v.enabled {
                continue;
            }
            if v.secret {
                secret_keys.insert(v.key.clone());
            }
            if let Some(vr) = &v.vault_ref {
                if let Some(sec) = api.resolve_secret(vr).map_err(map_api_err)? {
                    collection.insert(v.key.clone(), sec.expose().to_string());
                }
            } else {
                collection.insert(v.key.clone(), v.value.clone());
            }
        }
    }
    let mut local = BTreeMap::new();
    for pair in overrides {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| QdxError::Config(format!("invalid --var '{pair}', expected K=V")))?;
        local.insert(k.trim().to_string(), v.to_string());
    }
    Ok((
        env_obj,
        VariableContext {
            local,
            iteration_data: BTreeMap::new(),
            environment,
            collection,
            globals,
            secret_keys,
        },
    ))
}

fn write_formatted<T: serde::Serialize>(
    stdout: &mut impl Write,
    format: SimpleFormat,
    value: &T,
    table_fn: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<()> {
    match format {
        SimpleFormat::Json => {
            writeln!(
                stdout,
                "{}",
                serde_json::to_string_pretty(value)
                    .map_err(|e| QdxError::Config(e.to_string()))?
            )?;
            Ok(())
        }
        SimpleFormat::Yaml => {
            write!(
                stdout,
                "{}",
                serde_yaml_ng::to_string(value).map_err(|e| QdxError::Config(e.to_string()))?
            )?;
            Ok(())
        }
        SimpleFormat::Table => table_fn(stdout),
    }
}

fn list_environments_formatted(
    api: &ApiStore,
    format: SimpleFormat,
    stdout: &mut impl Write,
) -> Result<()> {
    let envs = api.list_environments().map_err(map_api_err)?;
    let sanitized: Vec<serde_json::Value> = envs
        .iter()
        .map(|e| {
            let vars: Vec<serde_json::Value> = e
                .variables
                .iter()
                .map(|v| {
                    serde_json::json!({
                        "key": v.key,
                        "value": if v.secret { "[REDACTED]" } else { &v.value },
                        "secret": v.secret,
                    })
                })
                .collect();
            serde_json::json!({
                "id": e.id,
                "name": e.name,
                "env_tag": e.env_tag.to_string(),
                "is_globals": e.is_globals,
                "variables": vars,
            })
        })
        .collect();
    write_formatted(stdout, format, &sanitized, |w| {
        for e in &envs {
            writeln!(
                w,
                "{}  ({})  {} vars",
                sanitize_terminal_text(&e.name),
                e.env_tag,
                e.variables.len()
            )?;
        }
        Ok(())
    })
}

pub async fn run_api_cli<W: Write>(
    args: ApiArgs,
    store: &ProfileStore,
    manager: &ConnectionManager,
    stdout: &mut W,
) -> Result<()> {
    let api = ApiStore::default_store(store.config_dir(), store.secret_store().clone())
        .map_err(map_api_err)?;
    run_api_cli_with_store(args, &api, Some(manager), stdout).await
}

pub async fn run_api_cli_with_store<W: Write>(
    args: ApiArgs,
    api: &ApiStore,
    manager: Option<&ConnectionManager>,
    stdout: &mut W,
) -> Result<()> {
    match args.action {
        ApiCmd::Import { source } => match source {
            ApiImportCmd::Postman {
                path,
                discover,
                dry_run,
                conflict,
                api_key_env,
                workspace,
            } => {
                if discover {
                    let result = qdx_api::import::discover_postman_sources(path.as_deref());
                    if result.sources.is_empty() {
                        writeln!(stdout, "No local Postman data sources detected.")?;
                    } else {
                        for src in &result.sources {
                            writeln!(
                                stdout,
                                "[{}] {} ({} B)  {}",
                                src.kind.label(),
                                sanitize_terminal_text(&src.label),
                                src.size_bytes,
                                sanitize_terminal_text(&src.path.display().to_string())
                            )?;
                        }
                    }
                    for note in &result.notes {
                        writeln!(stdout, "Note: {}", sanitize_terminal_text(note))?;
                    }
                    return Ok(());
                }
                let mut bundle = if let Some(env_name) = api_key_env {
                    if !is_allowed_postman_env(&env_name) {
                        return Err(QdxError::Config(format!(
                            "api_key_env '{env_name}' must be POSTMAN_API_KEY or match QDX_POSTMAN_[A-Z0-9_]+"
                        )));
                    }
                    let raw_key = std::env::var(&env_name).map_err(|_| {
                        QdxError::Config(format!("environment variable '{env_name}' is not set"))
                    })?;
                    let key = SecretString::new(raw_key);
                    fetch_postman_workspace_via_api(&key, workspace.as_deref())
                        .await
                        .map_err(map_api_err)?
                } else if let Some(p) = path {
                    parse_postman_path(&p).map_err(map_api_err)?
                } else {
                    return Err(QdxError::Config(
                        "specify a Postman JSON/.zip/folder/LevelDB path, --discover, or --api-key-env".into(),
                    ));
                };
                let existing_cols: Vec<String> = api
                    .list_collections()
                    .map_err(map_api_err)?
                    .into_iter()
                    .map(|c| c.name)
                    .collect();
                let existing_envs: Vec<String> = api
                    .list_environments()
                    .map_err(map_api_err)?
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                bundle.preview = build_preview("Postman", &bundle, &existing_cols, &existing_envs);
                if dry_run {
                    writeln!(
                        stdout,
                        "Dry run: {} collections, {} folders, {} requests, {} environments, {} scripts, {} secrets -> Vault",
                        bundle.preview.collections.len(),
                        bundle.preview.total_folders,
                        bundle.preview.total_requests,
                        bundle.preview.environments.len(),
                        bundle.preview.total_scripts,
                        bundle.preview.secret_count
                    )?;
                    return Ok(());
                }
                let report = persist_bundle(api, bundle, conflict.into())?;
                writeln!(
                    stdout,
                    "Imported {} collections ({} requests), {} environments, {} secrets stored in Vault.",
                    report.imported_collections.len(),
                    report.imported_requests,
                    report.imported_environments.len(),
                    report.secrets_stored
                )?;
                Ok(())
            }
            ApiImportCmd::Curl {
                input,
                collection,
                name,
            } => {
                let raw = if PathBuf::from(&input).is_file() {
                    std::fs::read_to_string(&input)?
                } else {
                    input
                };
                let mut req = parse_curl(&raw).map_err(map_api_err)?;
                if let Some(n) = name {
                    req.name = n;
                }
                let col_id = api
                    .list_collections()
                    .map_err(map_api_err)?
                    .into_iter()
                    .find(|c| c.name.eq_ignore_ascii_case(&collection))
                    .map(|c| c.id)
                    .unwrap_or_else(|| {
                        let col = Collection {
                            name: collection.clone(),
                            ..Collection::default()
                        };
                        let _ = api.upsert_collection(&col);
                        col.id
                    });
                req.collection_id = col_id;
                api.upsert_request(&req).map_err(map_api_err)?;
                writeln!(
                    stdout,
                    "Imported {} {} into '{}'.",
                    sanitize_terminal_text(req.method.as_str()),
                    sanitize_terminal_text(&sanitize_uri(&req.url)),
                    sanitize_terminal_text(&collection)
                )?;
                Ok(())
            }
            ApiImportCmd::Openapi {
                path,
                name,
                dry_run,
                conflict,
            } => {
                let raw = std::fs::read_to_string(&path)?;
                let (tree, warnings) =
                    parse_openapi_str(&raw, name.as_deref()).map_err(map_api_err)?;
                if dry_run {
                    writeln!(
                        stdout,
                        "Dry run: '{}' ({} folders, {} requests, {} warnings)",
                        sanitize_terminal_text(&tree.collection.name),
                        tree.folders.len(),
                        tree.requests.len(),
                        warnings.len()
                    )?;
                    return Ok(());
                }
                let bundle = ImportBundle {
                    collections: vec![tree],
                    environments: Vec::new(),
                    globals: None,
                    preview: Default::default(),
                    extracted_secrets: Vec::new(),
                };
                let report = persist_bundle(api, bundle, conflict.into())?;
                writeln!(
                    stdout,
                    "Imported OpenAPI collection ({} requests).",
                    report.imported_requests
                )?;
                Ok(())
            }
            ApiImportCmd::Dir { path, conflict } => {
                let report = api
                    .import_from_dir(&path, conflict.into())
                    .map_err(map_api_err)?;
                writeln!(
                    stdout,
                    "Imported {} collections ({} requests), {} environments from {}.",
                    report.imported_collections.len(),
                    report.imported_requests,
                    report.imported_environments.len(),
                    path.display()
                )?;
                Ok(())
            }
            ApiImportCmd::Dotenv {
                path,
                name,
                dry_run,
                conflict,
            } => {
                let mut bundle = qdx_api::import::parse_dotenv_path(&path, name.as_deref())
                    .map_err(map_api_err)?;
                let existing_envs: Vec<String> = api
                    .list_environments()
                    .map_err(map_api_err)?
                    .into_iter()
                    .map(|e| e.name)
                    .collect();
                bundle.preview = build_preview(
                    &path.display().to_string(),
                    &bundle,
                    &[],
                    &existing_envs,
                );
                if dry_run {
                    let var_count = bundle
                        .environments
                        .first()
                        .map_or(0, |e| e.variables.len());
                    writeln!(
                        stdout,
                        "Dry run: 1 environment ({var_count} vars, {} secrets -> Vault)",
                        bundle.preview.secret_count
                    )?;
                    return Ok(());
                }
                let report = persist_bundle(api, bundle, conflict.into())?;
                writeln!(
                    stdout,
                    "Imported {} environment(s), {} secret(s) -> Vault.",
                    report.imported_environments.len(),
                    report.secrets_stored
                )?;
                Ok(())
            }
        },
        ApiCmd::List {
            kind,
            limit,
            format,
        } => match kind {
            ApiListKind::Collections => {
                let trees = api.list_collection_trees().map_err(map_api_err)?;
                let rows: Vec<serde_json::Value> = trees
                    .iter()
                    .map(|t| {
                        serde_json::json!({
                            "id": t.collection.id,
                            "name": t.collection.name,
                            "folders": t.folders.len(),
                            "requests": t.requests.len(),
                        })
                    })
                    .collect();
                write_formatted(stdout, format, &rows, |w| {
                    for t in &trees {
                        writeln!(
                            w,
                            "{}  ({} folders, {} requests)  [{}]",
                            sanitize_terminal_text(&t.collection.name),
                            t.folders.len(),
                            t.requests.len(),
                            t.collection.id
                        )?;
                    }
                    Ok(())
                })
            }
            ApiListKind::Environments => list_environments_formatted(api, format, stdout),
            ApiListKind::History => {
                let items = api.list_history(limit).map_err(map_api_err)?;
                write_formatted(stdout, format, &items, |w| {
                    for h in &items {
                        writeln!(
                            w,
                            "{}  {}  {} ms  {}",
                            h.method.short_label(),
                            h.status_code
                                .map(|c| c.to_string())
                                .unwrap_or_else(|| "ERR".into()),
                            h.elapsed_ms,
                            sanitize_terminal_text(&h.url_redacted)
                        )?;
                    }
                    Ok(())
                })
            }
            ApiListKind::LoadRuns => {
                let runs = api.list_load_runs(limit).map_err(map_api_err)?;
                write_formatted(stdout, format, &runs, |w| {
                    for r in &runs {
                        writeln!(
                            w,
                            "{}  {} reqs  {:.1} rps  p95={:.1}ms  {}  [{}]",
                            sanitize_terminal_text(&r.target_name),
                            r.total_requests,
                            r.rps,
                            r.p95_ms,
                            if r.passed { "PASS" } else { "FAIL" },
                            r.id
                        )?;
                    }
                    Ok(())
                })
            }
        },
        ApiCmd::Send {
            target,
            env,
            vars: overrides,
            format,
        } => {
            let trees = api.list_collection_trees().map_err(map_api_err)?;
            let (tree, mut req) = find_request_in_trees(&trees, &target)
                .ok_or_else(|| QdxError::Config(format!("request '{target}' not found")))?;
            let (_, mut vars) = build_vars(api, env.as_deref(), Some(&tree), &overrides)?;
            let mut ancestry = folder_ancestry(&tree, req.folder_id.as_deref());
            ancestry.reverse();
            let auth = resolve_effective_auth(&req.auth, &ancestry, &tree.collection.auth).clone();
            let cookies = api.list_cookies().map_err(map_api_err)?;
            let secret_vals = vars.secret_values();
            if req.scripts.has_pre() {
                let pre = ScriptInput {
                    phase: ScriptPhase::PreRequest,
                    script: req.scripts.pre_request.clone(),
                    source_label: "Request".into(),
                    request: ScriptRequestSnapshot {
                        method: req.method.as_str().into(),
                        url: req.url.clone(),
                        headers: req.headers.clone(),
                        body_text: match &req.body {
                            BodySpec::Raw { content, .. } => Some(content.clone()),
                            _ => None,
                        },
                    },
                    response: None,
                    request_name: req.name.clone(),
                    iteration: 0,
                    iteration_count: 1,
                    local_vars: vars.local.clone(),
                    iteration_data: BTreeMap::new(),
                    env_vars: vars.environment.clone(),
                    collection_vars: vars.collection.clone(),
                    global_vars: vars.globals.clone(),
                    secret_values: secret_vals.clone(),
                    timeout_ms: DEFAULT_SCRIPT_TIMEOUT_MS,
                    allow_send_request: true,
                    cancel: None,
                };
                let out = run_script_async(pre).await.map_err(map_api_err)?;
                vars.local = out.local_vars;
                vars.environment = out.env_vars;
                vars.collection = out.collection_vars;
                vars.globals = out.global_vars;
                if let Some(m) = out.modified_request {
                    req.method = qdx_api::model::HttpMethod::parse_lossy(&m.method);
                    req.url = m.url;
                    req.headers = m.headers;
                    if let Some(body) = m.body_text
                        && matches!(req.body, BodySpec::Raw { .. } | BodySpec::None)
                    {
                        let lang = match &req.body {
                            BodySpec::Raw { language, .. } => *language,
                            _ => qdx_api::model::RawBodyLanguage::Text,
                        };
                        req.body = BodySpec::Raw {
                            content: body,
                            language: lang,
                        };
                    }
                }
            }
            let executor = HttpExecutor::new();
            let mut resp = executor
                .execute(&req, &auth, &vars, &cookies, api.secret_store().as_ref())
                .await
                .map_err(map_api_err)?;
            if req.scripts.has_post() {
                let post = ScriptInput {
                    phase: ScriptPhase::PostResponse,
                    script: req.scripts.post_response.clone(),
                    source_label: "Request".into(),
                    request: ScriptRequestSnapshot {
                        method: req.method.as_str().into(),
                        url: resp.final_url.clone(),
                        headers: req.headers.clone(),
                        body_text: None,
                    },
                    response: Some(ScriptResponseSnapshot {
                        status_code: resp.status_code,
                        status_text: resp.status_text.clone(),
                        headers: resp.headers.clone(),
                        cookies: resp.cookies.clone(),
                        body_text: resp.body_text.clone(),
                        response_time_ms: resp.timing.total_ms,
                        size_bytes: resp.size_bytes,
                    }),
                    request_name: req.name.clone(),
                    iteration: 0,
                    iteration_count: 1,
                    local_vars: vars.local.clone(),
                    iteration_data: BTreeMap::new(),
                    env_vars: vars.environment.clone(),
                    collection_vars: vars.collection.clone(),
                    global_vars: vars.globals.clone(),
                    secret_values: secret_vals,
                    timeout_ms: DEFAULT_SCRIPT_TIMEOUT_MS,
                    allow_send_request: true,
                    cancel: None,
                };
                let out = run_script_async(post).await.map_err(map_api_err)?;
                resp.test_results.extend(out.tests);
                resp.console_logs.extend(out.console_logs);
            }
            let _ = api.append_history(&ApiHistoryEntry {
                request_id: Some(req.id.clone()),
                request_name: req.name.clone(),
                protocol: req.protocol,
                method: req.method.clone(),
                url_redacted: sanitize_uri(&resp.final_url),
                status_code: Some(resp.status_code),
                elapsed_ms: resp.timing.total_ms,
                response_bytes: resp.size_bytes,
                ..ApiHistoryEntry::default()
            });
            match format {
                ApiBodyFormat::Raw => {
                    writeln!(stdout, "{}", sanitize_terminal_text(&resp.body_text))?;
                }
                ApiBodyFormat::Json => {
                    writeln!(
                        stdout,
                        "{}",
                        serde_json::to_string_pretty(&resp)
                            .map_err(|e| QdxError::Config(e.to_string()))?
                    )?;
                }
                ApiBodyFormat::Pretty => {
                    writeln!(
                        stdout,
                        "{} {} · {} ms · {} B",
                        resp.status_code,
                        sanitize_terminal_text(&resp.status_text),
                        resp.timing.total_ms,
                        resp.size_bytes
                    )?;
                    let body = serde_json::from_str::<serde_json::Value>(&resp.body_text)
                        .ok()
                        .and_then(|v| serde_json::to_string_pretty(&v).ok())
                        .unwrap_or_else(|| resp.body_text.clone());
                    writeln!(stdout, "{}", sanitize_terminal_text(&body))?;
                }
            }
            Ok(())
        }
        ApiCmd::Run {
            collection,
            folder,
            env,
            data,
            iterations,
            delay_ms,
            bail,
            junit,
            json,
        } => {
            let tree = find_collection_tree(api, &collection)?;
            let folder_id = folder.as_deref().and_then(|name| {
                tree.folders
                    .iter()
                    .find(|f| f.id == name || f.name.eq_ignore_ascii_case(name))
                    .map(|f| f.id.clone())
            });
            let (env_obj, vars) = build_vars(api, env.as_deref(), Some(&tree), &[])?;
            let iteration_data = match data {
                Some(p) => load_iteration_data(&p).map_err(map_api_err)?,
                None => Vec::new(),
            };
            let config = RunnerConfig {
                collection_id: tree.collection.id.clone(),
                folder_id,
                environment_id: env_obj.as_ref().map(|e| e.id.clone()),
                iterations: iterations.max(1),
                delay_ms,
                bail_on_failure: bail,
                iteration_data,
                ..RunnerConfig::default()
            };
            let report = run_collection(
                &tree,
                &config,
                vars.environment.clone(),
                vars.collection.clone(),
                vars.globals.clone(),
                vars.secret_values(),
                api.secret_store().as_ref(),
                manager,
                Arc::new(AtomicBool::new(false)),
            )
            .await
            .map_err(map_api_err)?;
            if let Some(path) = junit {
                std::fs::write(&path, export_runner_junit_xml(&report).as_bytes())?;
            }
            if let Some(path) = json {
                let text = export_runner_json(&report).map_err(map_api_err)?;
                std::fs::write(&path, text.as_bytes())?;
            }
            writeln!(
                stdout,
                "Run '{}': {} requests ({} failed), {}/{} tests passed ({} ms)",
                sanitize_terminal_text(&report.collection_name),
                report.total_requests,
                report.failed_requests,
                report.passed_tests,
                report.total_tests,
                report.duration_ms
            )?;
            if report.failed_requests > 0 || report.failed_tests > 0 {
                return Err(QdxError::Query(format!(
                    "collection run failed ({} failed requests, {} failed tests)",
                    report.failed_requests, report.failed_tests
                )));
            }
            Ok(())
        }
        ApiCmd::Load {
            target,
            env,
            vus,
            duration,
            rps,
            stage,
            thresholds,
            max_vus,
            think_ms,
            use_scripts,
            data,
            confirm_target,
            json,
        } => {
            let trees = api.list_collection_trees().map_err(map_api_err)?;
            let (env_obj, vars, target_name, target_id, targets) =
                if let Some((tree, req)) = find_request_in_trees(&trees, &target) {
                    let (env_obj, vars) = build_vars(api, env.as_deref(), Some(&tree), &[])?;
                    let url = vars.interpolate(&req.url).unwrap_or_else(|_| req.url.clone());
                    let mut lt = LoadTarget::new(req.name.clone(), req.method.as_str(), url);
                    lt.headers = req.headers;
                    lt.pre_request = req.scripts.pre_request;
                    lt.post_response = req.scripts.post_response;
                    lt.extractors = req.extractors;
                    lt.assertions = req.assertions;
                    lt.secret_values = vars.secret_values();
                    (env_obj, vars, req.name, Some(req.id), vec![lt])
                } else {
                    let tree = find_collection_tree(api, &target)?;
                    let (env_obj, vars) = build_vars(api, env.as_deref(), Some(&tree), &[])?;
                    let secret_vals = vars.secret_values();
                    let lts: Vec<LoadTarget> = collect_run_requests(&tree, None)
                        .into_iter()
                        .map(|r| {
                            let url = vars.interpolate(&r.url).unwrap_or_else(|_| r.url.clone());
                            let mut lt = LoadTarget::new(r.name, r.method.as_str(), url);
                            lt.headers = r.headers;
                            lt.pre_request = r.scripts.pre_request;
                            lt.post_response = r.scripts.post_response;
                            lt.extractors = r.extractors;
                            lt.assertions = r.assertions;
                            lt.secret_values = secret_vals.clone();
                            lt
                        })
                        .collect();
                    (
                        env_obj,
                        vars,
                        tree.collection.name.clone(),
                        Some(tree.collection.id),
                        lts,
                    )
                };
            let _ = vars;
            let duration_secs = parse_duration_secs(&duration)?;
            let mode = if let Some(s) = stage {
                LoadTestMode::StagedRamp {
                    stages: parse_stages(&s)?,
                }
            } else if let Some(target_rps) = rps {
                LoadTestMode::TargetRps {
                    target_rps,
                    duration_secs,
                    stages: Vec::new(),
                    max_vus,
                }
            } else {
                LoadTestMode::FixedVus { vus, duration_secs }
            };
            let env_tag = env_obj.as_ref().map(|e| e.env_tag);
            let urls: Vec<String> = targets.iter().map(|t| t.url.clone()).collect();
            let required_hosts =
                qdx_api::load::required_load_confirmation_hosts(env_tag, &urls, &mode);
            if !qdx_api::load::confirmation_matches_hosts(
                confirm_target.as_deref(),
                &required_hosts,
            ) {
                let joined = required_hosts.join(",");
                return Err(QdxError::Forbidden(format!(
                    "load test targets '{joined}'; pass --confirm-target {joined} to proceed"
                )));
            }
            let parsed_thresholds: Vec<LoadThreshold> = thresholds
                .iter()
                .map(|t| parse_threshold(t))
                .collect::<Result<Vec<_>>>()?;
            let iteration_data = match data {
                Some(p) => load_iteration_data(&p).map_err(map_api_err)?,
                None => Vec::new(),
            };
            let config = LoadTestConfig {
                target_name,
                target_id,
                environment_id: env_obj.as_ref().map(|e| e.id.clone()),
                mode,
                think_time_ms: think_ms,
                timeout_ms: 30_000,
                use_scripts,
                js_workers: 4,
                thresholds: parsed_thresholds,
                iteration_data,
                confirmed_host: confirm_target,
            };
            let (tick_tx, mut tick_rx) =
                tokio::sync::mpsc::channel::<qdx_api::model::LoadTickSnapshot>(32);
            let progress = tokio::spawn(async move {
                while let Some(tick) = tick_rx.recv().await {
                    eprintln!(
                        "[{:.0}s] reqs={} rps={:.1} p95={:.1}ms errs={}",
                        tick.elapsed_secs,
                        tick.total_requests,
                        tick.current_rps,
                        tick.p95_ms,
                        tick.error_count
                    );
                }
            });
            let record = run_load_test(
                &config,
                &targets,
                env_tag,
                Arc::new(AtomicBool::new(false)),
                Some(tick_tx),
            )
            .await
            .map_err(map_api_err)?;
            let _ = progress.await;
            let _ = api.save_load_run(&record);
            if let Some(path) = json {
                std::fs::write(
                    &path,
                    serde_json::to_string_pretty(&record)
                        .map_err(|e| QdxError::Config(e.to_string()))?
                        .as_bytes(),
                )?;
            }
            writeln!(
                stdout,
                "Load '{}': {} reqs, {} errors, {:.1} rps, p50={:.1}ms p90={:.1}ms p95={:.1}ms p99={:.1}ms — {}",
                sanitize_terminal_text(&record.target_name),
                record.total_requests,
                record.error_count,
                record.rps,
                record.p50_ms,
                record.p90_ms,
                record.p95_ms,
                record.p99_ms,
                if record.passed { "PASS" } else { "FAIL" }
            )?;
            if !record.passed {
                return Err(QdxError::Query("load test thresholds failed".into()));
            }
            Ok(())
        }
        ApiCmd::Env { action } => match action {
            ApiEnvCmd::List { format } => list_environments_formatted(api, format, stdout),
            ApiEnvCmd::Create { name, tag } => {
                let env = Environment {
                    name: name.clone(),
                    env_tag: tag.into(),
                    ..Environment::default()
                };
                api.upsert_environment(&env).map_err(map_api_err)?;
                writeln!(stdout, "Created environment '{}'.", sanitize_terminal_text(&name))?;
                Ok(())
            }
            ApiEnvCmd::Set {
                env,
                key,
                value,
                secret,
            } => {
                let target = api
                    .get_environment_by_name(&env)
                    .map_err(map_api_err)?
                    .ok_or_else(|| QdxError::Config(format!("environment '{env}' not found")))?;
                api.set_env_variable(&target.id, &key, &value, secret)
                    .map_err(map_api_err)?;
                writeln!(
                    stdout,
                    "Set '{}' in '{}' ({}).",
                    sanitize_terminal_text(&key),
                    sanitize_terminal_text(&env),
                    if secret { "stored in Vault" } else { "plain" }
                )?;
                Ok(())
            }
            ApiEnvCmd::Unset { env, key } => {
                let mut target = api
                    .get_environment_by_name(&env)
                    .map_err(map_api_err)?
                    .ok_or_else(|| QdxError::Config(format!("environment '{env}' not found")))?;
                if let Some(removed) = target.variables.iter().find(|v| v.key == key)
                    && let Some(vr) = &removed.vault_ref
                {
                    let _ = api.secret_store().delete_secret(vr);
                }
                let _ = api
                    .secret_store()
                    .delete_secret(&qdx_api::model::vault_key_env_var(&target.id, &key));
                target.variables.retain(|v| v.key != key);
                api.upsert_environment(&target).map_err(map_api_err)?;
                writeln!(
                    stdout,
                    "Unset '{}' in '{}'.",
                    sanitize_terminal_text(&key),
                    sanitize_terminal_text(&env)
                )?;
                Ok(())
            }
            ApiEnvCmd::Delete { env } => {
                let target = api
                    .get_environment_by_name(&env)
                    .map_err(map_api_err)?
                    .ok_or_else(|| QdxError::Config(format!("environment '{env}' not found")))?;
                api.delete_environment(&target.id).map_err(map_api_err)?;
                writeln!(stdout, "Deleted environment '{}'.", sanitize_terminal_text(&env))?;
                Ok(())
            }
        },
        ApiCmd::Mock { collection, port } => {
            let tree = find_collection_tree(api, &collection)?;
            let (tx, mut rx) = tokio::sync::mpsc::channel(64);
            let handle = start_mock_server(tree, port, Some(tx))
                .await
                .map_err(map_api_err)?;
            writeln!(stdout, "Mock server listening on {}", handle.url())?;
            let log_task = tokio::spawn(async move {
                while let Some(log) = rx.recv().await {
                    eprintln!(
                        "{} {} -> {}",
                        sanitize_terminal_text(&log.method),
                        sanitize_terminal_text(&log.path),
                        log.status_code
                    );
                }
            });
            let _ = tokio::signal::ctrl_c().await;
            handle.stop();
            let _ = log_task.await;
            Ok(())
        }
        ApiCmd::ExportDir { output } => {
            let count = api.export_to_dir(&output).map_err(map_api_err)?;
            writeln!(
                stdout,
                "Exported {count} YAML files (secrets omitted) to {}.",
                output.display()
            )?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::MemorySecretStore;
    use tempfile::TempDir;

    #[test]
    fn parses_durations_stages_and_thresholds() {
        assert_eq!(parse_duration_secs("30s").unwrap(), 30);
        assert_eq!(parse_duration_secs("2m").unwrap(), 120);
        assert_eq!(parse_duration_secs("500ms").unwrap(), 1);
        let stages = parse_stages("10s:20, 1m:50").unwrap();
        assert_eq!(stages.len(), 2);
        assert_eq!(stages[0].duration_secs, 10);
        assert_eq!(stages[0].target, 20);
        assert_eq!(stages[1].duration_secs, 60);
        assert_eq!(stages[1].target, 50);
        let t = parse_threshold("p95<200ms").unwrap();
        assert_eq!(t.metric, ThresholdMetric::P95Ms);
        assert_eq!(t.limit, 200.0);
        let e = parse_threshold("error_rate<1%").unwrap();
        assert_eq!(e.metric, ThresholdMetric::ErrorRatePct);
        assert_eq!(e.limit, 1.0);
        let r = parse_threshold("rps>=50").unwrap();
        assert_eq!(r.metric, ThresholdMetric::MinRps);
        assert_eq!(r.limit, 50.0);
    }

    #[test]
    fn allowed_postman_env_restricts_names() {
        assert!(is_allowed_postman_env("POSTMAN_API_KEY"));
        assert!(is_allowed_postman_env("QDX_POSTMAN_TEAM_KEY"));
        assert!(!is_allowed_postman_env("AWS_SECRET_ACCESS_KEY"));
        assert!(!is_allowed_postman_env("QDX_POSTMAN_"));
    }

    #[tokio::test]
    async fn import_list_and_export_omit_secrets() {
        let dir = TempDir::new().unwrap();
        let col_path = dir.path().join("demo.postman_collection.json");
        std::fs::write(
            &col_path,
            r#"{
                "info": { "name": "Demo API", "_postman_id": "demo-1", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
                "variable": [{ "key": "api_secret", "value": "top-secret-xyz", "type": "secret" }],
                "item": [{ "name": "Ping", "request": { "method": "GET", "url": "http://127.0.0.1:9/ping" } }]
            }"#,
        )
        .unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let api = ApiStore::open_in_memory(secrets).unwrap();
        let mut out = Vec::new();
        run_api_cli_with_store(
            ApiArgs {
                action: ApiCmd::Import {
                    source: ApiImportCmd::Postman {
                        path: Some(col_path),
                        discover: false,
                        dry_run: false,
                        conflict: ConflictArg::KeepBoth,
                        api_key_env: None,
                        workspace: None,
                    },
                },
            },
            &api,
            None,
            &mut out,
        )
        .await
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Imported 1 collections"));
        assert!(!text.contains("top-secret-xyz"));

        let export_dir = dir.path().join("yaml-out");
        let mut out2 = Vec::new();
        run_api_cli_with_store(
            ApiArgs {
                action: ApiCmd::ExportDir {
                    output: export_dir.clone(),
                },
            },
            &api,
            None,
            &mut out2,
        )
        .await
        .unwrap();
        let col_yaml = std::fs::read_to_string(export_dir.join("collections/demo-api.yaml")).unwrap();
        assert!(!col_yaml.contains("top-secret-xyz"));
    }

    #[test]
    fn persist_bundle_skip_does_not_write_skipped_secrets_to_vault() {
        use qdx_core::SecretStore as _;
        let secrets = Arc::new(MemorySecretStore::new());
        let api = ApiStore::open_in_memory(secrets.clone()).unwrap();

        let first = ImportBundle {
            collections: vec![CollectionTree {
                collection: Collection {
                    id: "c-existing".into(),
                    name: "Existing".into(),
                    ..Collection::default()
                },
                folders: Vec::new(),
                requests: Vec::new(),
            }],
            environments: vec![Environment {
                id: "e-existing".into(),
                name: "Prod".into(),
                ..Environment::default()
            }],
            ..ImportBundle::default()
        };
        persist_bundle(&api, first, ConflictStrategy::KeepBoth).unwrap();

        let incoming = ImportBundle {
            collections: vec![CollectionTree {
                collection: Collection {
                    id: "c-skip".into(),
                    name: "Existing".into(),
                    ..Collection::default()
                },
                folders: Vec::new(),
                requests: Vec::new(),
            }],
            environments: vec![Environment {
                id: "e-skip".into(),
                name: "Prod".into(),
                ..Environment::default()
            }],
            extracted_secrets: vec![
                ("api:col:c-skip:token".into(), SecretString::new("should-skip-col")),
                ("api:env:e-skip:key".into(), SecretString::new("should-skip-env")),
            ],
            ..ImportBundle::default()
        };
        let report = persist_bundle(&api, incoming, ConflictStrategy::Skip).unwrap();
        assert_eq!(report.secrets_stored, 0);
        assert!(secrets.get_secret("api:col:c-skip:token").unwrap().is_none());
        assert!(secrets.get_secret("api:env:e-skip:key").unwrap().is_none());
    }

    #[tokio::test]
    async fn discover_flag_reports_backup_and_exports() {
        let dir = TempDir::new().unwrap();
        std::fs::write(dir.path().join("backup-2026-12-28T01-00-00.json"), "{}").unwrap();
        std::fs::write(dir.path().join("demo.postman_collection.json"), "{}").unwrap();

        let api = ApiStore::open_in_memory(Arc::new(MemorySecretStore::new())).unwrap();
        let mut out = Vec::new();
        run_api_cli_with_store(
            ApiArgs {
                action: ApiCmd::Import {
                    source: ApiImportCmd::Postman {
                        path: Some(dir.path().to_path_buf()),
                        discover: true,
                        dry_run: false,
                        conflict: ConflictArg::KeepBoth,
                        api_key_env: None,
                        workspace: None,
                    },
                },
            },
            &api,
            None,
            &mut out,
        )
        .await
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("[Backup] backup-2026-12-28T01-00-00.json"), "{text}");
        assert!(text.contains("[Export JSON] demo.postman_collection.json"), "{text}");
    }

    #[tokio::test]
    async fn import_dotenv_stores_secrets_in_vault_only() {
        use qdx_core::SecretStore as _;
        let dir = TempDir::new().unwrap();
        let env_path = dir.path().join(".env.staging");
        std::fs::write(&env_path, "BASE_URL=https://stg.example.com\nAPI_KEY=dotenv-secret-xyz\n")
            .unwrap();

        let secrets = Arc::new(MemorySecretStore::new());
        let api = ApiStore::open_in_memory(secrets.clone()).unwrap();
        let mut out = Vec::new();
        run_api_cli_with_store(
            ApiArgs {
                action: ApiCmd::Import {
                    source: ApiImportCmd::Dotenv {
                        path: env_path,
                        name: None,
                        dry_run: false,
                        conflict: ConflictArg::KeepBoth,
                    },
                },
            },
            &api,
            None,
            &mut out,
        )
        .await
        .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Imported 1 environment(s), 1 secret(s) -> Vault."), "{text}");
        assert!(!text.contains("dotenv-secret-xyz"));
        let envs = api.list_environments().unwrap();
        assert_eq!(envs.len(), 1);
        assert_eq!(envs[0].name, "Staging");
        let serialized = serde_json::to_string(&envs[0]).unwrap();
        assert!(!serialized.contains("dotenv-secret-xyz"));
        let vref = envs[0]
            .variables
            .iter()
            .find(|v| v.key == "API_KEY")
            .and_then(|v| v.vault_ref.as_deref())
            .unwrap();
        assert!(secrets.get_secret(vref).unwrap().is_some());
    }

    #[test]
    fn build_variable_context_resolves_plain_and_secret_env_and_globals() {
        let secrets = Arc::new(MemorySecretStore::new());
        let api = ApiStore::open_in_memory(secrets).unwrap();

        let dev = Environment {
            id: "dev".into(),
            name: "development".into(),
            variables: vec![
                qdx_api::model::EnvVariable::plain("webfront_auth_url", "auth.example.com"),
                qdx_api::model::EnvVariable {
                    key: "sso_token".into(),
                    value: "env-secret-1".into(),
                    enabled: true,
                    secret: true,
                    ..Default::default()
                },
            ],
            ..Environment::default()
        };
        let globals = Environment {
            id: "globals".into(),
            name: "Globals".into(),
            is_globals: true,
            variables: vec![
                qdx_api::model::EnvVariable::plain("global_host", "global.example.com"),
                qdx_api::model::EnvVariable {
                    key: "global_token".into(),
                    value: "global-secret-2".into(),
                    enabled: true,
                    secret: true,
                    ..Default::default()
                },
            ],
            ..Environment::default()
        };
        api.upsert_environment(&dev).unwrap();
        api.upsert_environment(&globals).unwrap();

        let (_, vars) = build_vars(&api, Some("development"), None, &[]).unwrap();
        assert_eq!(
            vars.environment.get("webfront_auth_url").map(String::as_str),
            Some("auth.example.com")
        );
        assert_eq!(
            vars.environment.get("sso_token").map(String::as_str),
            Some("env-secret-1")
        );
        assert_eq!(
            vars.globals.get("global_host").map(String::as_str),
            Some("global.example.com")
        );
        assert_eq!(
            vars.globals.get("global_token").map(String::as_str),
            Some("global-secret-2")
        );
        assert!(vars.secret_keys.contains("sso_token"));
        assert!(vars.secret_keys.contains("global_token"));
        assert!(!vars.secret_keys.contains("webfront_auth_url"));
    }
}
