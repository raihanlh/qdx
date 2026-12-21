pub mod format;

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use qdx_core::{
    AddProfileRequest, AddRemoteHostRequest, ApiKeyStore, BrowseRequest, ConnectionManager,
    CreateApiKeyRequest, DEFAULT_MCP_PORT, DEFAULT_REMOTE_API_PORT, DraftStatus, DraftStore,
    DriverKind, EnvironmentTag, ExecutionPolicy, HistoryStore, ProfileStore, QdxError,
    QueryRiskLevel, RemoteHostStore, Result, SanitizedProfile, SecretString, TlsMode,
    UpdateApiKeyRequest, classify_query, discover_dbeaver_workspace, hash_api_key,
    import_dbeaver_candidates, substitute_named_params,
};

use crate::format::{
    ExportFormat, OutputFormat, SimpleFormat, write_api_keys, write_created_api_key,
    write_dbeaver_discovery, write_drafts, write_explain_plan, write_object_schema, write_profiles,
    write_query_results, write_remote_sync_results, write_remotes, write_schema_tree,
};

/// `qdx` — Universal database workbench, CLI, and MCP server.
#[derive(Debug, Parser)]
#[command(
    name = "qdx",
    version,
    about = "Fast, safe universal database connector (PostgreSQL & MongoDB)"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Manage local connection profiles (secrets stored strictly in OS keychain).
    Connections {
        #[command(subcommand)]
        action: ConnectionsCmd,
    },
    /// Inspect schemas, tables, views, or collections.
    Schema(SchemaArgs),
    /// Execute SQL or MongoDB JSON queries (flags or stdin).
    Query(QueryArgs),
    /// Export table or collection data directly to CSV, JSON, or JSONL.
    Export(ExportArgs),
    /// Inspect and run user-reviewed query drafts created via MCP (`draft_query`).
    Draft {
        #[command(subcommand)]
        action: DraftCmd,
    },
    /// Start the Model Context Protocol (MCP) server or install client config.
    Mcp(McpArgs),
    /// Serve qdx connections over HTTP/HTTPS API for other qdx instances.
    Serve(ServeArgs),
    /// Manage scoped API keys for `qdx serve`.
    ApiKeys {
        #[command(subcommand)]
        action: ApiKeysCmd,
    },
    /// Manage remote `qdx` host connections (`remotes.yaml`).
    Remotes {
        #[command(subcommand)]
        action: RemotesCmd,
    },
}

#[derive(Debug, Subcommand)]
pub enum ServeSubcommand {
    /// Print or write a commented starter YAML server configuration (`qdx-server.yaml`).
    Init {
        /// Output file path (prints to stdout if omitted).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    /// Probe a running `qdx serve` `/healthz` endpoint (exits 0 when healthy; ideal for distroless Docker HEALTHCHECK).
    Healthcheck {
        #[arg(
            long,
            env = "QDX_HEALTHCHECK_URL",
            default_value = "http://127.0.0.1:28431/healthz"
        )]
        url: String,
        #[arg(long)]
        ca_cert: Option<PathBuf>,
        #[arg(long)]
        insecure_skip_verify: bool,
        #[arg(long, default_value_t = 2_000)]
        timeout_ms: u64,
    },
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[command(subcommand)]
    pub action: Option<ServeSubcommand>,
    /// Path to YAML server configuration file (also reads `QDX_SERVER_CONFIG`).
    #[arg(short = 'c', long, env = "QDX_SERVER_CONFIG")]
    pub config: Option<PathBuf>,
    /// Validate the server configuration and exit without binding a socket.
    #[arg(long)]
    pub check: bool,
    /// Bind address when running without `--config` (default `127.0.0.1:28431`).
    #[arg(long, env = "QDX_SERVER_BIND", default_value_t = default_serve_bind())]
    pub bind: SocketAddr,
    /// Enable self-signed TLS (or custom TLS with `--tls-cert` / `--tls-key`).
    #[arg(long)]
    pub tls: bool,
    /// Path to PEM TLS certificate file.
    #[arg(long)]
    pub tls_cert: Option<PathBuf>,
    /// Path to PEM TLS private key file.
    #[arg(long)]
    pub tls_key: Option<PathBuf>,
    /// Additional SAN hostnames or IP addresses for auto-generated self-signed TLS certs.
    #[arg(long = "tls-san")]
    pub tls_sans: Vec<String>,
    /// Allow non-loopback plain HTTP bind (only for trusted reverse-proxy/mesh deployments).
    #[arg(long)]
    pub allow_insecure_http: bool,
    /// Comma-separated allowlist of local connection names to expose (empty = all local profiles).
    #[arg(long, value_delimiter = ',')]
    pub connections: Vec<String>,
    /// Server-side max rows cap across all API keys.
    #[arg(long, default_value_t = 10_000)]
    pub max_rows: usize,
    /// Server-side max query timeout in milliseconds.
    #[arg(long, default_value_t = 30_000)]
    pub timeout_ms: u64,
    /// Number of Tokio worker threads for `qdx serve` (defaults to min(cpus, 4) for low RAM).
    #[arg(long, env = "QDX_WORKER_THREADS")]
    pub worker_threads: Option<usize>,
}

fn default_serve_bind() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], DEFAULT_REMOTE_API_PORT))
}

#[derive(Debug, Subcommand)]
pub enum ApiKeysCmd {
    /// Mint a new scoped API key (raw key is printed once; only SHA-256 hash is stored).
    Create {
        /// Human-readable label for this key (e.g. "ci-runner" or "laptop").
        #[arg(long)]
        label: String,
        /// Optional explicit slug ID (derived from `--label` if omitted).
        #[arg(long)]
        id: Option<String>,
        /// Comma-separated connection names to allow, or `all` / `*` (default `all`).
        #[arg(long, value_delimiter = ',')]
        connections: Vec<String>,
        /// Allow write/DML/DDL statements on non-readonly host profiles.
        #[arg(long)]
        allow_write: bool,
        /// Optional max rows cap enforced for this key.
        #[arg(long)]
        max_rows: Option<usize>,
        /// Optional query timeout cap in milliseconds for this key.
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Optional RFC-3339 expiration timestamp (e.g. `2027-01-01T00:00:00Z`).
        #[arg(long)]
        expires_at: Option<String>,
        #[arg(long, value_enum, default_value_t = SimpleFormat::Table)]
        format: SimpleFormat,
    },
    /// List configured host API keys (never shows raw keys).
    List {
        #[arg(long, value_enum, default_value_t = SimpleFormat::Table)]
        format: SimpleFormat,
    },
    /// Update an API key's scope, write access, or enabled status.
    Update {
        id: String,
        #[arg(long)]
        label: Option<String>,
        #[arg(long, value_delimiter = ',')]
        connections: Option<Vec<String>>,
        #[arg(long, action = clap::ArgAction::Set)]
        allow_write: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: Option<bool>,
        #[arg(long)]
        max_rows: Option<usize>,
        #[arg(long)]
        timeout_ms: Option<u64>,
    },
    /// Permanently revoke and delete an API key.
    Revoke { id: String },
    /// Hash a raw API key read from stdin into SHA-256 hex for declarative server YAML.
    Hash,
}

#[derive(Debug, Subcommand)]
pub enum RemotesCmd {
    /// Add or update a remote `qdx` host and auto-discover its exposed connections.
    Add {
        /// Local slug name for this remote host (used as `<name>/<connection>`).
        name: String,
        /// Remote `qdx` base URL (e.g. `https://db-bastion.internal:28431`).
        #[arg(long)]
        url: String,
        /// Read the API key from stdin (stored in local encrypted vault).
        #[arg(long)]
        api_key_stdin: bool,
        /// Environment variable name holding the API key at runtime (DevOps/CI mode).
        #[arg(long)]
        api_key_env: Option<String>,
        /// Optional PEM certificate file to trust for self-signed TLS hosts.
        #[arg(long)]
        ca_cert: Option<String>,
        /// Skip TLS certificate verification (not recommended outside dev/testing).
        #[arg(long)]
        insecure_skip_verify: bool,
        /// Overwrite an existing remote host with the same name.
        #[arg(long)]
        replace: bool,
    },
    /// List configured remote `qdx` hosts.
    List {
        #[arg(long, value_enum, default_value_t = SimpleFormat::Table)]
        format: SimpleFormat,
    },
    /// Test connectivity and list exposed connections from a remote host.
    Test { name: String },
    /// Sync / auto-discover connections from one or all configured remote hosts.
    Sync {
        /// Optional remote host name (syncs all enabled remotes when omitted).
        name: Option<String>,
        #[arg(long, value_enum, default_value_t = SimpleFormat::Table)]
        format: SimpleFormat,
    },
    /// Remove a remote host configuration and any vaulted API key.
    Remove { name: String },
    /// Import remote host definitions from a `remotes.yaml` file.
    Import {
        file: PathBuf,
        #[arg(long)]
        replace: bool,
    },
    /// Export configured remotes as a DevOps-friendly YAML manifest (without secrets).
    Export {
        /// Output file path (prints to stdout if omitted).
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DraftCmd {
    /// List MCP-created query drafts (pending by default).
    List {
        /// Include executed and dismissed drafts.
        #[arg(long)]
        all: bool,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
    },
    /// Execute a reviewed query draft manually (prompts on dangerous queries; exits 3 non-interactively).
    Run {
        /// Draft ID (e.g. `draft-a1b2c3d4`).
        id: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ConnectionsCmd {
    /// Add or update a connection profile.
    Add(AddConnectionArgs),
    /// Import connections from external workspaces (DBeaver).
    Import {
        #[command(subcommand)]
        source: ImportSource,
    },
    /// List configured connection profiles (local and auto-discovered remotes; never shows secrets).
    List {
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
        /// Show local profiles only without querying configured remote hosts.
        #[arg(long)]
        local_only: bool,
        /// Filter to connections discovered from a specific remote host.
        #[arg(long)]
        remote: Option<String>,
    },
    /// Remove a connection profile and its OS keychain secret.
    Remove { name: String },
    /// Test connectivity to a saved connection profile.
    Test { name: String },
    /// Toggle readonly enforcement on a connection profile.
    SetReadonly {
        name: String,
        #[arg(long, action = clap::ArgAction::Set)]
        enabled: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ImportSource {
    /// Scan and import connections from a local DBeaver workspace.
    Dbeaver {
        /// Preview discovered connections without modifying local profiles or OS keychain.
        #[arg(long)]
        dry_run: bool,
        /// Import metadata only without decrypting or migrating saved passwords.
        #[arg(long)]
        no_passwords: bool,
        /// Explicit path to the DBeaver `.dbeaver` folder (or `data-sources.json`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Overwrite existing qdx profiles with the same slug name.
        #[arg(long)]
        replace: bool,
    },
}

#[derive(Debug, Args)]
pub struct AddConnectionArgs {
    /// Profile slug name (lowercase letters, digits, '-' or '_').
    pub name: String,
    /// Database driver (`postgres` or `mongo`).
    #[arg(long)]
    pub driver: String,
    /// Connection URI (or omit and pass `--uri-stdin` to avoid shell history).
    #[arg(long)]
    pub uri: Option<String>,
    /// Read the connection URI from stdin.
    #[arg(long)]
    pub uri_stdin: bool,
    /// Enforce readonly mode (auto-enabled for `prod`).
    #[arg(long)]
    pub read_only: bool,
    /// Explicitly allow writes even when `--env prod` is selected.
    #[arg(long)]
    pub allow_write: bool,
    /// Environment tag (`local`, `dev`, `staging`, `prod`).
    #[arg(long, default_value = "local")]
    pub env: String,
    /// TLS mode (`prefer`, `require`, `disable`, `verify-full`).
    #[arg(long)]
    pub tls: Option<String>,
    /// Overwrite an existing profile with the same name.
    #[arg(long)]
    pub replace: bool,
    /// Enable server-wide database discovery & switching for this connection.
    #[arg(long)]
    pub show_all_databases: bool,
}

#[derive(Debug, Args)]
pub struct SchemaArgs {
    /// Connection profile name.
    pub profile: String,
    /// Optional object name (`table` or `schema.table` / `db.collection`).
    pub object: Option<String>,
    /// Target database override on this connection server.
    #[arg(long)]
    pub database: Option<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
}

#[derive(Debug, Args)]
pub struct QueryArgs {
    /// Connection profile name.
    pub profile: String,
    /// SQL or MongoDB JSON command (omit or pass `-` to read from stdin).
    pub query: Option<String>,
    /// Target database override on this connection server.
    #[arg(long)]
    pub database: Option<String>,
    #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
    pub format: OutputFormat,
    #[arg(long)]
    pub limit: Option<usize>,
    #[arg(long)]
    pub timeout_ms: Option<u64>,
    #[arg(long)]
    pub explain: bool,
    #[arg(long)]
    pub analyze: bool,
    #[arg(long)]
    pub allow_write: bool,
}

#[derive(Debug, Args)]
pub struct ExportArgs {
    /// Connection profile name.
    pub profile: String,
    /// Target object (`table` or `schema.table` / `db.collection`).
    pub object: String,
    /// Optional SQL WHERE clause or MongoDB JSON filter.
    #[arg(long = "where")]
    pub filter: Option<String>,
    #[arg(long, default_value_t = 10_000)]
    pub limit: usize,
    #[arg(long, value_enum, default_value_t = ExportFormat::Csv)]
    pub format: ExportFormat,
    /// Output file path (defaults to stdout).
    #[arg(short = 'o', long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpTransportArg {
    Stdio,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum McpClientArg {
    ClaudeCode,
    Codex,
    Antigravity,
    #[value(name = "opencode")]
    OpenCode,
    Cursor,
    #[value(name = "vscode")]
    VsCode,
    ClaudeDesktop,
    Windsurf,
    Cline,
    KiloCode,
    Kiro,
    GeminiCli,
    CopilotCli,
    FactoryDroid,
}

#[derive(Debug, Subcommand)]
pub enum McpSubcommand {
    /// Install or remove qdx MCP server configuration for a local coding agent.
    Install {
        /// Target coding agent client (e.g. `claude-code`, `codex`, `antigravity`, `opencode`, `cursor`).
        client: McpClientArg,
        /// Remove the qdx entry instead of installing it.
        #[arg(long)]
        remove: bool,
        /// Endpoint transport written into the client configuration (`stdio` or `http`).
        #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
        transport: McpTransportArg,
        /// HTTP port used when `--transport http` is selected.
        #[arg(long, default_value_t = DEFAULT_MCP_PORT)]
        port: u16,
        /// Use HTTPS (`https://`) when `--transport http` is selected.
        #[arg(long)]
        tls: bool,
    },
}

#[derive(Debug, Args)]
pub struct McpArgs {
    #[command(subcommand)]
    pub action: Option<McpSubcommand>,
    /// Comma-separated allowlist of connection profile names to expose.
    #[arg(long, value_delimiter = ',')]
    pub connections: Vec<String>,
    /// Default max rows returned by `run_query` (capped at 1000).
    #[arg(long)]
    pub max_rows: Option<usize>,
    /// Query timeout in milliseconds (default 10000).
    #[arg(long)]
    pub timeout_ms: Option<u64>,
    /// MCP transport (`stdio` or `http`).
    #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
    pub transport: McpTransportArg,
    /// Bind address for Streamable HTTP transport (localhost 127.0.0.1:28430 by default).
    #[arg(long, default_value = "127.0.0.1:28430")]
    pub bind: SocketAddr,
    /// Enable self-signed TLS for remote Streamable HTTP MCP connections.
    #[arg(long)]
    pub tls: bool,
    /// Disable OS keychain auto-token rotation (reads QDX_MCP_ACCESS_TOKEN instead).
    #[arg(long)]
    pub no_auto_token: bool,
}

pub async fn run_cli(
    command: Commands,
    store: &Arc<ProfileStore>,
    manager: &Arc<ConnectionManager>,
) -> Result<()> {
    let mut stdout = io::stdout().lock();
    let interactive = io::stdin().is_terminal();
    run_cli_with_io(
        command,
        store,
        manager,
        &mut io::stdin().lock(),
        &mut stdout,
        interactive,
    )
    .await
}

pub async fn run_cli_with_io<R: Read, W: Write>(
    command: Commands,
    store: &Arc<ProfileStore>,
    manager: &Arc<ConnectionManager>,
    stdin: &mut R,
    stdout: &mut W,
    interactive: bool,
) -> Result<()> {
    match command {
        Commands::Connections { action } => match action {
            ConnectionsCmd::Add(args) => {
                let driver: DriverKind = args.driver.parse()?;
                let env: EnvironmentTag = args.env.parse()?;
                let tls_mode = args.tls.as_deref().map(str::parse::<TlsMode>).transpose()?;

                let raw_uri = if args.uri_stdin {
                    let mut buf = String::new();
                    stdin.read_to_string(&mut buf)?;
                    buf.trim().to_string()
                } else if let Some(u) = args.uri {
                    u
                } else {
                    return Err(QdxError::Config(
                        "provide --uri <URI> or --uri-stdin when adding a connection".into(),
                    ));
                };

                let readonly = if args.read_only {
                    Some(true)
                } else if args.allow_write {
                    Some(false)
                } else {
                    None
                };

                let profile = store.add_profile(AddProfileRequest {
                    name: args.name,
                    driver,
                    uri: SecretString::new(raw_uri),
                    env,
                    readonly,
                    show_all_databases: args.show_all_databases,
                    tls_mode,
                    replace: args.replace,
                })?;

                writeln!(
                    stdout,
                    "Saved profile '{}' ({}, env={}, readonly={}). Secret stored in OS keychain.",
                    profile.name,
                    profile.driver.display_name(),
                    profile.env,
                    profile.readonly
                )?;
                Ok(())
            }
            ConnectionsCmd::Import { source } => match source {
                ImportSource::Dbeaver {
                    dry_run,
                    no_passwords,
                    path,
                    replace,
                } => {
                    let discovery = discover_dbeaver_workspace(path.as_deref())?;
                    if dry_run {
                        return write_dbeaver_discovery(stdout, &discovery);
                    }
                    let selected_ids: Vec<String> = discovery
                        .candidates
                        .iter()
                        .filter(|c| c.driver_kind.is_some())
                        .map(|c| c.id.clone())
                        .collect();
                    let report = import_dbeaver_candidates(
                        store,
                        &discovery,
                        &selected_ids,
                        !no_passwords,
                        replace,
                    )?;
                    writeln!(
                        stdout,
                        "Imported {} connection(s) from DBeaver ({} skipped).",
                        report.imported.len(),
                        report.skipped.len()
                    )?;
                    for name in &report.imported {
                        writeln!(stdout, "  + {name}")?;
                    }
                    for (name, reason) in &report.skipped {
                        writeln!(stdout, "  - {name}: {reason}")?;
                    }
                    for warn in &report.warnings {
                        writeln!(stdout, "Warning: {warn}")?;
                    }
                    Ok(())
                }
            },
            ConnectionsCmd::List {
                format,
                local_only,
                remote,
            } => {
                let all = if local_only {
                    store.list_profiles()?
                } else if let Some(ref remote_name) = remote {
                    let _ = manager.sync_remote(remote_name).await?;
                    manager
                        .cached_remote_profiles()
                        .into_iter()
                        .filter(|p| {
                            p.remote
                                .as_ref()
                                .is_some_and(|r| &r.remote_name == remote_name)
                        })
                        .collect()
                } else {
                    manager.list_all_profiles(true).await?
                };
                let profiles: Vec<SanitizedProfile> =
                    all.iter().map(SanitizedProfile::from).collect();
                write_profiles(stdout, &profiles, format)
            }
            ConnectionsCmd::Remove { name } => {
                store.remove_profile(&name)?;
                manager.disconnect(&name).await;
                writeln!(stdout, "Removed profile '{name}'.")?;
                Ok(())
            }
            ConnectionsCmd::Test { name } => {
                let profile = manager.get_profile(&name).await?;
                let health = if profile.is_remote() {
                    let driver = manager.get_or_connect(&name).await?;
                    driver.health_check().await?
                } else {
                    let secret = store.resolve_secret(&name)?;
                    manager.test_profile(&profile, &secret).await?
                };
                writeln!(
                    stdout,
                    "Connected to '{}' ({}) in {} ms",
                    profile.name, health.driver_version, health.latency_ms
                )?;
                Ok(())
            }
            ConnectionsCmd::SetReadonly { name, enabled } => {
                let updated = store.set_readonly(&name, enabled)?;
                writeln!(
                    stdout,
                    "Profile '{}' readonly={}",
                    updated.name, updated.readonly
                )?;
                Ok(())
            }
        },
        Commands::Schema(args) => {
            let profile = manager.get_profile(&args.profile).await?;
            let driver = manager
                .get_or_connect_for_database(&args.profile, args.database.as_deref())
                .await?;
            if let Some(obj) = args.object {
                let default_db = args.database.as_deref().or(profile.database.as_deref());
                let (ns, name) = split_object_name(&obj, profile.driver, default_db);
                let schema = driver.describe_object(&ns, &name).await?;
                write_object_schema(stdout, &schema, args.format)
            } else {
                let tree = driver.introspect_schema().await?;
                write_schema_tree(stdout, &tree, args.format)
            }
        }
        Commands::Query(args) => {
            let profile = manager.get_profile(&args.profile).await?;
            let sql_or_mql = match args.query.as_deref() {
                None | Some("-") => {
                    let mut buf = String::new();
                    stdin.read_to_string(&mut buf)?;
                    buf
                }
                Some(q) => q.to_string(),
            };
            let policy = ExecutionPolicy::for_profile(
                &profile,
                args.allow_write,
                args.limit,
                args.timeout_ms,
            );
            let driver = manager
                .get_or_connect_for_database(&args.profile, args.database.as_deref())
                .await?;
            if args.explain {
                let plan = driver
                    .explain_query(&sql_or_mql, args.analyze, &policy)
                    .await?;
                write_explain_plan(stdout, &plan, args.format)
            } else {
                let results = driver.execute_query(&sql_or_mql, &policy).await?;
                if let Some(first) = results.first() {
                    let row_count = first.to_json_records().len();
                    let _ = HistoryStore::with_dir(store.config_dir()).record(
                        &args.profile,
                        profile.driver,
                        &sql_or_mql,
                        row_count,
                        first.elapsed_ms,
                    );
                }
                write_query_results(stdout, &results, args.format)
            }
        }
        Commands::Export(args) => {
            let profile = manager.get_profile(&args.profile).await?;
            let (ns, name) =
                split_object_name(&args.object, profile.driver, profile.database.as_deref());
            let policy = ExecutionPolicy::for_profile(&profile, false, Some(args.limit), None);
            let driver = manager.get_or_connect(&args.profile).await?;
            let result = driver
                .browse_object(
                    &BrowseRequest {
                        namespace: ns,
                        container: name,
                        filter: args.filter,
                        order_by: None,
                        limit: args.limit,
                        offset: 0,
                    },
                    &policy,
                )
                .await?;

            let fmt: OutputFormat = args.format.into();
            if let Some(path) = args.output {
                let mut file = File::create(&path)?;
                write_query_results(&mut file, &[result], fmt)?;
            } else {
                write_query_results(stdout, &[result], fmt)?;
            }
            Ok(())
        }
        Commands::Draft { action } => {
            let drafts = DraftStore::with_dir(store.config_dir());
            match action {
                DraftCmd::List { all, format } => {
                    let items = drafts.list(!all)?;
                    write_drafts(stdout, &items, format)
                }
                DraftCmd::Run { id, format, yes } => {
                    let draft = drafts.get(&id)?;
                    let profile = manager.get_profile(&draft.connection).await?;
                    if profile.readonly {
                        return Err(QdxError::ReadOnlyViolation(format!(
                            "connection '{}' is readonly; unlock it first before running draft '{}'",
                            profile.name, draft.id
                        )));
                    }

                    let param_map: HashMap<String, String> = draft
                        .params
                        .iter()
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    let rendered = substitute_named_params(&draft.query, &param_map);
                    let classification = classify_query(profile.driver, &rendered, profile.env);

                    if classification.risk != QueryRiskLevel::SafeRead && !yes {
                        if !interactive {
                            return Err(QdxError::ReadOnlyViolation(format!(
                                "draft '{}' is classified as {} and requires interactive confirmation (re-run in a terminal or pass --yes)",
                                draft.id,
                                classification.risk.label()
                            )));
                        }
                        writeln!(
                            stdout,
                            "Warning: draft '{}' targets '{}' ({}) [{}]",
                            draft.id,
                            profile.name,
                            profile.env,
                            classification.risk.label()
                        )?;
                        for h in &classification.hazards {
                            writeln!(stdout, "  - {}", h.message)?;
                        }
                        if classification.requires_typed_confirmation {
                            write!(stdout, "Type '{}' to confirm execution: ", profile.name)?;
                        } else {
                            write!(stdout, "Type 'yes' to confirm execution: ")?;
                        }
                        stdout.flush()?;
                        let line = read_line_from_reader(stdin)?;
                        let expected = if classification.requires_typed_confirmation {
                            profile.name.as_str()
                        } else {
                            "yes"
                        };
                        if line.trim() != expected {
                            return Err(QdxError::ReadOnlyViolation(
                                "confirmation cancelled or did not match".into(),
                            ));
                        }
                    }

                    let policy = ExecutionPolicy::for_profile(&profile, true, None, None);
                    let driver = manager.get_or_connect(&profile.name).await?;
                    let results = driver.execute_query(&rendered, &policy).await?;
                    let _ = drafts.set_status(&draft.id, DraftStatus::Executed);
                    if let Some(first) = results.first() {
                        let row_count = first.to_json_records().len();
                        let _ = HistoryStore::with_dir(store.config_dir()).record(
                            &profile.name,
                            profile.driver,
                            &rendered,
                            row_count,
                            first.elapsed_ms,
                        );
                    }
                    write_query_results(stdout, &results, format)
                }
            }
        }
        Commands::Mcp(_) | Commands::Serve(_) => Err(QdxError::Config(
            "MCP and Serve subcommands must be launched from the root qdx binary".into(),
        )),
        Commands::ApiKeys { action } => {
            let key_store = ApiKeyStore::with_dir(store.config_dir());
            match action {
                ApiKeysCmd::Create {
                    label,
                    id,
                    connections,
                    allow_write,
                    max_rows,
                    timeout_ms,
                    expires_at,
                    format,
                } => {
                    let parsed_exp = expires_at
                        .as_deref()
                        .map(|raw| {
                            DateTime::parse_from_rfc3339(raw.trim())
                                .map(|dt| dt.with_timezone(&Utc))
                                .map_err(|err| {
                                    QdxError::Config(format!(
                                        "invalid --expires-at RFC-3339 timestamp '{raw}': {err}"
                                    ))
                                })
                        })
                        .transpose()?;
                    let created = key_store.create(CreateApiKeyRequest {
                        id,
                        label,
                        connections,
                        allow_write,
                        max_rows,
                        timeout_ms,
                        expires_at: parsed_exp,
                    })?;
                    write_created_api_key(stdout, &created, format)
                }
                ApiKeysCmd::List { format } => {
                    let keys = key_store.list()?;
                    write_api_keys(stdout, &keys, format)
                }
                ApiKeysCmd::Update {
                    id,
                    label,
                    connections,
                    allow_write,
                    enabled,
                    max_rows,
                    timeout_ms,
                } => {
                    let updated = key_store.update(
                        &id,
                        UpdateApiKeyRequest {
                            label,
                            connections,
                            allow_write,
                            max_rows: max_rows.map(Some),
                            timeout_ms: timeout_ms.map(Some),
                            enabled,
                            expires_at: None,
                        },
                    )?;
                    writeln!(
                        stdout,
                        "Updated API key '{}' (enabled={}, allow_write={}, connections={}).",
                        updated.id,
                        updated.enabled,
                        updated.allow_write,
                        updated.connections.join(",")
                    )?;
                    Ok(())
                }
                ApiKeysCmd::Revoke { id } => {
                    key_store.revoke(&id)?;
                    writeln!(stdout, "Revoked API key '{id}'.")?;
                    Ok(())
                }
                ApiKeysCmd::Hash => {
                    let mut buf = String::new();
                    stdin.read_to_string(&mut buf)?;
                    let trimmed = buf.trim();
                    if trimmed.is_empty() {
                        return Err(QdxError::Config(
                            "no API key provided on stdin to hash".into(),
                        ));
                    }
                    writeln!(stdout, "{}", hash_api_key(trimmed))?;
                    Ok(())
                }
            }
        }
        Commands::Remotes { action } => {
            let owned_store;
            let remote_store = if let Some(rs) = manager.remote_store() {
                rs.as_ref()
            } else {
                owned_store = RemoteHostStore::with_path_and_secrets(
                    store.config_dir().join("remotes.yaml"),
                    store.secret_store().clone(),
                );
                &owned_store
            };

            match action {
                RemotesCmd::Add {
                    name,
                    url,
                    api_key_stdin,
                    api_key_env,
                    ca_cert,
                    insecure_skip_verify,
                    replace,
                } => {
                    let api_key = if api_key_stdin {
                        let mut buf = String::new();
                        stdin.read_to_string(&mut buf)?;
                        let trimmed = buf.trim().to_string();
                        if trimmed.is_empty() {
                            return Err(QdxError::Config(
                                "no API key provided on stdin for --api-key-stdin".into(),
                            ));
                        }
                        Some(SecretString::new(trimmed))
                    } else {
                        None
                    };

                    let added = remote_store.add_remote(AddRemoteHostRequest {
                        name: name.clone(),
                        url,
                        api_key,
                        api_key_env,
                        ca_cert_path: ca_cert,
                        insecure_skip_verify,
                        replace,
                    })?;

                    writeln!(
                        stdout,
                        "Saved remote host '{}' ({}).",
                        added.name, added.url
                    )?;
                    if manager.remote_store().is_some() {
                        match manager.sync_remote(&added.name).await {
                            Ok(res) => {
                                writeln!(
                                    stdout,
                                    "Discovered {} connection(s) in {} ms:",
                                    res.connections.len(),
                                    res.latency_ms
                                )?;
                                for c in &res.connections {
                                    writeln!(
                                        stdout,
                                        "  - {}/{} ({}, env={}, readonly={})",
                                        added.name,
                                        c.name,
                                        c.driver.display_name(),
                                        c.env,
                                        c.readonly
                                    )?;
                                }
                            }
                            Err(err) => {
                                writeln!(
                                    stdout,
                                    "Warning: remote saved, but initial discovery failed: {err}"
                                )?;
                            }
                        }
                    }
                    Ok(())
                }
                RemotesCmd::List { format } => {
                    let remotes = remote_store.list_remotes()?;
                    write_remotes(stdout, &remotes, format)
                }
                RemotesCmd::Test { name } => {
                    let res = manager.sync_remote(&name).await?;
                    write_remote_sync_results(stdout, &[res], SimpleFormat::Table)
                }
                RemotesCmd::Sync { name, format } => {
                    let results = if let Some(n) = name {
                        vec![manager.sync_remote(&n).await?]
                    } else {
                        manager.sync_remotes().await
                    };
                    write_remote_sync_results(stdout, &results, format)
                }
                RemotesCmd::Remove { name } => {
                    remote_store.remove_remote(&name)?;
                    manager.disconnect_remote(&name).await;
                    writeln!(stdout, "Removed remote host '{name}'.")?;
                    Ok(())
                }
                RemotesCmd::Import { file, replace } => {
                    let yaml = std::fs::read_to_string(&file)?;
                    let imported = remote_store.import_yaml(&yaml, replace)?;
                    writeln!(
                        stdout,
                        "Imported {} remote host(s) into {}.",
                        imported.len(),
                        remote_store.manifest_path().display()
                    )?;
                    Ok(())
                }
                RemotesCmd::Export { output } => {
                    let yaml = remote_store.export_yaml()?;
                    if let Some(path) = output {
                        std::fs::write(&path, yaml.as_bytes())?;
                        writeln!(stdout, "Exported remotes YAML to {}.", path.display())?;
                    } else {
                        write!(stdout, "{yaml}")?;
                    }
                    Ok(())
                }
            }
        }
    }
}

/// Splits `"schema.table"` or `"db.collection"` into `(namespace, object)`,
/// defaulting to `"public"` for PostgreSQL or the profile's default DB for MongoDB.
#[must_use]
pub fn split_object_name(
    object: &str,
    driver: DriverKind,
    default_db: Option<&str>,
) -> (String, String) {
    if let Some((ns, name)) = object.split_once('.') {
        (ns.to_string(), name.to_string())
    } else {
        let default_ns = match driver {
            DriverKind::Postgres => "public".to_string(),
            DriverKind::Mongo => default_db.unwrap_or("test").to_string(),
        };
        (default_ns, object.to_string())
    }
}

/// Reads a single line (up to `\n` or EOF) from an arbitrary `Read` stream so interactive
/// terminal confirmations submit immediately on Enter without waiting for EOF.
fn read_line_from_reader<R: Read>(reader: &mut R) -> io::Result<String> {
    let mut bytes = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                bytes.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;
    use qdx_core::{
        ColumnMeta, DataValue, DriverRegistry, MemorySecretStore, QueryResult, QueryResultKind,
        TabularResult,
    };
    use std::io::Cursor;
    use tempfile::TempDir;

    #[test]
    fn parses_cli_subcommands() {
        let cli = Cli::try_parse_from([
            "qdx", "query", "prod-pg", "SELECT 1", "--format", "jsonl", "--limit", "25",
        ])
        .unwrap();
        assert!(matches!(cli.command, Some(Commands::Query(_))));

        let mcp = Cli::try_parse_from([
            "qdx",
            "mcp",
            "--connections",
            "local-pg,local-mongo",
            "--tls",
        ])
        .unwrap();
        if let Some(Commands::Mcp(args)) = mcp.command {
            assert_eq!(args.connections, vec!["local-pg", "local-mongo"]);
            assert!(args.tls);
            assert_eq!(args.bind.port(), 28430);
        } else {
            panic!("expected Mcp subcommand");
        }

        let install = Cli::try_parse_from(["qdx", "mcp", "install", "claude-code"]).unwrap();
        assert!(matches!(
            install.command,
            Some(Commands::Mcp(McpArgs {
                action: Some(McpSubcommand::Install {
                    client: McpClientArg::ClaudeCode,
                    remove: false,
                    ..
                }),
                ..
            }))
        ));
    }

    #[tokio::test]
    async fn draft_run_fails_exit_3_non_interactively_and_dbeaver_dry_run_works() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            secrets,
        ));
        store
            .add_profile(AddProfileRequest {
                name: "dev-pg".into(),
                driver: DriverKind::Postgres,
                uri: SecretString::new("postgres://dev:pw@localhost:5432/app"),
                env: EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: None,
                replace: false,
            })
            .unwrap();
        let profile = store.get_profile("dev-pg").unwrap();
        let drafts = DraftStore::with_dir(dir.path());
        let draft = drafts
            .create(
                &profile,
                qdx_core::CreateDraftRequest {
                    title: "Dangerous drop".into(),
                    query: "DROP TABLE logs".into(),
                    params: Default::default(),
                    rationale: "cleanup".into(),
                },
            )
            .unwrap();

        let manager = Arc::new(ConnectionManager::new(
            store.clone(),
            Arc::new(DriverRegistry::new()),
        ));

        let mut list_out = Vec::new();
        run_cli_with_io(
            Commands::Draft {
                action: DraftCmd::List {
                    all: false,
                    format: OutputFormat::Json,
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut list_out,
            false,
        )
        .await
        .unwrap();
        assert!(String::from_utf8(list_out).unwrap().contains(&draft.id));

        let err = run_cli_with_io(
            Commands::Draft {
                action: DraftCmd::Run {
                    id: draft.id,
                    format: OutputFormat::Table,
                    yes: false,
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut Vec::new(),
            false,
        )
        .await
        .unwrap_err();
        assert_eq!(err.exit_code(), 3);
    }

    #[tokio::test]
    async fn connections_add_list_remove_never_exposes_secrets() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("profiles.toml"),
            secrets,
        ));
        let manager = Arc::new(ConnectionManager::new(
            store.clone(),
            Arc::new(DriverRegistry::new()),
        ));

        let mut out = Vec::new();
        let mut stdin = Cursor::new(b"postgres://app:very_secret_pw@db.internal:5432/app\n");
        run_cli_with_io(
            Commands::Connections {
                action: ConnectionsCmd::Add(AddConnectionArgs {
                    name: "prod-pg".into(),
                    driver: "postgres".into(),
                    uri: None,
                    uri_stdin: true,
                    read_only: false,
                    allow_write: false,
                    env: "prod".into(),
                    tls: None,
                    replace: false,
                    show_all_databases: false,
                }),
            },
            &store,
            &manager,
            &mut stdin,
            &mut out,
            false,
        )
        .await
        .unwrap();

        let add_text = String::from_utf8(out).unwrap();
        assert!(!add_text.contains("very_secret_pw"));
        assert!(add_text.contains("readonly=true"));

        let mut list_out = Vec::new();
        run_cli_with_io(
            Commands::Connections {
                action: ConnectionsCmd::List {
                    format: OutputFormat::Json,
                    local_only: false,
                    remote: None,
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut list_out,
            false,
        )
        .await
        .unwrap();
        let list_text = String::from_utf8(list_out).unwrap();
        assert!(!list_text.contains("very_secret_pw"));
        assert!(list_text.contains("prod-pg"));
    }

    #[test]
    fn formats_query_results_as_table_json_jsonl_and_csv() {
        let result = QueryResult {
            statement_index: 0,
            elapsed_ms: 4,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    ColumnMeta {
                        name: "id".into(),
                        data_type: "int8".into(),
                        nullable: false,
                        is_primary_key: true,
                    },
                    ColumnMeta {
                        name: "email".into(),
                        data_type: "text".into(),
                        nullable: false,
                        is_primary_key: false,
                    },
                ],
                rows: vec![vec![
                    DataValue::Int(1),
                    DataValue::String("ada@example.com".into()),
                ]],
                total_rows: Some(1),
                truncated: false,
            }),
            warnings: Vec::new(),
        };

        for fmt in [
            OutputFormat::Table,
            OutputFormat::Json,
            OutputFormat::Jsonl,
            OutputFormat::Csv,
        ] {
            let mut buf = Vec::new();
            write_query_results(&mut buf, std::slice::from_ref(&result), fmt).unwrap();
            let s = String::from_utf8(buf).unwrap();
            assert!(s.contains("ada@example.com"));
        }
    }

    #[test]
    fn read_line_from_reader_stops_at_newline_without_eof() {
        let mut cursor = Cursor::new(b"prod-pg\nSELECT 1\n");
        let first = read_line_from_reader(&mut cursor).unwrap();
        assert_eq!(first, "prod-pg\n");
        let second = read_line_from_reader(&mut cursor).unwrap();
        assert_eq!(second, "SELECT 1\n");
    }

    #[test]
    fn parses_serve_api_keys_and_remotes_subcommands() {
        let serve = Cli::try_parse_from([
            "qdx",
            "serve",
            "--config",
            "/tmp/qdx-server.yaml",
            "--check",
            "--tls",
            "--tls-san",
            "db.internal",
        ])
        .unwrap();
        assert!(matches!(
            serve.command,
            Some(Commands::Serve(ServeArgs {
                check: true,
                tls: true,
                ..
            }))
        ));

        let create_key = Cli::try_parse_from([
            "qdx",
            "api-keys",
            "create",
            "--label",
            "CI Runner",
            "--connections",
            "prod-pg,staging-mongo",
            "--allow-write",
            "--format",
            "yaml",
        ])
        .unwrap();
        assert!(matches!(
            create_key.command,
            Some(Commands::ApiKeys {
                action: ApiKeysCmd::Create {
                    allow_write: true,
                    format: SimpleFormat::Yaml,
                    ..
                }
            })
        ));

        let add_remote = Cli::try_parse_from([
            "qdx",
            "remotes",
            "add",
            "bastion",
            "--url",
            "https://bastion.internal:28431",
            "--api-key-env",
            "QDX_KEY",
        ])
        .unwrap();
        assert!(matches!(
            add_remote.command,
            Some(Commands::Remotes {
                action: RemotesCmd::Add { .. }
            })
        ));
    }

    #[tokio::test]
    async fn cli_api_keys_and_remotes_lifecycle_works() {
        let dir = TempDir::new().unwrap();
        let secrets = Arc::new(MemorySecretStore::new());
        let store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.path().join("connections.toml"),
            secrets.clone(),
        ));
        let remote_store = Arc::new(RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets,
        ));
        let manager = Arc::new(ConnectionManager::new(
            store.clone(),
            Arc::new(DriverRegistry::new()),
        ));
        let _ = remote_store;

        let mut out = Vec::new();
        run_cli_with_io(
            Commands::ApiKeys {
                action: ApiKeysCmd::Create {
                    label: "Laptop".into(),
                    id: Some("laptop".into()),
                    connections: vec!["local-pg".into()],
                    allow_write: true,
                    max_rows: Some(250),
                    timeout_ms: None,
                    expires_at: None,
                    format: SimpleFormat::Json,
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut out,
            false,
        )
        .await
        .unwrap();
        let created_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let raw_key = created_json["api_key"].as_str().unwrap().to_string();
        assert!(raw_key.starts_with("qdx_ak_"));

        let mut hash_out = Vec::new();
        run_cli_with_io(
            Commands::ApiKeys {
                action: ApiKeysCmd::Hash,
            },
            &store,
            &manager,
            &mut Cursor::new(raw_key.as_bytes()),
            &mut hash_out,
            false,
        )
        .await
        .unwrap();
        assert_eq!(
            String::from_utf8(hash_out).unwrap().trim(),
            created_json["key_sha256"].as_str().unwrap()
        );

        let mut list_out = Vec::new();
        run_cli_with_io(
            Commands::ApiKeys {
                action: ApiKeysCmd::List {
                    format: SimpleFormat::Yaml,
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut list_out,
            false,
        )
        .await
        .unwrap();
        let list_yaml = String::from_utf8(list_out).unwrap();
        assert!(list_yaml.contains("laptop"));
        assert!(!list_yaml.contains(&raw_key));

        run_cli_with_io(
            Commands::ApiKeys {
                action: ApiKeysCmd::Revoke {
                    id: "laptop".into(),
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut Vec::new(),
            false,
        )
        .await
        .unwrap();

        let mut rem_out = Vec::new();
        run_cli_with_io(
            Commands::Remotes {
                action: RemotesCmd::Add {
                    name: "prod".into(),
                    url: "https://prod.internal:28431".into(),
                    api_key_stdin: true,
                    api_key_env: None,
                    ca_cert: None,
                    insecure_skip_verify: false,
                    replace: false,
                },
            },
            &store,
            &manager,
            &mut Cursor::new(b"qdx_ak_demo_secret\n"),
            &mut rem_out,
            false,
        )
        .await
        .unwrap();
        assert!(String::from_utf8(rem_out).unwrap().contains("Saved remote host 'prod'"));

        let mut exp_out = Vec::new();
        run_cli_with_io(
            Commands::Remotes {
                action: RemotesCmd::Export { output: None },
            },
            &store,
            &manager,
            &mut Cursor::new(b""),
            &mut exp_out,
            false,
        )
        .await
        .unwrap();
        let exported = String::from_utf8(exp_out).unwrap();
        assert!(exported.contains("prod:"));
        assert!(!exported.contains("qdx_ak_demo_secret"));
    }
}
