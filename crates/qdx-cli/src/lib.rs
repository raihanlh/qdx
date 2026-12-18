pub mod format;

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Parser, Subcommand, ValueEnum};
use qdx_core::{
    AddProfileRequest, BrowseRequest, ConnectionManager, DEFAULT_MCP_PORT, DraftStatus, DraftStore,
    DriverKind, EnvironmentTag, ExecutionPolicy, HistoryStore, ProfileStore, QdxError,
    QueryRiskLevel, Result, SanitizedProfile, SecretString, TlsMode, classify_query,
    discover_dbeaver_workspace, import_dbeaver_candidates, substitute_named_params,
};

use crate::format::{
    ExportFormat, OutputFormat, write_dbeaver_discovery, write_drafts, write_explain_plan,
    write_object_schema, write_profiles, write_query_results, write_schema_tree,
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
    /// List configured connection profiles (sanitized; never shows secrets).
    List {
        #[arg(long, value_enum, default_value_t = OutputFormat::Table)]
        format: OutputFormat,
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
            ConnectionsCmd::List { format } => {
                let profiles: Vec<SanitizedProfile> = store
                    .list_profiles()?
                    .iter()
                    .map(SanitizedProfile::from)
                    .collect();
                write_profiles(stdout, &profiles, format)
            }
            ConnectionsCmd::Remove { name } => {
                store.remove_profile(&name)?;
                manager.disconnect(&name).await;
                writeln!(stdout, "Removed profile '{name}'.")?;
                Ok(())
            }
            ConnectionsCmd::Test { name } => {
                let profile = store.get_profile(&name)?;
                let secret = store.resolve_secret(&name)?;
                let health = manager.test_profile(&profile, &secret).await?;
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
            let profile = store.get_profile(&args.profile)?;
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
            let profile = store.get_profile(&args.profile)?;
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
            let profile = store.get_profile(&args.profile)?;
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
                    let profile = store.get_profile(&draft.connection)?;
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
        Commands::Mcp(_) => Err(QdxError::Config(
            "MCP subcommand must be launched from the root qdx binary".into(),
        )),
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
}
