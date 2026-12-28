use std::io::IsTerminal as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use qdx_cli::{
    Commands, McpClientArg, McpSubcommand, McpTransportArg, ServeArgs, ServeSubcommand,
    workspaces::WorkspaceContext,
};
use qdx_clickhouse::ClickHouseDriverFactory;
use qdx_core::{
    ApiKeyStore, ConnectionManager, DriverRegistry, ProfileStore, QdxError, RemoteHostStore,
    RestrictedKeySecretStore, SecretStore, WorkspaceConfig, WorkspaceKind, WorkspaceRegistry,
};
use qdx_duckdb::DuckDbDriverFactory;
use qdx_mcp::{
    McpServerConfig, McpTransport, current_mcp_bearer_token,
    installer::{
        InstallOptions, InstallOutcome, McpClientEndpoint, McpClientTarget,
        check_http_token_install, install_client_verified, remove_client, resolve_qdx_command,
    },
    run_mcp_server,
};
use qdx_mongo::MongoDriverFactory;
use qdx_mysql::MysqlDriverFactory;
use qdx_pg::PgDriverFactory;
use qdx_redis::RedisDriverFactory;
use qdx_remote::{
    HttpRemoteConnector, RemoteServerConfig, TlsConfig, build_runtime_from_yaml, load_server_yaml,
    probe_healthz, run_remote_api_server, starter_server_yaml,
};
use qdx_sqlite::SqliteDriverFactory;

fn build_registry() -> Arc<DriverRegistry> {
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(PgDriverFactory::new()));
    registry.register(Arc::new(MongoDriverFactory::new()));
    registry.register(Arc::new(RedisDriverFactory::new()));
    registry.register(Arc::new(SqliteDriverFactory::new()));
    registry.register(Arc::new(DuckDbDriverFactory::new()));
    registry.register(Arc::new(ClickHouseDriverFactory::new()));
    registry.register(Arc::new(MysqlDriverFactory::mysql()));
    registry.register(Arc::new(MysqlDriverFactory::mariadb()));
    Arc::new(registry)
}

/// Builds the root (default-workspace) profile store and connection manager.
/// Desktop launch MUST always receive the root instances so `WorkbenchView`
/// can resolve `workspaces.toml` and scope secrets per workspace without
/// double-wrapping `ScopedSecretStore`.
fn build_root_core() -> anyhow::Result<(Arc<ProfileStore>, Arc<ConnectionManager>)> {
    let store = Arc::new(ProfileStore::default_store()?);
    let remote_store = Arc::new(RemoteHostStore::default_store(store.secret_store().clone())?);
    let manager = ConnectionManager::new(store.clone(), build_registry())
        .with_remotes(remote_store, Arc::new(HttpRemoteConnector::new()));
    Ok((store, Arc::new(manager)))
}

fn build_core() -> anyhow::Result<(Arc<ProfileStore>, Arc<ConnectionManager>)> {
    let (store, manager, _) = build_core_for_workspace(None)?;
    Ok((store, manager))
}

/// Builds the profile store and connection manager for the requested workspace:
/// `workspace_override` (id or name) when given, the persisted active workspace
/// otherwise. The returned manager is bound to the workspace id (pool keys are
/// never shared between workspaces) and, for Remote workspaces, to exactly that
/// workspace's own remote host entry.
fn build_core_for_workspace(
    workspace_override: Option<&str>,
) -> anyhow::Result<(Arc<ProfileStore>, Arc<ConnectionManager>, WorkspaceConfig)> {
    let registry = WorkspaceRegistry::default_store()?;
    let ws = match workspace_override {
        Some(name) => registry.get(name)?,
        None => registry.active_workspace()?,
    };
    // The root secret store every workspace scopes its secrets against: the
    // default workspace's own encrypted vault (unchanged OS keychain ACLs).
    let root_secrets: Arc<dyn SecretStore> = Arc::new(ProfileStore::default_store()?)
        .secret_store()
        .clone();
    let store = Arc::new(registry.open_profile_store(&ws, root_secrets.clone())?);
    let paths = registry.paths_for(&ws)?;
    let mut manager = ConnectionManager::new(store.clone(), build_registry())
        .with_workspace_id(&ws.id)
        .with_remote_host_filter(ws.remote_host.clone());
    if let Some(remotes_path) = paths.remotes_path() {
        // Default/Remote read the root `remotes.yaml`; Remote gets a single-key
        // view restricted strictly to its bound host's `remote:<host>:api_key`.
        // Local/Folder use their own private manifest and scoped vault view.
        let remote_secrets: Arc<dyn SecretStore> = match ws.kind {
            WorkspaceKind::Default => root_secrets.clone(),
            WorkspaceKind::Remote => match ws.remote_host.as_deref() {
                Some(host) => Arc::new(RestrictedKeySecretStore::for_remote_host(
                    root_secrets.clone(),
                    host,
                )?),
                None => {
                    return Err(QdxError::Config(format!(
                        "remote workspace '{}' is missing its remote_host",
                        ws.id
                    ))
                    .into());
                }
            },
            _ => store.secret_store().clone(),
        };
        manager = manager.with_remotes(
            Arc::new(RemoteHostStore::with_path_and_secrets(
                remotes_path,
                remote_secrets,
            )),
            Arc::new(HttpRemoteConnector::new()),
        );
    }
    Ok((store, Arc::new(manager), ws))
}

fn run_serve(args: ServeArgs) -> qdx_core::Result<()> {
    if let Some(action) = args.action {
        match action {
            ServeSubcommand::Init { output } => {
                let template = starter_server_yaml();
                if let Some(path) = output {
                    if let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        std::fs::create_dir_all(parent)?;
                    }
                    std::fs::write(&path, template.as_bytes())?;
                    println!("Wrote starter server config to {}", path.display());
                } else {
                    print!("{template}");
                }
                return Ok(());
            }
            ServeSubcommand::Healthcheck {
                url,
                ca_cert,
                insecure_skip_verify,
                timeout_ms,
            } => {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(QdxError::Io)?;
                let health = rt.block_on(probe_healthz(
                    &url,
                    ca_cert.as_deref(),
                    insecure_skip_verify,
                    timeout_ms,
                ))?;
                // `version` is reported by whichever host answered the probe.
                println!(
                    "ok ({})",
                    qdx_cli::format::sanitize_terminal_text(&health.version)
                );
                return Ok(());
            }
        }
    }

    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let registry = build_registry();
    let (store, manager, server_config, exposed_count, static_keys) =
        if let Some(config_path) = args.config {
            let cfg = load_server_yaml(&config_path)?;
            let prepared = build_runtime_from_yaml(&cfg, registry, None)?;
            (
                prepared.store,
                prepared.manager,
                prepared.server_config,
                prepared.exposed_count,
                prepared.static_key_count,
            )
        } else {
            let tls = match (args.tls_cert, args.tls_key, args.tls) {
                (Some(cert_path), Some(key_path), _) => TlsConfig::CustomFiles {
                    cert_path,
                    key_path,
                },
                (None, None, true) => TlsConfig::AutoSelfSigned {
                    extra_sans: args.tls_sans,
                },
                (None, None, false) => TlsConfig::Disabled,
                _ => {
                    return Err(QdxError::Config(
                        "specify both --tls-cert and --tls-key, or omit both".into(),
                    ));
                }
            };
            let store = Arc::new(ProfileStore::default_store()?);
            let key_store = Arc::new(ApiKeyStore::with_dir(store.config_dir()));
            let local_profiles = store.list_profiles()?;
            let exposed_count = local_profiles
                .iter()
                .filter(|p| {
                    !p.is_remote()
                        && (args.connections.is_empty()
                            || args
                                .connections
                                .iter()
                                .any(|c| c == "*" || c == &p.name))
                })
                .count();
            let manager = Arc::new(ConnectionManager::new(store.clone(), registry));
            let cfg = RemoteServerConfig {
                bind: args.bind,
                tls,
                allow_insecure_http: args.allow_insecure_http,
                // Opt-in: a busy port is an error unless the operator explicitly accepts the
                // daemon moving (clients keep the configured URL and its bearer API key).
                allow_port_fallback: args.allow_port_fallback,
                exposed_connections: args.connections,
                default_max_rows: args.max_rows.max(1),
                default_timeout_ms: args.timeout_ms.max(100),
                static_api_keys: Vec::new(),
                dynamic_key_store: Some(key_store),
                config_dir: Some(store.config_dir().to_path_buf()),
            };
            (store, manager, cfg, exposed_count, 0)
        };

    if args.check {
        let dyn_keys = server_config
            .dynamic_key_store
            .as_ref()
            .and_then(|s| s.list().ok())
            .map_or(0, |v| v.len());
        println!(
            "Configuration valid: bind={}, tls={}, exposed_connections={}, api_keys={}",
            server_config.bind,
            !matches!(server_config.tls, TlsConfig::Disabled),
            exposed_count,
            static_keys + dyn_keys
        );
        return Ok(());
    }

    let threads = args
        .worker_threads
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(2, |n| n.get().min(4)))
        .max(1);
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .enable_all()
        .build()
        .map_err(QdxError::Io)?;
    rt.block_on(run_remote_api_server(server_config, store, manager))
}

fn map_client(c: McpClientArg) -> McpClientTarget {
    match c {
        McpClientArg::ClaudeCode => McpClientTarget::ClaudeCode,
        McpClientArg::Codex => McpClientTarget::Codex,
        McpClientArg::Antigravity => McpClientTarget::Antigravity,
        McpClientArg::OpenCode => McpClientTarget::OpenCode,
        McpClientArg::Cursor => McpClientTarget::Cursor,
        McpClientArg::VsCode => McpClientTarget::VsCode,
        McpClientArg::ClaudeDesktop => McpClientTarget::ClaudeDesktop,
        McpClientArg::Windsurf => McpClientTarget::Windsurf,
        McpClientArg::Cline => McpClientTarget::Cline,
        McpClientArg::KiloCode => McpClientTarget::KiloCode,
        McpClientArg::Kiro => McpClientTarget::Kiro,
        McpClientArg::GeminiCli => McpClientTarget::GeminiCli,
        McpClientArg::CopilotCli => McpClientTarget::CopilotCli,
        McpClientArg::FactoryDroid => McpClientTarget::FactoryDroid,
    }
}

/// The self-signed certificate the MCP daemon serves `--tls` with, which an `https` install is
/// verified against. This mirrors where [`qdx_mcp::tls::ensure_self_signed_tls_files_for`]
/// keeps it; nothing is generated here, because an install must not mint key material for a
/// daemon that may not be running at all.
fn daemon_tls_cert_path(config_dir: &Path) -> PathBuf {
    config_dir.join("tls").join("mcp-cert.pem")
}

/// Installs the qdx MCP entry into `target`'s configuration with every guard in place.
///
/// Unless `options` opts out, the installer refuses to embed the bearer token in a plaintext
/// `http://` entry, and only writes an HTTP entry once the qdx MCP daemon has answered at the
/// endpoint, so a client never sends its token to whatever else may sit at that address. An
/// `https` endpoint is verified against `ca_cert`, the daemon's own certificate
/// ([`daemon_tls_cert_path`]).
fn install_mcp_client(
    target: McpClientTarget,
    endpoint: &McpClientEndpoint,
    options: InstallOptions,
    ca_cert: Option<&Path>,
) -> qdx_core::Result<InstallOutcome> {
    // Purely local refusals come first, before a runtime is started or the client's home
    // directory is resolved.
    check_http_token_install(endpoint, options)?;
    // Without the certificate an `https` endpoint cannot be verified, and it only exists once
    // the daemon has served with `--tls`.
    if let Some(cert) = ca_cert
        && !cert.exists()
    {
        return Err(QdxError::Config(format!(
            "cannot verify the HTTPS MCP endpoint: the qdx MCP certificate '{}' does not exist \
             yet, so the daemon has not served with --tls; start it first (`qdx mcp \
             --transport http --tls`), or pass --allow-insecure-http to install without \
             verifying the endpoint",
            cert.display()
        )));
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(QdxError::Io)?;
    rt.block_on(install_client_verified(target, endpoint, options, ca_cert))
}

/// Formats a fatal error for stderr with terminal control characters escaped, so text chosen
/// by a remote host or database server (embedded in the error message) cannot smuggle escape
/// sequences into the operator's terminal. Line breaks are kept.
fn error_message(err: impl std::fmt::Display) -> String {
    format!(
        "error: {}",
        qdx_cli::format::sanitize_terminal_text(&err.to_string())
    )
}

/// Prints `err` through [`error_message`] and exits the process with `code`.
fn exit_with_error(err: impl std::fmt::Display, code: i32) -> ! {
    eprintln!("{}", error_message(err));
    std::process::exit(code);
}

const BUILD_FLAVOR: &str = if cfg!(feature = "desktop") {
    "desktop"
} else {
    "headless"
};

fn main() {
    if let Ok(exe) = std::env::current_exe() {
        qdx_core::cleanup_stale_windows_backup(&exe);
    }
    let build = qdx_core::BuildInfo::current(BUILD_FLAVOR);
    let cli = qdx_cli::parse_cli_with_version(&build.long_version());
    let workspace_override = cli.workspace.as_deref();

    if let Some(Commands::Serve(args)) = cli.command {
        // The server still serves the root config dir only; refuse instead of
        // silently ignoring a workspace the operator asked for.
        if workspace_override.is_some() {
            exit_with_error(
                QdxError::Config("`qdx serve` does not support --workspace yet".into()),
                2,
            );
        }
        if let Err(err) = run_serve(args) {
            let code = err.exit_code();
            exit_with_error(err, code);
        }
        return;
    }

    if cli.command.is_none() {
        // Desktop launch always receives the root store/manager; `WorkbenchView`
        // resolves `workspaces.toml` and opens the active workspace's scoped view.
        if let Some(target) = workspace_override {
            let registry = match WorkspaceRegistry::default_store() {
                Ok(reg) => reg,
                Err(err) => exit_with_error(err, 2),
            };
            if let Err(err) = registry.set_active(target) {
                exit_with_error(err, 2);
            }
        }
        let (store, manager) = match build_root_core() {
            Ok(pair) => pair,
            Err(err) => exit_with_error(err, 2),
        };
        #[cfg(feature = "desktop")]
        if let Err(err) = qdx_ui::run_desktop(store, manager) {
            exit_with_error(err, 1);
        }
        #[cfg(not(feature = "desktop"))]
        {
            let _ = (store, manager);
            eprintln!(
                "qdx was built in headless mode (without desktop UI). Run 'qdx --help' for CLI and server commands."
            );
            std::process::exit(2);
        }
        return;
    }

    let (store, manager) = if workspace_override.is_some() {
        match build_core_for_workspace(workspace_override) {
            Ok((store, manager, _)) => (store, manager),
            Err(err) => exit_with_error(err, 2),
        }
    } else {
        match build_core() {
            Ok(pair) => pair,
            Err(err) => exit_with_error(err, 2),
        }
    };

    match cli.command {
        None => unreachable!("handled above"),
        Some(Commands::Mcp(args)) => {
            if let Some(McpSubcommand::Install {
                client,
                remove,
                transport,
                port,
                tls,
                allow_insecure_http,
            }) = args.action
            {
                let target = map_client(client);
                if remove {
                    match remove_client(target) {
                        Ok(true) => println!(
                            "Removed qdx MCP configuration from {}.",
                            target.display_name()
                        ),
                        Ok(false) => {
                            println!("qdx MCP was not configured in {}.", target.display_name())
                        }
                        Err(err) => {
                            let code = err.exit_code();
                            exit_with_error(err, code);
                        }
                    }
                } else {
                    let endpoint = match transport {
                        McpTransportArg::Stdio => McpClientEndpoint::Stdio {
                            command: resolve_qdx_command(),
                            args: vec!["mcp".into()],
                        },
                        McpTransportArg::Http => {
                            let scheme = if tls { "https" } else { "http" };
                            let bearer_token = current_mcp_bearer_token(&store, true)
                                .map(|s| s.expose().to_string());
                            McpClientEndpoint::Http {
                                url: format!("{scheme}://127.0.0.1:{port}/mcp"),
                                bearer_token,
                            }
                        }
                    };
                    // The guards stay on unless the operator opts out: the bearer token is
                    // never written into a plaintext `http://` entry, and an HTTP entry is
                    // only written once the qdx MCP daemon has answered at the endpoint.
                    let options = InstallOptions { allow_insecure_http };
                    // A `--transport http --tls` endpoint is verified against the daemon's own
                    // certificate; the opt-out skips that verification, so none is needed then.
                    let is_http = matches!(endpoint, McpClientEndpoint::Http { .. });
                    let ca_cert = (!allow_insecure_http && is_http && tls)
                        .then(|| daemon_tls_cert_path(store.config_dir()));
                    match install_mcp_client(target, &endpoint, options, ca_cert.as_deref()) {
                        Ok(outcome) => {
                            println!(
                                "Installed qdx MCP configuration for {} at {}",
                                target.display_name(),
                                outcome.path.display()
                            );
                            if allow_insecure_http && is_http {
                                eprintln!(
                                    "warning: the HTTP endpoint was installed without checking \
                                     that the qdx MCP daemon answers at it (--allow-insecure-http)"
                                );
                            }
                            // Warnings (e.g. a plaintext bearer token copy in the client
                            // config) go to stderr so stdout stays parseable.
                            for notice in &outcome.notices {
                                eprintln!("warning: {notice}");
                            }
                        }
                        Err(err) => {
                            let code = err.exit_code();
                            exit_with_error(err, code);
                        }
                    }
                }
                return;
            }

            // Strictly log to stderr so stdout remains clean for MCP JSON-RPC frames.
            tracing_subscriber::fmt()
                .with_writer(std::io::stderr)
                .with_env_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                )
                .init();

            let transport = match args.transport {
                McpTransportArg::Stdio => McpTransport::Stdio,
                McpTransportArg::Http => McpTransport::StreamableHttp {
                    bind: args.bind,
                    tls: args.tls,
                },
            };
            let config = McpServerConfig {
                connections: args.connections,
                default_max_rows: args.max_rows,
                default_timeout_ms: args.timeout_ms,
                auto_generate_token: !args.no_auto_token,
                // Opt-in: installed client configs carry the configured port plus the bearer
                // token, so a busy port is an error instead of silently moving the daemon.
                allow_port_fallback: args.allow_port_fallback,
                // Extra names for the self-signed certificate (`--tls-san`), passed through as
                // supplied: the daemon splits comma lists, validates every name and refuses to
                // start on an invalid one.
                tls_sans: args.tls_sans,
                transport,
            };

            let rt = match tokio::runtime::Runtime::new() {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error starting runtime: {err}");
                    std::process::exit(1);
                }
            };
            if let Err(err) = rt.block_on(run_mcp_server(config, store, manager)) {
                let code = err.exit_code();
                exit_with_error(err, code);
            }
        }
        Some(other) => {
            let show_update_notice = !matches!(other, Commands::Update(_));
            // Workspace-aware commands (`qdx api`, `qdx workspaces`) resolve
            // their stores through this context, keeping every command in the
            // same workspace the core above was built for.
            let workspace_context = match WorkspaceContext::resolve(workspace_override) {
                Ok(ctx) => Some(ctx),
                Err(err) => exit_with_error(err, 2),
            };
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    eprintln!("error starting runtime: {err}");
                    std::process::exit(1);
                }
            };
            if let Err(err) = rt.block_on(qdx_cli::run_cli_with_build(
                other,
                &store,
                &manager,
                workspace_context.as_ref(),
                &build,
            )) {
                let code = err.exit_code();
                exit_with_error(err, code);
            }
            if show_update_notice
                && std::io::stderr().is_terminal()
                && let Some(notice) = qdx_cli::cached_update_notice(store.config_dir(), &build)
            {
                eprintln!("{notice}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_message_escapes_terminal_control_sequences_from_remote_text() {
        // A remote host or database server can choose the text embedded in an error.
        let err = QdxError::Query(
            "remote said: \x1b[2Kforged\x1b]52;c;ZXZpbA==\x07 next\rline".to_string(),
        );
        assert_eq!(
            error_message(err),
            r"error: query error: remote said: \x1b[2Kforged\x1b]52;c;ZXZpbA==\x07 next\x0dline"
        );
        // Benign text, including line breaks, is unchanged.
        assert_eq!(error_message("plain\nmulti-line"), "error: plain\nmulti-line");
    }

    #[test]
    fn install_refuses_a_plaintext_bearer_token_unless_opted_in() {
        let endpoint = McpClientEndpoint::Http {
            url: "http://127.0.0.1:28430/mcp".into(),
            bearer_token: Some("qdx_token".into()),
        };
        // Refused on purely local grounds: no runtime starts, nothing is resolved or written.
        let err = install_mcp_client(
            McpClientTarget::ClaudeCode,
            &endpoint,
            InstallOptions::default(),
            None,
        )
        .expect_err("a plaintext bearer token entry must be refused by default");
        let message = err.to_string();
        assert!(message.contains("--transport stdio"), "{message}");
        assert!(message.contains("--tls"), "{message}");
        assert!(message.contains("--allow-insecure-http"), "{message}");
    }

    #[test]
    fn install_refuses_an_https_endpoint_it_cannot_verify() {
        let endpoint = McpClientEndpoint::Http {
            url: "https://127.0.0.1:28430/mcp".into(),
            bearer_token: Some("qdx_token".into()),
        };
        // The daemon writes its certificate under the config directory when it first serves
        // with `--tls`; an install never generates one itself.
        let config_dir = std::env::temp_dir().join("qdx-mcp-install-test-no-such-config-dir");
        let cert = daemon_tls_cert_path(&config_dir);
        assert_eq!(cert, config_dir.join("tls").join("mcp-cert.pem"));
        let err = install_mcp_client(
            McpClientTarget::ClaudeCode,
            &endpoint,
            InstallOptions::default(),
            Some(&cert),
        )
        .expect_err("an https entry must be refused while the daemon certificate is missing");
        let message = err.to_string();
        assert!(message.contains("has not served with --tls"), "{message}");
        assert!(message.contains("--allow-insecure-http"), "{message}");
    }
}
