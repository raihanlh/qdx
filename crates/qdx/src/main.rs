use std::sync::Arc;

use clap::Parser;
use qdx_cli::{
    Cli, Commands, McpClientArg, McpSubcommand, McpTransportArg, ServeArgs, ServeSubcommand,
};
use qdx_core::{
    ApiKeyStore, ConnectionManager, DriverRegistry, ProfileStore, QdxError, RemoteHostStore,
};
use qdx_mcp::{
    McpServerConfig, McpTransport, current_mcp_bearer_token,
    installer::{
        McpClientEndpoint, McpClientTarget, install_client, remove_client, resolve_qdx_command,
    },
    run_mcp_server,
};
use qdx_mongo::MongoDriverFactory;
use qdx_pg::PgDriverFactory;
use qdx_remote::{
    HttpRemoteConnector, RemoteServerConfig, TlsConfig, build_runtime_from_yaml, load_server_yaml,
    probe_healthz, run_remote_api_server, starter_server_yaml,
};

fn build_registry() -> Arc<DriverRegistry> {
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(PgDriverFactory::new()));
    registry.register(Arc::new(MongoDriverFactory::new()));
    Arc::new(registry)
}

fn build_core() -> anyhow::Result<(Arc<ProfileStore>, Arc<ConnectionManager>)> {
    let store = Arc::new(ProfileStore::default_store()?);
    let registry = build_registry();
    let remote_store = Arc::new(RemoteHostStore::default_store(store.secret_store().clone())?);
    let manager = Arc::new(
        ConnectionManager::new(store.clone(), registry)
            .with_remotes(remote_store, Arc::new(HttpRemoteConnector::new())),
    );
    Ok((store, manager))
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
                println!("ok ({})", health.version);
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
                allow_port_fallback: true,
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

fn main() {
    let cli = Cli::parse();

    if let Some(Commands::Serve(args)) = cli.command {
        if let Err(err) = run_serve(args) {
            let code = err.exit_code();
            eprintln!("error: {err}");
            std::process::exit(code);
        }
        return;
    }

    let (store, manager) = match build_core() {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    match cli.command {
        None => {
            #[cfg(feature = "desktop")]
            if let Err(err) = qdx_ui::run_desktop(store, manager) {
                eprintln!("error: {err}");
                std::process::exit(1);
            }
            #[cfg(not(feature = "desktop"))]
            {
                let _ = (store, manager);
                eprintln!(
                    "qdx was built in headless mode (without desktop UI). Run 'qdx --help' for CLI and server commands."
                );
                std::process::exit(2);
            }
        }
        Some(Commands::Mcp(args)) => {
            if let Some(McpSubcommand::Install {
                client,
                remove,
                transport,
                port,
                tls,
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
                            eprintln!("error: {err}");
                            std::process::exit(err.exit_code());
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
                    match install_client(target, &endpoint) {
                        Ok(path) => println!(
                            "Installed qdx MCP configuration for {} at {}",
                            target.display_name(),
                            path.display()
                        ),
                        Err(err) => {
                            eprintln!("error: {err}");
                            std::process::exit(err.exit_code());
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
                allow_port_fallback: true,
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
                eprintln!("error: {err}");
                std::process::exit(code);
            }
        }
        Some(other) => {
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
            if let Err(err) = rt.block_on(qdx_cli::run_cli(other, &store, &manager)) {
                let code = err.exit_code();
                eprintln!("error: {err}");
                std::process::exit(code);
            }
        }
    }
}
