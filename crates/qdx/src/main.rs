use std::sync::Arc;

use clap::Parser;
use qdx_cli::{Cli, Commands, McpClientArg, McpSubcommand, McpTransportArg};
use qdx_core::{ConnectionManager, DriverRegistry, ProfileStore};
use qdx_mcp::{
    McpServerConfig, McpTransport, current_mcp_bearer_token,
    installer::{
        McpClientEndpoint, McpClientTarget, install_client, remove_client, resolve_qdx_command,
    },
    run_mcp_server,
};
use qdx_mongo::MongoDriverFactory;
use qdx_pg::PgDriverFactory;

fn build_core() -> anyhow::Result<(Arc<ProfileStore>, Arc<ConnectionManager>)> {
    let store = Arc::new(ProfileStore::default_store()?);
    let mut registry = DriverRegistry::new();
    registry.register(Arc::new(PgDriverFactory::new()));
    registry.register(Arc::new(MongoDriverFactory::new()));
    let manager = Arc::new(ConnectionManager::new(store.clone(), Arc::new(registry)));
    Ok((store, manager))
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

    let (store, manager) = match build_core() {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    };

    match cli.command {
        None => {
            if let Err(err) = qdx_ui::run_desktop(store, manager) {
                eprintln!("error: {err}");
                std::process::exit(1);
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
            let rt = match tokio::runtime::Runtime::new() {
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
