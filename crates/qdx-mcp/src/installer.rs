use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use qdx_core::{QdxError, Result, write_private_file};
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls::is_valid_dns_name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpConfigFormat {
    JsonMcpServers,
    CodexToml,
    OpenCodeJson,
    VsCodeJson,
}

impl McpConfigFormat {
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::JsonMcpServers => "Standard JSON",
            Self::CodexToml => "Codex TOML",
            Self::OpenCodeJson => "OpenCode",
            Self::VsCodeJson => "VS Code",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpClientTarget {
    ClaudeCode,
    Codex,
    Antigravity,
    OpenCode,
    Cursor,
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

impl McpClientTarget {
    #[must_use]
    pub fn primary() -> &'static [Self] {
        &[
            Self::ClaudeCode,
            Self::Codex,
            Self::Antigravity,
            Self::OpenCode,
            Self::Cursor,
        ]
    }

    #[must_use]
    pub fn secondary() -> &'static [Self] {
        &[
            Self::VsCode,
            Self::ClaudeDesktop,
            Self::Windsurf,
            Self::Cline,
            Self::KiloCode,
            Self::Kiro,
            Self::GeminiCli,
            Self::CopilotCli,
            Self::FactoryDroid,
        ]
    }

    #[must_use]
    pub fn all() -> &'static [Self] {
        &[
            Self::ClaudeCode,
            Self::Codex,
            Self::Antigravity,
            Self::OpenCode,
            Self::Cursor,
            Self::VsCode,
            Self::ClaudeDesktop,
            Self::Windsurf,
            Self::Cline,
            Self::KiloCode,
            Self::Kiro,
            Self::GeminiCli,
            Self::CopilotCli,
            Self::FactoryDroid,
        ]
    }

    #[must_use]
    pub fn is_primary(&self) -> bool {
        matches!(
            self,
            Self::ClaudeCode | Self::Codex | Self::Antigravity | Self::OpenCode | Self::Cursor
        )
    }

    #[must_use]
    pub fn id(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::OpenCode => "opencode",
            Self::Cursor => "cursor",
            Self::VsCode => "vscode",
            Self::ClaudeDesktop => "claude-desktop",
            Self::Windsurf => "windsurf",
            Self::Cline => "cline",
            Self::KiloCode => "kilo-code",
            Self::Kiro => "kiro",
            Self::GeminiCli => "gemini-cli",
            Self::CopilotCli => "copilot-cli",
            Self::FactoryDroid => "factory-droid",
        }
    }

    #[must_use]
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::Antigravity => "Antigravity",
            Self::OpenCode => "OpenCode",
            Self::Cursor => "Cursor",
            Self::VsCode => "VS Code (GitHub Copilot)",
            Self::ClaudeDesktop => "Claude Desktop",
            Self::Windsurf => "Windsurf",
            Self::Cline => "Cline",
            Self::KiloCode => "Kilo Code",
            Self::Kiro => "Kiro",
            Self::GeminiCli => "Gemini CLI",
            Self::CopilotCli => "GitHub Copilot CLI",
            Self::FactoryDroid => "Factory Droid",
        }
    }

    #[must_use]
    pub fn format_kind(&self) -> McpConfigFormat {
        match self {
            Self::Codex => McpConfigFormat::CodexToml,
            Self::OpenCode => McpConfigFormat::OpenCodeJson,
            Self::VsCode => McpConfigFormat::VsCodeJson,
            Self::ClaudeCode
            | Self::Antigravity
            | Self::Cursor
            | Self::ClaudeDesktop
            | Self::Windsurf
            | Self::Cline
            | Self::KiloCode
            | Self::Kiro
            | Self::GeminiCli
            | Self::CopilotCli
            | Self::FactoryDroid => McpConfigFormat::JsonMcpServers,
        }
    }

    #[must_use]
    pub fn config_display_path(&self) -> String {
        let Some(path) = client_config_path(*self) else {
            return String::new();
        };
        if let Some(home) = dirs::home_dir()
            && let Ok(rel) = path.strip_prefix(&home)
        {
            return format!("~/{}", rel.display());
        }
        path.display().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpClientEndpoint {
    Stdio {
        command: String,
        args: Vec<String>,
    },
    Http {
        url: String,
        bearer_token: Option<String>,
    },
}

/// Opt-ins for installing the qdx MCP entry into a client configuration. Every field defaults
/// to the safe choice, so [`InstallOptions::default`] refuses everything the installer guards.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InstallOptions {
    /// `--allow-insecure-http`: accept an HTTP entry without the installer's checks. Without it
    /// the installer refuses to write the bearer token into a plaintext `http://` entry, and
    /// refuses to point a client at an endpoint that does not answer like the qdx daemon.
    pub allow_insecure_http: bool,
}

/// Refuses an HTTP entry that embeds the bearer token unless the client would reach it over an
/// encrypted transport, or the operator opted in through [`InstallOptions::allow_insecure_http`].
/// Entries without a token and `stdio` entries are not its business.
pub fn check_http_token_install(
    endpoint: &McpClientEndpoint,
    options: InstallOptions,
) -> Result<()> {
    let McpClientEndpoint::Http {
        url,
        bearer_token: Some(_),
    } = endpoint
    else {
        return Ok(());
    };
    if options.allow_insecure_http {
        return Ok(());
    }
    match url_scheme(url) {
        HttpScheme::Encrypted => Ok(()),
        HttpScheme::Plaintext => Err(QdxError::Config(format!(
            "refused to write the qdx MCP bearer token into the plaintext endpoint '{url}': the \
             token would be sent unencrypted; prefer `--transport stdio` for local clients or \
             `--tls` for HTTP, or pass `--allow-insecure-http` to accept this"
        ))),
        HttpScheme::Unknown => Err(QdxError::Config(format!(
            "refused to write the qdx MCP bearer token into '{url}': the URL has no http:// or \
             https:// scheme, so the token's transport cannot be verified; pass \
             `--allow-insecure-http` to accept this"
        ))),
    }
}

/// How a client would reach an HTTP URL, as far as the bearer token is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HttpScheme {
    Plaintext,
    Encrypted,
    /// No scheme, an unknown one, or a malformed URL: nothing is assumed about it.
    Unknown,
}

fn url_scheme(url: &str) -> HttpScheme {
    let Some((scheme, _)) = url.split_once("://") else {
        return HttpScheme::Unknown;
    };
    if !is_uri_scheme(scheme) {
        return HttpScheme::Unknown;
    }
    match scheme.to_ascii_lowercase().as_str() {
        "http" => HttpScheme::Plaintext,
        "https" => HttpScheme::Encrypted,
        _ => HttpScheme::Unknown,
    }
}

/// RFC 3986 scheme syntax: a letter followed by letters, digits, `+`, `-` or `.`.
fn is_uri_scheme(scheme: &str) -> bool {
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Resolves the active `qdx` executable path when running as a real `qdx` binary
/// (skipping Cargo test binaries under `target/.../deps/`), falling back to `"qdx"`.
#[must_use]
pub fn resolve_qdx_command() -> String {
    if let Ok(exe) = std::env::current_exe() {
        let is_test_harness = exe
            .parent()
            .and_then(|p| p.file_name())
            .is_some_and(|n| n == "deps");
        let is_qdx_bin = exe
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("qdx"));
        if !is_test_harness && is_qdx_bin {
            return exe.display().to_string();
        }
    }
    "qdx".to_string()
}

fn vscode_user_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support/Code/User")
    }
    #[cfg(target_os = "windows")]
    {
        dirs::config_dir()
            .unwrap_or_else(|| home.join("AppData/Roaming"))
            .join("Code/User")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(".config/Code/User")
    }
}

fn claude_desktop_config_path(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    }
    #[cfg(target_os = "windows")]
    {
        dirs::config_dir()
            .unwrap_or_else(|| home.join("AppData/Roaming"))
            .join("Claude/claude_desktop_config.json")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        home.join(".config/Claude/claude_desktop_config.json")
    }
}

#[must_use]
pub fn client_config_path(target: McpClientTarget) -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let vs = vscode_user_dir(&home);
    match target {
        McpClientTarget::ClaudeCode => Some(home.join(".claude.json")),
        McpClientTarget::Codex => Some(home.join(".codex/config.toml")),
        McpClientTarget::Antigravity => Some(home.join(".gemini/config/mcp_config.json")),
        McpClientTarget::OpenCode => Some(home.join(".config/opencode/opencode.json")),
        McpClientTarget::Cursor => Some(home.join(".cursor/mcp.json")),
        McpClientTarget::VsCode => Some(vs.join("mcp.json")),
        McpClientTarget::ClaudeDesktop => Some(claude_desktop_config_path(&home)),
        McpClientTarget::Windsurf => Some(home.join(".codeium/windsurf/mcp_config.json")),
        McpClientTarget::Cline => {
            Some(vs.join("globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json"))
        }
        McpClientTarget::KiloCode => {
            Some(vs.join("globalStorage/kilocode.kilo-code/settings/mcp_settings.json"))
        }
        McpClientTarget::Kiro => Some(home.join(".kiro/settings/mcp.json")),
        McpClientTarget::GeminiCli => Some(home.join(".gemini/settings.json")),
        McpClientTarget::CopilotCli => Some(home.join(".copilot/mcp-config.json")),
        McpClientTarget::FactoryDroid => Some(home.join(".factory/mcp.json")),
    }
}

/// Checks whether a coding agent appears installed locally (via its config file or folder).
#[must_use]
pub fn is_client_detected(target: McpClientTarget) -> bool {
    let Some(home) = dirs::home_dir() else {
        return false;
    };
    let Some(cfg_path) = client_config_path(target) else {
        return false;
    };
    if cfg_path.exists() {
        return true;
    }
    match target {
        McpClientTarget::ClaudeCode => home.join(".claude").exists(),
        McpClientTarget::Antigravity => {
            home.join(".gemini/config").exists() || home.join(".gemini/antigravity").exists()
        }
        McpClientTarget::Kiro => home.join(".kiro").exists(),
        McpClientTarget::GeminiCli => home.join(".gemini/oauth_creds.json").exists(),
        McpClientTarget::Cline | McpClientTarget::KiloCode => cfg_path
            .parent()
            .and_then(Path::parent)
            .is_some_and(Path::exists),
        _ => cfg_path.parent().is_some_and(Path::exists),
    }
}

#[must_use]
pub fn is_client_installed(target: McpClientTarget) -> bool {
    let Some(path) = client_config_path(target) else {
        return false;
    };
    is_client_installed_at_path(target, &path)
}

#[must_use]
pub fn is_client_installed_at_path(target: McpClientTarget, path: &Path) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    match target.format_kind() {
        McpConfigFormat::CodexToml => toml::from_str::<toml::Value>(&raw)
            .ok()
            .and_then(|v| v.get("mcp_servers").and_then(|s| s.get("qdx")).cloned())
            .is_some(),
        McpConfigFormat::JsonMcpServers => serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v.get("mcpServers").and_then(|s| s.get("qdx")).cloned())
            .is_some(),
        McpConfigFormat::OpenCodeJson => serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v.get("mcp").and_then(|s| s.get("qdx")).cloned())
            .is_some(),
        McpConfigFormat::VsCodeJson => serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v.get("servers").and_then(|s| s.get("qdx")).cloned())
            .is_some(),
    }
}

/// Outcome of installing the qdx MCP entry into a client configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    /// Configuration file that was (re)written.
    pub path: PathBuf,
    /// Warnings the operator has to be shown, such as [`plaintext_token_notice`].
    pub notices: Vec<String>,
}

/// Warning attached to HTTP installs that embed the bearer token.
///
/// Client configurations are plain files, so this writes a plaintext copy of the very token
/// that guards the qdx MCP server. The file is owner-only (`0600` on Unix), but anything
/// running as the same user can read it and talk to every connection qdx exposes.
#[must_use]
pub fn plaintext_token_notice(path: &Path) -> String {
    format!(
        "a plaintext copy of the qdx MCP bearer token was written to '{}' (file permissions \
         0600 on Unix); anything that can read that file can call the qdx MCP server, so prefer \
         the stdio transport on shared machines",
        path.display()
    )
}

/// Notices an install of `endpoint` into `path` has to surface to the operator.
fn install_notices(endpoint: &McpClientEndpoint, path: &Path) -> Vec<String> {
    match endpoint {
        McpClientEndpoint::Http {
            bearer_token: Some(_),
            ..
        } => vec![plaintext_token_notice(path)],
        McpClientEndpoint::Http {
            bearer_token: None, ..
        }
        | McpClientEndpoint::Stdio { .. } => Vec::new(),
    }
}

/// Installs with every guard in place: the default [`InstallOptions`] refuses to embed the
/// bearer token in a plaintext `http://` entry.
pub fn install_client(
    target: McpClientTarget,
    endpoint: &McpClientEndpoint,
) -> Result<InstallOutcome> {
    install_client_with_options(target, endpoint, InstallOptions::default())
}

/// [`install_client`] with explicit opt-ins; nothing is written when
/// [`check_http_token_install`] refuses the endpoint.
pub fn install_client_with_options(
    target: McpClientTarget,
    endpoint: &McpClientEndpoint,
    options: InstallOptions,
) -> Result<InstallOutcome> {
    let path = client_config_path(target).ok_or_else(|| {
        QdxError::Config(format!(
            "cannot resolve home directory for {}",
            target.display_name()
        ))
    })?;
    install_client_at_path_with_options(target, &path, endpoint, options)
}

/// Writes the qdx entry into `path` and reports what was written. The result carries the
/// operator warnings, which are also emitted through `tracing` so no caller can drop them
/// silently.
pub fn install_client_at_path(
    target: McpClientTarget,
    path: &Path,
    endpoint: &McpClientEndpoint,
) -> Result<InstallOutcome> {
    install_client_at_path_with_options(target, path, endpoint, InstallOptions::default())
}

/// [`install_client_at_path`] with explicit opt-ins; nothing is written when
/// [`check_http_token_install`] refuses the endpoint.
pub fn install_client_at_path_with_options(
    target: McpClientTarget,
    path: &Path,
    endpoint: &McpClientEndpoint,
    options: InstallOptions,
) -> Result<InstallOutcome> {
    check_http_token_install(endpoint, options)?;
    match target.format_kind() {
        McpConfigFormat::CodexToml => install_codex_toml(path, endpoint),
        McpConfigFormat::JsonMcpServers => install_json_key(
            path,
            "mcpServers",
            standard_json_entry(endpoint),
            "MCP client config root must be a JSON object",
        ),
        McpConfigFormat::OpenCodeJson => install_json_key(
            path,
            "mcp",
            opencode_json_entry(endpoint),
            "OpenCode config root must be a JSON object",
        ),
        McpConfigFormat::VsCodeJson => install_json_key(
            path,
            "servers",
            vscode_json_entry(endpoint),
            "VS Code MCP config root must be a JSON object",
        ),
    }?;

    let notices = install_notices(endpoint, path);
    for notice in &notices {
        tracing::warn!("{notice}");
    }
    Ok(InstallOutcome {
        path: path.to_path_buf(),
        notices,
    })
}

pub fn remove_client(target: McpClientTarget) -> Result<bool> {
    let Some(path) = client_config_path(target) else {
        return Ok(false);
    };
    remove_client_at_path(target, &path)
}

pub fn remove_client_at_path(target: McpClientTarget, path: &Path) -> Result<bool> {
    if !path.exists() {
        return Ok(false);
    }
    match target.format_kind() {
        McpConfigFormat::CodexToml => {
            let raw = fs::read_to_string(path)?;
            let mut root: toml::Value =
                toml::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))?;
            let removed = root
                .as_table_mut()
                .and_then(|t| t.get_mut("mcp_servers"))
                .and_then(toml::Value::as_table_mut)
                .and_then(|m| m.remove("qdx"))
                .is_some();
            if removed {
                let encoded = toml::to_string_pretty(&root)
                    .map_err(|err| QdxError::Config(err.to_string()))?;
                write_private_file(path, encoded.as_bytes())?;
            }
            Ok(removed)
        }
        McpConfigFormat::JsonMcpServers => remove_json_key(path, "mcpServers"),
        McpConfigFormat::OpenCodeJson => remove_json_key(path, "mcp"),
        McpConfigFormat::VsCodeJson => remove_json_key(path, "servers"),
    }
}

fn remove_json_key(path: &Path, section_key: &str) -> Result<bool> {
    let raw = fs::read_to_string(path)?;
    let mut root: Value =
        serde_json::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))?;
    let removed = root
        .as_object_mut()
        .and_then(|o| o.get_mut(section_key))
        .and_then(Value::as_object_mut)
        .and_then(|m| m.remove("qdx"))
        .is_some();
    if removed {
        let encoded =
            serde_json::to_vec_pretty(&root).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(path, &encoded)?;
    }
    Ok(removed)
}

fn standard_json_entry(endpoint: &McpClientEndpoint) -> Value {
    match endpoint {
        McpClientEndpoint::Stdio { command, args } => json!({
            "command": command,
            "args": args,
        }),
        McpClientEndpoint::Http { url, bearer_token } => {
            if let Some(tok) = bearer_token {
                json!({
                    "url": url,
                    "headers": {
                        "Authorization": format!("Bearer {tok}")
                    }
                })
            } else {
                json!({ "url": url })
            }
        }
    }
}

fn opencode_json_entry(endpoint: &McpClientEndpoint) -> Value {
    match endpoint {
        McpClientEndpoint::Stdio { command, args } => {
            let mut full_cmd = Vec::with_capacity(1 + args.len());
            full_cmd.push(command.clone());
            full_cmd.extend(args.iter().cloned());
            json!({
                "type": "local",
                "command": full_cmd,
                "enabled": true,
            })
        }
        McpClientEndpoint::Http { url, bearer_token } => {
            if let Some(tok) = bearer_token {
                json!({
                    "type": "remote",
                    "url": url,
                    "enabled": true,
                    "headers": {
                        "Authorization": format!("Bearer {tok}")
                    }
                })
            } else {
                json!({
                    "type": "remote",
                    "url": url,
                    "enabled": true,
                })
            }
        }
    }
}

fn vscode_json_entry(endpoint: &McpClientEndpoint) -> Value {
    match endpoint {
        McpClientEndpoint::Stdio { command, args } => json!({
            "type": "stdio",
            "command": command,
            "args": args,
        }),
        McpClientEndpoint::Http { url, bearer_token } => {
            if let Some(tok) = bearer_token {
                json!({
                    "type": "http",
                    "url": url,
                    "headers": {
                        "Authorization": format!("Bearer {tok}")
                    }
                })
            } else {
                json!({
                    "type": "http",
                    "url": url,
                })
            }
        }
    }
}

fn install_json_key(path: &Path, section_key: &str, entry: Value, root_err: &str) -> Result<()> {
    let mut root: Value = if path.exists() {
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str(&raw).map_err(|err| {
                QdxError::Config(format!("invalid JSON in '{}': {err}", path.display()))
            })?
        }
    } else {
        Value::Object(Map::new())
    };

    let root_obj = root
        .as_object_mut()
        .ok_or_else(|| QdxError::Config(root_err.into()))?;
    let servers = root_obj
        .entry(section_key)
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| QdxError::Config(format!("'{section_key}' must be a JSON object")))?;

    servers.insert("qdx".into(), entry);
    let encoded =
        serde_json::to_vec_pretty(&root).map_err(|err| QdxError::Config(err.to_string()))?;
    write_private_file(path, &encoded)
}

fn install_codex_toml(path: &Path, endpoint: &McpClientEndpoint) -> Result<()> {
    let mut root: toml::Value = if path.exists() {
        let raw = fs::read_to_string(path)?;
        if raw.trim().is_empty() {
            toml::Value::Table(toml::map::Map::new())
        } else {
            toml::from_str(&raw).map_err(|err| {
                QdxError::Config(format!("invalid TOML in '{}': {err}", path.display()))
            })?
        }
    } else {
        toml::Value::Table(toml::map::Map::new())
    };

    let root_table = root
        .as_table_mut()
        .ok_or_else(|| QdxError::Config("Codex config root must be a TOML table".into()))?;
    let servers = root_table
        .entry("mcp_servers")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or_else(|| QdxError::Config("'mcp_servers' must be a TOML table".into()))?;

    let mut qdx_tbl = toml::map::Map::new();
    match endpoint {
        McpClientEndpoint::Stdio { command, args } => {
            qdx_tbl.insert("command".into(), toml::Value::String(command.clone()));
            qdx_tbl.insert(
                "args".into(),
                toml::Value::Array(args.iter().cloned().map(toml::Value::String).collect()),
            );
        }
        McpClientEndpoint::Http { url, bearer_token } => {
            qdx_tbl.insert("url".into(), toml::Value::String(url.clone()));
            if let Some(tok) = bearer_token {
                let mut headers = toml::map::Map::new();
                headers.insert(
                    "Authorization".into(),
                    toml::Value::String(format!("Bearer {tok}")),
                );
                qdx_tbl.insert("http_headers".into(), toml::Value::Table(headers));
            }
        }
    }
    servers.insert("qdx".into(), toml::Value::Table(qdx_tbl));
    let encoded = toml::to_string_pretty(&root).map_err(|err| QdxError::Config(err.to_string()))?;
    write_private_file(path, encoded.as_bytes())
}

/// How long the installer waits for the endpoint to accept a connection, and then to answer.
const PROBE_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// `401 Unauthorized`: the only answer the daemon gives a request without a bearer token.
const UNAUTHORIZED: u16 = 401;
/// What to do when the endpoint check fails.
const PROBE_ADVICE: &str = "start the qdx MCP daemon first (`qdx mcp serve --transport http`), \
     or pass --allow-insecure-http to install without verifying the endpoint";

/// Installs the qdx entry once its endpoint has been verified. On top of
/// [`install_client_with_options`], an HTTP entry is only written when the qdx daemon answers
/// at it ([`verify_http_endpoint`]), because a client sends its bearer token to whatever
/// listens there. [`InstallOptions::allow_insecure_http`] opts out of that check together with
/// the plaintext one. `ca_cert` is the daemon's certificate, through which an `https` endpoint
/// is verified.
pub async fn install_client_verified(
    target: McpClientTarget,
    endpoint: &McpClientEndpoint,
    options: InstallOptions,
    ca_cert: Option<&Path>,
) -> Result<InstallOutcome> {
    let path = client_config_path(target).ok_or_else(|| {
        QdxError::Config(format!(
            "cannot resolve home directory for {}",
            target.display_name()
        ))
    })?;
    install_client_at_path_verified(target, &path, endpoint, options, ca_cert).await
}

/// [`install_client_verified`] into an explicit `path`.
pub async fn install_client_at_path_verified(
    target: McpClientTarget,
    path: &Path,
    endpoint: &McpClientEndpoint,
    options: InstallOptions,
    ca_cert: Option<&Path>,
) -> Result<InstallOutcome> {
    check_http_token_install(endpoint, options)?;
    if !options.allow_insecure_http
        && let McpClientEndpoint::Http { url, bearer_token } = endpoint
    {
        verify_http_endpoint(url, bearer_token.as_deref(), ca_cert).await?;
    }
    install_client_at_path_with_options(target, path, endpoint, options)
}

/// Checks that the qdx MCP daemon answers at `url`: a `GET` without a bearer token must be
/// refused with `401`, and one with `bearer_token` (when given) must not be, so the listener is
/// the daemon that owns the token rather than whatever else may sit at that address. An
/// `https` endpoint is verified against the daemon's certificate `ca_cert`, without which it
/// cannot be verified at all.
pub async fn verify_http_endpoint(
    url: &str,
    bearer_token: Option<&str>,
    ca_cert: Option<&Path>,
) -> Result<()> {
    let target = parse_http_url(url).ok_or_else(|| {
        QdxError::Config(format!(
            "cannot verify MCP endpoint '{url}': not an http:// or https:// URL"
        ))
    })?;
    let tls = if target.encrypted {
        let ca_cert = ca_cert.ok_or_else(|| {
            QdxError::Config(format!(
                "cannot verify https MCP endpoint '{url}': the daemon's certificate is unavailable"
            ))
        })?;
        Some(connector_trusting(ca_cert)?)
    } else {
        None
    };

    let unauthenticated = get_mcp_status(&target, None, tls.as_ref()).await?;
    if unauthenticated != UNAUTHORIZED {
        return Err(QdxError::Config(format!(
            "MCP endpoint '{url}' does not answer like the qdx MCP daemon (HTTP \
             {unauthenticated} without a bearer token, expected {UNAUTHORIZED}), so a client \
             would send its token elsewhere; {PROBE_ADVICE}"
        )));
    }
    if let Some(token) = bearer_token {
        let authenticated = get_mcp_status(&target, Some(token), tls.as_ref()).await?;
        if authenticated == UNAUTHORIZED {
            return Err(QdxError::Config(format!(
                "MCP endpoint '{url}' rejected the qdx MCP bearer token, so it is not the \
                 daemon that issued it; {PROBE_ADVICE}"
            )));
        }
    }
    Ok(())
}

/// An `http://` or `https://` URL split into the parts needed to send it a request.
#[derive(Debug, PartialEq, Eq)]
struct HttpTarget {
    encrypted: bool,
    /// The host without brackets, as used for connecting and for SNI.
    host: String,
    port: u16,
    /// The path with its query, always starting with `/`.
    path: String,
}

impl HttpTarget {
    /// The URL's authority, as sent in the `Host` header.
    fn authority(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

/// Splits an MCP endpoint URL. `None` for anything a client config should not carry: another
/// scheme, userinfo, a fragment, whitespace, or a host that is neither an IP address nor a
/// DNS name.
fn parse_http_url(url: &str) -> Option<HttpTarget> {
    let (scheme, rest) = url.split_once("://")?;
    let encrypted = match scheme.to_ascii_lowercase().as_str() {
        "http" => false,
        "https" => true,
        _ => return None,
    };
    if !is_uri_scheme(scheme) || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let (authority, path) = match rest.split_once('/') {
        Some((authority, path)) => (authority, format!("/{path}")),
        None => (rest, "/".to_string()),
    };
    let (authority, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, Some(port.parse::<u16>().ok()?)),
        None => (authority, None),
    };
    let host = authority
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(authority);
    if authority.contains('@') || path.contains('#') {
        return None;
    }
    let is_address = host.parse::<IpAddr>().is_ok();
    if host.is_empty() || host.contains(['[', ']']) || !(is_address || is_valid_dns_name(host)) {
        return None;
    }
    Some(HttpTarget {
        encrypted,
        host: host.to_string(),
        port: port.unwrap_or(if encrypted { 443 } else { 80 }),
        path,
    })
}

/// Opens a connection to `target` and returns the status code of its answer to one `GET` for
/// the target's path, with `token` as the bearer token when given.
async fn get_mcp_status(
    target: &HttpTarget,
    token: Option<&str>,
    tls: Option<&tokio_rustls::TlsConnector>,
) -> Result<u16> {
    let authority = target.authority();
    let connect = TcpStream::connect((target.host.as_str(), target.port));
    let stream = tokio::time::timeout(PROBE_CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| {
            QdxError::Connection(format!(
                "MCP endpoint '{authority}' did not accept a connection within {} s; \
                 {PROBE_ADVICE}",
                PROBE_CONNECT_TIMEOUT.as_secs()
            ))
        })?
        .map_err(|err| {
            QdxError::Connection(format!(
                "MCP endpoint '{authority}' is not reachable ({err}); {PROBE_ADVICE}"
            ))
        })?;
    if let Some(connector) = tls {
        let server_name = ServerName::try_from(target.host.clone())
            .map_err(|_| QdxError::Config(format!("'{}' is not a valid server name", target.host)))?;
        let mut stream = connector.connect(server_name, stream).await.map_err(|err| {
            QdxError::Connection(format!(
                "TLS handshake with MCP endpoint '{authority}' failed ({err}); {PROBE_ADVICE}"
            ))
        })?;
        request_status(&mut stream, target, token).await
    } else {
        let mut stream = stream;
        request_status(&mut stream, target, token).await
    }
}

/// Sends one `GET` for `target`'s path over `stream` and returns the HTTP status code. Only
/// the status line is needed, so reading stops at the end of the headers; a server that keeps
/// its answer open (an SSE stream) is cut off by the timeout instead of waited for.
async fn request_status<S>(stream: &mut S, target: &HttpTarget, token: Option<&str>) -> Result<u16>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let authority = target.authority();
    let mut request = format!(
        "GET {} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n",
        target.path
    );
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    let head = tokio::time::timeout(PROBE_RESPONSE_TIMEOUT, async {
        loop {
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await?;
            if read == 0 {
                return Ok::<(), std::io::Error>(());
            }
            response.extend_from_slice(&chunk[..read]);
            if response.windows(4).any(|window| window == b"\r\n\r\n") {
                return Ok::<(), std::io::Error>(());
            }
        }
    })
    .await;
    if let Ok(result) = head {
        result?;
    }
    status_code(&response).ok_or_else(|| {
        QdxError::Connection(format!(
            "MCP endpoint '{authority}' did not answer with an HTTP status line within {} s; \
             {PROBE_ADVICE}",
            PROBE_RESPONSE_TIMEOUT.as_secs()
        ))
    })
}

/// Status code of the HTTP response starting in `head`, when its first line is a status line.
fn status_code(head: &[u8]) -> Option<u16> {
    let line = std::str::from_utf8(head).ok()?.lines().next()?;
    let mut words = line.split_whitespace();
    if !words.next()?.starts_with("HTTP/") {
        return None;
    }
    words.next()?.parse().ok()
}

/// TLS client that trusts exactly the daemon's certificate in `ca_cert`, and nothing else.
fn connector_trusting(ca_cert: &Path) -> Result<tokio_rustls::TlsConnector> {
    #[expect(
        deprecated,
        reason = "uses ring crypto provider matching qdx-pg and mongodb"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca_cert)
        .map_err(|err| QdxError::Config(format!("failed to read TLS cert PEM: {err}")))?
    {
        roots
            .add(cert.map_err(|err| QdxError::Config(format!("invalid TLS cert PEM: {err}")))?)
            .map_err(|err| QdxError::Config(format!("invalid TLS cert: {err}")))?;
    }
    let mut client_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| QdxError::Config(format!("TLS protocol error: {err}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(client_cfg)))
}

/// Builds a manual setup snippet (with bearer secrets redacted) for a given config format.
#[must_use]
pub fn manual_setup_snippet_for(format: McpConfigFormat, endpoint: &McpClientEndpoint) -> String {
    let redacted_ep = match endpoint {
        McpClientEndpoint::Stdio { command, args } => McpClientEndpoint::Stdio {
            command: command.clone(),
            args: args.clone(),
        },
        McpClientEndpoint::Http { url, .. } => McpClientEndpoint::Http {
            url: url.clone(),
            bearer_token: Some("<QDX_MCP_ACCESS_TOKEN>".to_string()),
        },
    };

    match format {
        McpConfigFormat::JsonMcpServers => serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "qdx": standard_json_entry(&redacted_ep)
            }
        }))
        .unwrap_or_default(),
        McpConfigFormat::OpenCodeJson => serde_json::to_string_pretty(&json!({
            "mcp": {
                "qdx": opencode_json_entry(&redacted_ep)
            }
        }))
        .unwrap_or_default(),
        McpConfigFormat::VsCodeJson => serde_json::to_string_pretty(&json!({
            "servers": {
                "qdx": vscode_json_entry(&redacted_ep)
            }
        }))
        .unwrap_or_default(),
        McpConfigFormat::CodexToml => match &redacted_ep {
            McpClientEndpoint::Stdio { command, args } => format!(
                "[mcp_servers.qdx]\ncommand = {}\nargs = {}",
                toml::Value::String(command.clone()),
                toml::Value::Array(args.iter().cloned().map(toml::Value::String).collect())
            ),
            McpClientEndpoint::Http { url, .. } => format!(
                "[mcp_servers.qdx]\nurl = {}\n\n[mcp_servers.qdx.http_headers]\nAuthorization = \"Bearer <QDX_MCP_ACCESS_TOKEN>\"",
                toml::Value::String(url.clone())
            ),
        },
    }
}

/// Builds a manual setup JSON snippet suitable for pasting into Claude/Cursor/Antigravity.
#[must_use]
pub fn manual_setup_snippet(endpoint: &McpClientEndpoint) -> String {
    manual_setup_snippet_for(McpConfigFormat::JsonMcpServers, endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        MCP_TOKEN_KEYCHAIN_KEY, McpDaemonHandle, McpServerConfig, McpTransport, start_http_daemon,
    };
    use qdx_core::{
        ConnectionManager, DriverRegistry, MemorySecretStore, ProfileStore, SecretString,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tempfile::TempDir;

    /// `--allow-insecure-http`: every check the installer would otherwise do is skipped.
    const INSECURE: InstallOptions = InstallOptions {
        allow_insecure_http: true,
    };
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    fn http_endpoint(url: &str, bearer_token: Option<&str>) -> McpClientEndpoint {
        McpClientEndpoint::Http {
            url: url.to_string(),
            bearer_token: bearer_token.map(str::to_string),
        }
    }

    #[test]
    fn installs_and_removes_json_codex_opencode_and_vscode_configs_preserving_neighbors() {
        let dir = TempDir::new().unwrap();
        let claude_path = dir.path().join("claude.json");
        fs::write(
            &claude_path,
            r#"{"mcpServers":{"other":{"command":"other"}}}"#,
        )
        .unwrap();

        let endpoint = McpClientEndpoint::Stdio {
            command: "/opt/qdx/bin/qdx".into(),
            args: vec!["mcp".into()],
        };
        install_client_at_path(McpClientTarget::ClaudeCode, &claude_path, &endpoint).unwrap();
        assert!(is_client_installed_at_path(
            McpClientTarget::ClaudeCode,
            &claude_path
        ));
        let json_body: Value =
            serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
        assert!(json_body["mcpServers"]["other"].is_object());
        assert_eq!(
            json_body["mcpServers"]["qdx"]["command"],
            "/opt/qdx/bin/qdx"
        );

        assert!(remove_client_at_path(McpClientTarget::ClaudeCode, &claude_path).unwrap());
        assert!(!is_client_installed_at_path(
            McpClientTarget::ClaudeCode,
            &claude_path
        ));

        let codex_path = dir.path().join("config.toml");
        fs::write(&codex_path, "[mcp_servers.other]\ncommand = \"other\"\n").unwrap();
        install_client_at_path(McpClientTarget::Codex, &codex_path, &endpoint).unwrap();
        assert!(is_client_installed_at_path(
            McpClientTarget::Codex,
            &codex_path
        ));
        assert!(remove_client_at_path(McpClientTarget::Codex, &codex_path).unwrap());
        assert!(!is_client_installed_at_path(
            McpClientTarget::Codex,
            &codex_path
        ));

        let opencode_path = dir.path().join("opencode.json");
        fs::write(&opencode_path, r#"{"mcp":{"other":{"type":"local"}}}"#).unwrap();
        let http_ep = McpClientEndpoint::Http {
            url: "http://127.0.0.1:28430/mcp".into(),
            bearer_token: Some("tok_123".into()),
        };
        // The plaintext entry with its token is only written on an explicit opt-in.
        install_client_at_path_with_options(
            McpClientTarget::OpenCode,
            &opencode_path,
            &http_ep,
            INSECURE,
        )
        .unwrap();
        assert!(is_client_installed_at_path(
            McpClientTarget::OpenCode,
            &opencode_path
        ));
        let oc_body: Value =
            serde_json::from_str(&fs::read_to_string(&opencode_path).unwrap()).unwrap();
        assert!(oc_body["mcp"]["other"].is_object());
        assert_eq!(oc_body["mcp"]["qdx"]["type"], "remote");
        assert_eq!(
            oc_body["mcp"]["qdx"]["headers"]["Authorization"],
            "Bearer tok_123"
        );
        assert!(remove_client_at_path(McpClientTarget::OpenCode, &opencode_path).unwrap());
        assert!(!is_client_installed_at_path(
            McpClientTarget::OpenCode,
            &opencode_path
        ));

        let vscode_path = dir.path().join("mcp.json");
        fs::write(&vscode_path, r#"{"servers":{"other":{"type":"stdio"}}}"#).unwrap();
        install_client_at_path(McpClientTarget::VsCode, &vscode_path, &endpoint).unwrap();
        assert!(is_client_installed_at_path(
            McpClientTarget::VsCode,
            &vscode_path
        ));
        let vs_body: Value =
            serde_json::from_str(&fs::read_to_string(&vscode_path).unwrap()).unwrap();
        assert!(vs_body["servers"]["other"].is_object());
        assert_eq!(vs_body["servers"]["qdx"]["type"], "stdio");
        assert!(remove_client_at_path(McpClientTarget::VsCode, &vscode_path).unwrap());
        assert!(!is_client_installed_at_path(
            McpClientTarget::VsCode,
            &vscode_path
        ));
    }

    #[test]
    fn manual_snippets_redact_tokens_for_all_formats() {
        let ep = McpClientEndpoint::Http {
            url: "http://127.0.0.1:28430/mcp".into(),
            bearer_token: Some("secret_tok".into()),
        };
        for fmt in [
            McpConfigFormat::JsonMcpServers,
            McpConfigFormat::CodexToml,
            McpConfigFormat::OpenCodeJson,
            McpConfigFormat::VsCodeJson,
        ] {
            let s = manual_setup_snippet_for(fmt, &ep);
            assert!(!s.contains("secret_tok"));
            assert!(s.contains("<QDX_MCP_ACCESS_TOKEN>"));
        }
    }

    #[test]
    fn http_installs_embedding_a_token_report_the_plaintext_copy() {
        let dir = TempDir::new().unwrap();
        let http_ep = McpClientEndpoint::Http {
            url: "http://127.0.0.1:28430/mcp".into(),
            bearer_token: Some("tok_123".into()),
        };

        // Every supported client format embeds the token the same way once the operator opted in.
        for target in McpClientTarget::all() {
            let path = dir.path().join(format!("{}.cfg", target.id()));
            let outcome =
                install_client_at_path_with_options(*target, &path, &http_ep, INSECURE).unwrap();
            assert_eq!(outcome.path, path);
            assert_eq!(outcome.notices.len(), 1, "one warning per install");
            let notice = &outcome.notices[0];
            assert!(
                notice.contains("plaintext copy of the qdx MCP bearer token")
                    && notice.contains("0600")
                    && notice.contains(&path.display().to_string()),
                "{notice}"
            );
            assert!(
                !notice.contains("tok_123"),
                "the warning must not echo the token"
            );

            // The warning is accurate: the token really is in the file, which is owner-only.
            let body = fs::read_to_string(&path).unwrap();
            assert!(body.contains("Bearer tok_123"), "{body}");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
        }

        // Nothing embedded, nothing to warn about: a token-less HTTP entry or stdio.
        let path = dir.path().join("claude-code.cfg");
        let tokenless = McpClientEndpoint::Http {
            url: "http://127.0.0.1:28430/mcp".into(),
            bearer_token: None,
        };
        let outcome =
            install_client_at_path(McpClientTarget::ClaudeCode, &path, &tokenless).unwrap();
        assert!(outcome.notices.is_empty(), "{:?}", outcome.notices);
        assert!(!fs::read_to_string(&path).unwrap().contains("tok_123"));

        let stdio_ep = McpClientEndpoint::Stdio {
            command: "/opt/qdx/bin/qdx".into(),
            args: vec!["mcp".into()],
        };
        let outcome =
            install_client_at_path(McpClientTarget::ClaudeCode, &path, &stdio_ep).unwrap();
        assert!(outcome.notices.is_empty(), "{:?}", outcome.notices);
    }

    #[test]
    fn antigravity_uses_gemini_config_path_and_writes_http_bearer_header() {
        let path = client_config_path(McpClientTarget::Antigravity).unwrap();
        assert!(path.ends_with(".gemini/config/mcp_config.json"));

        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("mcp_config.json");
        fs::write(
            &cfg_path,
            r#"{"mcpServers":{"tableplus":{"command":"tableplus-mcp","args":[]}}}"#,
        )
        .unwrap();

        let http_ep = McpClientEndpoint::Http {
            url: "http://127.0.0.1:28430/mcp".into(),
            bearer_token: Some("tok_123".into()),
        };
        install_client_at_path_with_options(
            McpClientTarget::Antigravity,
            &cfg_path,
            &http_ep,
            INSECURE,
        )
        .unwrap();

        let body: Value = serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert!(body["mcpServers"]["tableplus"].is_object());
        assert_eq!(
            body["mcpServers"]["qdx"]["url"],
            "http://127.0.0.1:28430/mcp"
        );
        assert_eq!(
            body["mcpServers"]["qdx"]["headers"]["Authorization"],
            "Bearer tok_123"
        );
    }
}
