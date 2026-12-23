use std::fs;
use std::path::{Path, PathBuf};

use qdx_core::{QdxError, Result, write_private_file};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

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

pub fn install_client(
    target: McpClientTarget,
    endpoint: &McpClientEndpoint,
) -> Result<InstallOutcome> {
    let path = client_config_path(target).ok_or_else(|| {
        QdxError::Config(format!(
            "cannot resolve home directory for {}",
            target.display_name()
        ))
    })?;
    install_client_at_path(target, &path, endpoint)
}

/// Writes the qdx entry into `path` and reports what was written. The result carries the
/// operator warnings, which are also emitted through `tracing` so no caller can drop them
/// silently.
pub fn install_client_at_path(
    target: McpClientTarget,
    path: &Path,
    endpoint: &McpClientEndpoint,
) -> Result<InstallOutcome> {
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
    use tempfile::TempDir;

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
        install_client_at_path(McpClientTarget::OpenCode, &opencode_path, &http_ep).unwrap();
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

        // Every supported client format embeds the token the same way.
        for target in McpClientTarget::all() {
            let path = dir.path().join(format!("{}.cfg", target.id()));
            let outcome = install_client_at_path(*target, &path, &http_ep).unwrap();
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
        install_client_at_path(McpClientTarget::Antigravity, &cfg_path, &http_ep).unwrap();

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
