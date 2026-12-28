use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{QdxError, Result};
use crate::profile::default_config_dir;
use crate::secret::write_private_file;

pub const DEFAULT_MCP_PORT: u16 = 28430;
pub const DEFAULT_REMOTE_API_PORT: u16 = 28431;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralSettings {
    pub restore_tabs_on_launch: bool,
    pub default_row_limit: usize,
    pub default_timeout_ms: u64,
}

impl Default for GeneralSettings {
    fn default() -> Self {
        Self {
            restore_tabs_on_launch: true,
            default_row_limit: 1_000,
            default_timeout_ms: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TableSettings {
    pub compact_density: bool,
    pub striped_rows: bool,
    pub show_null_badges: bool,
}

impl Default for TableSettings {
    fn default() -> Self {
        Self {
            compact_density: true,
            striped_rows: true,
            show_null_badges: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EditorSettings {
    pub show_line_numbers: bool,
    pub tab_size: u8,
    pub auto_format_on_explain: bool,
}

impl Default for EditorSettings {
    fn default() -> Self {
        Self {
            show_line_numbers: true,
            tab_size: 2,
            auto_format_on_explain: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppearanceSettings {
    pub dark_mode: bool,
    pub font_size: u16,
    pub mono_font_size: u16,
}

impl Default for AppearanceSettings {
    fn default() -> Self {
        Self {
            dark_mode: true,
            font_size: 13,
            mono_font_size: 12,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SecuritySettings {
    pub approval_needed_for_unsafe_query: bool,
    pub redact_uris_in_ui: bool,
    pub default_prod_readonly: bool,
}

impl Default for SecuritySettings {
    fn default() -> Self {
        Self {
            approval_needed_for_unsafe_query: true,
            redact_uris_in_ui: true,
            default_prod_readonly: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct McpSettings {
    pub enabled: bool,
    pub preferred_port: u16,
    pub allow_remote_tls: bool,
    pub auto_generate_token: bool,
    pub default_max_rows: usize,
    pub default_timeout_ms: u64,
}

impl Default for McpSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            preferred_port: DEFAULT_MCP_PORT,
            allow_remote_tls: false,
            auto_generate_token: true,
            default_max_rows: 100,
            default_timeout_ms: 10_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RemoteApiSettings {
    pub enabled: bool,
    pub preferred_port: u16,
    pub allow_remote_tls: bool,
    pub allow_insecure_http: bool,
    pub tls_sans: Vec<String>,
    pub default_max_rows: usize,
    pub default_timeout_ms: u64,
}

impl Default for RemoteApiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            preferred_port: DEFAULT_REMOTE_API_PORT,
            allow_remote_tls: false,
            allow_insecure_http: false,
            tls_sans: Vec::new(),
            default_max_rows: 10_000,
            default_timeout_ms: 30_000,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UpdateSettings {
    pub auto_check: bool,
}

impl Default for UpdateSettings {
    fn default() -> Self {
        Self { auto_check: true }
    }
}

/// Non-secret user preferences persisted in `settings.toml` (`0o600`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    pub general: GeneralSettings,
    pub table: TableSettings,
    pub editor: EditorSettings,
    pub appearance: AppearanceSettings,
    pub security: SecuritySettings,
    pub mcp: McpSettings,
    pub remote_api: RemoteApiSettings,
    pub updates: UpdateSettings,
}

/// Persistent TOML store for [`AppSettings`] (`<config_dir>/settings.toml`).
pub struct SettingsStore {
    path: PathBuf,
}

impl SettingsStore {
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            path: dir.join("settings.toml"),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<AppSettings> {
        if !self.path.exists() {
            return Ok(AppSettings::default());
        }
        let raw = fs::read_to_string(&self.path)?;
        toml::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    pub fn save(&self, settings: &AppSettings) -> Result<()> {
        let encoded =
            toml::to_string_pretty(settings).map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.path, encoded.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn settings_roundtrip_and_defaults() {
        let dir = TempDir::new().unwrap();
        let store = SettingsStore::with_dir(dir.path());
        let mut settings = store.load().unwrap();
        assert_eq!(settings.mcp.preferred_port, 28430);
        assert!(settings.security.approval_needed_for_unsafe_query);
        assert!(!settings.mcp.allow_remote_tls);
        assert!(settings.updates.auto_check);

        settings.mcp.enabled = true;
        settings.mcp.preferred_port = 28435;
        settings.updates.auto_check = false;
        store.save(&settings).unwrap();

        let reloaded = store.load().unwrap();
        assert!(reloaded.mcp.enabled);
        assert_eq!(reloaded.mcp.preferred_port, 28435);
        assert!(!reloaded.updates.auto_check);
    }
}
