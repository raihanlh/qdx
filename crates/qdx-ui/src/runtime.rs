use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use gpui_kit::AppContext as _;
use qdx_api::model::{HttpMethod, ProtocolKind};
use serde::{Deserialize, Serialize};

/// Dedicated Tokio runtime bridge so database network I/O
/// never blocks GPUI's foreground render thread.
#[derive(Clone)]
pub struct TokioBridge {
    runtime: Arc<tokio::runtime::Runtime>,
    single_threaded: bool,
}

impl TokioBridge {
    pub fn new() -> qdx_core::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("qdx-io")
            .build()
            .map_err(|err| {
                qdx_core::QdxError::Config(format!("failed starting tokio runtime: {err}"))
            })?;
        Ok(Self {
            runtime: Arc::new(runtime),
            single_threaded: false,
        })
    }

    /// Single-threaded Tokio runtime variant for deterministic `#[gpui_kit::test]` execution
    /// so background futures never wake GPUI's `TestScheduler` from foreign OS threads.
    pub fn new_deterministic() -> qdx_core::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                qdx_core::QdxError::Config(format!("failed starting tokio runtime: {err}"))
            })?;
        Ok(Self {
            runtime: Arc::new(runtime),
            single_threaded: true,
        })
    }

    #[must_use]
    pub fn is_deterministic(&self) -> bool {
        self.single_threaded
    }

    /// Runs an async future on the Tokio runtime inside GPUI's background executor.
    pub fn spawn<F, T>(&self, cx: &gpui_kit::App, future: F) -> gpui_kit::Task<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let rt = self.runtime.clone();
        let single_threaded = self.single_threaded;
        cx.background_spawn(async move {
            if single_threaded {
                rt.block_on(future)
            } else {
                let handle = rt.spawn(future);
                match handle.await {
                    Ok(val) => val,
                    Err(err) => panic!("qdx-io tokio task panicked: {err}"),
                }
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionGroupBy {
    #[default]
    None,
    Project,
    DatabaseType,
    Environment,
    Access,
    Remote,
}

impl ConnectionGroupBy {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Project => "Project",
            Self::DatabaseType => "DB",
            Self::Environment => "Env",
            Self::Access => "Access",
            Self::Remote => "Remote",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionSortBy {
    #[default]
    Name,
    Environment,
    DatabaseType,
    Host,
    Recent,
}

impl ConnectionSortBy {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Name => "Name",
            Self::Environment => "Env",
            Self::DatabaseType => "DB",
            Self::Host => "Host",
            Self::Recent => "Recent",
        }
    }
}

/// Persisted UI-only workspace layout geometry preferences.
/// Never stores credentials, connection URIs, or query data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkspaceLayoutPrefs {
    pub sidebar_width: f32,
    pub inspector_width: f32,
    pub editor_height: f32,
    pub scratchpad_height: f32,
    pub sidebar_visible: bool,
    pub inspector_visible: bool,
    #[serde(default)]
    pub connection_group_by: ConnectionGroupBy,
    #[serde(default)]
    pub connection_sort_by: ConnectionSortBy,
    #[serde(default)]
    pub connection_sort_desc: bool,
}

impl Default for WorkspaceLayoutPrefs {
    fn default() -> Self {
        Self {
            sidebar_width: 240.0,
            inspector_width: 320.0,
            editor_height: 210.0,
            scratchpad_height: 150.0,
            sidebar_visible: true,
            inspector_visible: true,
            connection_group_by: ConnectionGroupBy::None,
            connection_sort_by: ConnectionSortBy::Name,
            connection_sort_desc: false,
        }
    }
}

impl WorkspaceLayoutPrefs {
    fn prefs_path() -> Option<PathBuf> {
        let base = if let Ok(custom) = std::env::var("QDX_CONFIG_DIR") {
            PathBuf::from(custom)
        } else {
            dirs::config_dir()?.join("qdx")
        };
        Some(base.join("layout.json"))
    }

    #[must_use]
    pub fn load() -> Self {
        let Some(path) = Self::prefs_path() else {
            return Self::default();
        };
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    pub fn save(&self) {
        let Some(path) = Self::prefs_path() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = std::fs::write(path, json);
        }
    }
}

pub const MAX_SESSION_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_PERSISTED_TABS: usize = 32;
pub const MAX_PERSISTED_QUERY_BYTES: usize = 64 * 1024;
pub const MAX_PERSISTED_FILTER_BYTES: usize = 4 * 1024;
pub const MAX_PERSISTED_URL_BYTES: usize = 2 * 1024;
pub const MAX_PERSISTED_EXPANDED_IDS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedSection {
    #[default]
    Databases,
    Api,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistedViewMode {
    #[default]
    Table,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistedDbTab {
    Browse {
        profile_name: String,
        #[serde(default)]
        database: Option<String>,
        namespace: String,
        container: String,
        title: String,
        #[serde(default)]
        filter_text: String,
        #[serde(default)]
        view_mode: PersistedViewMode,
        #[serde(default)]
        scratchpad_open: bool,
        #[serde(default)]
        query_text: String,
    },
    Query {
        profile_name: String,
        #[serde(default)]
        database: Option<String>,
        title: String,
        #[serde(default)]
        query_text: String,
        #[serde(default)]
        view_mode: PersistedViewMode,
    },
    Draft {
        draft_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DbSessionState {
    pub active_profile: Option<String>,
    pub active_database: Option<String>,
    pub open_tabs: Vec<PersistedDbTab>,
    pub active_tab_ix: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "id", rename_all = "snake_case")]
pub enum PersistedEnvSelection {
    #[default]
    Unset,
    None,
    Selected(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PersistedApiTab {
    SavedRequest {
        request_id: String,
    },
    Scratch {
        name: String,
        #[serde(default)]
        collection_id: String,
        #[serde(default)]
        protocol: ProtocolKind,
        #[serde(default)]
        method: HttpMethod,
        #[serde(default)]
        url: String,
    },
}

fn default_sidebar_section() -> String {
    "collections".to_string()
}

fn default_req_sub_tab() -> String {
    "body".to_string()
}

fn default_resp_body_mode() -> String {
    "pretty".to_string()
}

fn default_inspector_tab() -> String {
    "variables".to_string()
}

fn default_code_lang() -> String {
    "curl".to_string()
}

fn default_true() -> bool {
    true
}

fn default_session_version() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiSessionState {
    pub env_selection: PersistedEnvSelection,
    #[serde(default = "default_sidebar_section")]
    pub sidebar_section: String,
    pub expanded_ids: Vec<String>,
    pub has_saved_expanded: bool,
    pub selected_env_edit_id: Option<String>,
    pub open_tabs: Vec<PersistedApiTab>,
    pub active_tab_ix: usize,
    #[serde(default = "default_req_sub_tab")]
    pub req_sub_tab: String,
    #[serde(default = "default_resp_body_mode")]
    pub resp_body_mode: String,
    #[serde(default = "default_true")]
    pub resp_soft_wrap: bool,
    #[serde(default = "default_inspector_tab")]
    pub inspector_tab: String,
    #[serde(default = "default_code_lang")]
    pub code_lang: String,
}

impl Default for ApiSessionState {
    fn default() -> Self {
        Self {
            env_selection: PersistedEnvSelection::Unset,
            sidebar_section: default_sidebar_section(),
            expanded_ids: Vec::new(),
            has_saved_expanded: false,
            selected_env_edit_id: None,
            open_tabs: Vec::new(),
            active_tab_ix: 0,
            req_sub_tab: default_req_sub_tab(),
            resp_body_mode: default_resp_body_mode(),
            resp_soft_wrap: true,
            inspector_tab: default_inspector_tab(),
            code_lang: default_code_lang(),
        }
    }
}

/// Persisted non-secret workspace session state (`<config_dir>/session.json`, `0o600`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkspaceSessionState {
    #[serde(default = "default_session_version")]
    pub version: u32,
    pub active_section: PersistedSection,
    pub db: DbSessionState,
    pub api: ApiSessionState,
}

impl Default for WorkspaceSessionState {
    fn default() -> Self {
        Self {
            version: default_session_version(),
            active_section: PersistedSection::default(),
            db: DbSessionState::default(),
            api: ApiSessionState::default(),
        }
    }
}

/// Truncates `s` to at most `max_bytes` on a valid UTF-8 character boundary.
#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Redacts credentials and secret query parameters from unsaved API scratch URLs,
/// preserving `{{template}}` placeholders.
#[must_use]
pub fn sanitize_scratch_url(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let bounded = truncate_utf8(trimmed, MAX_PERSISTED_URL_BYTES);
    let sanitized = qdx_core::sanitize_uri(&bounded);
    if sanitized != "[INVALID_OR_REDACTED_URI]" {
        return sanitized;
    }
    let Some((base, query)) = bounded.split_once('?') else {
        return bounded;
    };
    const SENSITIVE_KEYS: [&str; 7] = ["pass", "secret", "token", "key", "auth", "cred", "sig"];
    let mut out = String::with_capacity(bounded.len());
    out.push_str(base);
    out.push('?');
    for (ix, pair) in query.split('&').enumerate() {
        if ix > 0 {
            out.push('&');
        }
        if let Some((k, v)) = pair.split_once('=') {
            let lower = k.to_ascii_lowercase();
            let is_sensitive = SENSITIVE_KEYS.iter().any(|needle| lower.contains(needle));
            if is_sensitive && !v.contains("{{") {
                out.push_str(k);
                out.push_str("=***");
            } else {
                out.push_str(pair);
            }
        } else {
            out.push_str(pair);
        }
    }
    out
}

impl WorkspaceSessionState {
    #[must_use]
    pub fn load(config_dir: &Path) -> Self {
        let path = config_dir.join("session.json");
        let Ok(meta) = std::fs::metadata(&path) else {
            return Self::default();
        };
        if meta.len() > MAX_SESSION_FILE_BYTES as u64 {
            return Self::default();
        }
        let Ok(raw) = std::fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut state: Self = serde_json::from_str(&raw).unwrap_or_default();
        state.db.open_tabs.truncate(MAX_PERSISTED_TABS);
        state.api.open_tabs.truncate(MAX_PERSISTED_TABS);
        state.api.expanded_ids.truncate(MAX_PERSISTED_EXPANDED_IDS);
        state
    }

    pub fn save(&self, config_dir: &Path) {
        let path = config_dir.join("session.json");
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = qdx_core::write_private_file(&path, json.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn session_state_roundtrips_with_private_permissions_and_caps() {
        let dir = TempDir::new().unwrap();
        let mut session = WorkspaceSessionState {
            version: 1,
            active_section: PersistedSection::Api,
            db: DbSessionState {
                active_profile: Some("multi-pg".into()),
                active_database: Some("analytics".into()),
                open_tabs: (0..40)
                    .map(|i| PersistedDbTab::Query {
                        profile_name: "multi-pg".into(),
                        database: Some("analytics".into()),
                        title: format!("Query {i}"),
                        query_text: "SELECT 1;".into(),
                        view_mode: PersistedViewMode::Json,
                    })
                    .collect(),
                active_tab_ix: 1,
            },
            api: ApiSessionState {
                env_selection: PersistedEnvSelection::Selected("env-stg".into()),
                sidebar_section: "history".into(),
                expanded_ids: (0..600).map(|i| format!("id-{i}")).collect(),
                has_saved_expanded: true,
                selected_env_edit_id: Some("env-stg".into()),
                open_tabs: (0..40)
                    .map(|i| PersistedApiTab::SavedRequest {
                        request_id: format!("req-{i}"),
                    })
                    .collect(),
                active_tab_ix: 2,
                req_sub_tab: "headers".into(),
                resp_body_mode: "raw".into(),
                resp_soft_wrap: false,
                inspector_tab: "code".into(),
                code_lang: "python".into(),
            },
        };

        session.save(dir.path());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join("session.json"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let loaded = WorkspaceSessionState::load(dir.path());
        assert_eq!(loaded.active_section, PersistedSection::Api);
        assert_eq!(loaded.db.active_profile.as_deref(), Some("multi-pg"));
        assert_eq!(loaded.db.active_database.as_deref(), Some("analytics"));
        assert_eq!(loaded.db.open_tabs.len(), MAX_PERSISTED_TABS);
        assert_eq!(loaded.api.open_tabs.len(), MAX_PERSISTED_TABS);
        assert_eq!(loaded.api.expanded_ids.len(), MAX_PERSISTED_EXPANDED_IDS);
        assert_eq!(
            loaded.api.env_selection,
            PersistedEnvSelection::Selected("env-stg".into())
        );

        // Corrupt JSON falls back to defaults.
        std::fs::write(dir.path().join("session.json"), "{not valid json").unwrap();
        session = WorkspaceSessionState::load(dir.path());
        assert_eq!(session, WorkspaceSessionState::default());

        // Oversized file falls back to defaults.
        let big = vec![b' '; MAX_SESSION_FILE_BYTES + 1];
        std::fs::write(dir.path().join("session.json"), big).unwrap();
        assert_eq!(
            WorkspaceSessionState::load(dir.path()),
            WorkspaceSessionState::default()
        );
    }

    #[test]
    fn sanitize_scratch_url_redacts_secrets_and_keeps_templates() {
        assert_eq!(sanitize_scratch_url(""), "");
        let std_url =
            sanitize_scratch_url("https://alice:hunter2@api.example.com/v1?api_key=xyz&page=1");
        assert!(!std_url.contains("hunter2"));
        assert!(!std_url.contains("xyz"));
        assert!(std_url.contains("page=1"));

        let tpl_url = sanitize_scratch_url(
            "{{webfront_auth_url}}/api/jwt/public?token=secret123&client={{cid}}&ok=1",
        );
        assert!(tpl_url.starts_with("{{webfront_auth_url}}/api/jwt/public?"));
        assert!(!tpl_url.contains("secret123"));
        assert!(tpl_url.contains("token=***"));
        assert!(tpl_url.contains("client={{cid}}"));
        assert!(tpl_url.contains("ok=1"));

        let utf8 = "é".repeat(MAX_PERSISTED_URL_BYTES);
        assert!(truncate_utf8(&utf8, MAX_PERSISTED_URL_BYTES).len() <= MAX_PERSISTED_URL_BYTES);
    }
}
