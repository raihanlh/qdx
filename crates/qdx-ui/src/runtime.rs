use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::AppContext as _;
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
