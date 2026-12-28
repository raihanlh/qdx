use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Selectable as _, Sizable as _, TitleBar,
    WindowExt as _,
    button::{Button, ButtonVariants as _},
    command::CommandState,
    dialog::DialogFooter,
    h_flex,
    input::{Input, InputState},
    popover::Popover,
    resizable::{ResizableState, h_resizable, resizable_panel},
    scroll::ScrollableElement as _,
    status_bar::StatusBar,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    AppContext as _, ClipboardItem, Context, Entity, FocusHandle, Focusable, FontWeight,
    InteractiveElement as _, IntoElement, ParentElement as _, Render, SharedString, Styled as _,
    Subscription, TestSupportExt as _, Window, div, prelude::FluentBuilder as _, px,
};
use qdx_api::store::ApiStore;
use qdx_api::transfer::{
    CollectionTransferReport, EnvironmentTransferReport, TransferConflict, TransferMode,
    transfer_collection, transfer_environment,
};
use qdx_api::updater::UpdateClient;
use qdx_core::{
    ApiKeyStore, AppSettings, BrowseRequest, BuildInfo, ConnectionManager, ConnectionProfile,
    DEFAULT_UPDATE_CHECK_TTL_SECS, DEFAULT_WORKSPACE_ID, DataValue, DraftStatus, DraftStore,
    DriverKind, EnvironmentTag, ExecutionPolicy, HistoryStore, InstallManagement, ProfileStore,
    ProfileTransferReport, QueryClassification, QueryRiskLevel, RemoteHostStore,
    RestrictedKeySecretStore, SaveQueryRequest, SavedQueryStore, SchemaTree, SecretStore, SemVer,
    SettingsStore, StagedEdit, StagedEditBatch, UpdateCacheStore, UpdateCheckCache,
    UpdateCheckResult, WorkspaceConfig, WorkspaceKind, WorkspaceRegistry, classify_query,
    detect_install_management, is_auto_update_check_disabled_by_env, redis_glob_escape,
    redis_quote_arg, substitute_named_params, transfer_profile,
};
use qdx_mcp::{McpDaemonHandle, McpServerConfig, McpTransport, start_http_daemon};
use qdx_remote::{
    RemoteApiDaemonHandle, RemoteServerConfig, TlsConfig as RemoteTlsConfig,
    start_remote_api_daemon,
};

use crate::actions::{
    CheckForUpdates, CloseActiveTab, CopyMcpConfig, ExplainQuery, ImportDbeaver, ImportPostman,
    KEY_CONTEXT, ManageWorkspaces, NewApiRequest, NewConnection, NewQueryTab, NewScratchWorkspace,
    NewWorkspace, OpenCommandPalette, OpenSettings, Quit, RefreshSchema, RunQuery, RunSelection,
    SaveQuery, SendApiRequest, StartLoadTest, SwitchToApi, SwitchToDatabases, ToggleInspector,
    ToggleReadOnly, ToggleSidebar, ToggleTheme,
};
use crate::api::{ApiWorkspaceEvent, ApiWorkspaceView, TransferItemKind};
use crate::command_palette::{PaletteCommand, open_command_palette};
use crate::connection_sheet::{ConnectionFormEvent, ConnectionFormView};
use crate::dbeaver_import::{DbeaverImportEvent, DbeaverImportView};
use crate::export_sheet::{ExportSheetEvent, ExportSheetView};
use crate::inspector::{InspectorEvent, InspectorView};
use crate::model::{
    AsyncState, ConnectionStatus, QueryHistoryEntry, ResultSubTab, TabKind, ViewMode, WorkspaceTab,
    build_mcp_config_snippet, is_connection_level_error, quote_pg_ident, remote_tls_start_refusal,
    usable_tls_sans,
};
use crate::query_pane::{QueryPaneEvent, QueryPaneView, TabsSnapshot};
use crate::runtime::{
    DbSessionState, MAX_PERSISTED_FILTER_BYTES, MAX_PERSISTED_QUERY_BYTES, MAX_PERSISTED_TABS,
    PersistedDbTab, PersistedSection, PersistedViewMode, TokioBridge, WorkspaceLayoutPrefs,
    WorkspaceSessionState, truncate_utf8,
};
use crate::settings_view::{
    SettingsController, SettingsControllerEvent, SettingsDialogView, UiUpdateStatus,
};
use crate::sidebar::{
    SidebarEvent, SidebarView, render_connection_status_dot, render_env_badge,
    summarize_connection_error,
};
use crate::staged_bar::render_staged_bar;
use crate::workspace_dialog::{
    CreateWorkspaceDialog, CreateWorkspaceEvent, ManageWorkspacesDialog, ManageWorkspacesEvent,
    TransferWorkspaceDialog, TransferWorkspaceEvent, render_workspace_kind_badge,
    workspace_kind_icon,
};

/// `true` only when the profile is unlocked AND the statement was proven to be more than a
/// read. `SafeRead` statements always execute inside a READ ONLY transaction: a plain `SELECT`
/// can call side-effecting functions, and that label is exactly what lets a query skip the
/// approval dialog.
fn allow_write_for(profile_readonly: bool, risk: QueryRiskLevel) -> bool {
    !profile_readonly && risk != QueryRiskLevel::SafeRead
}

/// Advances a daemon start generation (`mcp_start_gen` / `remote_api_start_gen`) on every
/// start or stop. A start may only be installed while the generation it was spawned at is
/// still the current one, see [`start_is_current`].
fn bump_start_gen(start_gen: &mut u64) {
    *start_gen = start_gen.wrapping_add(1);
}

/// Whether a daemon start spawned at generation `start_gen` may still be installed: only while
/// no later start or stop happened and the toggle is still on. A start that finishes late was
/// built from settings the user has since switched off (for example a `0.0.0.0` bind), so its
/// listener must be shut down instead of kept.
fn start_is_current(start_gen: u64, current_gen: u64, toggle_on: bool) -> bool {
    start_gen == current_gen && toggle_on
}

/// What an installed daemon handle says about the server behind it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DaemonLiveness {
    /// No handle is installed: the daemon was never started, or was stopped.
    NotInstalled,
    /// A handle is installed and the daemon it belongs to is still running.
    Running,
    /// The handle outlived its daemon, which exited on its own and now serves nothing.
    Exited,
}

/// Classifies an installed daemon handle by `is_alive()`. A handle being installed is not
/// proof of a running server: the daemon can exit on its own and leave the handle behind.
#[must_use]
fn daemon_liveness(installed: bool, alive: bool) -> DaemonLiveness {
    match (installed, alive) {
        (false, _) => DaemonLiveness::NotInstalled,
        (true, true) => DaemonLiveness::Running,
        (true, false) => DaemonLiveness::Exited,
    }
}

/// Initial text for "Open in query". PostgreSQL and SQLite identifiers are quoted (embedded `"`
/// `"` doubled) so a catalog name can never break out of the identifier and append statements;
/// MongoDB names are serialized as JSON strings; a Redis key prefix becomes the `MATCH` pattern
/// of a `SCAN` that lists its keys without ever running `KEYS`.
#[must_use]
fn container_query_template(driver: DriverKind, namespace: &str, container: &str) -> String {
    match driver {
        DriverKind::Postgres | DriverKind::Sqlite | DriverKind::DuckDb => format!(
            "SELECT *\nFROM {}.{}\nLIMIT 100;",
            quote_pg_ident(namespace),
            quote_pg_ident(container)
        ),
        // ClickHouse names a table by its database, quoted by doubling the `"` too.
        DriverKind::ClickHouse => format!(
            "SELECT *\nFROM {}.{}\nLIMIT 100;",
            quote_pg_ident(namespace),
            quote_pg_ident(container)
        ),
        // MySQL and MariaDB name a table by its database too, and quote names with backticks
        // (an embedded one doubled): their servers read a double-quoted name as a string.
        DriverKind::Mysql | DriverKind::MariaDb => format!(
            "SELECT *\nFROM `{}`.`{}`\nLIMIT 100;",
            namespace.replace('`', "``"),
            container.replace('`', "``")
        ),
        DriverKind::Mongo => serde_json::to_string_pretty(&serde_json::json!({
            "find": container,
            "filter": {},
            "limit": 100
        }))
        .unwrap_or_default(),
        // The connection is already on its database; `*` names every key, and any other
        // container the keys below a prefix.
        DriverKind::Redis => {
            let pattern = if container == "*" {
                "*".to_string()
            } else {
                format!("{}:*", redis_glob_escape(container))
            };
            format!("SCAN 0 MATCH {} COUNT 100", redis_quote_arg(&pattern))
        }
    }
}

/// Binds the batch to the connection/database whose rows produced `edit`, then stages it.
///
/// A batch targets exactly one connection and database. Once it holds edits, an edit coming
/// from a different connection is refused (returns `false`) so the batch can never be applied
/// to the wrong server.
fn stage_bound_edit(
    batch: &mut StagedEditBatch,
    profile_name: Option<&str>,
    database: Option<&str>,
    edit: StagedEdit,
) -> bool {
    let profile_name = profile_name.map(str::trim).filter(|p| !p.is_empty());
    let database = database.map(str::trim).filter(|d| !d.is_empty());
    if !batch.is_empty()
        && (batch.profile_name.as_deref() != profile_name
            || batch.database.as_deref() != database)
    {
        return false;
    }
    batch.set_target(
        profile_name.map(ToOwned::to_owned),
        database.map(ToOwned::to_owned),
    );
    batch.stage(edit);
    true
}

/// The implicit default workspace config for a root config dir. Used when the
/// registry cannot be read, so the workbench always has an active workspace.
fn default_workspace_config() -> WorkspaceConfig {
    let now = chrono::Utc::now();
    WorkspaceConfig {
        id: DEFAULT_WORKSPACE_ID.to_string(),
        name: "Default".to_string(),
        kind: WorkspaceKind::Default,
        folder_path: None,
        remote_host: None,
        created_at: now,
        updated_at: now,
    }
}

/// Result of a cross-workspace transfer executed on the Tokio bridge.
#[derive(Debug)]
enum TransferOutcome {
    Collection(CollectionTransferReport),
    Environment(EnvironmentTransferReport),
}

/// Workspace-scoped runtime: a [`ProfileStore`] with scoped secrets, an
/// isolated [`ConnectionManager`] (pools and remote caches start empty, and a
/// Remote workspace is filtered to its own host), and the workspace's own
/// [`ApiStore`].
struct WorkspaceRuntime {
    store: Arc<ProfileStore>,
    manager: ConnectionManager,
    api_store: Arc<ApiStore>,
}

/// Opens the runtime of workspace `ws` from the registry, the root secret
/// store, and the root manager. Every store is scoped to the workspace:
/// secrets are re-encrypted under `ws:<id>:` keys (in-memory for Scratch) and
/// pools are never shared across workspaces.
fn open_workspace_runtime(
    registry: &WorkspaceRegistry,
    root_manager: &ConnectionManager,
    root_store: &Arc<ProfileStore>,
    root_secrets: &Arc<dyn SecretStore>,
    ws: &WorkspaceConfig,
) -> qdx_core::Result<WorkspaceRuntime> {
    let paths = registry.paths_for(ws)?;
    let scoped_secrets = paths.scoped_secrets(root_secrets.clone())?;
    let store = match ws.kind {
        // Reuse the exact store the app was launched with so hand-built
        // manifests and live caches keep working in the default workspace.
        WorkspaceKind::Default => root_store.clone(),
        WorkspaceKind::Scratch => Arc::new(ProfileStore::in_memory(scoped_secrets.clone())),
        _ => Arc::new(registry.open_profile_store(ws, root_secrets.clone())?),
    };
    let remote_store = paths.remotes_path().and_then(|path| {
        // Default uses the root vault; Remote gets a single-key view restricted
        // strictly to its bound host's `remote:<host>:api_key`; Local/Folder
        // use their own private manifest and scoped vault view.
        let remote_secrets: Arc<dyn SecretStore> = match ws.kind {
            WorkspaceKind::Default => root_secrets.clone(),
            WorkspaceKind::Remote => {
                let host = ws.remote_host.as_deref()?;
                Arc::new(RestrictedKeySecretStore::for_remote_host(root_secrets.clone(), host).ok()?)
            }
            _ => scoped_secrets.clone(),
        };
        Some(Arc::new(RemoteHostStore::with_path_and_secrets(
            path,
            remote_secrets,
        )))
    });
    let mut manager = root_manager.for_workspace(ws.id.as_str(), store.clone(), remote_store);
    if ws.kind == WorkspaceKind::Remote {
        // A Remote workspace sees exactly its own host entry, never another.
        manager = manager.with_remote_host_filter(ws.remote_host.clone());
    }
    let api_store = ApiStore::open_for_workspace(&paths, root_secrets.clone())
        .or_else(|err| {
            tracing::warn!("workspace '{}' api store failed to open: {err}", ws.id);
            ApiStore::open_in_memory(scoped_secrets.clone())
        })
        .map_err(|err| qdx_core::QdxError::Config(err.to_string()))
        .map(Arc::new)?;
    Ok(WorkspaceRuntime {
        store,
        manager,
        api_store,
    })
}

/// Resolves the initially selected profile and database for a freshly loaded
/// session: the saved selection when it still exists, otherwise the first
/// Local, then Development, then first profile.
fn initial_profile_selection(
    session_db: &DbSessionState,
    profiles: &[ConnectionProfile],
) -> (Option<String>, Option<String>) {
    let saved_profile_name = session_db
        .active_profile
        .as_deref()
        .filter(|name| profiles.iter().any(|p| p.name == *name));
    let active_profile = saved_profile_name
        .map(ToOwned::to_owned)
        .or_else(|| {
            profiles
                .iter()
                .find(|p| p.env == EnvironmentTag::Local)
                .or_else(|| profiles.iter().find(|p| p.env == EnvironmentTag::Development))
                .or_else(|| profiles.first())
                .map(|p| p.name.clone())
        });
    let active_database = active_profile.as_deref().and_then(|name| {
        let prof = profiles.iter().find(|p| p.name == name)?;
        if saved_profile_name == Some(name)
            && let Some(db) = session_db.active_database.as_deref()
            && (prof.show_all_databases || prof.database.as_deref() == Some(db))
        {
            return Some(db.to_string());
        }
        prof.database.clone()
    });
    (active_profile, active_database)
}

/// Rebuilds the DB tabs persisted in `session` for `profiles`, dropping
/// entries whose connection or draft no longer exists in this workspace.
fn restored_db_tabs(
    session: &WorkspaceSessionState,
    profiles: &[ConnectionProfile],
    drafts: &[qdx_core::QueryDraft],
) -> (Vec<WorkspaceTab>, usize) {
    let mut restored_tabs = Vec::new();
    for spec in session.db.open_tabs.iter().take(MAX_PERSISTED_TABS) {
        match spec {
            PersistedDbTab::Browse {
                profile_name,
                database,
                namespace,
                container,
                title,
                filter_text,
                view_mode,
                scratchpad_open,
                query_text,
            } => {
                let Some(prof) = profiles.iter().find(|p| p.name == *profile_name) else {
                    continue;
                };
                let mut tab = WorkspaceTab::new_browse(
                    prof.name.clone(),
                    database.clone(),
                    prof.driver,
                    namespace.clone(),
                    container.clone(),
                    title.clone(),
                );
                tab.is_loading = false;
                tab.filter_text = filter_text.clone();
                tab.view_mode = match view_mode {
                    PersistedViewMode::Json => ViewMode::Json,
                    PersistedViewMode::Table => ViewMode::Table,
                };
                tab.scratchpad_open = *scratchpad_open;
                tab.query_text = query_text.clone();
                restored_tabs.push(tab);
            }
            PersistedDbTab::Query {
                profile_name,
                database,
                title,
                query_text,
                view_mode,
            } => {
                let Some(prof) = profiles.iter().find(|p| p.name == *profile_name) else {
                    continue;
                };
                let mut tab = WorkspaceTab::new_query(
                    prof.name.clone(),
                    database.clone(),
                    prof.driver,
                    title.clone(),
                    query_text.clone(),
                );
                tab.view_mode = match view_mode {
                    PersistedViewMode::Json => ViewMode::Json,
                    PersistedViewMode::Table => ViewMode::Table,
                };
                restored_tabs.push(tab);
            }
            PersistedDbTab::Draft { draft_id } => {
                let Some(draft) = drafts.iter().find(|d| d.id == *draft_id) else {
                    continue;
                };
                let Some(prof) = profiles.iter().find(|p| p.name == draft.connection) else {
                    continue;
                };
                restored_tabs.push(WorkspaceTab::new_draft(
                    prof.driver,
                    prof.database.clone(),
                    draft,
                ));
            }
        }
    }
    let active_tab_ix = if restored_tabs.is_empty() {
        0
    } else {
        session.db.active_tab_ix.min(restored_tabs.len() - 1)
    };
    (restored_tabs, active_tab_ix)
}

/// Top-level workspace section switched via the `TitleBar` segmented control (`⌘1` / `⌘2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveSection {
    #[default]
    Databases,
    Api,
}

/// Root desktop workbench view owning workspace state, async DB bridge, and 3-zone layout.
pub struct WorkbenchView {
    active_section: ActiveSection,
    api_workspace: Option<Entity<ApiWorkspaceView>>,
    /// Subscription of the currently mounted API workspace; dropped and
    /// re-installed when the workspace (and its ApiStore) is rebound.
    api_ws_sub: Option<Subscription>,
    focus_handle: FocusHandle,
    /// The store and manager `run_desktop` was handed: the runtime of the
    /// implicit default workspace. Switching back to it restores these exact
    /// instances so hand-built manifests keep working.
    root_store: Arc<ProfileStore>,
    root_manager: Arc<ConnectionManager>,
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
    tokio: TokioBridge,
    /// Root qdx config dir shared by every workspace (`workspaces.toml`, `vault.enc`).
    root_config_dir: PathBuf,
    /// Unscoped secret store; each workspace derives its own scoped view.
    root_secrets: Arc<dyn SecretStore>,
    workspace_registry: Arc<WorkspaceRegistry>,
    active_workspace: WorkspaceConfig,
    /// Persisted workspaces from the registry (always includes the default).
    workspaces: Vec<WorkspaceConfig>,
    /// Live scratch workspaces of this session (never persisted).
    scratch_workspaces: Vec<WorkspaceConfig>,
    /// In-memory ApiStores of live scratch workspaces keyed by workspace id,
    /// so switching back to a scratch keeps its data for the session.
    scratch_api_stores: HashMap<String, Arc<ApiStore>>,
    /// In-memory ProfileStores of live scratch workspaces keyed by workspace id.
    scratch_profile_stores: HashMap<String, Arc<ProfileStore>>,
    /// Pre-opened ApiStore of the active workspace; `ensure_api_workspace`
    /// binds it lazily when the API section is first shown.
    active_api_store: Option<Arc<ApiStore>>,
    layout_prefs: WorkspaceLayoutPrefs,
    session: WorkspaceSessionState,
    session_save_seq: u64,
    settings: AppSettings,
    draft_store: Arc<DraftStore>,
    saved_query_store: Arc<SavedQueryStore>,
    history_store: Arc<HistoryStore>,
    /// Installed when a start completes, taken when the daemon is stopped. It outlives a
    /// daemon that exits on its own, so `is_some()` is not "a server is running":
    /// [`WorkbenchView::mcp_daemon_is_alive`] says whether one is.
    mcp_daemon: Option<McpDaemonHandle>,
    /// Bumped on every MCP daemon start/stop so a start that completes after the toggle moved
    /// on is recognised as stale and shut down rather than installed.
    mcp_start_gen: u64,
    remote_api_daemon: Option<RemoteApiDaemonHandle>,
    /// Remote API counterpart of `mcp_start_gen`.
    remote_api_start_gen: u64,

    profiles: Vec<ConnectionProfile>,
    active_profile: Option<String>,
    connection_statuses: HashMap<String, ConnectionStatus>,
    active_database: Option<String>,
    available_databases: Vec<String>,
    active_schema: AsyncState<SchemaTree>,
    active_schema_arc: Option<Arc<SchemaTree>>,
    tabs: Vec<WorkspaceTab>,
    active_tab_ix: usize,
    staged_edits: StagedEditBatch,

    main_split: Entity<ResizableState>,
    command_state: Entity<CommandState>,
    danger_confirm_input: Entity<InputState>,
    settings_controller: Entity<SettingsController>,
    sidebar: Entity<SidebarView>,
    query_pane: Entity<QueryPaneView>,
    inspector: Entity<InspectorView>,
    request_revision: u64,
    settings_open_nonce: u64,
    update_status: UiUpdateStatus,
    modal_subscription: Option<Subscription>,
    _subscriptions: Vec<Subscription>,
}

impl Focusable for WorkbenchView {
    fn focus_handle(&self, _: &gpui_kit::App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl WorkbenchView {
    pub fn new(
        store: Arc<ProfileStore>,
        manager: Arc<ConnectionManager>,
        tokio: TokioBridge,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let layout_prefs = WorkspaceLayoutPrefs::load();
        let root_config_dir = store.config_dir().to_path_buf();
        let root_secrets = store.secret_store().clone();
        let workspace_registry = Arc::new(WorkspaceRegistry::with_dir(&root_config_dir));
        let mut workspaces = workspace_registry.list().unwrap_or_default();
        if workspaces.is_empty() {
            // A registry that cannot be read still serves the implicit default.
            workspaces.push(default_workspace_config());
        }
        let active_workspace = workspace_registry
            .active_workspace()
            .unwrap_or_else(|_| default_workspace_config());
        // Honor the persisted active workspace at startup: for anything but the
        // implicit default, swap the handed-in runtime for the workspace-scoped
        // one. The default keeps the exact instances `run_desktop` was given.
        let root_store = store.clone();
        let root_manager = manager.clone();
        let mut store = store;
        let mut manager = manager;
        let mut active_api_store: Option<Arc<ApiStore>> = None;
        if active_workspace.kind != WorkspaceKind::Default
            && let Ok(runtime) = open_workspace_runtime(
                &workspace_registry,
                &root_manager,
                &root_store,
                &root_secrets,
                &active_workspace,
            )
        {
            store = runtime.store;
            manager = Arc::new(runtime.manager);
            active_api_store = Some(runtime.api_store);
        }
        let state_dir = workspace_registry
            .paths_for(&active_workspace)
            .ok()
            .and_then(|p| p.state_dir)
            .unwrap_or_else(|| root_config_dir.clone());
        let session = if active_workspace.kind.is_ephemeral() {
            WorkspaceSessionState::default()
        } else {
            WorkspaceSessionState::load(&state_dir)
        };
        let settings_store = Arc::new(SettingsStore::with_dir(&root_config_dir));
        let settings = settings_store.load().unwrap_or_default();
        let initial_theme = if settings.appearance.dark_mode {
            gpui_kit::component::ThemeMode::Dark
        } else {
            gpui_kit::component::ThemeMode::Light
        };
        crate::theme::apply_qdx_theme(initial_theme, cx);
        let draft_store = Arc::new(DraftStore::with_dir(&state_dir));
        let saved_query_store = Arc::new(SavedQueryStore::with_dir(&state_dir));
        let history_store = Arc::new(HistoryStore::with_dir(&state_dir));
        let mut profiles = store.list_profiles().unwrap_or_default();
        profiles.extend(manager.cached_remote_profiles());
        let remote_store = manager.remote_store().cloned();

        let pending_drafts = draft_store.list(true).unwrap_or_default();
        let (active_profile, active_database) =
            initial_profile_selection(&session.db, &profiles);
        let (restored_tabs, restored_tab_ix) =
            restored_db_tabs(&session, &profiles, &pending_drafts);
        let initial_section = match session.active_section {
            PersistedSection::Api => ActiveSection::Api,
            PersistedSection::Databases => ActiveSection::Databases,
        };

        let focus_handle = cx.focus_handle();
        let main_split = cx.new(|_| ResizableState::default());
        let command_state = cx.new(|cx| CommandState::new(window, cx));
        let danger_confirm_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Type connection name to confirm"));
        let settings_controller = cx.new(|_| {
            SettingsController::new(
                settings.clone(),
                settings_store.clone(),
                store.clone(),
                remote_store,
                profiles.clone(),
            )
        });
        let sidebar = cx.new(|cx| SidebarView::new(window, cx));
        let query_pane = cx.new(|cx| {
            QueryPaneView::new(
                layout_prefs.editor_height,
                layout_prefs.scratchpad_height,
                window,
                cx,
            )
        });
        let inspector = cx.new(|cx| InspectorView::new(window, cx));

        let mut subs = Vec::new();
        subs.push(cx.subscribe_in(
            &settings_controller,
            window,
            |this, _, event, window, cx| match event {
                SettingsControllerEvent::SettingsChanged(next) => {
                    this.settings = next.clone();
                    cx.notify();
                }
                SettingsControllerEvent::ToggleMcpDaemon(enabled) => {
                    this.toggle_mcp_daemon(*enabled, cx);
                }
                SettingsControllerEvent::ToggleRemoteApiDaemon(enabled) => {
                    this.toggle_remote_api_daemon(*enabled, cx);
                }
                SettingsControllerEvent::SyncRemotes => {
                    this.sync_remotes_async(cx);
                }
                SettingsControllerEvent::RemotesChanged => {
                    this.reload_profiles();
                    this.sync_sidebar(cx);
                }
                SettingsControllerEvent::OpenImportDbeaver => {
                    this.open_dbeaver_import_dialog(window, cx);
                }
                SettingsControllerEvent::CheckForUpdates => {
                    this.check_for_updates_async(true, cx);
                }
                SettingsControllerEvent::InstallUpdate => {
                    this.install_update_async(cx);
                }
                SettingsControllerEvent::RestartForUpdate => {
                    this.restart_for_update(cx);
                }
            },
        ));
        subs.push(
            cx.subscribe_in(&sidebar, window, |this, _, event, window, cx| match event {
                SidebarEvent::SelectProfile(name) => {
                    this.select_profile(name.clone(), window, cx);
                }
                SidebarEvent::SelectDatabase(db) => {
                    this.select_database(db.clone(), window, cx);
                }
                SidebarEvent::ToggleShowAllDatabases(name) => {
                    this.toggle_show_all_databases_for(name.clone(), window, cx);
                }
                SidebarEvent::EditProfile(name) => {
                    this.open_edit_connection_sheet(name.clone(), window, cx);
                }
                SidebarEvent::TestProfile(name) => {
                    this.test_profile_connection(name.clone(), window, cx);
                }
                SidebarEvent::DuplicateProfile(name) => {
                    this.duplicate_profile(name.clone(), window, cx);
                }
                SidebarEvent::MoveProfileToWorkspace(name) => {
                    if this.find_profile(name).is_some_and(|p| p.is_remote()) {
                        window.push_notification(
                            format!("'{name}' is a remote connection and cannot be moved across workspaces."),
                            cx,
                        );
                    } else {
                        this.begin_workspace_transfer(
                            TransferItemKind::Connection { name: name.clone() },
                            TransferMode::Move,
                            window,
                            cx,
                        );
                    }
                }
                SidebarEvent::DuplicateProfileToWorkspace(name) => {
                    if this.find_profile(name).is_some_and(|p| p.is_remote()) {
                        window.push_notification(
                            format!("'{name}' is a remote connection and cannot be duplicated across workspaces."),
                            cx,
                        );
                    } else {
                        this.begin_workspace_transfer(
                            TransferItemKind::Connection { name: name.clone() },
                            TransferMode::Duplicate,
                            window,
                            cx,
                        );
                    }
                }
                SidebarEvent::CopyProfileInfo(name) => {
                    this.copy_profile_info(name.clone(), window, cx);
                }
                SidebarEvent::RemoveProfile(name) => {
                    this.confirm_remove_profile(name.clone(), window, cx);
                }
                SidebarEvent::OpenNewConnection => {
                    this.open_new_connection_sheet(window, cx);
                }
                SidebarEvent::ToggleReadOnly(name) => {
                    this.toggle_readonly_for(name.clone(), window, cx);
                }
                SidebarEvent::OpenContainerBrowse {
                    namespace,
                    container,
                } => {
                    this.open_browse_tab(namespace.clone(), container.clone(), window, cx);
                }
                SidebarEvent::OpenContainerQuery {
                    namespace,
                    container,
                } => {
                    this.open_query_for_container(namespace.clone(), container.clone(), window, cx);
                }
                SidebarEvent::OpenDraft(draft_id) => {
                    this.open_draft_tab(draft_id, window, cx);
                }
                SidebarEvent::OpenImportDbeaver => {
                    this.open_dbeaver_import_dialog(window, cx);
                }
                SidebarEvent::RefreshSchema => {
                    this.refresh_active_schema(window, cx);
                }
                SidebarEvent::SyncRemotes => {
                    this.sync_remotes_async(cx);
                }
                SidebarEvent::ListPrefsChanged {
                    group_by,
                    sort_by,
                    sort_desc,
                } => {
                    this.layout_prefs.connection_group_by = *group_by;
                    this.layout_prefs.connection_sort_by = *sort_by;
                    this.layout_prefs.connection_sort_desc = *sort_desc;
                    this.layout_prefs.save();
                }
            }),
        );
        subs.push(cx.subscribe_in(
            &query_pane,
            window,
            |this, _, event, window, cx| match event {
                QueryPaneEvent::SelectTab(ix) => {
                    this.sync_query_texts_from_pane(cx);
                    let tab_changed = *ix != this.active_tab_ix;
                    this.active_tab_ix = *ix;
                    // The selected row belongs to the tab it was picked in. Drop it on a tab
                    // switch so its values are never edited, and the edit staged, against the
                    // connection of whichever tab is active now.
                    if tab_changed {
                        this.inspector.update(cx, |insp, cx| {
                            insp.set_selected_row(Vec::new(), None, cx);
                        });
                    }
                    this.push_tabs_to_pane(window, cx);
                    if this.tabs.get(this.active_tab_ix).is_some_and(|t| {
                        matches!(t.kind, TabKind::Browse { .. })
                            && t.results.is_empty()
                            && !t.is_loading
                            && t.last_error.is_none()
                    }) {
                        this.refresh_active_browse_tab(window, cx);
                    }
                    this.persist_session(cx);
                }
                QueryPaneEvent::CloseTab(ix) => {
                    this.close_tab(*ix, window, cx);
                }
                QueryPaneEvent::NewQueryTab => {
                    this.open_new_query_tab(None, window, cx);
                }
                QueryPaneEvent::OpenInQuery {
                    namespace,
                    container,
                } => {
                    this.open_query_for_container(namespace.clone(), container.clone(), window, cx);
                }
                QueryPaneEvent::RunActiveQuery => {
                    this.run_active_query(false, window, cx);
                }
                QueryPaneEvent::RunActiveSelection => {
                    this.run_active_query(true, window, cx);
                }
                QueryPaneEvent::ExplainActiveQuery => {
                    this.explain_active_query(window, cx);
                }
                QueryPaneEvent::SaveActiveQuery => {
                    this.save_active_query(window, cx);
                }
                QueryPaneEvent::DismissDraft(draft_id) => {
                    this.dismiss_draft(draft_id, window, cx);
                }
                QueryPaneEvent::RunBrowseFilter(filter) => {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab_ix) {
                        tab.filter_text = filter.clone();
                        tab.page = 0;
                    }
                    this.refresh_active_browse_tab(window, cx);
                    this.persist_session(cx);
                }
                QueryPaneEvent::ToggleViewMode(mode) => {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab_ix) {
                        tab.view_mode = *mode;
                    }
                    this.push_tabs_to_pane(window, cx);
                    this.persist_session(cx);
                }
                QueryPaneEvent::ToggleScratchpad => {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab_ix) {
                        tab.scratchpad_open = !tab.scratchpad_open;
                    }
                    this.push_tabs_to_pane(window, cx);
                    this.persist_session(cx);
                }
                QueryPaneEvent::SelectedRow { row } => {
                    this.on_row_selected(row.clone(), cx);
                }
                QueryPaneEvent::UpdateParam { name, value } => {
                    if let Some(tab) = this.tabs.get_mut(this.active_tab_ix) {
                        tab.param_values.insert(name.clone(), value.clone());
                    }
                }
                QueryPaneEvent::ExportActiveResult => {
                    this.export_active_result(window, cx);
                }
                QueryPaneEvent::EditorHeightChanged(h) => {
                    this.layout_prefs.editor_height = *h;
                    this.layout_prefs.save();
                }
                QueryPaneEvent::ScratchpadHeightChanged(h) => {
                    this.layout_prefs.scratchpad_height = *h;
                    this.layout_prefs.save();
                }
                QueryPaneEvent::QueryTextEdited => {
                    this.schedule_debounced_session_save(window, cx);
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &inspector,
            window,
            |this, _, event, window, cx| match event {
                InspectorEvent::StageCellEdit(edit) => {
                    // Bind the batch to the connection/database of the tab whose row is being
                    // edited, never to whatever connection is active in the sidebar. That is
                    // the active tab: the inspector drops its row on every tab switch (see the
                    // `SelectTab` handler and `InspectorView::set_context`), so a row can only
                    // be edited while the tab it came from is the active one.
                    let (profile_name, database) = this
                        .tabs
                        .get(this.active_tab_ix)
                        .map_or((None, None), |t| {
                            (Some(t.profile_name.as_str()), t.database.as_deref())
                        });
                    if !stage_bound_edit(
                        &mut this.staged_edits,
                        profile_name,
                        database,
                        edit.clone(),
                    ) {
                        window.push_notification(
                            format!(
                                "Staged edits belong to connection '{}'; apply or discard them before editing another connection.",
                                this.staged_edits.profile_name.as_deref().unwrap_or("?")
                            ),
                            cx,
                        );
                    }
                    cx.notify();
                }
            },
        ));

        let mut view = Self {
            active_section: initial_section,
            api_workspace: None,
            api_ws_sub: None,
            focus_handle,
            root_store,
            root_manager,
            store,
            manager,
            tokio,
            root_config_dir,
            root_secrets,
            workspace_registry,
            active_workspace,
            workspaces,
            scratch_workspaces: Vec::new(),
            scratch_api_stores: HashMap::new(),
            scratch_profile_stores: HashMap::new(),
            active_api_store,
            layout_prefs,
            session,
            session_save_seq: 0,
            settings,
            draft_store,
            saved_query_store,
            history_store,
            mcp_daemon: None,
            mcp_start_gen: 0,
            remote_api_daemon: None,
            remote_api_start_gen: 0,
            profiles,
            active_profile,
            connection_statuses: HashMap::new(),
            active_database,
            available_databases: Vec::new(),
            active_schema: AsyncState::Idle,
            active_schema_arc: None,
            tabs: restored_tabs,
            active_tab_ix: restored_tab_ix,
            staged_edits: StagedEditBatch::new(),
            main_split,
            command_state,
            danger_confirm_input,
            settings_controller,
            sidebar,
            query_pane,
            inspector,
            request_revision: 0,
            settings_open_nonce: 0,
            update_status: UiUpdateStatus::Idle,
            modal_subscription: None,
            _subscriptions: subs,
        };

        let weak_close = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_, cx| {
            let _ = weak_close.update(cx, |this, cx| {
                this.persist_session(cx);
            });
            true
        });

        view.sidebar.update(cx, |sb, cx| {
            sb.set_list_prefs(
                view.layout_prefs.connection_group_by,
                view.layout_prefs.connection_sort_by,
                view.layout_prefs.connection_sort_desc,
                cx,
            );
        });
        view.sync_sidebar(cx);
        if view.settings.mcp.enabled {
            view.toggle_mcp_daemon(true, cx);
        }
        if view.settings.remote_api.enabled {
            view.toggle_remote_api_daemon(true, cx);
        }
        if view
            .manager
            .remote_store()
            .and_then(|rs| rs.list_remotes().ok())
            .is_some_and(|list| list.iter().any(|r| r.enabled))
        {
            view.sync_remotes_async(cx);
        }
        if view.active_profile.is_some() {
            view.refresh_active_schema(window, cx);
        }
        if !view.tabs.is_empty() {
            view.push_tabs_to_pane(window, cx);
            if view.active_section == ActiveSection::Databases
                && view
                    .tabs
                    .get(view.active_tab_ix)
                    .is_some_and(|t| matches!(t.kind, TabKind::Browse { .. }))
            {
                view.refresh_active_browse_tab(window, cx);
            }
        }
        if view.active_section == ActiveSection::Api {
            let sb = view.layout_prefs.sidebar_visible;
            let insp = view.layout_prefs.inspector_visible;
            let ws = view.ensure_api_workspace(window, cx);
            ws.update(cx, |api, cx| api.set_pane_visibility(sb, insp, cx));
        }
        view.maybe_start_background_update_check(cx);
        view
    }

    fn set_update_status(&mut self, next: UiUpdateStatus, cx: &mut Context<Self>) {
        self.update_status = next.clone();
        self.settings_controller.update(cx, |ctrl, cx| {
            ctrl.update_status = next;
            cx.notify();
        });
        cx.notify();
    }

    fn maybe_start_background_update_check(&mut self, cx: &mut Context<Self>) {
        if self.tokio.is_deterministic()
            || !self.settings.updates.auto_check
            || is_auto_update_check_disabled_by_env()
        {
            return;
        }
        let build = BuildInfo::current("desktop");
        if !build.has_release_pubkey() {
            return;
        }
        let cache_store = UpdateCacheStore::with_dir(&self.root_config_dir);
        if let Ok(Some(cache)) = cache_store.load()
            && UpdateCacheStore::is_fresh(&cache, chrono::Utc::now(), DEFAULT_UPDATE_CHECK_TTL_SECS)
        {
            if cache.artifact_available
                && let (Ok(current), Ok(latest)) = (
                    SemVer::parse(build.version),
                    SemVer::parse(&cache.latest_version),
                )
                && latest > current
            {
                // Re-verify signed manifest before offering an install button.
                self.check_for_updates_async(false, cx);
            }
            return;
        }
        let weak = cx.entity().downgrade();
        let task = self.tokio.spawn(cx, async {
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        });
        cx.spawn(async move |_, cx| {
            task.await;
            let _ = weak.update(cx, |this, cx| {
                this.check_for_updates_async(false, cx);
            });
        })
        .detach();
    }

    pub fn check_for_updates_async(&mut self, manual: bool, cx: &mut Context<Self>) {
        if matches!(
            self.update_status,
            UiUpdateStatus::Checking | UiUpdateStatus::Downloading { .. }
        ) {
            return;
        }
        let build = BuildInfo::current("desktop");
        if manual {
            self.set_update_status(UiUpdateStatus::Checking, cx);
        }
        let config_dir = self.root_config_dir.clone();
        let task = self.tokio.spawn(cx, async move {
            let client = UpdateClient::for_build(&build)?;
            let res = client.check_for_update(&build, None).await?;
            let cache_store = UpdateCacheStore::with_dir(&config_dir);
            let cache_entry = match &res {
                UpdateCheckResult::UpToDate {
                    current_version,
                    latest_version,
                } => UpdateCheckCache {
                    checked_at: chrono::Utc::now(),
                    current_version: current_version.clone(),
                    latest_version: latest_version.clone(),
                    notes_url: String::new(),
                    artifact_available: false,
                },
                UpdateCheckResult::UpdateAvailable(offer) => UpdateCheckCache {
                    checked_at: chrono::Utc::now(),
                    current_version: offer.current_version.clone(),
                    latest_version: offer.latest_version.clone(),
                    notes_url: offer.notes_url.clone(),
                    artifact_available: true,
                },
                UpdateCheckResult::NoArtifactForPlatform {
                    current_version,
                    latest_version,
                    notes_url,
                    ..
                } => UpdateCheckCache {
                    checked_at: chrono::Utc::now(),
                    current_version: current_version.clone(),
                    latest_version: latest_version.clone(),
                    notes_url: notes_url.clone(),
                    artifact_available: false,
                },
            };
            let _ = cache_store.save(&cache_entry);
            Ok::<_, qdx_core::QdxError>(res)
        });
        let weak = cx.entity().downgrade();
        cx.spawn(async move |_, cx| {
            let outcome = task.await;
            let _ = weak.update(cx, |this, cx| match outcome {
                Ok(UpdateCheckResult::UpToDate { .. }) => {
                    this.set_update_status(
                        UiUpdateStatus::UpToDate {
                            checked_at: Some(chrono::Local::now().format("%H:%M").to_string()),
                        },
                        cx,
                    );
                }
                Ok(UpdateCheckResult::UpdateAvailable(offer)) => {
                    this.set_update_status(UiUpdateStatus::Available(offer), cx);
                }
                Ok(UpdateCheckResult::NoArtifactForPlatform {
                    latest_version,
                    artifact_key,
                    ..
                }) => {
                    if manual {
                        this.set_update_status(
                            UiUpdateStatus::Error(format!(
                                "Version {latest_version} is available, but no prebuilt artifact exists for '{artifact_key}'."
                            )),
                            cx,
                        );
                    }
                }
                Err(err) => {
                    if manual {
                        this.set_update_status(UiUpdateStatus::Error(err.to_string()), cx);
                    } else if matches!(this.update_status, UiUpdateStatus::Checking) {
                        this.set_update_status(UiUpdateStatus::Idle, cx);
                    }
                }
            });
        })
        .detach();
    }

    pub fn install_update_async(&mut self, cx: &mut Context<Self>) {
        let offer = match self.update_status.clone() {
            UiUpdateStatus::Available(offer) => offer,
            _ => return,
        };
        let target_exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                self.set_update_status(
                    UiUpdateStatus::Error(format!("Cannot locate qdx binary: {err}")),
                    cx,
                );
                return;
            }
        };
        if let InstallManagement::ExternallyManaged {
            manager,
            upgrade_command,
        } = detect_install_management(&target_exe)
        {
            self.set_update_status(
                UiUpdateStatus::ExternallyManaged {
                    version: offer.latest_version,
                    manager,
                    command: upgrade_command,
                },
                cx,
            );
            return;
        }
        let version = offer.latest_version.clone();
        self.set_update_status(
            UiUpdateStatus::Downloading {
                version: version.clone(),
                percent: Some(0),
            },
            cx,
        );
        let build = BuildInfo::current("desktop");
        let task = self.tokio.spawn(cx, async move {
            let client = UpdateClient::for_build(&build)?;
            client
                .download_and_install(&build, &offer, &target_exe, |_| {})
                .await
        });
        let weak = cx.entity().downgrade();
        cx.spawn(async move |_, cx| {
            let outcome = task.await;
            let _ = weak.update(cx, |this, cx| match outcome {
                Ok(installed) => {
                    this.set_update_status(
                        UiUpdateStatus::ReadyToRestart {
                            version: installed.new_version,
                        },
                        cx,
                    );
                }
                Err(err) => {
                    this.set_update_status(UiUpdateStatus::Error(err.to_string()), cx);
                }
            });
        })
        .detach();
    }

    pub fn restart_for_update(&mut self, cx: &mut Context<Self>) {
        let exe = match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                self.set_update_status(
                    UiUpdateStatus::Error(format!("Cannot locate qdx binary to restart: {err}")),
                    cx,
                );
                return;
            }
        };
        self.persist_session(cx);
        if let Err(err) = std::process::Command::new(&exe).spawn() {
            self.set_update_status(
                UiUpdateStatus::Error(format!("Failed restarting qdx: {err}")),
                cx,
            );
            return;
        }
        cx.quit();
    }

    fn sync_query_texts_from_pane(&mut self, cx: &gpui_kit::App) {
        let texts = self.query_pane.read(cx).export_query_texts();
        for tab in &mut self.tabs {
            if let Some(q) = texts.get(&tab.id) {
                tab.query_text = q.clone();
            }
        }
    }

    pub fn persist_session(&mut self, cx: &gpui_kit::App) {
        self.sync_query_texts_from_pane(cx);
        self.session.active_section = match self.active_section {
            ActiveSection::Databases => PersistedSection::Databases,
            ActiveSection::Api => PersistedSection::Api,
        };
        let open_tabs = self
            .tabs
            .iter()
            .take(MAX_PERSISTED_TABS)
            .map(|tab| match &tab.kind {
                TabKind::Browse {
                    namespace,
                    container,
                } => PersistedDbTab::Browse {
                    profile_name: tab.profile_name.clone(),
                    database: tab.database.clone(),
                    namespace: namespace.clone(),
                    container: container.clone(),
                    title: truncate_utf8(&tab.title, 128),
                    filter_text: truncate_utf8(&tab.filter_text, MAX_PERSISTED_FILTER_BYTES),
                    view_mode: match tab.view_mode {
                        ViewMode::Json => PersistedViewMode::Json,
                        ViewMode::Table => PersistedViewMode::Table,
                    },
                    scratchpad_open: tab.scratchpad_open,
                    query_text: truncate_utf8(&tab.query_text, MAX_PERSISTED_QUERY_BYTES),
                },
                TabKind::Query => PersistedDbTab::Query {
                    profile_name: tab.profile_name.clone(),
                    database: tab.database.clone(),
                    title: truncate_utf8(&tab.title, 128),
                    query_text: truncate_utf8(&tab.query_text, MAX_PERSISTED_QUERY_BYTES),
                    view_mode: match tab.view_mode {
                        ViewMode::Json => PersistedViewMode::Json,
                        ViewMode::Table => PersistedViewMode::Table,
                    },
                },
                TabKind::Draft { draft_id, .. } => PersistedDbTab::Draft {
                    draft_id: draft_id.clone(),
                },
            })
            .collect();
        self.session.db = DbSessionState {
            active_profile: self.active_profile.clone(),
            active_database: self.active_database.clone(),
            open_tabs,
            active_tab_ix: self.active_tab_ix,
        };
        if let Some(ws) = &self.api_workspace {
            self.session.api = ws.read(cx).snapshot_session(cx);
        }
        // Scratch workspaces keep everything in memory: nothing may hit the
        // disk, including session state. Folder workspaces store session.json
        // in their private state dir under `<root>/workspaces/<id>`, never in
        // the Git-tracked `<folder>/.qdx/` directory.
        if let Some(dir) = self.session_dir() {
            self.session.save(&dir);
        }
    }

    fn schedule_debounced_session_save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.session_save_seq = self.session_save_seq.wrapping_add(1);
        let seq = self.session_save_seq;
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(800))
                .await;
            let _ = this.update(cx, |view, cx| {
                if view.session_save_seq == seq {
                    view.persist_session(cx);
                }
            });
        })
        .detach();
    }

    #[must_use]
    pub fn active_profile_name(&self) -> Option<&str> {
        self.active_profile.as_deref()
    }

    #[must_use]
    pub fn active_database_name(&self) -> Option<&str> {
        self.active_database.as_deref()
    }

    #[must_use]
    pub fn api_workspace_entity(&self) -> Option<Entity<ApiWorkspaceView>> {
        self.api_workspace.clone()
    }

    #[must_use]
    pub fn debug_db_tabs(&self) -> (usize, Vec<(String, String)>) {
        (
            self.active_tab_ix,
            self.tabs
                .iter()
                .map(|t| (t.title.clone(), t.query_text.clone()))
                .collect(),
        )
    }

    fn find_profile(&self, name: &str) -> Option<ConnectionProfile> {
        if qdx_core::split_federated_name(name).is_some() {
            self.profiles.iter().find(|p| p.name == name).cloned()
        } else {
            self.store
                .get_profile(name)
                .ok()
                .or_else(|| self.profiles.iter().find(|p| p.name == name).cloned())
        }
    }

    fn reload_profiles(&mut self) {
        let mut profiles = self.store.list_profiles().unwrap_or_default();
        profiles.extend(self.manager.cached_remote_profiles());
        self.profiles = profiles;
        self.connection_statuses
            .retain(|name, _| self.profiles.iter().any(|p| &p.name == name));
    }

    fn active_profile_obj(&self) -> Option<&ConnectionProfile> {
        let name = self.active_profile.as_deref()?;
        self.profiles.iter().find(|p| p.name == name)
    }

    fn sync_sidebar(&mut self, cx: &mut Context<Self>) {
        let profiles = self.profiles.clone();
        let active = self.active_profile.clone();
        let connection_statuses = self.connection_statuses.clone();
        let active_db = self.active_database.clone();
        let available_dbs = self.available_databases.clone();
        let schema = self.active_schema.clone();
        let drafts = if self.active_workspace.kind.is_ephemeral() {
            Vec::new()
        } else {
            self.draft_store.list(true).unwrap_or_default()
        };
        self.sidebar.update(cx, |sb, cx| {
            sb.set_profiles(profiles.clone(), active, cx);
            sb.set_connection_statuses(connection_statuses, cx);
            sb.set_database_state(active_db, available_dbs, cx);
            sb.set_schema_state(schema, cx);
            sb.set_pending_drafts(drafts, cx);
        });
        self.settings_controller.update(cx, |ctrl, _| {
            ctrl.profiles = profiles;
        });
    }

    fn push_tabs_to_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let tabs = self.tabs.clone();
        let active_ix = self.active_tab_ix;
        let driver = self.active_profile_obj().map(|p| p.driver);
        let env = self
            .active_profile_obj()
            .map_or(EnvironmentTag::Local, |p| p.env);
        let readonly = self.active_profile_obj().is_none_or(|p| p.readonly);
        // The inspector edits rows of the *active tab*, so its write lock follows that tab's
        // connection (`find_profile(&tab.profile_name)`) rather than the connection currently
        // highlighted in the sidebar, which may be a different, writable one.
        let inspector_readonly = self
            .tabs
            .get(active_ix)
            .and_then(|t| self.find_profile(&t.profile_name))
            .is_none_or(|p| p.readonly);
        let schema_tree = self.active_schema_arc.clone();

        self.query_pane.update(cx, |pane, cx| {
            pane.sync_tabs(
                TabsSnapshot {
                    tabs,
                    active_ix,
                    driver,
                    env,
                    readonly,
                    schema_tree,
                },
                window,
                cx,
            );
        });

        if let Some(tab) = self.tabs.get(self.active_tab_ix) {
            let (ns, cont) = match &tab.kind {
                TabKind::Browse {
                    namespace,
                    container,
                } => (namespace.clone(), container.clone()),
                TabKind::Query | TabKind::Draft { .. } => (String::new(), String::new()),
            };
            let schema = tab.object_schema.clone();
            // The inspector also tracks which tab of which connection it is pointed at, so a
            // row selected in another tab (same connection or not) is dropped here as well.
            let (profile_name, tab_id) = (Some(tab.profile_name.clone()), Some(tab.id));
            self.inspector.update(cx, |insp, cx| {
                insp.set_context(profile_name, tab_id, ns, cont, inspector_readonly, schema, cx);
            });
        } else {
            self.inspector.update(cx, |insp, cx| {
                insp.set_context(None, None, String::new(), String::new(), true, None, cx);
            });
        }
        cx.notify();
    }

    pub fn select_profile(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        self.active_profile = Some(name.clone());
        self.active_database = self
            .profiles
            .iter()
            .find(|p| p.name == name)
            .and_then(|p| p.database.clone());
        self.available_databases.clear();
        self.active_schema = AsyncState::Loading;
        self.active_schema_arc = None;
        self.sync_sidebar(cx);
        self.refresh_active_schema(window, cx);
        self.push_tabs_to_pane(window, cx);
        self.persist_session(cx);
    }

    pub fn select_database(&mut self, db: String, window: &mut Window, cx: &mut Context<Self>) {
        let trimmed = db.trim();
        if trimmed.is_empty() || self.active_database.as_deref() == Some(trimmed) {
            return;
        }
        self.active_database = Some(trimmed.to_string());
        self.refresh_active_schema(window, cx);
        self.push_tabs_to_pane(window, cx);
        self.persist_session(cx);
    }

    pub fn refresh_active_schema(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(profile_name) = self.active_profile.clone() else {
            return;
        };
        let target_db = self.active_database.clone();
        let show_all = self
            .active_profile_obj()
            .is_some_and(|p| p.show_all_databases);
        self.request_revision = self.request_revision.wrapping_add(1);
        let rev = self.request_revision;
        self.active_schema = AsyncState::Loading;
        self.active_schema_arc = None;
        self.connection_statuses
            .insert(profile_name.clone(), ConnectionStatus::Connecting);
        self.sync_sidebar(cx);

        let manager = self.manager.clone();
        let profile_name_done = profile_name.clone();
        let task = self.tokio.spawn(cx, async move {
            let driver = manager
                .get_or_connect_for_database(&profile_name, target_db.as_deref())
                .await?;
            let health = driver.health_check().await.ok();
            let dbs = if show_all {
                driver.list_databases().await.unwrap_or_default()
            } else {
                Vec::new()
            };
            let tree = driver.introspect_schema().await?;
            Ok::<_, qdx_core::QdxError>((health, dbs, tree))
        });

        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |view, cx| {
                if let Some(prof) = view.profiles.iter().find(|p| p.name == profile_name_done) {
                    let status = match &res {
                        Ok(_) => ConnectionStatus::Connected,
                        Err(err) => ConnectionStatus::Error(
                            summarize_connection_error(&err.to_string(), Some(prof)).title,
                        ),
                    };
                    view.connection_statuses.insert(profile_name_done, status);
                }
                if view.request_revision != rev {
                    view.sync_sidebar(cx);
                    return;
                }
                match res {
                    Ok((health, dbs, tree)) => {
                        if show_all {
                            if !dbs.is_empty() {
                                view.available_databases = dbs;
                            } else if let Some(ref db) = view.active_database {
                                view.available_databases = vec![db.clone()];
                            }
                            if view.active_database.is_none() {
                                view.active_database = view.available_databases.first().cloned();
                            }
                        } else {
                            view.available_databases.clear();
                        }
                        view.active_schema_arc = Some(Arc::new(tree.clone()));
                        view.active_schema = AsyncState::Loaded(tree);
                        view.sidebar.update(cx, |sb, cx| {
                            sb.set_driver_version(health.map(|h| h.driver_version), cx);
                        });
                    }
                    Err(err) => {
                        view.active_schema_arc = None;
                        view.active_schema = AsyncState::Failed(err.to_string());
                    }
                }
                view.sidebar.update(cx, |sb, cx| {
                    sb.set_list_prefs(
                        view.layout_prefs.connection_group_by,
                        view.layout_prefs.connection_sort_by,
                        view.layout_prefs.connection_sort_desc,
                        cx,
                    );
                });
                view.sync_sidebar(cx);
            });
        })
        .detach();
    }

    pub fn open_browse_tab(
        &mut self,
        namespace: String,
        container: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self.active_profile_obj().cloned() else {
            return;
        };
        let target_db = self
            .active_database
            .clone()
            .or_else(|| profile.database.clone());
        if let Some(existing_ix) = self.tabs.iter().position(|t| {
            t.profile_name == profile.name
                && t.database == target_db
                && matches!(
                    &t.kind,
                    TabKind::Browse { namespace: n, container: c } if n == &namespace && c == &container
                )
        }) {
            self.active_tab_ix = existing_ix;
            self.push_tabs_to_pane(window, cx);
            return;
        }

        let tab_title = match (profile.show_all_databases, target_db.as_deref()) {
            (true, Some(db)) if profile.database.as_deref() != Some(db) => {
                format!("{container} · {db}")
            }
            _ => container.clone(),
        };
        let tab = WorkspaceTab::new_browse(
            profile.name,
            target_db,
            profile.driver,
            namespace,
            container,
            tab_title,
        );
        self.tabs.push(tab);
        self.active_tab_ix = self.tabs.len() - 1;
        self.push_tabs_to_pane(window, cx);
        self.refresh_active_browse_tab(window, cx);
        self.persist_session(cx);
    }

    fn refresh_active_browse_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active_tab_ix) else {
            return;
        };
        let TabKind::Browse {
            namespace,
            container,
        } = tab.kind.clone()
        else {
            return;
        };
        let tab_id = tab.id;
        let profile_name = tab.profile_name.clone();
        let target_db = tab.database.clone();
        let filter = (!tab.filter_text.trim().is_empty()).then(|| tab.filter_text.clone());
        let limit = tab.page_size;
        let offset = tab.page * tab.page_size;
        tab.is_loading = true;
        tab.last_error = None;
        self.push_tabs_to_pane(window, cx);

        let Some(profile) = self.find_profile(&profile_name) else {
            return;
        };
        let policy = ExecutionPolicy::for_profile(&profile, false, Some(limit), None);
        let manager = self.manager.clone();

        let profile_name_done = profile_name.clone();
        let task = self.tokio.spawn(cx, async move {
            let driver = manager
                .get_or_connect_for_database(&profile_name, target_db.as_deref())
                .await?;
            let schema = driver.describe_object(&namespace, &container).await.ok();
            let res = driver
                .browse_object(
                    &BrowseRequest {
                        namespace,
                        container,
                        filter,
                        order_by: None,
                        limit,
                        offset,
                    },
                    &policy,
                )
                .await?;
            Ok::<_, qdx_core::QdxError>((schema, res))
        });

        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |view, window, cx| {
                let mut status_changed = false;
                if let Some(target_tab) = view.tabs.iter_mut().find(|t| t.id == tab_id) {
                    target_tab.is_loading = false;
                    match res {
                        Ok((schema, qres)) => {
                            target_tab.object_schema = schema.map(Arc::new);
                            target_tab.results = Arc::new(vec![qres]);
                            target_tab.active_sub_tab = ResultSubTab::Result(0);
                            if view.connection_statuses.get(&profile_name_done)
                                != Some(&ConnectionStatus::Connected)
                            {
                                view.connection_statuses
                                    .insert(profile_name_done, ConnectionStatus::Connected);
                                status_changed = true;
                            }
                        }
                        Err(err) => {
                            if is_connection_level_error(&err)
                                && let Some(prof) =
                                    view.profiles.iter().find(|p| p.name == profile_name_done)
                            {
                                view.connection_statuses.insert(
                                    profile_name_done,
                                    ConnectionStatus::Error(
                                        summarize_connection_error(&err.to_string(), Some(prof))
                                            .title,
                                    ),
                                );
                                status_changed = true;
                            }
                            target_tab.last_error = Some(err.to_string());
                        }
                    }
                }
                if status_changed {
                    view.sync_sidebar(cx);
                }
                view.push_tabs_to_pane(window, cx);
            });
        })
        .detach();
    }

    pub fn open_new_query_tab(
        &mut self,
        initial_sql: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self.active_profile_obj().cloned() else {
            self.open_new_connection_sheet(window, cx);
            return;
        };
        let query_count = self
            .tabs
            .iter()
            .filter(|t| matches!(t.kind, TabKind::Query))
            .count()
            + 1;
        let initial = initial_sql.unwrap_or_else(|| match profile.driver {
            DriverKind::Postgres => "SELECT 1 AS ok;".to_string(),
            DriverKind::Mongo => {
                "{\n  \"find\": \"\",\n  \"filter\": {},\n  \"limit\": 50\n}".to_string()
            }
            DriverKind::Redis => "PING\nINFO server".to_string(),
            DriverKind::Sqlite => "SELECT sqlite_version() AS sqlite_version;".to_string(),
            DriverKind::DuckDb => {
                "SELECT version() AS duckdb_version, current_database() AS database;".to_string()
            }
            DriverKind::ClickHouse => {
                "SELECT version() AS version, currentDatabase() AS database;".to_string()
            }
            DriverKind::Mysql | DriverKind::MariaDb => {
                "SELECT VERSION() AS version, DATABASE() AS database;".to_string()
            }
        });
        let target_db = self
            .active_database
            .clone()
            .or_else(|| profile.database.clone());
        let tab = WorkspaceTab::new_query(
            profile.name,
            target_db,
            profile.driver,
            format!("Query {query_count}"),
            initial,
        );
        self.tabs.push(tab);
        self.active_tab_ix = self.tabs.len() - 1;
        self.push_tabs_to_pane(window, cx);
        self.persist_session(cx);
    }

    fn open_query_for_container(
        &mut self,
        namespace: String,
        container: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self.active_profile_obj().cloned() else {
            return;
        };
        let initial = container_query_template(profile.driver, &namespace, &container);
        self.open_new_query_tab(Some(initial), window, cx);
    }

    fn close_tab(&mut self, ix: usize, window: &mut Window, cx: &mut Context<Self>) {
        if ix >= self.tabs.len() {
            return;
        }
        self.tabs.remove(ix);
        if self.active_tab_ix >= self.tabs.len() && !self.tabs.is_empty() {
            self.active_tab_ix = self.tabs.len() - 1;
        }
        self.push_tabs_to_pane(window, cx);
        self.persist_session(cx);
    }

    pub fn run_active_query(
        &mut self,
        selection_only: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let editor_text = if selection_only {
            self.query_pane.read(cx).current_selection_or_query(cx)
        } else {
            self.query_pane.read(cx).current_editor_text(cx)
        };
        let Some(tab) = self.tabs.get_mut(self.active_tab_ix) else {
            return;
        };
        if !selection_only {
            tab.query_text = editor_text.clone();
        }
        let resolved_query = substitute_named_params(&editor_text, &tab.param_values);
        let tab_id = tab.id;
        let profile_name = tab.profile_name.clone();
        let draft_id = match &tab.kind {
            TabKind::Draft { draft_id, .. } => Some(draft_id.clone()),
            _ => None,
        };

        let Some(profile) = self.find_profile(&profile_name) else {
            return;
        };
        let classification: QueryClassification =
            classify_query(profile.driver, &resolved_query, profile.env);

        if profile.readonly && classification.risk != QueryRiskLevel::SafeRead {
            if let Some(target_tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
                target_tab.last_error = Some(format!(
                    "Blocked by readonly mode on '{}' ({}): unlock the connection lock icon before running {} queries.",
                    profile.name,
                    profile.env,
                    classification.risk.label()
                ));
            }
            self.push_tabs_to_pane(window, cx);
            return;
        }

        if self.settings.security.approval_needed_for_unsafe_query
            && classification.risk != QueryRiskLevel::SafeRead
        {
            self.open_danger_confirmation_dialog(
                tab_id,
                profile,
                classification,
                editor_text,
                resolved_query,
                draft_id,
                window,
                cx,
            );
            return;
        }

        self.dispatch_query_execution(
            tab_id,
            profile,
            classification.risk,
            editor_text,
            resolved_query,
            draft_id,
            window,
            cx,
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "AlertDialog modal confirmation requires tab, profile, classification, and query state"
    )]
    fn open_danger_confirmation_dialog(
        &mut self,
        tab_id: uuid::Uuid,
        profile: ConnectionProfile,
        classification: QueryClassification,
        raw_query: String,
        resolved_query: String,
        draft_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.danger_confirm_input.update(cx, |s, cx| {
            s.set_value("", window, cx);
        });
        let confirm_input = self.danger_confirm_input.clone();
        let view_entity = cx.entity();
        let expected_name = profile.name.clone();
        let requires_typed = classification.requires_typed_confirmation;
        let risk = classification.risk;
        let hazards = classification.hazards.clone();
        let preview = resolved_query.chars().take(280).collect::<String>();
        let title_text = format!("Run {} query on \"{}\"?", classification.verb, profile.name);
        let desc_text = format!(
            "Classified as {} on {} profile '{}'. Review detected hazards before running.",
            classification.risk.label(),
            profile.env,
            profile.name
        );

        window.open_alert_dialog(cx, move |alert, _, cx| {
            let typed_ok =
                !requires_typed || confirm_input.read(cx).value().trim() == expected_name.as_str();
            let view_run = view_entity.clone();
            let prof_clone = profile.clone();
            let raw_q = raw_query.clone();
            let res_q = resolved_query.clone();
            let draft_clone = draft_id.clone();

            let mut body = v_flex()
                .gap_2()
                .w_full()
                .children(hazards.iter().map(|h| {
                    h_flex()
                        .gap_1p5()
                        .items_center()
                        .child(
                            Icon::new(LucideIcon::TriangleAlert)
                                .xsmall()
                                .text_color(cx.theme().warning),
                        )
                        .child(div().text_xs().child(h.message.clone()))
                }))
                .child(
                    div()
                        .p_2()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().muted)
                        .text_xs()
                        .font_family(cx.theme().mono_font_family.clone())
                        .child(preview.clone()),
                );

            if requires_typed {
                body = body
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .child(format!(
                                "Type '{}' below to confirm execution:",
                                expected_name
                            )),
                    )
                    .child(
                        Input::new(&confirm_input)
                            .id("danger-confirm-name-input")
                            .small(),
                    );
            }

            alert
                .width(px(500.0))
                .icon(
                    Icon::new(LucideIcon::TriangleAlert)
                        .small()
                        .text_color(cx.theme().danger),
                )
                .title(title_text.clone())
                .description(desc_text.clone())
                .child(body)
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("danger-cancel-btn")
                                .ghost()
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }),
                        )
                        .child(
                            Button::new("danger-confirm-run-btn")
                                .danger()
                                .label("Run Query")
                                .disabled(!typed_ok)
                                .on_click(move |_, window, cx| {
                                    window.close_dialog(cx);
                                    view_run.update(cx, |this, cx| {
                                        this.dispatch_query_execution(
                                            tab_id,
                                            prof_clone.clone(),
                                            risk,
                                            raw_q.clone(),
                                            res_q.clone(),
                                            draft_clone.clone(),
                                            window,
                                            cx,
                                        );
                                    });
                                }),
                        ),
                )
        });
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "dispatches async execution with resolved query, policy, and draft metadata"
    )]
    fn dispatch_query_execution(
        &mut self,
        tab_id: uuid::Uuid,
        profile: ConnectionProfile,
        risk: QueryRiskLevel,
        raw_query: String,
        resolved_query: String,
        draft_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut target_db = None;
        if let Some(tab) = self.tabs.iter_mut().find(|t| t.id == tab_id) {
            tab.is_loading = true;
            tab.last_error = None;
            target_db = tab.database.clone();
        }
        self.push_tabs_to_pane(window, cx);

        // `SafeRead` statements (agent drafts included) always run inside a READ ONLY
        // transaction: a plain `SELECT` can still call side-effecting functions.
        let policy = ExecutionPolicy::for_profile(
            &profile,
            allow_write_for(profile.readonly, risk),
            Some(self.settings.general.default_row_limit),
            Some(self.settings.general.default_timeout_ms),
        );
        let manager = self.manager.clone();
        let profile_name = profile.name.clone();
        let driver_kind = profile.driver;

        let profile_name_done = profile_name.clone();
        let task = self.tokio.spawn(cx, async move {
            let driver = manager
                .get_or_connect_for_database(&profile_name, target_db.as_deref())
                .await?;
            driver.execute_query(&resolved_query, &policy).await
        });

        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |view, window, cx| {
                let mut status_changed = false;
                if let Some(target_tab) = view.tabs.iter_mut().find(|t| t.id == tab_id) {
                    target_tab.is_loading = false;
                    match res {
                        Ok(results) => {
                            if view.connection_statuses.get(&profile_name_done)
                                != Some(&ConnectionStatus::Connected)
                            {
                                view.connection_statuses
                                    .insert(profile_name_done, ConnectionStatus::Connected);
                                status_changed = true;
                            }
                            let elapsed_ms = results.first().map_or(0, |r| r.elapsed_ms);
                            let row_count = results
                                .first()
                                .and_then(qdx_core::QueryResult::row_count_and_truncated)
                                .map_or(0, |(rows, _)| rows);
                            target_tab.history.push(QueryHistoryEntry {
                                id: uuid::Uuid::new_v4(),
                                query: raw_query.clone(),
                                elapsed_ms,
                                row_count,
                            });
                            if target_tab.history.len() > 100 {
                                let drain = target_tab.history.len() - 100;
                                target_tab.history.drain(..drain);
                            }
                            target_tab.results = Arc::new(results);
                            target_tab.active_sub_tab = ResultSubTab::Result(0);
                            if !view.active_workspace.kind.is_ephemeral() {
                                let _ = view.history_store.record(
                                    &profile.name,
                                    driver_kind,
                                    &raw_query,
                                    row_count,
                                    elapsed_ms,
                                );
                            }
                            if let Some(api_store) = &view.active_api_store {
                                let _ = api_store.record_db_history(
                                    &profile.name,
                                    driver_kind,
                                    &raw_query,
                                    row_count,
                                    elapsed_ms,
                                );
                            }
                            if let Some(did) = &draft_id {
                                let _ = view.draft_store.set_status(did, DraftStatus::Executed);
                                view.sidebar.update(cx, |sb, cx| {
                                    sb.set_list_prefs(
                                        view.layout_prefs.connection_group_by,
                                        view.layout_prefs.connection_sort_by,
                                        view.layout_prefs.connection_sort_desc,
                                        cx,
                                    );
                                });
                                view.sync_sidebar(cx);
                                status_changed = false;
                            }
                        }
                        Err(err) => {
                            if is_connection_level_error(&err)
                                && let Some(prof) =
                                    view.profiles.iter().find(|p| p.name == profile_name_done)
                            {
                                view.connection_statuses.insert(
                                    profile_name_done,
                                    ConnectionStatus::Error(
                                        summarize_connection_error(&err.to_string(), Some(prof))
                                            .title,
                                    ),
                                );
                                status_changed = true;
                            }
                            target_tab.last_error = Some(err.to_string());
                        }
                    }
                }
                if status_changed {
                    view.sync_sidebar(cx);
                }
                view.push_tabs_to_pane(window, cx);
            });
        })
        .detach();
    }

    pub fn open_draft_tab(&mut self, draft_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Ok(draft) = self.draft_store.get(draft_id) else {
            return;
        };
        if let Some(existing_ix) = self
            .tabs
            .iter()
            .position(|t| matches!(&t.kind, TabKind::Draft { draft_id: d, .. } if d == draft_id))
        {
            self.active_tab_ix = existing_ix;
            self.push_tabs_to_pane(window, cx);
            return;
        }
        let draft_profile = self.find_profile(&draft.connection);
        let driver = draft_profile
            .as_ref()
            .map_or(DriverKind::Postgres, |p| p.driver);
        let draft_db = draft_profile.and_then(|p| p.database);
        let tab = WorkspaceTab::new_draft(driver, draft_db, &draft);
        self.tabs.push(tab);
        self.active_tab_ix = self.tabs.len() - 1;
        self.push_tabs_to_pane(window, cx);
        self.persist_session(cx);
    }

    fn dismiss_draft(&mut self, draft_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let _ = self
            .draft_store
            .set_status(draft_id, DraftStatus::Dismissed);
        if let Some(ix) = self
            .tabs
            .iter()
            .position(|t| matches!(&t.kind, TabKind::Draft { draft_id: d, .. } if d == draft_id))
        {
            self.tabs.remove(ix);
            if self.active_tab_ix >= self.tabs.len() && !self.tabs.is_empty() {
                self.active_tab_ix = self.tabs.len() - 1;
            }
        }
        self.sync_sidebar(cx);
        self.push_tabs_to_pane(window, cx);
    }

    fn save_active_query(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let query_text = self.query_pane.read(cx).current_editor_text(cx);
        let Some(tab) = self.tabs.get(self.active_tab_ix) else {
            return;
        };
        if query_text.trim().is_empty() {
            return;
        }
        let mut defaults = BTreeMap::new();
        for (k, v) in &tab.param_values {
            defaults.insert(k.clone(), v.clone());
        }
        if self.active_workspace.kind.is_ephemeral() {
            if let Some(api_store) = &self.active_api_store
                && let Ok(saved) = api_store.save_db_query(SaveQueryRequest {
                    title: tab.title.clone(),
                    connection: Some(tab.profile_name.clone()),
                    driver: tab.driver,
                    query: query_text,
                    default_params: defaults,
                    notes: None,
                    private_notes: false,
                })
            {
                window.push_notification(format!("Saved query '{}' (in-memory)", saved.title), cx);
            }
            return;
        }
        if let Ok(saved) = self.saved_query_store.save_new(SaveQueryRequest {
            title: tab.title.clone(),
            connection: Some(tab.profile_name.clone()),
            driver: tab.driver,
            query: query_text,
            default_params: defaults,
            notes: None,
            private_notes: false,
        }) {
            window.push_notification(format!("Saved query '{}'", saved.title), cx);
        }
    }

    fn explain_active_query(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let editor_text = self.query_pane.read(cx).current_editor_text(cx);
        let Some(tab) = self.tabs.get_mut(self.active_tab_ix) else {
            return;
        };
        let resolved_query = substitute_named_params(&editor_text, &tab.param_values);
        let tab_id = tab.id;
        let profile_name = tab.profile_name.clone();
        let target_db = tab.database.clone();
        tab.is_loading = true;
        tab.last_error = None;
        self.push_tabs_to_pane(window, cx);

        let Some(profile) = self.find_profile(&profile_name) else {
            return;
        };
        let policy = ExecutionPolicy::for_profile(&profile, false, None, None);
        let manager = self.manager.clone();

        let profile_name_done = profile_name.clone();
        let task = self.tokio.spawn(cx, async move {
            let driver = manager
                .get_or_connect_for_database(&profile_name, target_db.as_deref())
                .await?;
            driver.explain_query(&resolved_query, false, &policy).await
        });

        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |view, window, cx| {
                let mut status_changed = false;
                if let Some(target_tab) = view.tabs.iter_mut().find(|t| t.id == tab_id) {
                    target_tab.is_loading = false;
                    match res {
                        Ok(plan) => {
                            target_tab.explain_plan = Some(plan);
                            target_tab.active_sub_tab = ResultSubTab::Explain;
                            if view.connection_statuses.get(&profile_name_done)
                                != Some(&ConnectionStatus::Connected)
                            {
                                view.connection_statuses
                                    .insert(profile_name_done, ConnectionStatus::Connected);
                                status_changed = true;
                            }
                        }
                        Err(err) => {
                            if is_connection_level_error(&err)
                                && let Some(prof) =
                                    view.profiles.iter().find(|p| p.name == profile_name_done)
                            {
                                view.connection_statuses.insert(
                                    profile_name_done,
                                    ConnectionStatus::Error(
                                        summarize_connection_error(&err.to_string(), Some(prof))
                                            .title,
                                    ),
                                );
                                status_changed = true;
                            }
                            target_tab.last_error = Some(err.to_string());
                        }
                    }
                }
                if status_changed {
                    view.sync_sidebar(cx);
                }
                view.push_tabs_to_pane(window, cx);
            });
        })
        .detach();
    }

    fn toggle_show_all_databases_for(
        &mut self,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.find_profile(&name).is_some_and(|p| p.is_remote()) {
            window.push_notification(
                format!("'{name}' is a remote connection; database visibility is managed on the host."),
                cx,
            );
            return;
        }
        let Ok(current) = self.store.get_profile(&name) else {
            return;
        };
        if let Ok(updated) = self
            .store
            .set_show_all_databases(&name, !current.show_all_databases)
        {
            self.connection_statuses.remove(&name);
        self.reload_profiles();
            if self.active_profile.as_deref() == Some(name.as_str()) {
                if !updated.show_all_databases {
                    self.available_databases.clear();
                    if self.active_database != updated.database {
                        self.active_database = updated.database.clone();
                        self.refresh_active_schema(window, cx);
                    } else {
                        self.sync_sidebar(cx);
                    }
                } else {
                    self.refresh_active_schema(window, cx);
                }
            } else {
                self.sync_sidebar(cx);
            }
            let msg = if updated.show_all_databases {
                format!("Showing all databases on '{}'", updated.name)
            } else {
                format!("Showing default database on '{}'", updated.name)
            };
            window.push_notification(msg, cx);
        }
    }

    fn toggle_readonly_for(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.find_profile(&name).is_some_and(|p| p.is_remote()) {
            window.push_notification(
                format!("'{name}' is a remote connection; write permissions are enforced by the host API key & profile."),
                cx,
            );
            return;
        }
        let Ok(current) = self.store.get_profile(&name) else {
            return;
        };
        if let Ok(updated) = self.store.set_readonly(&name, !current.readonly) {
            self.connection_statuses.remove(&name);
        self.reload_profiles();
            self.sync_sidebar(cx);
            self.push_tabs_to_pane(window, cx);
            let msg = if updated.readonly {
                format!("{} locked to readonly", updated.name)
            } else {
                format!("{} unlocked for writes", updated.name)
            };
            window.push_notification(msg, cx);
        }
    }

    fn on_row_selected(&mut self, row: Option<Vec<DataValue>>, cx: &mut Context<Self>) {
        let cols = self
            .tabs
            .get(self.active_tab_ix)
            .and_then(|t| t.results.first())
            .and_then(qdx_core::QueryResult::tabular_columns)
            .unwrap_or_default();
        self.inspector.update(cx, |insp, cx| {
            insp.set_selected_row(cols, row, cx);
        });
    }

    fn apply_staged_edits(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let edits = self.staged_edits.edits.clone();
        if edits.is_empty() {
            return;
        }
        // Staged edits are bound (on stage) to the connection/database whose rows produced them.
        // Apply them there — never against whatever connection is active in the sidebar now —
        // and refuse when that binding is missing or no longer matches the visible tab.
        let Some(profile_name) = self.staged_edits.profile_name.clone() else {
            window.push_notification(
                "Staged edits are not bound to a connection; discard and restage them.",
                cx,
            );
            return;
        };
        let Some(profile) = self.find_profile(&profile_name) else {
            window.push_notification(
                format!("Cannot apply staged edits: connection '{profile_name}' no longer exists."),
                cx,
            );
            return;
        };
        let target_db = self.staged_edits.database.clone();
        let visible_target = self
            .tabs
            .get(self.active_tab_ix)
            .map(|t| (t.profile_name.as_str(), t.database.as_deref()));
        if visible_target != Some((profile_name.as_str(), target_db.as_deref())) {
            window.push_notification(
                format!(
                    "Staged edits target connection '{profile_name}'; switch to one of its tabs to apply or discard them."
                ),
                cx,
            );
            return;
        }

        let policy = ExecutionPolicy::for_profile(&profile, !profile.readonly, None, None);
        let manager = self.manager.clone();
        let profile_name = profile.name.clone();

        let task = self.tokio.spawn(cx, async move {
            let driver = manager
                .get_or_connect_for_database(&profile_name, target_db.as_deref())
                .await?;
            driver.apply_staged_edits(&edits, &policy).await
        });

        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |view, window, cx| match res {
                Ok(m) => {
                    view.staged_edits.discard_all();
                    window.push_notification(m.summary, cx);
                    view.refresh_active_browse_tab(window, cx);
                }
                Err(err) => {
                    window.push_notification(err.to_string(), cx);
                }
            });
        })
        .detach();
    }

    fn export_active_result(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(self.active_tab_ix) else {
            return;
        };
        let active_res = match tab.active_sub_tab {
            ResultSubTab::Result(ix) => tab.results.get(ix).or_else(|| tab.results.first()),
            _ => tab.results.first(),
        };
        let Some(res) = active_res.cloned() else {
            window.push_notification("No query results available to export", cx);
            return;
        };
        if res.tabular_columns().is_none() {
            window.push_notification("Mutation results have no table rows to export", cx);
            return;
        }

        let (source_label, default_file_stem, default_sql_table) = match &tab.kind {
            TabKind::Browse {
                namespace,
                container,
            } => {
                let qualified = if namespace.is_empty() {
                    container.clone()
                } else {
                    format!("{namespace}.{container}")
                };
                (qualified.clone(), container.clone(), qualified)
            }
            TabKind::Query | TabKind::Draft { .. } => (
                tab.title.clone(),
                tab.title.clone(),
                "query_result".to_string(),
            ),
        };

        let sheet_view = cx.new(|cx| {
            ExportSheetView::new(
                res,
                source_label,
                default_file_stem,
                default_sql_table,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(
            &sheet_view,
            window,
            |this, _, event, window, cx| match event {
                ExportSheetEvent::Exported(_) => {
                    // ExportSheetView renders an inline summary banner with Reveal/Open actions
                    // at the top of the open sheet, avoiding a top-right toast overlapping formats.
                }
                ExportSheetEvent::Copied { format, rows } => {
                    window.push_notification(
                        format!("Copied {rows} rows as {} to clipboard", format.label()),
                        cx,
                    );
                }
                ExportSheetEvent::Closed => {
                    this.modal_subscription = None;
                    window.close_sheet(cx);
                }
            },
        );
        self.modal_subscription = Some(sub);

        window.open_sheet(cx, move |sheet, _, cx| {
            let can_copy = sheet_view.read(cx).can_copy();
            let can_export = sheet_view.read(cx).can_export(cx);
            let close_view = sheet_view.clone();
            let copy_view = sheet_view.clone();
            let save_view = sheet_view.clone();
            sheet
                .title("Export Data")
                .size(px(540.0))
                .child(sheet_view.clone())
                .footer(
                    h_flex()
                        .w_full()
                        .justify_between()
                        .items_center()
                        .pt_2()
                        .border_t_1()
                        .border_color(cx.theme().border)
                        .child(
                            Button::new("export-cancel-btn")
                                .ghost()
                                .label("Close")
                                .on_click(move |_, _, cx| {
                                    close_view.update(cx, |view, cx| view.close(cx));
                                }),
                        )
                        .child(
                            h_flex()
                                .gap_2()
                                .child(
                                    Button::new("export-copy-btn")
                                        .outline()
                                        .icon(Icon::new(LucideIcon::Copy).xsmall())
                                        .label("Copy")
                                        .disabled(!can_copy)
                                        .on_click(move |_, _, cx| {
                                            copy_view.update(cx, |view, cx| view.perform_copy(cx));
                                        }),
                                )
                                .child(
                                    Button::new("export-save-btn")
                                        .primary()
                                        .icon(Icon::new(LucideIcon::Download).xsmall())
                                        .label("Export File")
                                        .disabled(!can_export)
                                        .on_click(move |_, _, cx| {
                                            save_view
                                                .update(cx, |view, cx| view.perform_export(cx));
                                        }),
                                ),
                        ),
                )
        });
    }

    pub fn open_new_connection_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let store = self.store.clone();
        let manager = self.manager.clone();
        let tokio = self.tokio.clone();
        let form = cx.new(|cx| ConnectionFormView::new(store, manager, tokio, window, cx));
        let sub = cx.subscribe_in(&form, window, |this, _, event, window, cx| match event {
            ConnectionFormEvent::Saved(profile) => {
                this.modal_subscription = None;
                window.close_sheet(cx);
                this.reload_profiles();
                this.select_profile(profile.name.clone(), window, cx);
                window.push_notification(format!("Saved connection '{}'", profile.name), cx);
            }
            ConnectionFormEvent::Updated { .. } => {
                this.modal_subscription = None;
                window.close_sheet(cx);
            }
            ConnectionFormEvent::OpenImportDbeaver => {
                this.modal_subscription = None;
                window.close_sheet(cx);
                this.open_dbeaver_import_dialog(window, cx);
            }
            ConnectionFormEvent::Cancelled => {
                this.modal_subscription = None;
                window.close_sheet(cx);
            }
        });
        self.modal_subscription = Some(sub);

        window.open_sheet(cx, move |sheet, _, _| {
            sheet
                .title("New Connection")
                .size(px(480.0))
                .child(form.clone())
        });
    }

    pub fn open_edit_connection_sheet(
        &mut self,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.find_profile(&name).is_some_and(|p| p.is_remote()) {
            window.push_notification(
                format!("'{name}' is a remote connection; edit it on the host qdx instance."),
                cx,
            );
            return;
        }
        let Ok(profile) = self.store.get_profile(&name) else {
            window.push_notification(format!("Connection '{name}' not found"), cx);
            return;
        };
        let store = self.store.clone();
        let manager = self.manager.clone();
        let tokio = self.tokio.clone();
        let form =
            cx.new(|cx| ConnectionFormView::new_edit(&profile, store, manager, tokio, window, cx));
        let sub = cx.subscribe_in(&form, window, |this, _, event, window, cx| match event {
            ConnectionFormEvent::Updated {
                original_name,
                profile,
            } => {
                this.modal_subscription = None;
                window.close_sheet(cx);

                let orig = original_name.clone();
                let updated = profile.clone();
                for tab in &mut this.tabs {
                    if tab.profile_name == orig {
                        tab.profile_name = updated.name.clone();
                        tab.driver = updated.driver;
                    }
                }
                this.connection_statuses.remove(&orig);
                this.connection_statuses.remove(&updated.name);
                this.reload_profiles();
                let was_active = this.active_profile.as_deref() == Some(orig.as_str());

                let manager = this.manager.clone();
                let disconnect_name = orig;
                let new_name = updated.name.clone();
                let task = this.tokio.spawn(cx, async move {
                    manager.disconnect(&disconnect_name).await;
                    if new_name != disconnect_name {
                        manager.disconnect(&new_name).await;
                    }
                });

                cx.spawn_in(window, async move |this, cx| {
                    task.await;
                    let _ = this.update_in(cx, |view, window, cx| {
                        if was_active {
                            view.select_profile(updated.name.clone(), window, cx);
                        } else {
                            view.sync_sidebar(cx);
                            view.push_tabs_to_pane(window, cx);
                        }
                        window.push_notification(
                            format!("Updated connection '{}'", updated.name),
                            cx,
                        );
                    });
                })
                .detach();
            }
            ConnectionFormEvent::Saved(_) | ConnectionFormEvent::Cancelled => {
                this.modal_subscription = None;
                window.close_sheet(cx);
            }
            ConnectionFormEvent::OpenImportDbeaver => {
                this.modal_subscription = None;
                window.close_sheet(cx);
                this.open_dbeaver_import_dialog(window, cx);
            }
        });
        self.modal_subscription = Some(sub);

        window.open_sheet(cx, move |sheet, _, _| {
            sheet
                .title(format!("Edit Connection — {name}"))
                .size(px(480.0))
                .child(form.clone())
        });
    }

    fn test_profile_connection(
        &mut self,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self.find_profile(&name) else {
            return;
        };
        let manager = self.manager.clone();
        let prof_for_task = profile.clone();
        let task = if profile.is_remote() {
            let remote_name = name.clone();
            self.tokio.spawn(cx, async move {
                let driver = manager.get_or_connect(&remote_name).await?;
                driver.health_check().await
            })
        } else {
            let secret = match self.store.resolve_secret(&name) {
                Ok(s) => s,
                Err(err) => {
                    self.connection_statuses
                        .insert(name, ConnectionStatus::Error(err.to_string()));
                    self.sync_sidebar(cx);
                    window.push_notification(err.to_string(), cx);
                    return;
                }
            };
            self.tokio.spawn(cx, async move {
                manager.test_profile(&prof_for_task, &secret).await
            })
        };

        self.connection_statuses
            .insert(name.clone(), ConnectionStatus::Connecting);
        self.sync_sidebar(cx);

        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |view, window, cx| {
                let (status, msg) = match res {
                    Ok(h) => (
                        ConnectionStatus::Connected,
                        format!(
                            "Connected to '{}' ({}) in {} ms",
                            profile.name, h.driver_version, h.latency_ms
                        ),
                    ),
                    Err(err) => {
                        let title = summarize_connection_error(&err.to_string(), Some(&profile)).title;
                        (
                            ConnectionStatus::Error(title.clone()),
                            format!("Connection failed for '{}': {title}", profile.name),
                        )
                    }
                };
                if view.profiles.iter().any(|p| p.name == name) {
                    view.connection_statuses.insert(name, status);
                    view.sync_sidebar(cx);
                }
                window.push_notification(msg, cx);
            });
        })
        .detach();
    }

    fn duplicate_profile(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        if self.find_profile(&name).is_some_and(|p| p.is_remote()) {
            window.push_notification(
                format!("'{name}' is a remote connection and cannot be duplicated locally."),
                cx,
            );
            return;
        }
        match self.store.duplicate_profile(&name) {
            Ok(copy) => {
                self.connection_statuses.remove(&name);
        self.reload_profiles();
                self.sync_sidebar(cx);
                window.push_notification(format!("Duplicated '{}' as '{}'", name, copy.name), cx);
            }
            Err(err) => {
                window.push_notification(format!("Failed to duplicate '{name}': {err}"), cx);
            }
        }
    }

    fn copy_profile_info(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let Some(profile) = self.find_profile(&name) else {
            return;
        };
        let info = qdx_core::build_uri_from_fields(
            profile.driver,
            &profile.host,
            profile.port,
            profile.database.as_deref(),
            profile.username.as_deref(),
            None,
            profile.tls_mode,
        )
        .map_or_else(
            |_| match profile.port {
                Some(p) => format!("{}:{} ({})", profile.host, p, profile.driver.display_name()),
                None => format!("{} ({})", profile.host, profile.driver.display_name()),
            },
            |s| s.expose().to_string(),
        );
        cx.write_to_clipboard(ClipboardItem::new_string(info));
        window.push_notification(
            format!("Copied connection info for '{name}' (without password)"),
            cx,
        );
    }

    fn confirm_remove_profile(
        &mut self,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.find_profile(&name).is_some_and(|p| p.is_remote()) {
            window.push_notification(
                "Remove the remote host in Settings → Remote Access to unlink its connections.",
                cx,
            );
            return;
        }
        let view_entity = cx.entity();
        let name_title = name.clone();
        window.open_alert_dialog(cx, move |alert, _, cx| {
            let view_confirm = view_entity.clone();
            let target_name = name.clone();
            alert
                .width(px(440.0))
                .icon(
                    Icon::new(LucideIcon::TriangleAlert)
                        .small()
                        .text_color(cx.theme().danger),
                )
                .title(format!("Remove connection \"{name_title}\"?"))
                .description("This deletes the profile from connections.toml and removes its saved credentials from your local vault.")
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("remove-conn-cancel-btn")
                                .ghost()
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }),
                        )
                        .child(
                            Button::new("remove-conn-confirm-btn")
                                .danger()
                                .label("Remove")
                                .on_click(move |_, window, cx| {
                                    window.close_dialog(cx);
                                    view_confirm.update(cx, |this, cx| {
                                        this.remove_profile_confirmed(
                                            target_name.clone(),
                                            window,
                                            cx,
                                        );
                                    });
                                }),
                        ),
                )
        });
    }

    fn remove_profile_confirmed(
        &mut self,
        name: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Err(err) = self.store.remove_profile(&name) {
            window.push_notification(format!("Failed to remove '{name}': {err}"), cx);
            return;
        }

        let manager = self.manager.clone();
        let disconnect_name = name.clone();
        self.tokio
            .spawn(cx, async move {
                manager.disconnect(&disconnect_name).await;
            })
            .detach();

        self.tabs.retain(|t| t.profile_name != name);
        if self.active_tab_ix >= self.tabs.len() && !self.tabs.is_empty() {
            self.active_tab_ix = self.tabs.len() - 1;
        }

        self.connection_statuses.remove(&name);
        self.reload_profiles();
        if self.active_profile.as_deref() == Some(name.as_str()) {
            let next = self
                .profiles
                .iter()
                .find(|p| p.env == EnvironmentTag::Local)
                .or_else(|| {
                    self.profiles
                        .iter()
                        .find(|p| p.env == EnvironmentTag::Development)
                })
                .or_else(|| self.profiles.first())
                .map(|p| p.name.clone());
            if let Some(next_name) = next {
                self.select_profile(next_name, window, cx);
            } else {
                self.active_profile = None;
                self.active_database = None;
                self.available_databases.clear();
                self.active_schema = AsyncState::Idle;
                self.active_schema_arc = None;
                self.sync_sidebar(cx);
                self.push_tabs_to_pane(window, cx);
            }
        } else {
            self.sync_sidebar(cx);
            self.push_tabs_to_pane(window, cx);
        }

        window.push_notification(format!("Removed connection '{name}'"), cx);
    }

    pub fn open_dbeaver_import_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let store = self.store.clone();
        let view = cx.new(|cx| DbeaverImportView::new(store, window, cx));
        let sub = cx.subscribe_in(&view, window, |this, _, event, window, cx| match event {
            DbeaverImportEvent::Imported(report) => {
                this.modal_subscription = None;
                window.close_dialog(cx);
                this.reload_profiles();
                if let Some(first_name) = report.imported.first().cloned() {
                    this.select_profile(first_name, window, cx);
                } else {
                    this.sync_sidebar(cx);
                }
                window.push_notification(
                    format!("Imported {} DBeaver connection(s)", report.imported.len()),
                    cx,
                );
            }
            DbeaverImportEvent::Cancelled => {
                this.modal_subscription = None;
                window.close_dialog(cx);
            }
        });
        self.modal_subscription = Some(sub);

        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Import from DBeaver")
                .width(px(600.0))
                .child(view.clone())
        });
    }

    /// `true` only while an installed MCP daemon is still running (see [`daemon_liveness`]).
    /// The settings dialog goes through [`Self::reap_dead_mcp_daemon`] before it shows the
    /// server as running or hands out its HTTP endpoint; this is the plain reading.
    pub(crate) fn mcp_daemon_is_alive(&self) -> bool {
        self.mcp_liveness() == DaemonLiveness::Running
    }

    fn mcp_liveness(&self) -> DaemonLiveness {
        daemon_liveness(
            self.mcp_daemon.is_some(),
            self.mcp_daemon
                .as_ref()
                .is_some_and(McpDaemonHandle::is_alive),
        )
    }

    /// Drops an MCP daemon that exited on its own and tells the settings dialog, so its dead
    /// address is neither shown as running nor written into a client config, and a later
    /// "start" is not mistaken for "already running". Returns whether a dead handle was
    /// dropped.
    ///
    /// The settings dialog calls this while it is open, through
    /// [`SettingsController::mcp_daemon_owner`]. That is only sound outside an update of this
    /// view, since the view is updated here.
    pub(crate) fn reap_dead_mcp_daemon(&mut self, cx: &mut Context<Self>) -> bool {
        if self.mcp_liveness() != DaemonLiveness::Exited {
            return false;
        }
        // Nothing is running behind the handle, so there is nothing to shut down: let it go.
        self.mcp_daemon = None;
        self.settings_controller.update(cx, |ctrl, cx| ctrl.mcp_daemon_exited(cx));
        true
    }

    pub fn open_settings_dialog(
        &mut self,
        default_page_ix: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // A daemon that exited since the dialog was last opened must not be reported as running.
        self.reap_dead_mcp_daemon(cx);
        let running_addr = self.mcp_daemon.as_ref().map(|d| d.bound_addr().to_string());
        let active_clients = self
            .mcp_daemon
            .as_ref()
            .map_or(0, McpDaemonHandle::active_clients);
        let remote_api_addr = self
            .remote_api_daemon
            .as_ref()
            .map(|d| d.bound_addr().to_string());
        let remote_api_clients = self
            .remote_api_daemon
            .as_ref()
            .map_or(0, RemoteApiDaemonHandle::active_clients);
        let remote_sync_results = self.manager.cached_sync_results();
        let profiles = self.profiles.clone();
        // Let the dialog re-check the daemon while it is open: it can exit at any time, and
        // the address below only says where it was serving when this was called.
        let daemon_owner = cx.entity().downgrade();
        self.settings_controller.update(cx, |ctrl, cx| {
            ctrl.mcp_daemon_owner = Some(daemon_owner);
            ctrl.profiles = profiles;
            ctrl.default_page_ix = default_page_ix;
            ctrl.mcp_running_addr = running_addr;
            ctrl.mcp_active_clients = active_clients;
            ctrl.remote_api_running_addr = remote_api_addr;
            ctrl.remote_api_active_clients = remote_api_clients;
            ctrl.remote_sync_results = remote_sync_results;
            // A new key is shown once: the raw key of an earlier dialog session must never be
            // rendered again by this one.
            ctrl.newly_created_api_key = None;
            if let Err(err) = ctrl.refresh_api_keys() {
                ctrl.remote_api_status_note = Some(err);
            }
            ctrl.refresh_remotes();
            ctrl.refresh_activity(cx);
        });
        self.settings_open_nonce = self.settings_open_nonce.wrapping_add(1);
        let open_nonce = self.settings_open_nonce;
        let controller = self.settings_controller.clone();
        let view = cx.new(|cx| SettingsDialogView::new(controller, open_nonce, window, cx));
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Settings")
                .width(px(900.0))
                .child(view.clone())
        });
    }

    fn toggle_mcp_daemon(&mut self, enable: bool, cx: &mut Context<Self>) {
        if !enable {
            // Invalidate a start that is still in flight so it is shut down once it completes.
            bump_start_gen(&mut self.mcp_start_gen);
            if let Some(handle) = self.mcp_daemon.take() {
                handle.shutdown();
            }
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.mcp_running_addr = None;
                ctrl.mcp_active_clients = 0;
                cx.notify();
            });
            return;
        }

        // A handle left behind by a daemon that exited is not a running server. Drop it here,
        // or this toggle would take the server for running and never start it again.
        self.reap_dead_mcp_daemon(cx);
        if self.mcp_daemon.is_some() {
            return;
        }

        let auto_generate_token = self.settings.mcp.auto_generate_token;
        // Fail closed: never start an MCP daemon that would serve requests without a bearer
        // token (anyone reaching the port could then query every local connection). With
        // auto-generate on, `start_http_daemon` mints the token on first use, so a missing
        // stored token is only fatal when it has to come from QDX_MCP_ACCESS_TOKEN.
        if !auto_generate_token
            && qdx_mcp::current_mcp_bearer_token(&self.store, auto_generate_token).is_none()
        {
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.mcp_status_note = Some(
                    "MCP Server not started: no access token is configured. Enable 'Auto-generate Access Token' or set QDX_MCP_ACCESS_TOKEN."
                        .into(),
                );
                cx.notify();
            });
            return;
        }

        if self.active_workspace.kind.is_ephemeral() {
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.mcp_status_note = Some(
                    "MCP Server not started: switch to a saved workspace before starting the server."
                        .into(),
                );
                cx.notify();
            });
            return;
        }

        let ip = if self.settings.mcp.allow_remote_tls {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let bind = SocketAddr::new(ip, self.settings.mcp.preferred_port);
        // Both self-signed TLS servers (this one and the Remote API) name this computer with
        // the same SAN list, configured once on the Remote Access page. Without a name the
        // certificate is valid for loopback only, so a server other machines can reach is
        // refused instead of started (see `remote_tls_start_refusal`).
        if let Some(reason) = remote_tls_start_refusal(
            ip,
            self.settings.mcp.allow_remote_tls,
            &self.settings.remote_api.tls_sans,
        ) {
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.mcp_status_note = Some(format!("MCP Server not started: {reason}"));
                cx.notify();
            });
            return;
        }
        let cfg = McpServerConfig {
            connections: Vec::new(),
            default_max_rows: Some(self.settings.mcp.default_max_rows),
            default_timeout_ms: Some(self.settings.mcp.default_timeout_ms),
            auto_generate_token,
            // Never silently move to another port: the configured (TLS) port is what clients
            // and firewall rules are pointed at.
            allow_port_fallback: false,
            tls_sans: usable_tls_sans(&self.settings.remote_api.tls_sans),
            transport: McpTransport::StreamableHttp {
                bind,
                tls: self.settings.mcp.allow_remote_tls,
            },
        };
        let store = self.store.clone();
        let manager = self.manager.clone();
        bump_start_gen(&mut self.mcp_start_gen);
        let start_gen = self.mcp_start_gen;
        let task = self.tokio.spawn(
            cx,
            async move { start_http_daemon(cfg, store, manager).await },
        );
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |view, cx| {
                // The start used the settings of an earlier toggle. If the toggle has moved on
                // (switched off, or a newer start), this listener must not outlive it: shut it
                // down and discard it instead of installing it or reporting on it.
                if !start_is_current(start_gen, view.mcp_start_gen, view.settings.mcp.enabled) {
                    if let Ok(handle) = res {
                        handle.shutdown();
                    }
                    return;
                }
                match res {
                    Ok(handle) => {
                        let addr = handle.bound_addr().to_string();
                        view.mcp_daemon = Some(handle);
                        view.settings_controller.update(cx, |ctrl, cx| {
                            ctrl.mcp_running_addr = Some(addr);
                            ctrl.mcp_status_note = None;
                            cx.notify();
                        });
                    }
                    Err(err) => {
                        view.settings_controller.update(cx, |ctrl, cx| {
                            ctrl.mcp_status_note = Some(err.to_string());
                            cx.notify();
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn toggle_remote_api_daemon(&mut self, enable: bool, cx: &mut Context<Self>) {
        if !enable {
            // Invalidate a start that is still in flight (see `toggle_mcp_daemon`).
            bump_start_gen(&mut self.remote_api_start_gen);
            if let Some(handle) = self.remote_api_daemon.take() {
                handle.shutdown();
            }
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.remote_api_running_addr = None;
                ctrl.remote_api_active_clients = 0;
                cx.notify();
            });
            return;
        }

        if self.remote_api_daemon.is_some() {
            return;
        }

        if self.active_workspace.kind.is_ephemeral() {
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.remote_api_status_note = Some(
                    "Remote API server not started: switch to a saved workspace before starting the server."
                        .into(),
                );
                cx.notify();
            });
            return;
        }

        let ip = if self.settings.remote_api.allow_remote_tls
            || self.settings.remote_api.allow_insecure_http
        {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        let bind = SocketAddr::new(ip, self.settings.remote_api.preferred_port);
        // The names are signed into the self-signed certificate when the server starts, so
        // they are checked before anything is bound: a server other machines can reach with
        // a loopback-only certificate is refused instead of started
        // (see `remote_tls_start_refusal`).
        if let Some(reason) = remote_tls_start_refusal(
            ip,
            self.settings.remote_api.allow_remote_tls,
            &self.settings.remote_api.tls_sans,
        ) {
            self.settings_controller.update(cx, |ctrl, cx| {
                ctrl.remote_api_status_note =
                    Some(format!("Remote API server not started: {reason}"));
                cx.notify();
            });
            return;
        }
        let tls = if self.settings.remote_api.allow_remote_tls {
            RemoteTlsConfig::AutoSelfSigned {
                extra_sans: usable_tls_sans(&self.settings.remote_api.tls_sans),
            }
        } else {
            RemoteTlsConfig::Disabled
        };
        // API keys and self-signed TLS material always live in the root config
        // dir, never inside a folder workspace's Git-tracked `.qdx/` directory.
        let config_dir = self.root_config_dir.clone();
        let cfg = RemoteServerConfig {
            bind,
            tls,
            allow_insecure_http: self.settings.remote_api.allow_insecure_http,
            // Never silently move to another port (see `toggle_mcp_daemon`).
            allow_port_fallback: false,
            exposed_connections: Vec::new(),
            default_max_rows: self.settings.remote_api.default_max_rows.max(1),
            default_timeout_ms: self.settings.remote_api.default_timeout_ms.max(100),
            static_api_keys: Vec::new(),
            dynamic_key_store: Some(Arc::new(ApiKeyStore::with_dir(&config_dir))),
            config_dir: Some(config_dir),
        };
        let store = self.store.clone();
        let manager = self.manager.clone();
        bump_start_gen(&mut self.remote_api_start_gen);
        let start_gen = self.remote_api_start_gen;
        let task = self
            .tokio
            .spawn(cx, async move { start_remote_api_daemon(cfg, store, manager).await });
        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |view, cx| {
                // Stale starts are shut down and discarded (see `toggle_mcp_daemon`).
                if !start_is_current(
                    start_gen,
                    view.remote_api_start_gen,
                    view.settings.remote_api.enabled,
                ) {
                    if let Ok(handle) = res {
                        handle.shutdown();
                    }
                    return;
                }
                match res {
                    Ok(handle) => {
                        let addr = handle.bound_addr().to_string();
                        view.remote_api_daemon = Some(handle);
                        view.settings_controller.update(cx, |ctrl, cx| {
                            ctrl.remote_api_running_addr = Some(addr);
                            ctrl.remote_api_status_note = None;
                            cx.notify();
                        });
                    }
                    Err(err) => {
                        view.settings_controller.update(cx, |ctrl, cx| {
                            ctrl.remote_api_status_note = Some(err.to_string());
                            cx.notify();
                        });
                    }
                }
            });
        })
        .detach();
    }

    fn sync_remotes_async(&mut self, cx: &mut Context<Self>) {
        let manager = self.manager.clone();
        let task = self
            .tokio
            .spawn(cx, async move { manager.sync_remotes().await });
        cx.spawn(async move |this, cx| {
            let results = task.await;
            let _ = this.update(cx, |view, cx| {
                view.reload_profiles();
                view.sync_sidebar(cx);
                let total_conns: usize = results.iter().map(|r| r.connections.len()).sum();
                let failed = results.iter().filter(|r| !r.ok).count();
                view.settings_controller.update(cx, |ctrl, cx| {
                    ctrl.remote_sync_results = results;
                    ctrl.refresh_remotes();
                    ctrl.remote_client_status_note = Some(if failed > 0 {
                        format!("Synced remotes: {total_conns} connection(s), {failed} failed")
                    } else {
                        format!("Synced remotes: {total_conns} connection(s) discovered")
                    });
                    cx.notify();
                });
            });
        })
        .detach();
    }

    #[must_use]
    pub fn active_section(&self) -> ActiveSection {
        self.active_section
    }

    pub fn ensure_api_workspace(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<ApiWorkspaceView> {
        if let Some(existing) = self.api_workspace.clone() {
            return existing;
        }
        let api_store = self.active_api_store.clone();
        let profile_store = self.store.clone();
        let manager = Some(self.manager.clone());
        let tokio = self.tokio.clone();
        let initial_api = self.session.api.clone();
        let ws = cx.new(|cx| {
            ApiWorkspaceView::new(
                api_store,
                profile_store,
                manager,
                tokio,
                initial_api,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(&ws, window, |this, _, event, window, cx| match event {
            ApiWorkspaceEvent::SessionChanged => this.persist_session(cx),
            ApiWorkspaceEvent::RequestTransfer { kind, mode } => {
                this.begin_workspace_transfer(kind.clone(), *mode, window, cx);
            }
        });
        self.api_ws_sub = Some(sub);
        self.api_workspace = Some(ws.clone());
        ws
    }

    /// The directory the active workspace persists `session.json` into, or
    /// `None` for Scratch workspaces (which never persist anything).
    fn session_dir(&self) -> Option<PathBuf> {
        self.workspace_registry
            .paths_for(&self.active_workspace)
            .ok()
            .and_then(|paths| paths.state_dir)
    }

    /// Re-reads the persisted workspace list from the registry.
    fn refresh_workspace_lists(&mut self) {
        if let Ok(list) = self.workspace_registry.list() {
            self.workspaces = list;
        }
    }

    #[doc(hidden)]
    #[must_use]
    pub fn active_workspace_id(&self) -> &str {
        &self.active_workspace.id
    }

    #[doc(hidden)]
    #[must_use]
    pub fn active_workspace_name(&self) -> &str {
        &self.active_workspace.name
    }

    #[doc(hidden)]
    #[must_use]
    pub fn workspaces(&self) -> &[WorkspaceConfig] {
        &self.workspaces
    }

    #[doc(hidden)]
    #[must_use]
    pub fn scratch_workspaces(&self) -> &[WorkspaceConfig] {
        &self.scratch_workspaces
    }

    #[doc(hidden)]
    #[must_use]
    pub fn profile_names(&self) -> Vec<String> {
        self.profiles.iter().map(|p| p.name.clone()).collect()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn staged_edit_count(&self) -> usize {
        self.staged_edits.len()
    }

    #[doc(hidden)]
    pub fn debug_stage_edit(&mut self, edit: StagedEdit, cx: &mut Context<Self>) {
        stage_bound_edit(&mut self.staged_edits, None, None, edit);
        cx.notify();
    }

    /// Switches the whole workbench runtime to `target`: persists the current
    /// workspace's session, swaps store/manager/ApiStore, restores the target
    /// session, and refreshes every pane.
    ///
    /// Staged edits are bound to this workspace's connections, so they are
    /// never carried over: when any are staged, a confirmation dialog asks to
    /// discard them before the switch happens instead of silently moving on.
    pub fn switch_workspace(
        &mut self,
        target: WorkspaceConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if target.id == self.active_workspace.id {
            return;
        }
        if !self.staged_edits.is_empty() {
            self.open_staged_edits_switch_guard(target, window, cx);
            return;
        }
        self.apply_workspace_switch(target, window, cx);
    }

    /// Confirmation dialog shown instead of silently switching when staged
    /// edits exist: "Discard N staged edits and switch to '<name>'?".
    fn open_staged_edits_switch_guard(
        &mut self,
        target: WorkspaceConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let count = self.staged_edits.len();
        let edit_word = if count == 1 { "edit" } else { "edits" };
        let view = cx.entity();
        window.open_alert_dialog(cx, move |alert, _, cx| {
            let view_discard = view.clone();
            let target = target.clone();
            alert
                .width(px(480.0))
                .icon(
                    Icon::new(LucideIcon::TriangleAlert)
                        .small()
                        .text_color(cx.theme().warning),
                )
                .title(format!(
                    "Discard {count} staged {edit_word} and switch to '{}'?",
                    target.name
                ))
                .description(
                    "Staged edits belong to this workspace's connections. They are never applied to another workspace.",
                )
                .footer(
                    DialogFooter::new()
                        .child(
                            Button::new("workspace-switch-cancel-btn")
                                .ghost()
                                .label("Cancel")
                                .on_click(|_, window, cx| {
                                    window.close_dialog(cx);
                                }),
                        )
                        .child(
                            Button::new("workspace-switch-discard-btn")
                                .danger()
                                .label("Discard & switch")
                                .on_click(move |_, window, cx| {
                                    window.close_dialog(cx);
                                    view_discard.update(cx, |this, cx| {
                                        this.staged_edits.discard_all();
                                        this.apply_workspace_switch(target.clone(), window, cx);
                                    });
                                }),
                        ),
                )
        });
    }

    /// Performs the workspace switch after the staged-edit guard has passed.
    fn apply_workspace_switch(
        &mut self,
        target: WorkspaceConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // 1. Persist the current workspace's session first (scratch never does).
        if !self.active_workspace.kind.is_ephemeral() {
            self.persist_session(cx);
        }
        // 2. Record the persisted active pointer; scratch is never recorded.
        if !target.kind.is_ephemeral() {
            let _ = self.workspace_registry.set_active(&target.id);
        }
        // 3. Open the target runtime (isolated store, pools, and ApiStore).
        let runtime = match open_workspace_runtime(
            &self.workspace_registry,
            &self.root_manager,
            &self.root_store,
            &self.root_secrets,
            &target,
        ) {
            Ok(runtime) => runtime,
            Err(err) => {
                window.push_notification(
                    format!("Failed to open workspace \"{}\": {err}", target.name),
                    cx,
                );
                return;
            }
        };
        if target.kind == WorkspaceKind::Scratch {
            let cached_api = self
                .scratch_api_stores
                .entry(target.id.clone())
                .or_insert_with(|| runtime.api_store.clone())
                .clone();
            let cached_profile = self
                .scratch_profile_stores
                .entry(target.id.clone())
                .or_insert_with(|| runtime.store.clone())
                .clone();
            if !self.scratch_workspaces.iter().any(|ws| ws.id == target.id) {
                self.scratch_workspaces.push(target.clone());
            }
            self.active_workspace = target.clone();
            self.store = cached_profile.clone();
            self.manager = Arc::new(self.root_manager.for_workspace(
                target.id.as_str(),
                cached_profile,
                None,
            ));
            self.active_api_store = Some(cached_api);
        } else {
            self.refresh_workspace_lists();
            // 4. Install the workspace-scoped runtime.
            self.active_workspace = target.clone();
            self.store = runtime.store;
            self.manager = Arc::new(runtime.manager);
            self.active_api_store = Some(runtime.api_store);
        }

        // 5. Restore the target session and rebind DB operational stores to
        // the target workspace's private state dir (never `<folder>/.qdx/`).
        if let Some(dir) = self.session_dir() {
            self.session = WorkspaceSessionState::load(&dir);
            self.draft_store = Arc::new(DraftStore::with_dir(&dir));
            self.saved_query_store = Arc::new(SavedQueryStore::with_dir(&dir));
            self.history_store = Arc::new(HistoryStore::with_dir(&dir));
        } else {
            self.session = WorkspaceSessionState::default();
        }

        // 6. Reset and restore per-workspace DB state.
        self.reload_profiles();
        self.connection_statuses.clear();
        let pending_drafts = if self.active_workspace.kind.is_ephemeral() {
            Vec::new()
        } else {
            self.draft_store.list(true).unwrap_or_default()
        };
        let (tabs, tab_ix) = restored_db_tabs(&self.session, &self.profiles, &pending_drafts);
        let (active_profile, active_database) =
            initial_profile_selection(&self.session.db, &self.profiles);
        self.tabs = tabs;
        self.active_tab_ix = tab_ix;
        self.active_profile = active_profile;
        self.active_database = active_database;
        self.available_databases.clear();
        self.active_schema = AsyncState::Idle;
        self.active_schema_arc = None;
        // Defense in depth: staged edits never survive a workspace switch.
        self.staged_edits = StagedEditBatch::new();

        // 7. Rebind the API workspace to the target's ApiStore on next use.
        self.api_workspace = None;
        self.api_ws_sub = None;

        // 8. Refresh every pane.
        self.sync_sidebar(cx);
        if self.active_profile.is_some() {
            self.refresh_active_schema(window, cx);
        }
        self.push_tabs_to_pane(window, cx);
        if self.active_section == ActiveSection::Api {
            let sb = self.layout_prefs.sidebar_visible;
            let insp = self.layout_prefs.inspector_visible;
            let ws = self.ensure_api_workspace(window, cx);
            ws.update(cx, |api, cx| api.set_pane_visibility(sb, insp, cx));
        }
        // 9. Remote workspaces sync their single host on entry.
        if target.kind == WorkspaceKind::Remote
            && self
                .manager
                .remote_store()
                .and_then(|rs| rs.list_remotes().ok())
                .is_some_and(|list| list.iter().any(|r| r.enabled))
        {
            self.sync_remotes_async(cx);
        }
        window.push_notification(format!("Switched to workspace \"{}\"", target.name), cx);
        cx.notify();
    }

    /// Opens the "New Workspace" dialog (Local, Remote, Folder, Scratch).
    pub fn open_create_workspace_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        // Always list remotes from the root `remotes.yaml` so a user can create
        // a Remote workspace from inside any active workspace (including Scratch).
        let remote_store = Some(Arc::new(RemoteHostStore::with_path_and_secrets(
            self.root_config_dir.join("remotes.yaml"),
            self.root_secrets.clone(),
        )));
        let registry = self.workspace_registry.clone();
        let dialog = cx.new(|cx| {
            CreateWorkspaceDialog::new(registry, remote_store, window, cx)
        });
        let sub = cx.subscribe_in(&dialog, window, |this, _, event, window, cx| match event {
            CreateWorkspaceEvent::Created(config) => {
                this.modal_subscription = None;
                window.close_dialog(cx);
                this.adopt_created_workspace(config.clone(), window, cx);
            }
            CreateWorkspaceEvent::Cancelled => {
                this.modal_subscription = None;
                window.close_dialog(cx);
            }
        });
        self.modal_subscription = Some(sub);
        window.open_dialog(cx, move |dlg, _, _| {
            dlg.title("New workspace")
                .width(px(520.0))
                .child(dialog.clone())
        });
    }

    /// Registers a freshly created workspace (or mints a scratch one) and
    /// switches to it.
    fn adopt_created_workspace(
        &mut self,
        config: WorkspaceConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if config.kind == WorkspaceKind::Scratch {
            let store = self.workspace_registry.paths_for(&config).map_err(|e| e.to_string()).and_then(|paths| {
                ApiStore::open_for_workspace(&paths, self.root_secrets.clone())
                    .map(Arc::new)
                    .map_err(|e| e.to_string())
            });
            match store {
                Ok(store) => {
                    self.scratch_api_stores.insert(config.id.clone(), store);
                }
                Err(err) => {
                    window.push_notification(
                        format!("Failed to prepare scratch workspace: {err}"),
                        cx,
                    );
                    return;
                }
            }
            self.scratch_workspaces.push(config.clone());
            window.push_notification(
                format!(
                    "Created scratch workspace \"{}\" (in-memory only)",
                    config.name
                ),
                cx,
            );
        } else {
            self.refresh_workspace_lists();
            window.push_notification(format!("Created workspace \"{}\"", config.name), cx);
        }
        self.switch_workspace(config, window, cx);
    }

    /// Creates a new ephemeral scratch workspace and switches to it.
    pub fn create_scratch_workspace(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let name = format!("Scratch {}", self.scratch_workspaces.len() + 1);
        let Ok(config) = WorkspaceRegistry::new_scratch_config(name) else {
            return;
        };
        self.adopt_created_workspace(config, window, cx);
    }

    /// Opens the workspace management dialog (rename, folder sync, delete).
    pub fn open_manage_workspaces_dialog(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let active_id = self.active_workspace.id.clone();
        let scratch = self.scratch_workspaces.clone();
        let registry = self.workspace_registry.clone();
        let dialog = cx.new(|cx| {
            ManageWorkspacesDialog::new(
                registry,
                self.root_secrets.clone(),
                active_id,
                scratch,
                window,
                cx,
            )
        });
        let sub = cx.subscribe_in(&dialog, window, |this, emitter, event, window, cx| {
            match event {
                ManageWorkspacesEvent::Renamed(updated) => {
                    if this.active_workspace.id == updated.id {
                        this.active_workspace = updated.clone();
                    }
                    this.refresh_workspace_lists();
                    emitter.update(cx, |dlg, cx| {
                        dlg.set_scratch(this.scratch_workspaces.clone(), cx);
                    });
                    cx.notify();
                    window.push_notification(
                        format!("Renamed workspace to \"{}\"", updated.name),
                        cx,
                    );
                }
                ManageWorkspacesEvent::Deleted(deleted) => {
                    this.refresh_workspace_lists();
                    window.push_notification(
                        format!("Deleted workspace \"{}\"", deleted.name),
                        cx,
                    );
                    if this.active_workspace.id == deleted.id {
                        let next = this
                            .workspaces
                            .iter()
                            .find(|ws| ws.id == DEFAULT_WORKSPACE_ID)
                            .cloned()
                            .or_else(|| this.workspaces.first().cloned());
                        if let Some(ws) = next {
                            this.apply_workspace_switch(ws, window, cx);
                        }
                    }
                }
                ManageWorkspacesEvent::SyncFolder(workspace_id) => {
                    this.sync_folder_workspace(workspace_id, window, cx);
                }
                ManageWorkspacesEvent::Closed => {
                    this.modal_subscription = None;
                    window.close_dialog(cx);
                }
            }
        });
        self.modal_subscription = Some(sub);
        window.open_dialog(cx, move |dlg, _, _| {
            dlg.title("Manage workspaces")
                .width(px(600.0))
                .child(dialog.clone())
        });
    }

    /// Exports a Folder workspace's API data into its `.qdx` directory.
    fn sync_folder_workspace(
        &mut self,
        workspace_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(ws) = self
            .workspaces
            .iter()
            .find(|ws| ws.id == workspace_id)
            .cloned()
        else {
            return;
        };
        if ws.kind != WorkspaceKind::Folder {
            return;
        }
        let root_secrets = self.root_secrets.clone();
        let registry = self.workspace_registry.clone();
        let task = self.tokio.spawn(cx, async move {
            let paths = registry.paths_for(&ws).map_err(|e| e.to_string())?;
            let dir = paths
                .folder_api_dir()
                .ok_or_else(|| "workspace has no folder API directory".to_string())?;
            let store = ApiStore::open_for_workspace(&paths, root_secrets.clone())
                .map_err(|e| e.to_string())?;
            let written = store.sync_to_folder(&dir).map_err(|e| e.to_string())?;
            Ok::<usize, String>(written)
        });
        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |_view, window, cx| match res {
                Ok(written) => window.push_notification(
                    format!("Synced {written} file(s) to the folder's .qdx directory"),
                    cx,
                ),
                Err(err) => {
                    window.push_notification(format!("Folder sync failed: {err}"), cx)
                }
            });
        })
        .detach();
    }

    /// Opens the Move/Duplicate transfer dialog for `kind` with the target
    /// workspace list: Move excludes the current workspace; Duplicate may
    /// target it (labeled "(Current)" in the dialog).
    fn begin_workspace_transfer(
        &mut self,
        kind: TransferItemKind,
        mode: TransferMode,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let source = self.active_workspace.clone();
        let mut targets = self.workspaces.clone();
        targets.extend(self.scratch_workspaces.iter().cloned());
        if mode == TransferMode::Move {
            targets.retain(|ws| ws.id != source.id);
        }
        let dialog = cx.new(|cx| {
            TransferWorkspaceDialog::new(kind.clone(), mode, source.clone(), targets, window, cx)
        });
        let title = dialog.read(cx).title();
        let sub = cx.subscribe_in(&dialog, window, move |this, _, event, window, cx| match event {
            TransferWorkspaceEvent::Confirmed { target, conflict } => {
                this.modal_subscription = None;
                window.close_dialog(cx);
                this.execute_workspace_transfer(
                    kind.clone(),
                    mode,
                    *conflict,
                    target.clone(),
                    window,
                    cx,
                );
            }
            TransferWorkspaceEvent::Cancelled => {
                this.modal_subscription = None;
                window.close_dialog(cx);
            }
        });
        self.modal_subscription = Some(sub);
        window.open_dialog(cx, move |dlg, _, _| {
            dlg.title(SharedString::from(title.clone()))
                .width(px(520.0))
                .child(dialog.clone())
        });
    }

    /// Direct transfer entry point (also used by tests): runs the
    /// store-to-store transfer between the active workspace and the workspace
    /// named `target_workspace_id`, then refreshes the API workspace.
    #[doc(hidden)]
    pub fn run_workspace_transfer(
        &mut self,
        kind: TransferItemKind,
        mode: TransferMode,
        conflict: TransferConflict,
        target_workspace_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(target) = self
            .workspaces
            .iter()
            .chain(self.scratch_workspaces.iter())
            .find(|ws| ws.id == target_workspace_id)
            .cloned()
        else {
            window.push_notification(
                format!("Workspace '{target_workspace_id}' not found"),
                cx,
            );
            return;
        };
        self.execute_workspace_transfer(kind, mode, conflict, target, window, cx);
    }

    /// Executes the transfer on the Tokio bridge: source is the active
    /// workspace's ApiStore, destination is freshly opened for the target
    /// workspace (scratch reuses its cached in-memory store).
    fn execute_workspace_transfer(
        &mut self,
        kind: TransferItemKind,
        mode: TransferMode,
        conflict: TransferConflict,
        target: WorkspaceConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let TransferItemKind::Connection { name } = kind {
            self.execute_connection_transfer(name, mode, conflict, target, window, cx);
            return;
        }
        let Some(api_entity) = self.api_workspace.clone() else {
            return;
        };
        let src_store = api_entity.read(cx).api_store().clone();
        let source = self.active_workspace.clone();
        let open_target = |view: &WorkbenchView,
                           target: &WorkspaceConfig|
         -> std::result::Result<Arc<ApiStore>, String> {
            if target.kind == WorkspaceKind::Scratch
                && let Some(cached) = view.scratch_api_stores.get(&target.id)
            {
                return Ok(cached.clone());
            }
            let paths = view
                .workspace_registry
                .paths_for(target)
                .map_err(|e| e.to_string())?;
            ApiStore::open_for_workspace(&paths, view.root_secrets.clone())
                .map(Arc::new)
                .map_err(|e| e.to_string())
        };
        let dst_store = match open_target(self, &target) {
            Ok(store) => store,
            Err(err) => {
                window.push_notification(format!("Failed to open target workspace: {err}"), cx);
                return;
            }
        };

        let verb = match mode {
            TransferMode::Move => "Moved",
            TransferMode::Duplicate => "Duplicated",
        };
        let kind_for_task = kind.clone();
        let task = self.tokio.spawn(cx, {
            let src = src_store.clone();
            let dst = dst_store.clone();
            async move {
                match &kind_for_task {
                    TransferItemKind::Collection { id, .. } => {
                        transfer_collection(&src, &dst, id, mode, conflict).map(TransferOutcome::Collection)
                    }
                    TransferItemKind::Environment { id, .. } => {
                        transfer_environment(&src, &dst, id, mode, conflict)
                            .map(TransferOutcome::Environment)
                    }
                    TransferItemKind::Connection { .. } => {
                        unreachable!("connections are routed to execute_connection_transfer")
                    }
                }
            }
        });

        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |view, window, cx| {
                let detail = match res {
                    Ok(TransferOutcome::Collection(report)) if report.skipped => format!(
                        "Skipped — collection \"{}\" already exists in workspace \"{}\".",
                        report.collection_name, target.name
                    ),
                    Ok(TransferOutcome::Collection(report)) => format!(
                        "{verb} collection \"{}\" to workspace \"{}\" ({} folder(s), {} request(s), {} secret(s) re-vaulted).",
                        report.collection_name,
                        target.name,
                        report.folders_copied,
                        report.requests_copied,
                        report.secrets_migrated
                    ),
                    Ok(TransferOutcome::Environment(report)) if report.skipped => format!(
                        "Skipped — environment \"{}\" already exists in workspace \"{}\".",
                        report.environment_name, target.name
                    ),
                    Ok(TransferOutcome::Environment(report)) => format!(
                        "{verb} environment \"{}\" to workspace \"{}\" ({} variable(s), {} secret(s) re-vaulted).",
                        report.environment_name,
                        target.name,
                        report.variables_copied,
                        report.secrets_migrated
                    ),
                    Err(err) => {
                        window.push_notification(
                            format!("Transfer failed: {err}"),
                            cx,
                        );
                        view.refresh_api_after_transfer(window, cx);
                        return;
                    }
                };
                // Folder workspaces mirror collections/environments into `.qdx`.
                let mut sync_errors = Vec::new();
                for ws in [&source, &target] {
                    if ws.kind == WorkspaceKind::Folder
                        && let Err(err) = view.sync_folder_store(ws)
                    {
                        sync_errors.push(err);
                    }
                }
                view.refresh_api_after_transfer(window, cx);
                if let Some(err) = sync_errors.first() {
                    window.push_notification(format!("Folder sync failed: {err}"), cx);
                } else {
                    window.push_notification(detail, cx);
                }
            });
        })
        .detach();
    }

    /// Executes a connection profile Move/Duplicate between the active
    /// workspace's [`ProfileStore`] and `target`'s store, re-vaulting its
    /// credential under a fresh key and updating open tabs/sidebar state.
    fn execute_connection_transfer(
        &mut self,
        name: String,
        mode: TransferMode,
        conflict: TransferConflict,
        target: WorkspaceConfig,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.find_profile(&name).is_some_and(|p| p.is_remote()) {
            window.push_notification(
                format!("'{name}' is a remote connection and cannot be transferred across workspaces."),
                cx,
            );
            return;
        }
        let src_store = self.store.clone();
        let source = self.active_workspace.clone();
        let dst_store = if target.id == source.id {
            self.store.clone()
        } else if target.kind == WorkspaceKind::Default {
            self.root_store.clone()
        } else if target.kind == WorkspaceKind::Scratch {
            if let Some(cached) = self.scratch_profile_stores.get(&target.id) {
                cached.clone()
            } else {
                let paths = match self.workspace_registry.paths_for(&target) {
                    Ok(paths) => paths,
                    Err(err) => {
                        window.push_notification(
                            format!("Failed to open target workspace: {err}"),
                            cx,
                        );
                        return;
                    }
                };
                let secrets = match paths.scoped_secrets(self.root_secrets.clone()) {
                    Ok(secrets) => secrets,
                    Err(err) => {
                        window.push_notification(
                            format!("Failed to open target workspace: {err}"),
                            cx,
                        );
                        return;
                    }
                };
                let store = Arc::new(ProfileStore::in_memory(secrets));
                self.scratch_profile_stores
                    .insert(target.id.clone(), store.clone());
                store
            }
        } else {
            match self
                .workspace_registry
                .open_profile_store(&target, self.root_secrets.clone())
            {
                Ok(store) => Arc::new(store),
                Err(err) => {
                    window.push_notification(
                        format!("Failed to open target workspace: {err}"),
                        cx,
                    );
                    return;
                }
            }
        };

        let verb = match mode {
            TransferMode::Move => "Moved",
            TransferMode::Duplicate => "Duplicated",
        };
        let task = self.tokio.spawn(cx, async move {
            transfer_profile(&src_store, &dst_store, &name, mode, conflict)
        });

        cx.spawn_in(window, async move |this, cx| {
            let res: qdx_core::Result<ProfileTransferReport> = task.await;
            let _ = this.update_in(cx, |view, window, cx| {
                let report = match res {
                    Ok(report) => report,
                    Err(err) => {
                        window.push_notification(format!("Transfer failed: {err}"), cx);
                        view.reload_profiles();
                        view.sync_sidebar(cx);
                        return;
                    }
                };
                if report.skipped {
                    window.push_notification(
                        format!(
                            "Skipped — connection \"{}\" already exists in workspace \"{}\".",
                            report.source_name, target.name
                        ),
                        cx,
                    );
                    return;
                }
                if mode == TransferMode::Move {
                    let manager = view.manager.clone();
                    let disconnect_name = report.source_name.clone();
                    view.tokio
                        .spawn(cx, async move {
                            manager.disconnect(&disconnect_name).await;
                        })
                        .detach();

                    view.tabs.retain(|t| t.profile_name != report.source_name);
                    if view.active_tab_ix >= view.tabs.len() && !view.tabs.is_empty() {
                        view.active_tab_ix = view.tabs.len() - 1;
                    }
                    view.connection_statuses.remove(&report.source_name);
                    view.reload_profiles();
                    if view.active_profile.as_deref() == Some(report.source_name.as_str()) {
                        view.staged_edits = StagedEditBatch::new();
                        let next = view
                            .profiles
                            .iter()
                            .find(|p| p.env == EnvironmentTag::Local)
                            .or_else(|| {
                                view.profiles
                                    .iter()
                                    .find(|p| p.env == EnvironmentTag::Development)
                            })
                            .or_else(|| view.profiles.first())
                            .map(|p| p.name.clone());
                        if let Some(next_name) = next {
                            view.select_profile(next_name, window, cx);
                        } else {
                            view.active_profile = None;
                            view.active_database = None;
                            view.available_databases.clear();
                            view.active_schema = AsyncState::Idle;
                            view.active_schema_arc = None;
                            view.sync_sidebar(cx);
                            view.push_tabs_to_pane(window, cx);
                        }
                    } else {
                        view.sync_sidebar(cx);
                        view.push_tabs_to_pane(window, cx);
                    }
                    view.persist_session(cx);
                } else if target.id == source.id {
                    view.reload_profiles();
                    view.sync_sidebar(cx);
                }
                let detail = if report.destination_name != report.source_name {
                    format!(
                        "{verb} connection \"{}\" as \"{}\" to workspace \"{}\" ({} secret(s) re-vaulted).",
                        report.source_name,
                        report.destination_name,
                        target.name,
                        report.secrets_migrated
                    )
                } else {
                    format!(
                        "{verb} connection \"{}\" to workspace \"{}\" ({} secret(s) re-vaulted).",
                        report.source_name, target.name, report.secrets_migrated
                    )
                };
                window.push_notification(detail, cx);
                cx.notify();
            });
        })
        .detach();
    }

    /// Reloads the API workspace from its store, dropping tabs whose saved
    /// request moved away.
    fn refresh_api_after_transfer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = &self.api_workspace {
            ws.update(cx, |api, cx| api.refresh_from_store(window, cx));
        }
        cx.notify();
    }

    /// Syncs one Folder workspace's API store into its `.qdx` directory.
    fn sync_folder_store(&self, ws: &WorkspaceConfig) -> std::result::Result<(), String> {
        if ws.kind != WorkspaceKind::Folder {
            return Ok(());
        }
        let paths = self
            .workspace_registry
            .paths_for(ws)
            .map_err(|e| e.to_string())?;
        let Some(dir) = paths.folder_api_dir() else {
            return Ok(());
        };
        let store = ApiStore::open_for_workspace(&paths, self.root_secrets.clone())
            .map_err(|e| e.to_string())?;
        store.sync_to_folder(&dir).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_section(
        &mut self,
        section: ActiveSection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.active_section = section;
        if section == ActiveSection::Api {
            let sb = self.layout_prefs.sidebar_visible;
            let insp = self.layout_prefs.inspector_visible;
            let ws = self.ensure_api_workspace(window, cx);
            ws.update(cx, |api, cx| api.set_pane_visibility(sb, insp, cx));
        } else if self.tabs.get(self.active_tab_ix).is_some_and(|t| {
            matches!(t.kind, TabKind::Browse { .. })
                && t.results.is_empty()
                && !t.is_loading
                && t.last_error.is_none()
        }) {
            self.refresh_active_browse_tab(window, cx);
        }
        self.persist_session(cx);
        cx.notify();
    }

    pub fn open_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let view_entity = cx.entity();
        let drafts = if self.active_workspace.kind.is_ephemeral() {
            Vec::new()
        } else {
            self.draft_store.list(true).unwrap_or_default()
        };
        let saved = self.saved_query_store.list().unwrap_or_default();
        let api_requests = self
            .api_workspace
            .as_ref()
            .map(|ws| ws.read(cx).search_requests_for_palette())
            .unwrap_or_default();
        let api_drafts = self
            .api_workspace
            .as_ref()
            .map(|ws| ws.read(cx).pending_drafts_for_palette())
            .unwrap_or_default();
        open_command_palette(
            self.command_state.clone(),
            self.profiles.clone(),
            self.active_profile.clone(),
            self.active_schema.as_loaded().cloned(),
            drafts,
            saved,
            api_requests,
            api_drafts,
            move |cmd, window, cx| {
                view_entity.update(cx, |this, cx| match cmd {
                    PaletteCommand::OpenContainer {
                        namespace,
                        container,
                    } => {
                        this.set_section(ActiveSection::Databases, window, cx);
                        this.open_browse_tab(namespace, container, window, cx);
                    }
                    PaletteCommand::OpenDraft(id) => {
                        this.set_section(ActiveSection::Databases, window, cx);
                        this.open_draft_tab(&id, window, cx);
                    }
                    PaletteCommand::OpenSavedQuery(sq) => {
                        this.set_section(ActiveSection::Databases, window, cx);
                        this.open_new_query_tab(Some(sq.query), window, cx);
                    }
                    PaletteCommand::SwitchProfile(name) => {
                        this.set_section(ActiveSection::Databases, window, cx);
                        this.select_profile(name, window, cx);
                    }
                    PaletteCommand::SwitchToDatabases => {
                        this.set_section(ActiveSection::Databases, window, cx);
                    }
                    PaletteCommand::SwitchToApi => {
                        this.set_section(ActiveSection::Api, window, cx);
                    }
                    PaletteCommand::ImportPostman => {
                        this.set_section(ActiveSection::Api, window, cx);
                        let ws = this.ensure_api_workspace(window, cx);
                        ws.update(cx, |api, cx| api.open_postman_import_dialog(window, cx));
                    }
                    PaletteCommand::NewApiRequest => {
                        this.set_section(ActiveSection::Api, window, cx);
                        let ws = this.ensure_api_workspace(window, cx);
                        ws.update(cx, |api, cx| api.open_new_request_tab(window, cx));
                    }
                    PaletteCommand::OpenApiRequest(id) => {
                        this.set_section(ActiveSection::Api, window, cx);
                        let ws = this.ensure_api_workspace(window, cx);
                        ws.update(cx, |api, cx| api.open_request_by_id(&id, window, cx));
                    }
                    PaletteCommand::OpenApiDraft(id) => {
                        this.set_section(ActiveSection::Api, window, cx);
                        let ws = this.ensure_api_workspace(window, cx);
                        ws.update(cx, |api, cx| api.open_api_draft(&id, window, cx));
                    }
                    PaletteCommand::NewConnection => this.open_new_connection_sheet(window, cx),
                    PaletteCommand::NewWorkspace => this.open_create_workspace_dialog(window, cx),
                    PaletteCommand::NewScratchWorkspace => {
                        this.create_scratch_workspace(window, cx);
                    }
                    PaletteCommand::ManageWorkspaces => {
                        this.open_manage_workspaces_dialog(window, cx);
                    }
                    PaletteCommand::ImportDbeaver => this.open_dbeaver_import_dialog(window, cx),
                    PaletteCommand::OpenSettings => this.open_settings_dialog(0, window, cx),
                    PaletteCommand::CheckForUpdates => {
                        this.open_settings_dialog(9, window, cx);
                        this.check_for_updates_async(true, cx);
                    }
                    PaletteCommand::NewQueryTab => this.open_new_query_tab(None, window, cx),
                    PaletteCommand::CopyMcpConfig => this.copy_mcp_config(window, cx),
                    PaletteCommand::ToggleReadOnly => {
                        if let Some(name) = this.active_profile.clone() {
                            this.toggle_readonly_for(name, window, cx);
                        }
                    }
                    PaletteCommand::ToggleSidebar => this.toggle_sidebar(cx),
                    PaletteCommand::ToggleInspector => this.toggle_inspector(cx),
                    PaletteCommand::ToggleTheme => this.toggle_theme(window, cx),
                    PaletteCommand::RefreshSchema => this.refresh_active_schema(window, cx),
                });
            },
            window,
            cx,
        );
    }

    fn copy_mcp_config(&self, window: &mut Window, cx: &mut Context<Self>) {
        let names: Vec<String> = self.profiles.iter().map(|p| p.name.clone()).collect();
        let snippet = build_mcp_config_snippet(&names);
        cx.write_to_clipboard(ClipboardItem::new_string(snippet));
        window.push_notification("Copied MCP server config to clipboard", cx);
    }

    #[doc(hidden)]
    #[must_use]
    pub fn query_pane_entity(&self) -> &Entity<QueryPaneView> {
        &self.query_pane
    }

    #[doc(hidden)]
    #[must_use]
    pub fn subscription_count(&self) -> usize {
        self._subscriptions.len()
    }

    fn toggle_sidebar(&mut self, cx: &mut Context<Self>) {
        self.layout_prefs.sidebar_visible = !self.layout_prefs.sidebar_visible;
        self.layout_prefs.save();
        cx.notify();
    }

    fn toggle_inspector(&mut self, cx: &mut Context<Self>) {
        self.layout_prefs.inspector_visible = !self.layout_prefs.inspector_visible;
        self.layout_prefs.save();
        cx.notify();
    }

    fn toggle_theme(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let next_dark = !self.settings.appearance.dark_mode;
        self.settings.appearance.dark_mode = next_dark;
        self.settings_controller.update(cx, |ctrl, cx| {
            ctrl.settings.appearance.dark_mode = next_dark;
            let _ = ctrl.store.save(&ctrl.settings);
            cx.notify();
        });
        let next = if next_dark {
            gpui_kit::component::ThemeMode::Dark
        } else {
            gpui_kit::component::ThemeMode::Light
        };
        gpui_kit::component::Theme::change(next, Some(window), cx);
        cx.notify();
    }

    /// Subtle StatusBar pill shown while the active workspace is Scratch: it
    /// exists in memory only and never touches disk or the Keychain.
    fn render_ephemeral_pill(cx: &Context<Self>) -> gpui_kit::AnyElement {
        h_flex()
            .id("workspace-ephemeral-pill")
            .flex_shrink_0()
            .gap_1()
            .items_center()
            .px_1p5()
            .py_0p5()
            .rounded(cx.theme().radius)
            .border_1()
            .border_color(cx.theme().warning.opacity(0.30))
            .bg(cx.theme().warning.opacity(0.14))
            .child(
                Icon::new(LucideIcon::Sparkles)
                    .xsmall()
                    .text_color(cx.theme().warning_foreground),
            )
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(cx.theme().warning_foreground)
                    .child("Scratch · in-memory"),
            )
            .into_any_element()
    }

    /// Compact workspace switcher Popover for the TitleBar: icon + truncated
    /// active workspace name + `ChevronsUpDown`, listing all persisted and live
    /// scratch workspaces, then the create/manage entries.
    fn render_workspace_switcher(&self, cx: &mut Context<Self>) -> gpui_kit::AnyElement {
        let view = cx.entity();
        let active_icon = workspace_kind_icon(self.active_workspace.kind);
        let active_name = self.active_workspace.name.clone();
        let active_id = self.active_workspace.id.clone();
        let persisted = self.workspaces.clone();
        let scratch = self.scratch_workspaces.clone();

        let trigger = Button::new("workspace-switcher-btn")
            .ghost()
            .xsmall()
            .flex_shrink_0()
            .tooltip("Switch workspace")
            .accessibility_label("Switch workspace")
            .child(
                h_flex()
                    .gap_1p5()
                    .items_center()
                    .min_w_0()
                    .child(Icon::new(active_icon).xsmall().flex_shrink_0())
                    .child(
                        div()
                            .max_w(px(140.0))
                            .min_w_0()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .truncate()
                            .child(SharedString::from(active_name)),
                    )
                    .child(
                        Icon::new(LucideIcon::ChevronsUpDown)
                            .xsmall()
                            .flex_shrink_0()
                            .text_color(cx.theme().muted_foreground),
                    ),
            );

        Popover::new("workspace-switcher-popover")
            .trigger(trigger)
            .content(move |_, _, cx| {
                let view = view.clone();
                let pop = cx.entity();
                let mut list = v_flex()
                    .w_full()
                    .max_h(px(280.0))
                    .min_h_0()
                    .gap_0p5()
                    .overflow_y_scrollbar();
                for ws in persisted.iter().chain(scratch.iter()) {
                    let view = view.clone();
                    let pop = pop.clone();
                    let ws = ws.clone();
                    let is_active = ws.id == active_id;
                    list = list.child(
                        Button::new(SharedString::from(format!("workspace-opt-{}", ws.id)))
                            .when(is_active, |b| b.secondary())
                            .when(!is_active, |b| b.ghost())
                            .xsmall()
                            .w_full()
                            .selected(is_active)
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_between()
                                    .items_center()
                                    .gap_2()
                                    .min_w_0()
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .gap_1p5()
                                            .items_center()
                                            .min_w_0()
                                            .child(
                                                Icon::new(workspace_kind_icon(ws.kind))
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .text_color(if is_active {
                                                        cx.theme().foreground
                                                    } else {
                                                        cx.theme().muted_foreground
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .when(is_active, |d| {
                                                        d.font_weight(FontWeight::MEDIUM)
                                                    })
                                                    .truncate()
                                                    .child(SharedString::from(ws.name.clone())),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_shrink_0()
                                            .gap_1p5()
                                            .items_center()
                                            .child(render_workspace_kind_badge(ws.kind, cx))
                                            .child(
                                                div()
                                                    .w_4()
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .flex_shrink_0()
                                                    .when(is_active, |slot| {
                                                        slot.child(
                                                            Icon::new(LucideIcon::Check)
                                                                .xsmall()
                                                                .text_color(cx.theme().foreground),
                                                        )
                                                    }),
                                            ),
                                    ),
                            )
                            .on_click(move |_, window, cx| {
                                pop.update(cx, |state, cx| state.dismiss(window, cx));
                                view.update(cx, |this, cx| {
                                    this.switch_workspace(ws.clone(), window, cx);
                                });
                            }),
                    );
                }
                let view_new = view.clone();
                let pop_new = pop.clone();
                let view_scratch = view.clone();
                let pop_scratch = pop.clone();
                let view_manage = view.clone();
                let action_row = |icon: LucideIcon, label: &'static str, cx: &gpui_kit::App| {
                    h_flex()
                        .w_full()
                        .gap_1p5()
                        .items_center()
                        .min_w_0()
                        .child(
                            Icon::new(icon)
                                .xsmall()
                                .flex_shrink_0()
                                .text_color(cx.theme().muted_foreground),
                        )
                        .child(div().text_xs().truncate().child(label))
                };
                v_flex()
                    .w(px(288.0))
                    .p_1()
                    .gap_0p5()
                    .child(
                        div()
                            .px_2()
                            .pt_1()
                            .pb_0p5()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(cx.theme().muted_foreground)
                            .child("Workspaces"),
                    )
                    .child(list)
                    .child(div().h(px(1.0)).my_1().bg(cx.theme().border))
                    .child(
                        Button::new("workspace-new-btn")
                            .ghost()
                            .xsmall()
                            .w_full()
                            .child(action_row(LucideIcon::Plus, "New workspace…", cx))
                            .on_click(move |_, window, cx| {
                                pop_new.update(cx, |state, cx| state.dismiss(window, cx));
                                view_new.update(cx, |this, cx| {
                                    this.open_create_workspace_dialog(window, cx);
                                });
                            }),
                    )
                    .child(
                        Button::new("workspace-new-scratch-btn")
                            .ghost()
                            .xsmall()
                            .w_full()
                            .child(action_row(
                                LucideIcon::Sparkles,
                                "New scratch workspace",
                                cx,
                            ))
                            .on_click(move |_, window, cx| {
                                pop_scratch.update(cx, |state, cx| state.dismiss(window, cx));
                                view_scratch.update(cx, |this, cx| {
                                    this.create_scratch_workspace(window, cx);
                                });
                            }),
                    )
                    .child(
                        Button::new("workspace-manage-btn")
                            .ghost()
                            .xsmall()
                            .w_full()
                            .child(action_row(LucideIcon::Settings2, "Manage workspaces…", cx))
                            .on_click(move |_, window, cx| {
                                pop.update(cx, |state, cx| state.dismiss(window, cx));
                                view_manage.update(cx, |this, cx| {
                                    this.open_manage_workspaces_dialog(window, cx);
                                });
                            }),
                    )
            })
            .into_any_element()
    }
}

impl Render for WorkbenchView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_profile = self.active_profile_obj().cloned();
        let view_entity = cx.entity();

        let (elapsed_label, rows_label, current_page, has_more, is_browse) = if let Some(tab) =
            self.tabs.get(self.active_tab_ix)
        {
            let res = tab.results.first();
            let elapsed = res.map_or_else(|| "—".to_string(), |r| format!("{} ms", r.elapsed_ms));
            let (rows, trunc) = res
                .and_then(qdx_core::QueryResult::row_count_and_truncated)
                .unwrap_or((0, false));
            let row_str = if trunc {
                format!("{rows}+ rows")
            } else {
                format!("{rows} rows")
            };
            let is_browse = matches!(tab.kind, TabKind::Browse { .. });
            (elapsed, row_str, tab.page, trunc, is_browse)
        } else {
            ("—".to_string(), "0 rows".to_string(), 0, false, false)
        };

        v_flex()
            .id("qdx-workbench-root")
            .size_full()
            .key_context(KEY_CONTEXT)
            .track_focus(&self.focus_handle)
            .bg(cx.theme().background)
            .text_color(cx.theme().foreground)
            .on_action(cx.listener(|this, _: &OpenCommandPalette, window, cx| {
                this.open_palette(window, cx);
            }))
            .on_action(cx.listener(|this, _: &OpenSettings, window, cx| {
                this.open_settings_dialog(0, window, cx);
            }))
            .on_action(cx.listener(|this, _: &CheckForUpdates, window, cx| {
                this.open_settings_dialog(9, window, cx);
                this.check_for_updates_async(true, cx);
            }))
            .on_action(cx.listener(|this, _: &NewConnection, window, cx| {
                this.open_new_connection_sheet(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewWorkspace, window, cx| {
                this.open_create_workspace_dialog(window, cx);
            }))
            .on_action(cx.listener(|this, _: &NewScratchWorkspace, window, cx| {
                this.create_scratch_workspace(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ManageWorkspaces, window, cx| {
                this.open_manage_workspaces_dialog(window, cx);
            }))
            .on_action(cx.listener(|this, _: &ImportDbeaver, window, cx| {
                this.open_dbeaver_import_dialog(window, cx);
            }))
            .on_action(cx.listener(|this, _: &SwitchToDatabases, window, cx| {
                this.set_section(ActiveSection::Databases, window, cx);
            }))
            .on_action(cx.listener(|this, _: &SwitchToApi, window, cx| {
                this.set_section(ActiveSection::Api, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ImportPostman, window, cx| {
                this.set_section(ActiveSection::Api, window, cx);
                let ws = this.ensure_api_workspace(window, cx);
                ws.update(cx, |api, cx| api.open_postman_import_dialog(window, cx));
            }))
            .on_action(cx.listener(|this, _: &NewApiRequest, window, cx| {
                this.set_section(ActiveSection::Api, window, cx);
                let ws = this.ensure_api_workspace(window, cx);
                ws.update(cx, |api, cx| api.open_new_request_tab(window, cx));
            }))
            .on_action(cx.listener(|this, _: &SendApiRequest, window, cx| {
                if this.active_section == ActiveSection::Api
                    && let Some(ws) = this.api_workspace.clone()
                {
                    ws.update(cx, |api, cx| api.send_active_request(window, cx));
                }
            }))
            .on_action(cx.listener(|this, _: &StartLoadTest, window, cx| {
                this.set_section(ActiveSection::Api, window, cx);
                let ws = this.ensure_api_workspace(window, cx);
                ws.update(cx, |api, cx| api.open_load_test_for_active(cx));
            }))
            .on_action(cx.listener(|this, _: &NewQueryTab, window, cx| {
                this.open_new_query_tab(None, window, cx);
            }))
            .on_action(cx.listener(|this, _: &CloseActiveTab, window, cx| {
                this.close_tab(this.active_tab_ix, window, cx);
            }))
            .on_action(cx.listener(|this, _: &RunQuery, window, cx| {
                if this.active_section == ActiveSection::Api
                    && let Some(ws) = this.api_workspace.clone()
                {
                    ws.update(cx, |api, cx| api.send_active_request(window, cx));
                } else {
                    this.run_active_query(false, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &RunSelection, window, cx| {
                this.run_active_query(true, window, cx);
            }))
            .on_action(cx.listener(|this, _: &ExplainQuery, window, cx| {
                this.explain_active_query(window, cx);
            }))
            .on_action(cx.listener(|this, _: &SaveQuery, window, cx| {
                if this.active_section == ActiveSection::Api
                    && let Some(ws) = this.api_workspace.clone()
                {
                    ws.update(cx, |api, cx| api.save_active_request(window, cx));
                } else {
                    this.save_active_query(window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleSidebar, _, cx| {
                this.toggle_sidebar(cx);
                let sb = this.layout_prefs.sidebar_visible;
                let insp = this.layout_prefs.inspector_visible;
                if let Some(ws) = this.api_workspace.clone() {
                    ws.update(cx, |api, cx| api.set_pane_visibility(sb, insp, cx));
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleInspector, _, cx| {
                this.toggle_inspector(cx);
                let sb = this.layout_prefs.sidebar_visible;
                let insp = this.layout_prefs.inspector_visible;
                if let Some(ws) = this.api_workspace.clone() {
                    ws.update(cx, |api, cx| api.set_pane_visibility(sb, insp, cx));
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleReadOnly, window, cx| {
                if let Some(name) = this.active_profile.clone() {
                    this.toggle_readonly_for(name, window, cx);
                }
            }))
            .on_action(cx.listener(|this, _: &ToggleTheme, window, cx| {
                this.toggle_theme(window, cx);
            }))
            .on_action(cx.listener(|this, _: &CopyMcpConfig, window, cx| {
                this.copy_mcp_config(window, cx);
            }))
            .on_action(cx.listener(|this, _: &RefreshSchema, window, cx| {
                this.refresh_active_schema(window, cx);
            }))
            .on_action(cx.listener(|this, _: &Quit, _, cx| {
                this.persist_session(cx);
                cx.quit();
            }))
            .child(
                TitleBar::new().child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .gap_2()
                        .justify_between()
                        .items_center()
                        .px_2()
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .gap_3()
                                .items_center()
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .text_sm()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(cx.theme().foreground)
                                        .child("qdx"),
                                )
                                .child(self.render_workspace_switcher(cx))
                                .child(
                                    TabBar::new("workspace-section")
                                        .segmented()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .selected_index(match self.active_section {
                                            ActiveSection::Databases => 0,
                                            ActiveSection::Api => 1,
                                        })
                                        .child(Tab::new().label("Databases"))
                                        .child(Tab::new().label("API"))
                                        .on_click(cx.listener(|this, ix, window, cx| {
                                            let next = if *ix == 1 {
                                                ActiveSection::Api
                                            } else {
                                                ActiveSection::Databases
                                            };
                                            this.set_section(next, window, cx);
                                        })),
                                ),
                        )
                        .child(
                            Button::new("titlebar-command-palette")
                                .outline()
                                .xsmall()
                                .flex_shrink_0()
                                .icon(Icon::new(LucideIcon::Search).xsmall())
                                .tooltip("Command palette (⌘K)")
                                .label("Search… ⌘K")
                                .on_click(cx.listener(|this, _, window, cx| {
                                    this.open_palette(window, cx);
                                })),
                        )
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .justify_end()
                                .gap_1()
                                .items_center()
                                .when_some(
                                    match &self.update_status {
                                        UiUpdateStatus::Available(offer) => {
                                            Some((false, offer.latest_version.clone()))
                                        }
                                        UiUpdateStatus::ReadyToRestart { version } => {
                                            Some((true, version.clone()))
                                        }
                                        _ => None,
                                    },
                                    |el, (ready, version)| {
                                        if ready {
                                            el.child(
                                                Button::new("titlebar-restart-update")
                                                    .primary()
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .tooltip("Update installed — Restart qdx to apply")
                                                    .label(format!("Restart for v{version}"))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.restart_for_update(cx);
                                                    })),
                                            )
                                        } else {
                                            el.child(
                                                Button::new("titlebar-update-available")
                                                    .ghost()
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .tooltip(format!(
                                                        "Update qdx to v{version} — Open Settings…"
                                                    ))
                                                    .child(
                                                        h_flex()
                                                            .gap_1p5()
                                                            .items_center()
                                                            .child(
                                                                div()
                                                                    .size_2()
                                                                    .rounded_full()
                                                                    .flex_shrink_0()
                                                                    .bg(cx.theme().info),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .child(format!("v{version}")),
                                                            ),
                                                    )
                                                    .on_click(cx.listener(|this, _, window, cx| {
                                                        this.open_settings_dialog(9, window, cx);
                                                    })),
                                            )
                                        }
                                    },
                                )
                                .child({
                                    // A handle can outlive its daemon: only a live one is "on".
                                    let mcp_on = self.mcp_daemon_is_alive();
                                    Button::new("titlebar-open-mcp")
                                        .ghost()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .tooltip(if mcp_on {
                                            "MCP server: on — Open settings…"
                                        } else {
                                            "MCP server: off — Open settings…"
                                        })
                                        .accessibility_label("MCP server settings")
                                        .child(
                                            h_flex()
                                                .gap_1p5()
                                                .items_center()
                                                .child(
                                                    div()
                                                        .id("titlebar-mcp-indicator")
                                                        .size_2()
                                                        .rounded_full()
                                                        .flex_shrink_0()
                                                        .bg(if mcp_on {
                                                            cx.theme().success
                                                        } else {
                                                            cx.theme().danger
                                                        })
                                                        .test_support(),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .child("MCP"),
                                                ),
                                        )
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_settings_dialog(7, window, cx);
                                        }))
                                })
                                .child({
                                    let api_on = self.remote_api_daemon.is_some();
                                    Button::new("titlebar-open-remote-api")
                                        .ghost()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .tooltip(if api_on {
                                            "Remote API server: on — Open settings…"
                                        } else {
                                            "Remote API server: off — Open settings…"
                                        })
                                        .accessibility_label("Remote API server settings")
                                        .child(
                                            h_flex()
                                                .gap_1p5()
                                                .items_center()
                                                .child(
                                                    div()
                                                        .id("titlebar-remote-api-indicator")
                                                        .size_2()
                                                        .rounded_full()
                                                        .flex_shrink_0()
                                                        .bg(if api_on {
                                                            cx.theme().success
                                                        } else {
                                                            cx.theme().muted_foreground
                                                        })
                                                        .test_support(),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .child("Remote"),
                                                ),
                                        )
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_settings_dialog(8, window, cx);
                                        }))
                                })
                                .child(
                                    Button::new("titlebar-toggle-theme")
                                        .ghost()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .icon(
                                            Icon::new(if self.settings.appearance.dark_mode {
                                                LucideIcon::Sun
                                            } else {
                                                LucideIcon::Moon
                                            })
                                            .xsmall(),
                                        )
                                        .tooltip("Toggle light/dark theme")
                                        .accessibility_label("Toggle light/dark theme")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.toggle_theme(window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("titlebar-toggle-sidebar")
                                        .ghost()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .selected(self.layout_prefs.sidebar_visible)
                                        .icon(Icon::new(LucideIcon::PanelLeft).xsmall())
                                        .tooltip("Toggle sidebar (⌘B)")
                                        .accessibility_label("Toggle sidebar")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.toggle_sidebar(cx);
                                            let sb = this.layout_prefs.sidebar_visible;
                                            let insp = this.layout_prefs.inspector_visible;
                                            if let Some(ws) = this.api_workspace.clone() {
                                                ws.update(cx, |api, cx| {
                                                    api.set_pane_visibility(sb, insp, cx);
                                                });
                                            }
                                        })),
                                )
                                .child(
                                    Button::new("titlebar-open-settings")
                                        .ghost()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .icon(Icon::new(LucideIcon::Settings2).xsmall())
                                        .tooltip("Settings… (⌘,)")
                                        .accessibility_label("Settings")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.open_settings_dialog(0, window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("titlebar-toggle-inspector")
                                        .ghost()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .selected(self.layout_prefs.inspector_visible)
                                        .icon(Icon::new(LucideIcon::PanelRight).xsmall())
                                        .tooltip("Toggle inspector (⌘I)")
                                        .accessibility_label("Toggle inspector")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.toggle_inspector(cx);
                                            let sb = this.layout_prefs.sidebar_visible;
                                            let insp = this.layout_prefs.inspector_visible;
                                            if let Some(ws) = this.api_workspace.clone() {
                                                ws.update(cx, |api, cx| {
                                                    api.set_pane_visibility(sb, insp, cx);
                                                });
                                            }
                                        })),
                                ),
                        ),
                ),
            )
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child({
                        if self.active_section == ActiveSection::Api
                            && let Some(ws) = &self.api_workspace
                        {
                            ws.clone().into_any_element()
                        } else {
                            let mut group =
                                h_resizable("qdx-main-split").with_state(&self.main_split);
                            if self.layout_prefs.sidebar_visible {
                                group = group.child(
                                    resizable_panel()
                                        .size(px(self.layout_prefs.sidebar_width))
                                        .size_range(px(180.0)..px(420.0))
                                        .child(self.sidebar.clone()),
                                );
                            }
                            group = group.child(resizable_panel().child(self.query_pane.clone()));
                            if self.layout_prefs.inspector_visible {
                                group = group.child(
                                    resizable_panel()
                                        .size(px(self.layout_prefs.inspector_width))
                                        .size_range(px(240.0)..px(520.0))
                                        .child(self.inspector.clone()),
                                );
                            }
                            group.into_any_element()
                        }
                    })
                    .when(
                        self.active_section == ActiveSection::Databases
                            && !self.staged_edits.is_empty(),
                        |container| {
                        // Preview with the driver of the connection the batch is bound to.
                        let driver = self
                            .staged_edits
                            .profile_name
                            .as_deref()
                            .and_then(|name| self.profiles.iter().find(|p| p.name == name))
                            .map_or(DriverKind::Postgres, |p| p.driver);
                        let view_discard = view_entity.clone();
                        let view_apply = view_entity.clone();
                        container.child(
                            div()
                                .absolute()
                                .bottom_3()
                                .left_0()
                                .right_0()
                                .flex()
                                .justify_center()
                                .child(render_staged_bar(
                                    &self.staged_edits,
                                    driver,
                                    move |_, cx| {
                                        view_discard.update(cx, |this, cx| {
                                            this.staged_edits.discard_all();
                                            cx.notify();
                                        });
                                    },
                                    move |window, cx| {
                                        view_apply.update(cx, |this, cx| {
                                            this.apply_staged_edits(window, cx);
                                        });
                                    },
                                    cx,
                                )),
                        )
                    }),
            )
            .child(
                if self.active_section == ActiveSection::Api {
                    let (left_text, right_text) = self
                        .api_workspace
                        .as_ref()
                        .map(|ws| ws.read(cx).status_summary())
                        .unwrap_or_else(|| ("No environment".into(), "0 collections".into()));
                    StatusBar::new()
                        .left(
                            h_flex()
                                .min_w_0()
                                .gap_2()
                                .items_center()
                                .when(self.active_workspace.kind.is_ephemeral(), |row| {
                                    row.child(Self::render_ephemeral_pill(cx))
                                })
                                .child(
                                    div()
                                        .min_w_0()
                                        .text_xs()
                                        .truncate()
                                        .child(SharedString::from(left_text)),
                                ),
                        )
                        .right(
                            div()
                                .flex_shrink_0()
                                .font_family(cx.theme().mono_font_family.clone())
                                .font_features(crate::api::tabular_nums())
                                .text_xs()
                                .child(SharedString::from(right_text)),
                        )
                } else {
                    StatusBar::new()
                    .left(
                        h_flex()
                            .min_w_0()
                            .gap_2()
                            .items_center()
                            .when(self.active_workspace.kind.is_ephemeral(), |row| {
                                row.child(Self::render_ephemeral_pill(cx))
                            })
                            .when_some(active_profile.as_ref(), |row, prof| {
                                let active_status = self
                                    .connection_statuses
                                    .get(&prof.name)
                                    .cloned()
                                    .unwrap_or_else(|| match &self.active_schema {
                                        AsyncState::Loading => ConnectionStatus::Connecting,
                                        AsyncState::Loaded(_) => ConnectionStatus::Connected,
                                        AsyncState::Failed(err) => ConnectionStatus::Error(
                                            summarize_connection_error(err, Some(prof)).title,
                                        ),
                                        AsyncState::Idle => ConnectionStatus::Disconnected,
                                    });
                                row.child(render_connection_status_dot(&active_status, cx))
                                    .child(
                                        div().min_w_0().text_xs().truncate().child(
                                            match self
                                                .tabs
                                                .get(self.active_tab_ix)
                                                .and_then(|t| t.database.as_deref())
                                                .or(self.active_database.as_deref())
                                            {
                                                Some(db) => format!("{} / {db}", prof.name),
                                                None => prof.name.clone(),
                                            },
                                        ),
                                    )
                                    .child(render_env_badge(prof.env, cx))
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(if prof.readonly {
                                                cx.theme().warning
                                            } else {
                                                cx.theme().muted_foreground
                                            })
                                            .child(if prof.readonly {
                                                "· Read-only"
                                            } else {
                                                "· Read/Write"
                                            }),
                                    )
                            })
                            .when(active_profile.is_none(), |row| {
                                row.child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child("No active connection"),
                                )
                            }),
                    )
                    .right(
                        h_flex()
                            .flex_shrink_0()
                            .gap_3()
                            .items_center()
                            .when(is_browse, |row| {
                                row.child(
                                    h_flex()
                                        .gap_1()
                                        .items_center()
                                        .child(
                                            Button::new("status-prev-page")
                                                .ghost()
                                                .xsmall()
                                                .icon(Icon::new(LucideIcon::ChevronLeft).xsmall())
                                                .disabled(current_page == 0)
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    if let Some(t) =
                                                        this.tabs.get_mut(this.active_tab_ix)
                                                        && t.page > 0
                                                    {
                                                        t.page -= 1;
                                                    }
                                                    this.refresh_active_browse_tab(window, cx);
                                                })),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!("Page {}", current_page + 1)),
                                        )
                                        .child(
                                            Button::new("status-next-page")
                                                .ghost()
                                                .xsmall()
                                                .icon(Icon::new(LucideIcon::ChevronRight).xsmall())
                                                .disabled(!has_more)
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    if let Some(t) =
                                                        this.tabs.get_mut(this.active_tab_ix)
                                                    {
                                                        t.page += 1;
                                                    }
                                                    this.refresh_active_browse_tab(window, cx);
                                                })),
                                        ),
                                )
                            })
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if active_profile.is_some() {
                                        cx.theme().foreground
                                    } else {
                                        cx.theme().muted_foreground
                                    })
                                    .child(SharedString::from(rows_label)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if elapsed_label == "—" {
                                        cx.theme().muted_foreground
                                    } else {
                                        cx.theme().foreground
                                    })
                                    .child(SharedString::from(elapsed_label)),
                            ),
                    )
                },
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn edit(id: u8, container: &str) -> StagedEdit {
        StagedEdit {
            id: uuid::Uuid::from_u128(u128::from(id)),
            namespace: "public".into(),
            container: container.into(),
            primary_key: vec![("id".into(), DataValue::Int(1))],
            column: "plan".into(),
            old_value: DataValue::String("free".into()),
            new_value: DataValue::String("pro".into()),
        }
    }

    #[test]
    fn safe_reads_never_run_in_a_read_write_transaction() {
        // Writable profile: only statements proven to be more than a read may write.
        assert!(allow_write_for(false, QueryRiskLevel::Mutating));
        assert!(allow_write_for(false, QueryRiskLevel::Destructive));
        assert!(!allow_write_for(false, QueryRiskLevel::SafeRead));
        // Readonly profile: never.
        assert!(!allow_write_for(true, QueryRiskLevel::Mutating));
        assert!(!allow_write_for(true, QueryRiskLevel::SafeRead));
    }

    #[test]
    fn a_daemon_start_is_installed_only_for_the_toggle_that_spawned_it() {
        let mut start_gen = 0_u64;

        // A start is current while no later start or stop happened and the toggle is on.
        bump_start_gen(&mut start_gen);
        assert_eq!(start_gen, 1);
        assert!(start_is_current(start_gen, start_gen, true));

        // Toggle off before the start completes: the late listener is stale and gets shut down.
        let first = start_gen;
        bump_start_gen(&mut start_gen);
        assert_eq!(start_gen, 2);
        assert!(!start_is_current(first, start_gen, true));

        // Off, then on again with changed settings: only the newest start may be installed.
        bump_start_gen(&mut start_gen);
        assert!(!start_is_current(first, start_gen, true));
        assert!(start_is_current(start_gen, start_gen, true));

        // The toggle was switched off after the start was spawned, whatever the generation.
        assert!(!start_is_current(start_gen, start_gen, false));

        // The counter never panics at the top of its range.
        let mut wrapped = u64::MAX;
        bump_start_gen(&mut wrapped);
        assert_eq!(wrapped, 0);
        assert!(!start_is_current(u64::MAX, wrapped, true));
    }

    #[test]
    fn only_an_installed_daemon_that_is_still_alive_counts_as_running() {
        use DaemonLiveness::{Exited, NotInstalled, Running};

        // No handle, whatever `is_alive` would say: nothing was started, or it was stopped.
        assert_eq!(daemon_liveness(false, false), NotInstalled);
        assert_eq!(daemon_liveness(false, true), NotInstalled);
        assert_eq!(daemon_liveness(true, true), Running);

        // The handle stays installed after the daemon exits on its own: that is "exited",
        // which must never read as "running" or block a new start.
        assert_eq!(daemon_liveness(true, false), Exited);
    }

    #[test]
    fn open_in_query_quotes_catalog_identifiers() {
        assert_eq!(
            container_query_template(DriverKind::Postgres, "public", "orders"),
            "SELECT *\nFROM \"public\".\"orders\"\nLIMIT 100;"
        );
        // A crafted schema/table name stays inside the quoted identifier.
        assert_eq!(
            container_query_template(
                DriverKind::Postgres,
                "pub\"lic",
                "orders\"; DROP TABLE orders; --"
            ),
            "SELECT *\nFROM \"pub\"\"lic\".\"orders\"\"; DROP TABLE orders; --\"\nLIMIT 100;"
        );

        // MongoDB names are serialized as JSON strings, never interpolated raw.
        let mql = container_query_template(DriverKind::Mongo, "db", "orders\", \"limit\": 0");
        let parsed: serde_json::Value = serde_json::from_str(&mql).unwrap();
        assert_eq!(parsed["find"], "orders\", \"limit\": 0");
        assert_eq!(parsed["limit"], 100);
    }

    #[test]
    fn open_in_query_selects_from_a_sqlite_table() {
        assert_eq!(
            container_query_template(DriverKind::Sqlite, "main", "users"),
            "SELECT *\nFROM \"main\".\"users\"\nLIMIT 100;"
        );
        // A name out to append a statement of its own stays one identifier, and the template
        // is a read a locked connection may run.
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        for crafted in ["users\"; ATTACH DATABASE 'x' AS y; --", "it's \"users\""] {
            let template = container_query_template(DriverKind::Sqlite, "main", crafted);
            let statements = qdx_core::validate_sql_statements_for_driver(
                DriverKind::Sqlite,
                &template,
                &readonly,
            )
            .unwrap_or_else(|err| panic!("{crafted:?}: {err}"));
            assert_eq!(statements.len(), 1, "{crafted:?}: {template}");
            assert_eq!(
                qdx_core::classify_query(
                    DriverKind::Sqlite,
                    &template,
                    qdx_core::EnvironmentTag::Local
                )
                .risk,
                qdx_core::QueryRiskLevel::SafeRead,
                "{crafted:?}"
            );
        }
    }

    #[test]
    fn open_in_query_selects_from_a_clickhouse_table() {
        assert_eq!(
            container_query_template(DriverKind::ClickHouse, "analytics", "events"),
            "SELECT *\nFROM \"analytics\".\"events\"\nLIMIT 100;"
        );
        // A name out to append a statement of its own stays one identifier, and the template
        // is a read a locked connection may run.
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        for crafted in ["events\"; DROP TABLE events; --", "it's \"events\""] {
            let template = container_query_template(DriverKind::ClickHouse, "analytics", crafted);
            let statements = qdx_core::validate_sql_statements_for_driver(
                DriverKind::ClickHouse,
                &template,
                &readonly,
            )
            .unwrap_or_else(|err| panic!("{crafted:?}: {err}"));
            assert_eq!(statements.len(), 1, "{crafted:?}: {template}");
            assert_eq!(
                qdx_core::classify_query(
                    DriverKind::ClickHouse,
                    &template,
                    qdx_core::EnvironmentTag::Local
                )
                .risk,
                qdx_core::QueryRiskLevel::SafeRead,
                "{crafted:?}"
            );
        }
    }

    #[test]
    fn open_in_query_scans_the_keys_of_a_redis_prefix() {
        assert_eq!(
            container_query_template(DriverKind::Redis, "0", "*"),
            "SCAN 0 MATCH * COUNT 100"
        );
        assert_eq!(
            container_query_template(DriverKind::Redis, "0", "users"),
            "SCAN 0 MATCH users:* COUNT 100"
        );

        // A prefix that is itself pattern syntax, or that carries quotes, is matched literally
        // and stays one argument: it cannot end the pattern and append a command of its own.
        let readonly = qdx_core::ExecutionPolicy {
            readonly: true,
            max_rows: 10,
            timeout_ms: 1_000,
        };
        for crafted in ["cache[0-9]", "user*?", "users\"]\nFLUSHALL", "it's \"q\""] {
            let template = container_query_template(DriverKind::Redis, "0", crafted);
            let commands = qdx_core::parse_and_validate_redis_commands(&template, &readonly)
                .unwrap_or_else(|err| panic!("{crafted:?}: {err}"));
            assert_eq!(commands.len(), 1, "{crafted:?}: {template}");
            assert_eq!(
                commands[0][..3],
                ["SCAN", "0", "MATCH"].map(String::from),
                "{crafted:?}"
            );
            assert_eq!(
                commands[0][3],
                format!("{}:*", redis_glob_escape(crafted)),
                "{crafted:?}"
            );
            assert_eq!(commands[0][4..], ["COUNT", "100"].map(String::from));
        }
    }

    #[test]
    fn staged_batch_is_bound_to_the_connection_that_staged_it() {
        let mut batch = StagedEditBatch::new();
        assert!(stage_bound_edit(
            &mut batch,
            Some("prod-pg"),
            Some("analytics"),
            edit(1, "users")
        ));
        assert_eq!(batch.profile_name.as_deref(), Some("prod-pg"));
        assert_eq!(batch.database.as_deref(), Some("analytics"));
        assert_eq!(batch.len(), 1);

        // Same connection and database: further edits join the batch.
        assert!(stage_bound_edit(
            &mut batch,
            Some("prod-pg"),
            Some("analytics"),
            edit(2, "orders")
        ));
        assert_eq!(batch.len(), 2);

        // Another connection (or database) is refused instead of being merged into a batch
        // that would then be applied to the wrong server.
        assert!(!stage_bound_edit(
            &mut batch,
            Some("docker-pg"),
            Some("analytics"),
            edit(3, "users")
        ));
        assert!(!stage_bound_edit(
            &mut batch,
            Some("prod-pg"),
            Some("billing"),
            edit(4, "users")
        ));
        assert!(!stage_bound_edit(&mut batch, None, None, edit(5, "users")));
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.profile_name.as_deref(), Some("prod-pg"));
        assert_eq!(batch.database.as_deref(), Some("analytics"));

        // Discarding forgets the binding, so the next edit can never inherit it.
        batch.discard_all();
        assert!(stage_bound_edit(
            &mut batch,
            Some("docker-pg"),
            None,
            edit(6, "users")
        ));
        assert_eq!(batch.profile_name.as_deref(), Some("docker-pg"));
        assert_eq!(batch.database, None);
    }
}
