pub mod inspector;
pub mod load_view;
pub mod postman_import;
pub mod request_pane;
pub mod runner_view;
pub mod sidebar;

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui_kit::component::{
    ActiveTheme as _, WindowExt as _,
    resizable::{ResizableState, h_resizable, resizable_panel},
};
use gpui_kit::{
    App, AppContext as _, Context, Entity, EventEmitter, FontFeatures, Hsla, IntoElement,
    ParentElement as _, Render, Styled as _, Subscription, Window, div, px,
};

/// OpenType tabular numerals (`tnum`) so status codes, timings, sizes, and
/// load metrics keep stable column widths across updates.
pub(crate) fn tabular_nums() -> FontFeatures {
    FontFeatures(Arc::new(vec![("tnum".into(), 1)]))
}

/// Postman-style semantic color for HTTP methods and non-HTTP protocols.
pub(crate) fn method_color(method: &HttpMethod, protocol: ProtocolKind, cx: &App) -> Hsla {
    let theme = cx.theme();
    match protocol {
        ProtocolKind::Graphql => theme.magenta,
        ProtocolKind::Websocket => theme.cyan,
        ProtocolKind::Sse => theme.info,
        ProtocolKind::Grpc => theme.primary,
        ProtocolKind::Http => match method {
            HttpMethod::Get => theme.success,
            HttpMethod::Post => theme.primary,
            HttpMethod::Put => theme.info,
            HttpMethod::Patch => theme.magenta,
            HttpMethod::Delete => theme.danger,
            HttpMethod::Head => theme.cyan,
            HttpMethod::Options => theme.warning,
            HttpMethod::Custom(_) => theme.muted_foreground,
        },
    }
}

/// Compact uppercase label for HTTP methods and non-HTTP protocols.
pub(crate) fn method_short_label(method: &HttpMethod, protocol: ProtocolKind) -> &'static str {
    match protocol {
        ProtocolKind::Graphql => "GQL",
        ProtocolKind::Websocket => "WS",
        ProtocolKind::Sse => "SSE",
        ProtocolKind::Grpc => "gRPC",
        ProtocolKind::Http => match method {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Patch => "PTCH",
            HttpMethod::Delete => "DEL",
            HttpMethod::Head => "HEAD",
            HttpMethod::Options => "OPT",
            HttpMethod::Custom(_) => "HTTP",
        },
    }
}
use qdx_api::auth::resolve_effective_auth;
use qdx_api::http::HttpExecutor;
use qdx_api::load::LoadTarget;
use qdx_api::mock::{MockRequestLog, MockServerHandle, start_mock_server};
use qdx_api::model::{
    ApiHistoryEntry, ApiRequestSpec, AuthConfig, BodySpec, Collection, CollectionTree,
    CookieRecord, Environment, Folder, HttpMethod, KeyValueRow, ProtocolKind,
};
use qdx_api::protocols::{WsSessionHandle, connect_websocket, stream_sse};
use qdx_api::runner::folder_ancestry;
use qdx_api::script::{ScriptInput, ScriptPhase, ScriptRequestSnapshot, ScriptResponseSnapshot, run_script_async};
use qdx_api::store::ApiStore;
use qdx_api::transfer::TransferMode;
use qdx_api::vars::VariableContext;
use qdx_core::{ConnectionManager, ProfileStore, sanitize_uri};
use uuid::Uuid;

use crate::api::inspector::{ApiInspectorEvent, ApiInspectorView};
use crate::api::load_view::LoadTestView;
use crate::api::postman_import::{PostmanImportEvent, PostmanImportView};
use crate::api::request_pane::{
    ApiRequestPaneEvent, ApiRequestPaneView, ApiRequestTab, VariableWriteScope,
};
use crate::api::runner_view::CollectionRunnerView;
use crate::api::sidebar::{ApiSidebarEvent, ApiSidebarSection, ApiSidebarView};
use crate::runtime::{
    ApiSessionState, MAX_PERSISTED_TABS, PersistedApiTab, PersistedEnvSelection, TokioBridge,
    sanitize_scratch_url, truncate_utf8,
};

#[derive(Debug, Clone)]
pub enum ApiWorkspaceEvent {
    SessionChanged,
    /// A collection or environment should be moved or duplicated into another
    /// workspace. [`crate::workbench::WorkbenchView`] opens the transfer
    /// dialog and executes the store-to-store transfer.
    RequestTransfer {
        kind: TransferItemKind,
        mode: TransferMode,
    },
}

/// The item a cross-workspace Move/Duplicate transfer targets. Carries the
/// display name so the transfer dialog can name the object and the verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferItemKind {
    Collection { id: String, name: String },
    Environment { id: String, name: String, is_globals: bool },
    Connection { name: String },
}

impl TransferItemKind {
    /// Human-readable object label, e.g. `collection 'Payments'`.
    #[must_use]
    pub fn summary_label(&self) -> String {
        match self {
            Self::Collection { name, .. } => format!("collection '{name}'"),
            Self::Environment { name, .. } => format!("environment '{name}'"),
            Self::Connection { name } => format!("connection '{name}'"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CenterMode {
    Request,
    Runner,
    LoadTest,
}

/// Complete API workspace mounted inside `WorkbenchView` when `ActiveSection::Api` is active.
/// Owns `ApiStore` (`api.db`, SQLite WAL + Zstd), `HttpExecutor`, active environment, request tabs,
/// Collection Runner, Load Tester, and local loopback Mock Server.
pub struct ApiWorkspaceView {
    api_store: Arc<ApiStore>,
    http: Arc<HttpExecutor>,
    tokio: TokioBridge,
    db_manager: Option<Arc<ConnectionManager>>,

    trees: Vec<CollectionTree>,
    envs: Vec<Environment>,
    active_env_id: Option<String>,
    env_explicitly_none: bool,
    session_save_seq: u64,
    history: Vec<ApiHistoryEntry>,
    cookies: Vec<CookieRecord>,

    tabs: Vec<ApiRequestTab>,
    active_tab_ix: usize,
    center_mode: CenterMode,

    mock_handle: Option<MockServerHandle>,
    mock_url: Option<String>,
    mock_logs: Vec<MockRequestLog>,
    ws_handle: Option<Arc<WsSessionHandle>>,
    sse_cancel: Option<Arc<AtomicBool>>,
    sidebar_visible: bool,
    inspector_visible: bool,

    main_split: Entity<ResizableState>,
    sidebar: Entity<ApiSidebarView>,
    request_pane: Entity<ApiRequestPaneView>,
    runner_view: Entity<CollectionRunnerView>,
    load_view: Entity<LoadTestView>,
    inspector: Entity<ApiInspectorView>,
    modal_sub: Option<Subscription>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ApiWorkspaceEvent> for ApiWorkspaceView {}

impl ApiWorkspaceView {
    /// Creates an API workspace view. `api_store` may be a pre-opened
    /// workspace-scoped [`ApiStore`] (used when switching workspaces); when
    /// `None` the default store under `profile_store.config_dir()` is opened.
    pub fn new(
        api_store: Option<Arc<ApiStore>>,
        profile_store: Arc<ProfileStore>,
        db_manager: Option<Arc<ConnectionManager>>,
        tokio: TokioBridge,
        initial_session: ApiSessionState,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let api_store = api_store.unwrap_or_else(|| {
            ApiStore::default_store(
                profile_store.config_dir(),
                profile_store.secret_store().clone(),
            )
            .or_else(|err| {
                tracing::warn!("falling back to in-memory api store: {err}");
                ApiStore::open_in_memory(profile_store.secret_store().clone())
            })
            .map(Arc::new)
            .expect("api store initializes")
        });

        let http = Arc::new(HttpExecutor::new());
        let main_split = cx.new(|_| ResizableState::default());
        let sidebar = cx.new(|cx| ApiSidebarView::new(api_store.clone(), window, cx));
        let request_pane = cx.new(|cx| ApiRequestPaneView::new(window, cx));
        let runner_view = cx.new(|cx| {
            CollectionRunnerView::new(api_store.clone(), tokio.clone(), db_manager.clone(), window, cx)
        });
        let load_view =
            cx.new(|cx| LoadTestView::new(api_store.clone(), tokio.clone(), window, cx));
        let inspector = cx.new(|cx| ApiInspectorView::new(window, cx));

        let subs = vec![
            cx.subscribe_in(
                &sidebar,
                window,
                |this, _, event, window, cx| this.handle_sidebar_event(event.clone(), window, cx),
            ),
            cx.subscribe_in(
                &request_pane,
                window,
                |this, _, event, window, cx| this.handle_request_event(event.clone(), window, cx),
            ),
            cx.subscribe_in(&inspector, window, |this, _, event, window, cx| {
                match event.clone() {
                    ApiInspectorEvent::UpdateVariable {
                        key,
                        value,
                        scope,
                        secret,
                    } => {
                        this.save_variable(key, value, scope, secret, window, cx);
                    }
                    ApiInspectorEvent::UiPrefsChanged => {
                        cx.emit(ApiWorkspaceEvent::SessionChanged);
                    }
                }
            }),
        ];

        let mut ws = Self {
            api_store,
            http,
            tokio,
            db_manager,
            trees: Vec::new(),
            envs: Vec::new(),
            active_env_id: None,
            env_explicitly_none: false,
            session_save_seq: 0,
            history: Vec::new(),
            cookies: Vec::new(),
            tabs: Vec::new(),
            active_tab_ix: 0,
            center_mode: CenterMode::Request,
            mock_handle: None,
            mock_url: None,
            mock_logs: Vec::new(),
            ws_handle: None,
            sse_cancel: None,
            sidebar_visible: true,
            inspector_visible: true,
            main_split,
            sidebar,
            request_pane,
            runner_view,
            load_view,
            inspector,
            modal_sub: None,
            _subscriptions: subs,
        };
        ws.sidebar.update(cx, |sb, cx| {
            sb.restore_session(
                ApiSidebarSection::from_key(&initial_session.sidebar_section),
                initial_session.expanded_ids.clone(),
                initial_session.has_saved_expanded,
                initial_session.selected_env_edit_id.clone(),
                window,
                cx,
            );
        });
        ws.request_pane.update(cx, |pane, cx| {
            pane.restore_ui_prefs(
                &initial_session.req_sub_tab,
                &initial_session.resp_body_mode,
                initial_session.resp_soft_wrap,
                cx,
            );
        });
        ws.inspector.update(cx, |insp, cx| {
            insp.restore_ui_prefs(
                &initial_session.inspector_tab,
                &initial_session.code_lang,
                window,
                cx,
            );
        });

        ws.trees = ws.api_store.list_collection_trees().unwrap_or_default();
        ws.envs = ws.api_store.list_environments().unwrap_or_default();
        ws.history = ws.api_store.list_history(100).unwrap_or_default();
        ws.cookies = ws.api_store.list_cookies().unwrap_or_default();

        match &initial_session.env_selection {
            PersistedEnvSelection::Selected(id) if ws.envs.iter().any(|e| e.id == *id) => {
                ws.active_env_id = Some(id.clone());
                ws.env_explicitly_none = false;
            }
            PersistedEnvSelection::None => {
                ws.active_env_id = None;
                ws.env_explicitly_none = true;
            }
            PersistedEnvSelection::Unset | PersistedEnvSelection::Selected(_) => {
                ws.active_env_id = ws
                    .envs
                    .iter()
                    .find(|e| !e.is_globals)
                    .map(|e| e.id.clone());
                ws.env_explicitly_none = false;
            }
        }

        let mut seen_req_ids = HashSet::new();
        for tab_spec in initial_session.open_tabs.iter().take(MAX_PERSISTED_TABS) {
            match tab_spec {
                PersistedApiTab::SavedRequest { request_id } => {
                    if !seen_req_ids.insert(request_id.clone()) {
                        continue;
                    }
                    if let Ok(req) = ws.api_store.get_request(request_id) {
                        ws.tabs.push(ApiRequestTab {
                            id: Uuid::new_v4(),
                            request: req,
                            dirty: false,
                            loading: false,
                            response: None,
                            error: None,
                            draft_rationale: None,
                            ws_connected: false,
                            ws_messages: Vec::new(),
                            sse_connected: false,
                            sse_events: Vec::new(),
                        });
                    }
                }
                PersistedApiTab::Scratch {
                    name,
                    collection_id,
                    protocol,
                    method,
                    url,
                } => {
                    let valid_col = if ws
                        .trees
                        .iter()
                        .any(|t| t.collection.id == *collection_id)
                    {
                        collection_id.clone()
                    } else {
                        ws.trees
                            .first()
                            .map(|t| t.collection.id.clone())
                            .unwrap_or_default()
                    };
                    ws.tabs.push(ApiRequestTab {
                        id: Uuid::new_v4(),
                        request: ApiRequestSpec {
                            collection_id: valid_col,
                            name: name.clone(),
                            protocol: *protocol,
                            method: method.clone(),
                            url: url.clone(),
                            ..ApiRequestSpec::default()
                        },
                        dirty: !url.is_empty(),
                        loading: false,
                        response: None,
                        error: None,
                        draft_rationale: None,
                        ws_connected: false,
                        ws_messages: Vec::new(),
                        sse_connected: false,
                        sse_events: Vec::new(),
                    });
                }
            }
        }

        if ws.tabs.is_empty() {
            let collection_id = ws
                .trees
                .first()
                .map(|t| t.collection.id.clone())
                .unwrap_or_default();
            ws.tabs.push(ApiRequestTab {
                id: Uuid::new_v4(),
                request: ApiRequestSpec {
                    collection_id,
                    name: "New request".into(),
                    method: HttpMethod::Get,
                    ..ApiRequestSpec::default()
                },
                dirty: false,
                loading: false,
                response: None,
                error: None,
                draft_rationale: None,
                ws_connected: false,
                ws_messages: Vec::new(),
                sse_connected: false,
                sse_events: Vec::new(),
            });
            ws.active_tab_ix = 0;
        } else {
            ws.active_tab_ix = initial_session.active_tab_ix.min(ws.tabs.len() - 1);
        }
        ws.sync_children(window, cx);
        ws
    }

    pub fn api_store(&self) -> &Arc<ApiStore> {
        &self.api_store
    }

    #[must_use]
    pub fn active_env_id(&self) -> Option<&str> {
        self.active_env_id.as_deref()
    }

    #[must_use]
    pub fn open_tab_summary(&self) -> (usize, Vec<String>) {
        (
            self.active_tab_ix,
            self.tabs.iter().map(|t| t.request.name.clone()).collect(),
        )
    }

    #[must_use]
    pub fn snapshot_session(&self, cx: &App) -> ApiSessionState {
        let saved_ids: HashSet<&str> = self
            .trees
            .iter()
            .flat_map(|t| t.requests.iter().map(|r| r.id.as_str()))
            .collect();
        let open_tabs: Vec<PersistedApiTab> = self
            .tabs
            .iter()
            .take(MAX_PERSISTED_TABS)
            .map(|tab| {
                if saved_ids.contains(tab.request.id.as_str()) {
                    PersistedApiTab::SavedRequest {
                        request_id: tab.request.id.clone(),
                    }
                } else {
                    PersistedApiTab::Scratch {
                        name: truncate_utf8(&tab.request.name, 128),
                        collection_id: tab.request.collection_id.clone(),
                        protocol: tab.request.protocol,
                        method: tab.request.method.clone(),
                        url: sanitize_scratch_url(&tab.request.url),
                    }
                }
            })
            .collect();
        let env_selection = match &self.active_env_id {
            Some(id) => PersistedEnvSelection::Selected(id.clone()),
            None if self.env_explicitly_none => PersistedEnvSelection::None,
            None => PersistedEnvSelection::Unset,
        };
        let (sidebar_section, expanded_ids, has_saved_expanded, selected_env_edit_id) =
            self.sidebar.read(cx).session_state();
        let (req_sub_tab, resp_body_mode, resp_soft_wrap) = self.request_pane.read(cx).ui_prefs();
        let (inspector_tab, code_lang) = self.inspector.read(cx).ui_prefs();
        ApiSessionState {
            env_selection,
            sidebar_section: sidebar_section.as_key().to_string(),
            expanded_ids,
            has_saved_expanded,
            selected_env_edit_id,
            open_tabs,
            active_tab_ix: self.active_tab_ix,
            req_sub_tab: req_sub_tab.to_string(),
            resp_body_mode: resp_body_mode.to_string(),
            resp_soft_wrap,
            inspector_tab: inspector_tab.to_string(),
            code_lang: code_lang.to_string(),
        }
    }

    fn schedule_debounced_session_emit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.session_save_seq = self.session_save_seq.wrapping_add(1);
        let seq = self.session_save_seq;
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(800))
                .await;
            let _ = this.update(cx, |ws, cx| {
                if ws.session_save_seq == seq {
                    cx.emit(ApiWorkspaceEvent::SessionChanged);
                }
            });
        })
        .detach();
    }

    pub fn refresh_data(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.trees = self.api_store.list_collection_trees().unwrap_or_default();
        self.envs = self.api_store.list_environments().unwrap_or_default();
        if self.active_env_id.is_none() && !self.env_explicitly_none {
            self.active_env_id = self
                .envs
                .iter()
                .find(|e| !e.is_globals)
                .map(|e| e.id.clone());
        } else if let Some(id) = self.active_env_id.as_deref()
            && !self.envs.iter().any(|e| e.id == id)
        {
            self.active_env_id = None;
        }
        self.history = self.api_store.list_history(100).unwrap_or_default();
        self.cookies = self.api_store.list_cookies().unwrap_or_default();
        self.sync_children(window, cx);
    }

    /// Reloads trees, environments, history, and cookies from the bound
    /// [`ApiStore`] and drops open tabs whose saved request no longer exists
    /// (e.g. after a Move moved it into another workspace). Scratch tabs and
    /// dirty unsaved tabs are always kept.
    pub fn refresh_from_store(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.trees = self.api_store.list_collection_trees().unwrap_or_default();
        self.envs = self.api_store.list_environments().unwrap_or_default();
        self.history = self.api_store.list_history(100).unwrap_or_default();
        self.cookies = self.api_store.list_cookies().unwrap_or_default();
        self.tabs.retain(|tab| {
            tab.dirty
                || tab.request.id.is_empty()
                || self.api_store.get_request(&tab.request.id).is_ok()
        });
        if self.active_tab_ix >= self.tabs.len() {
            self.active_tab_ix = self.tabs.len().saturating_sub(1);
        }
        if let Some(id) = self.active_env_id.as_deref()
            && !self.envs.iter().any(|e| e.id == id)
        {
            self.active_env_id = None;
            self.env_explicitly_none = false;
        }
        if self.active_env_id.is_none() && !self.env_explicitly_none {
            self.active_env_id = self
                .envs
                .iter()
                .find(|e| !e.is_globals)
                .map(|e| e.id.clone());
        }
        self.sync_children(window, cx);
    }

    fn sync_children(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let trees = self.trees.clone();
        let envs = self.envs.clone();
        let active_env = self.active_env_id.clone();
        let history = self.history.clone();
        let cookies = self.cookies.clone();
        let mock_url = self.mock_url.clone();
        let mock_logs = self.mock_logs.clone();
        self.sidebar.update(cx, |sb, cx| {
            sb.set_data(trees, envs, active_env, history, cookies, mock_url, mock_logs, cx);
        });

        let vars = self.build_vars_for_active();
        let active_req = self.tabs.get(self.active_tab_ix).map(|t| t.request.clone());
        let active_resp = self
            .tabs
            .get(self.active_tab_ix)
            .and_then(|t| t.response.clone());
        let auth = active_req
            .as_ref()
            .map(|r| self.effective_auth_for(r))
            .unwrap_or(AuthConfig::NoAuth);
        let tabs = self.tabs.clone();
        let ix = self.active_tab_ix;
        let has_col = active_req
            .as_ref()
            .is_some_and(|r| !r.collection_id.is_empty());
        let has_env = self.active_env_id.is_some();
        let envs_for_pane = self.envs.clone();
        let active_env_for_pane = self.active_env_id.clone();
        self.request_pane.update(cx, |pane, cx| {
            pane.set_environments(envs_for_pane, active_env_for_pane, cx);
            pane.sync_tabs(tabs, ix, vars.clone(), window, cx);
        });
        self.inspector.update(cx, |insp, cx| {
            insp.set_scope_availability(has_env, has_col);
            insp.update_context(active_req, auth, vars, active_resp, window, cx);
        });
        cx.notify();
    }

    fn build_vars_for_active(&self) -> VariableContext {
        let mut environment = BTreeMap::new();
        let mut collection = BTreeMap::new();
        let mut globals = BTreeMap::new();
        let mut secret_keys = HashSet::new();

        if let Some(eid) = self.active_env_id.as_deref()
            && let Ok((_, map, keys)) = self.api_store.resolve_environment_vars(eid)
        {
            secret_keys.extend(keys);
            environment = map;
        }
        if let Ok(Some(g)) = self.api_store.get_globals()
            && let Ok((_, map, keys)) = self.api_store.resolve_environment_vars(&g.id)
        {
            secret_keys.extend(keys);
            globals = map;
        }
        if let Some(tab) = self.tabs.get(self.active_tab_ix)
            && let Some(tree) = self
                .trees
                .iter()
                .find(|t| t.collection.id == tab.request.collection_id)
        {
            for v in &tree.collection.variables {
                if !v.enabled || v.key.is_empty() {
                    continue;
                }
                if v.secret {
                    secret_keys.insert(v.key.clone());
                }
                if let Some(vr) = &v.vault_ref {
                    if let Ok(Some(sec)) = self.api_store.resolve_secret(vr) {
                        collection.insert(v.key.clone(), sec.expose().to_string());
                    } else if !v.value.is_empty() {
                        collection.insert(v.key.clone(), v.value.clone());
                    }
                } else {
                    let val = if !v.value.is_empty() {
                        v.value.clone()
                    } else if !v.secret {
                        v.initial_value.clone().unwrap_or_default()
                    } else {
                        String::new()
                    };
                    collection.insert(v.key.clone(), val);
                }
            }
        }
        VariableContext {
            local: BTreeMap::new(),
            iteration_data: BTreeMap::new(),
            environment,
            collection,
            globals,
            secret_keys,
        }
    }

    fn effective_auth_for(&self, req: &ApiRequestSpec) -> AuthConfig {
        if let Some(tree) = self
            .trees
            .iter()
            .find(|t| t.collection.id == req.collection_id)
        {
            let mut ancestry = folder_ancestry(tree, req.folder_id.as_deref());
            ancestry.reverse();
            resolve_effective_auth(&req.auth, &ancestry, &tree.collection.auth).clone()
        } else if matches!(req.auth, AuthConfig::Inherit) {
            AuthConfig::NoAuth
        } else {
            req.auth.clone()
        }
    }

    pub fn open_new_request_tab(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let collection_id = self
            .trees
            .first()
            .map(|t| t.collection.id.clone())
            .unwrap_or_default();
        let tab = ApiRequestTab {
            id: Uuid::new_v4(),
            request: ApiRequestSpec {
                collection_id,
                name: "New request".into(),
                method: HttpMethod::Get,
                ..ApiRequestSpec::default()
            },
            dirty: false,
            loading: false,
            response: None,
            error: None,
            draft_rationale: None,
            ws_connected: false,
            ws_messages: Vec::new(),
            sse_connected: false,
            sse_events: Vec::new(),
        };
        self.tabs.push(tab);
        self.active_tab_ix = self.tabs.len() - 1;
        self.center_mode = CenterMode::Request;
        self.sync_children(window, cx);
        cx.emit(ApiWorkspaceEvent::SessionChanged);
    }

    pub fn open_request_by_id(&mut self, request_id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ix) = self.tabs.iter().position(|t| t.request.id == request_id) {
            self.active_tab_ix = ix;
            self.center_mode = CenterMode::Request;
            self.sync_children(window, cx);
            cx.emit(ApiWorkspaceEvent::SessionChanged);
            return;
        }
        if let Ok(req) = self.api_store.get_request(request_id) {
            self.tabs.push(ApiRequestTab {
                id: Uuid::new_v4(),
                request: req,
                dirty: false,
                loading: false,
                response: None,
                error: None,
                draft_rationale: None,
                ws_connected: false,
                ws_messages: Vec::new(),
                sse_connected: false,
                sse_events: Vec::new(),
            });
            self.active_tab_ix = self.tabs.len() - 1;
            self.center_mode = CenterMode::Request;
            self.sync_children(window, cx);
            cx.emit(ApiWorkspaceEvent::SessionChanged);
        }
    }

    pub fn send_active_request(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(req) = self.tabs.get(self.active_tab_ix).map(|t| t.request.clone()) {
            self.execute_request(req, window, cx);
        }
    }

    pub fn save_active_request(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
            let mut req = tab.request.clone();
            if req.collection_id.is_empty() {
                let col = Collection {
                    name: "General".into(),
                    ..Collection::default()
                };
                if self.api_store.upsert_collection(&col).is_ok() {
                    req.collection_id = col.id;
                    tab.request.collection_id = req.collection_id.clone();
                }
            }
            if self.api_store.upsert_request(&req).is_ok() {
                tab.dirty = false;
                self.refresh_data(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
        }
    }

    pub fn open_load_test_for_active(&mut self, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get(self.active_tab_ix) {
            let req = &tab.request;
            let vars = self.build_vars_for_active();
            // Match the regular request sender's URL resolution (query params + scheme
            // defaulting for scheme-less hosts like `auth.example.com/path`).
            let resolved_url = qdx_api::vars::apply_url_with_params(&req.url, &req.params, &vars)
                .unwrap_or_else(|_| vars.interpolate(&req.url).unwrap_or_else(|_| req.url.clone()));
            let mut target = LoadTarget::new(req.name.clone(), req.method.as_str(), resolved_url);
            target.headers = req
                .headers
                .iter()
                .filter(|row| row.enabled && !row.key.trim().is_empty())
                .map(|row| KeyValueRow {
                    key: vars
                        .interpolate(&row.key)
                        .unwrap_or_else(|_| row.key.clone()),
                    value: vars
                        .interpolate(&row.value)
                        .unwrap_or_else(|_| row.value.clone()),
                    ..row.clone()
                })
                .collect();
            if let BodySpec::Raw { content, .. } = &req.body {
                target.body = Some(
                    vars.interpolate(content)
                        .unwrap_or_else(|_| content.clone()),
                );
            }
            target.pre_request = req.scripts.pre_request.clone();
            target.post_response = req.scripts.post_response.clone();
            target.extractors = req.extractors.clone();
            target.assertions = req.assertions.clone();
            target.secret_values = vars.secret_values();
            let env_tag = self
                .active_env_id
                .as_deref()
                .and_then(|id| self.envs.iter().find(|e| e.id == id))
                .map(|e| e.env_tag);
            let env_id = self.active_env_id.clone();
            let name = req.name.clone();
            let id = Some(req.id.clone());
            self.load_view.update(cx, |lv, cx| {
                lv.set_target(name, id, vec![target], env_id, env_tag, cx);
            });
            self.center_mode = CenterMode::LoadTest;
            cx.notify();
        }
    }

    pub fn open_postman_import_dialog(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let import_view =
            cx.new(|cx| PostmanImportView::new(self.api_store.clone(), self.tokio.clone(), window, cx));
        let sub = cx.subscribe_in(&import_view, window, |this, _, event, window, cx| {
            match event {
                PostmanImportEvent::Imported(_) => {
                    this.refresh_data(window, cx);
                    window.close_dialog(cx);
                }
                PostmanImportEvent::Cancelled => {
                    window.close_dialog(cx);
                }
            }
        });
        self.modal_sub = Some(sub);
        window.open_dialog(cx, move |dialog, _, _| {
            dialog
                .title("Import API collection")
                .w(px(640.0))
                .child(import_view.clone())
        });
    }

    pub fn status_summary(&self) -> (String, String) {
        let env_label = self
            .active_env_id
            .as_deref()
            .and_then(|id| self.envs.iter().find(|e| e.id == id))
            .map(|e| format!("{} ({})", e.name, e.env_tag))
            .unwrap_or_else(|| "No environment".into());
        let right = match self.tabs.get(self.active_tab_ix).and_then(|t| t.response.as_ref()) {
            Some(r) => format!("{} {} · {} ms", r.status_code, r.status_text, r.timing.total_ms),
            None => match self.trees.len() {
                1 => "1 collection".into(),
                n => format!("{n} collections"),
            },
        };
        (env_label, right)
    }

    pub fn set_pane_visibility(
        &mut self,
        sidebar_visible: bool,
        inspector_visible: bool,
        cx: &mut Context<Self>,
    ) {
        self.sidebar_visible = sidebar_visible;
        self.inspector_visible = inspector_visible;
        cx.notify();
    }

    pub fn pending_drafts_for_palette(&self) -> Vec<(String, String)> {
        self.api_store
            .list_drafts(Some(qdx_api::model::ApiDraftStatus::Pending))
            .unwrap_or_default()
            .into_iter()
            .map(|d| (d.id, d.title))
            .collect()
    }

    pub fn open_api_draft(
        &mut self,
        draft_id: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Ok(drafts) = self
            .api_store
            .list_drafts(Some(qdx_api::model::ApiDraftStatus::Pending))
            && let Some(draft) = drafts.into_iter().find(|d| d.id == draft_id)
        {
            let _ = self
                .api_store
                .update_draft_status(&draft.id, qdx_api::model::ApiDraftStatus::Opened);
            self.tabs.push(ApiRequestTab {
                id: Uuid::new_v4(),
                request: draft.request,
                dirty: true,
                loading: false,
                response: None,
                error: None,
                draft_rationale: Some(draft.rationale),
                ws_connected: false,
                ws_messages: Vec::new(),
                sse_connected: false,
                sse_events: Vec::new(),
            });
            self.active_tab_ix = self.tabs.len() - 1;
            self.center_mode = CenterMode::Request;
            self.sync_children(window, cx);
            cx.emit(ApiWorkspaceEvent::SessionChanged);
        }
    }

    pub fn search_requests_for_palette(&self) -> Vec<(String, String, String)> {
        self.trees
            .iter()
            .flat_map(|t| {
                t.requests.iter().map(move |r| {
                    (
                        r.id.clone(),
                        format!("{} {}", r.method.short_label(), r.name),
                        t.collection.name.clone(),
                    )
                })
            })
            .collect()
    }

    fn save_variable(
        &mut self,
        key: String,
        value: String,
        scope: VariableWriteScope,
        secret: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let res = match scope {
            VariableWriteScope::Environment => {
                if let Some(eid) = self.active_env_id.as_deref() {
                    self.api_store.set_env_variable(eid, &key, &value, secret)
                } else {
                    self.api_store.set_global_variable(&key, &value, secret)
                }
            }
            VariableWriteScope::Collection => {
                if let Some(cid) = self
                    .tabs
                    .get(self.active_tab_ix)
                    .map(|t| t.request.collection_id.as_str())
                    .filter(|c| !c.is_empty())
                {
                    self.api_store
                        .set_collection_variable(cid, &key, &value, secret)
                } else if let Some(eid) = self.active_env_id.as_deref() {
                    self.api_store.set_env_variable(eid, &key, &value, secret)
                } else {
                    self.api_store.set_global_variable(&key, &value, secret)
                }
            }
            VariableWriteScope::Global => self.api_store.set_global_variable(&key, &value, secret),
        };
        if let Err(err) = res {
            tracing::warn!("failed updating variable '{key}': {err}");
        }
        self.refresh_data(window, cx);
    }

    fn execute_request(&mut self, req: ApiRequestSpec, window: &mut Window, cx: &mut Context<Self>) {
        let tab_ix = self.active_tab_ix;
        if let Some(tab) = self.tabs.get_mut(tab_ix) {
            tab.loading = true;
            tab.error = None;
        }
        self.sync_children(window, cx);

        let http = self.http.clone();
        let auth = self.effective_auth_for(&req);
        let mut vars = self.build_vars_for_active();
        let cookies = self.api_store.list_cookies().unwrap_or_default();
        let secrets = self.api_store.secret_store().clone();
        let secret_vals = vars.secret_values();
        let api_store = self.api_store.clone();
        let db_manager = self.db_manager.clone();
        let tab_id = self.tabs.get(tab_ix).map(|t| t.id);

        let task = self.tokio.spawn(cx, async move {
            let mut active_req = req;
            let mut console_logs = Vec::new();
            let mut tests = Vec::new();

            if active_req.scripts.has_pre() {
                let body_text = match &active_req.body {
                    BodySpec::Raw { content, .. } => Some(content.clone()),
                    _ => None,
                };
                let pre_in = ScriptInput {
                    phase: ScriptPhase::PreRequest,
                    script: active_req.scripts.pre_request.clone(),
                    source_label: "Request".into(),
                    request: ScriptRequestSnapshot {
                        method: active_req.method.as_str().into(),
                        url: active_req.url.clone(),
                        headers: active_req.headers.clone(),
                        body_text,
                    },
                    response: None,
                    request_name: active_req.name.clone(),
                    iteration: 0,
                    iteration_count: 1,
                    local_vars: vars.local.clone(),
                    iteration_data: vars.iteration_data.clone(),
                    env_vars: vars.environment.clone(),
                    collection_vars: vars.collection.clone(),
                    global_vars: vars.globals.clone(),
                    secret_values: secret_vals.clone(),
                    timeout_ms: qdx_api::model::DEFAULT_SCRIPT_TIMEOUT_MS,
                    allow_send_request: true,
                    cancel: None,
                };
                if let Ok(out) = run_script_async(pre_in).await {
                    console_logs.extend(out.console_logs);
                    vars.local = out.local_vars;
                    vars.environment = out.env_vars;
                    vars.collection = out.collection_vars;
                    vars.globals = out.global_vars;
                    if let Some(m) = out.modified_request {
                        active_req.method = HttpMethod::parse_lossy(&m.method);
                        active_req.url = m.url;
                        active_req.headers = m.headers;
                        if let Some(body) = m.body_text
                            && matches!(active_req.body, BodySpec::Raw { .. } | BodySpec::None)
                        {
                            let lang = match &active_req.body {
                                BodySpec::Raw { language, .. } => *language,
                                _ => qdx_api::model::RawBodyLanguage::Text,
                            };
                            active_req.body = BodySpec::Raw {
                                content: body,
                                language: lang,
                            };
                        }
                    }
                }
            }

            let mut resp = http
                .execute(&active_req, &auth, &vars, &cookies, secrets.as_ref())
                .await
                .map_err(|e| e.to_string())?;

            if active_req.scripts.has_post() {
                let post_in = ScriptInput {
                    phase: ScriptPhase::PostResponse,
                    script: active_req.scripts.post_response.clone(),
                    source_label: "Request".into(),
                    request: ScriptRequestSnapshot {
                        method: active_req.method.as_str().into(),
                        url: resp.final_url.clone(),
                        headers: active_req.headers.clone(),
                        body_text: None,
                    },
                    response: Some(ScriptResponseSnapshot {
                        status_code: resp.status_code,
                        status_text: resp.status_text.clone(),
                        headers: resp.headers.clone(),
                        cookies: resp.cookies.clone(),
                        body_text: resp.body_text.clone(),
                        response_time_ms: resp.timing.total_ms,
                        size_bytes: resp.size_bytes,
                    }),
                    request_name: active_req.name.clone(),
                    iteration: 0,
                    iteration_count: 1,
                    local_vars: vars.local.clone(),
                    iteration_data: vars.iteration_data.clone(),
                    env_vars: vars.environment.clone(),
                    collection_vars: vars.collection.clone(),
                    global_vars: vars.globals.clone(),
                    secret_values: secret_vals,
                    timeout_ms: qdx_api::model::DEFAULT_SCRIPT_TIMEOUT_MS,
                    allow_send_request: true,
                    cancel: None,
                };
                if let Ok(out) = run_script_async(post_in).await {
                    console_logs.extend(out.console_logs);
                    tests.extend(out.tests);
                }
            }

            resp.console_logs.extend(console_logs);
            resp.test_results.extend(tests);

            if let Some(mgr) = db_manager.as_deref() {
                for spec in &active_req.db_assertions {
                    if spec.enabled && !spec.query.trim().is_empty() {
                        let res = qdx_api::runner::run_db_assertion(spec, mgr).await;
                        resp.test_results.push(res);
                    }
                }
            }

            if active_req.settings.use_cookie_jar {
                for ck in &resp.cookies {
                    let _ = api_store.upsert_cookie(ck);
                }
            }
            let _ = api_store.append_history(&ApiHistoryEntry {
                request_id: Some(active_req.id.clone()),
                request_name: active_req.name.clone(),
                protocol: active_req.protocol,
                method: active_req.method.clone(),
                url_redacted: sanitize_uri(&resp.final_url),
                status_code: Some(resp.status_code),
                elapsed_ms: resp.timing.total_ms,
                response_bytes: resp.size_bytes,
                ..ApiHistoryEntry::default()
            });
            Ok::<_, String>(resp)
        });

        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |ws, window, cx| {
                if let Some(id) = tab_id
                    && let Some(tab) = ws.tabs.iter_mut().find(|t| t.id == id)
                {
                    tab.loading = false;
                    match result {
                        Ok(resp) => {
                            tab.response = Some(resp);
                            tab.error = None;
                        }
                        Err(err) => {
                            tab.error = Some(err);
                        }
                    }
                }
                ws.refresh_data(window, cx);
            });
        })
        .detach();
    }

    fn handle_sidebar_event(
        &mut self,
        event: ApiSidebarEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            ApiSidebarEvent::SelectEnvironment(id) => {
                self.env_explicitly_none = id.is_none();
                self.active_env_id = id;
                self.sync_children(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiSidebarEvent::OpenRequest(id) => self.open_request_by_id(&id, window, cx),
            ApiSidebarEvent::NewCollection => {
                let col = Collection {
                    name: format!("Collection {}", self.trees.len() + 1),
                    ..Collection::default()
                };
                let _ = self.api_store.upsert_collection(&col);
                self.refresh_data(window, cx);
            }
            ApiSidebarEvent::NewRequest {
                collection_id,
                folder_id,
            } => {
                let req = ApiRequestSpec {
                    collection_id,
                    folder_id,
                    name: "New request".into(),
                    ..ApiRequestSpec::default()
                };
                let _ = self.api_store.upsert_request(&req);
                self.refresh_data(window, cx);
                self.open_request_by_id(&req.id, window, cx);
            }
            ApiSidebarEvent::NewFolder {
                collection_id,
                parent_folder_id,
            } => {
                let folder = Folder {
                    collection_id,
                    parent_folder_id,
                    name: "New folder".into(),
                    ..Folder::default()
                };
                let _ = self.api_store.upsert_folder(&folder);
                self.refresh_data(window, cx);
            }
            ApiSidebarEvent::RunCollection {
                collection_id,
                folder_id,
            } => {
                if let Some(tree) = self
                    .trees
                    .iter()
                    .find(|t| t.collection.id == collection_id)
                    .cloned()
                {
                    let env_id = self.active_env_id.clone();
                    let env_name = env_id
                        .as_deref()
                        .and_then(|id| self.envs.iter().find(|e| e.id == id))
                        .map(|e| e.name.clone());
                    self.runner_view.update(cx, |rv, cx| {
                        rv.set_target(tree, folder_id, env_id, env_name, cx);
                    });
                    self.center_mode = CenterMode::Runner;
                    cx.notify();
                }
            }
            ApiSidebarEvent::LoadTestRequest(rid) => {
                self.open_request_by_id(&rid, window, cx);
                self.open_load_test_for_active(cx);
            }
            ApiSidebarEvent::LoadTestCollection {
                collection_id,
                folder_id,
            } => {
                if let Some(tree) = self
                    .trees
                    .iter()
                    .find(|t| t.collection.id == collection_id)
                {
                    let vars = self.build_vars_for_active();
                    let secret_vals = vars.secret_values();
                    let reqs = qdx_api::runner::collect_run_requests(tree, folder_id.as_deref());
                    let targets: Vec<LoadTarget> = reqs
                        .into_iter()
                        .map(|r| {
                            let url = vars.interpolate(&r.url).unwrap_or_else(|_| r.url.clone());
                            let mut t = LoadTarget::new(r.name, r.method.as_str(), url);
                            t.headers = r.headers;
                            t.pre_request = r.scripts.pre_request;
                            t.post_response = r.scripts.post_response;
                            t.extractors = r.extractors;
                            t.assertions = r.assertions;
                            t.secret_values = secret_vals.clone();
                            t
                        })
                        .collect();
                    let env_id = self.active_env_id.clone();
                    let env_tag = env_id
                        .as_deref()
                        .and_then(|id| self.envs.iter().find(|e| e.id == id))
                        .map(|e| e.env_tag);
                    let name = tree.collection.name.clone();
                    self.load_view.update(cx, |lv, cx| {
                        lv.set_target(name, Some(collection_id), targets, env_id, env_tag, cx);
                    });
                    self.center_mode = CenterMode::LoadTest;
                    cx.notify();
                }
            }
            ApiSidebarEvent::DuplicateRequest(rid) => {
                if let Ok(mut req) = self.api_store.get_request(&rid) {
                    req.id = Uuid::new_v4().to_string();
                    req.name = format!("{} (copy)", req.name);
                    let _ = self.api_store.upsert_request(&req);
                    self.refresh_data(window, cx);
                }
            }
            ApiSidebarEvent::DeleteCollection(cid) => {
                let _ = self.api_store.delete_collection(&cid);
                self.refresh_data(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiSidebarEvent::TogglePinCollection {
                collection_id,
                pinned,
            } => {
                let _ = self.api_store.set_collection_pinned(&collection_id, pinned);
                self.refresh_data(window, cx);
            }
            ApiSidebarEvent::DeleteRequest(rid) => {
                let _ = self.api_store.delete_request(&rid);
                self.tabs.retain(|t| t.request.id != rid);
                if self.active_tab_ix >= self.tabs.len() {
                    self.active_tab_ix = self.tabs.len().saturating_sub(1);
                }
                self.refresh_data(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiSidebarEvent::OpenImportPostman => self.open_postman_import_dialog(window, cx),
            ApiSidebarEvent::MoveCollectionToWorkspace(id) => {
                let name = self
                    .trees
                    .iter()
                    .find(|t| t.collection.id == id)
                    .map(|t| t.collection.name.clone())
                    .unwrap_or_else(|| "collection".into());
                cx.emit(ApiWorkspaceEvent::RequestTransfer {
                    kind: TransferItemKind::Collection { id, name },
                    mode: TransferMode::Move,
                });
            }
            ApiSidebarEvent::DuplicateCollectionToWorkspace(id) => {
                let name = self
                    .trees
                    .iter()
                    .find(|t| t.collection.id == id)
                    .map(|t| t.collection.name.clone())
                    .unwrap_or_else(|| "collection".into());
                cx.emit(ApiWorkspaceEvent::RequestTransfer {
                    kind: TransferItemKind::Collection { id, name },
                    mode: TransferMode::Duplicate,
                });
            }
            ApiSidebarEvent::MoveEnvironmentToWorkspace(id) => {
                if let Some(env) = self.envs.iter().find(|e| e.id == id) {
                    cx.emit(ApiWorkspaceEvent::RequestTransfer {
                        kind: TransferItemKind::Environment {
                            id: id.clone(),
                            name: env.name.clone(),
                            is_globals: env.is_globals,
                        },
                        mode: TransferMode::Move,
                    });
                }
            }
            ApiSidebarEvent::DuplicateEnvironmentToWorkspace(id) => {
                if let Some(env) = self.envs.iter().find(|e| e.id == id) {
                    cx.emit(ApiWorkspaceEvent::RequestTransfer {
                        kind: TransferItemKind::Environment {
                            id: id.clone(),
                            name: env.name.clone(),
                            is_globals: env.is_globals,
                        },
                        mode: TransferMode::Duplicate,
                    });
                }
            }
            ApiSidebarEvent::DeleteEnvironment(id) => {
                let _ = self.api_store.delete_environment(&id);
                self.refresh_data(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiSidebarEvent::ExportDir => {
                if let Some(home) = dirs::home_dir() {
                    let out = home.join("qdx-api-export");
                    let _ = self.api_store.export_to_dir(Path::new(&out));
                }
            }
            ApiSidebarEvent::OpenHistory(entry) => {
                if let Some(rid) = entry.request_id.as_deref() {
                    self.open_request_by_id(rid, window, cx);
                }
            }
            ApiSidebarEvent::EnvironmentsChanged | ApiSidebarEvent::CookiesChanged => {
                self.refresh_data(window, cx);
            }
            ApiSidebarEvent::SessionStateChanged => {
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiSidebarEvent::StartMock {
                collection_id,
                port,
            } => {
                if let Some(tree) = self
                    .trees
                    .iter()
                    .find(|t| t.collection.id == collection_id)
                    .cloned()
                {
                    let (tx, mut rx) = tokio::sync::mpsc::channel(64);
                    let task = self.tokio.spawn(cx, async move {
                        start_mock_server(tree, port, Some(tx))
                            .await
                            .map_err(|e| e.to_string())
                    });
                    cx.spawn_in(window, async move |this, cx| {
                        if let Ok(handle) = task.await {
                            let url = handle.url();
                            let _ = this.update_in(cx, |ws, window, cx| {
                                ws.mock_url = Some(url);
                                ws.mock_handle = Some(handle);
                                ws.mock_logs.clear();
                                ws.sync_children(window, cx);
                            });
                            while let Some(log) = rx.recv().await {
                                let ok = this
                                    .update_in(cx, |ws, window, cx| {
                                        ws.mock_logs.push(log);
                                        if ws.mock_logs.len() > 200 {
                                            ws.mock_logs.remove(0);
                                        }
                                        ws.sync_children(window, cx);
                                    })
                                    .is_ok();
                                if !ok {
                                    break;
                                }
                            }
                        }
                    })
                    .detach();
                }
            }
            ApiSidebarEvent::StopMock => {
                if let Some(handle) = self.mock_handle.take() {
                    handle.stop();
                }
                self.mock_url = None;
                self.sync_children(window, cx);
            }
        }
    }

    fn handle_request_event(
        &mut self,
        event: ApiRequestPaneEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match event {
            ApiRequestPaneEvent::RequestChanged(req) => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
                    tab.request = req;
                    tab.dirty = true;
                }
                let active_req = self.tabs.get(self.active_tab_ix).map(|t| t.request.clone());
                let vars = self.build_vars_for_active();
                let auth = active_req
                    .as_ref()
                    .map(|r| self.effective_auth_for(r))
                    .unwrap_or(AuthConfig::NoAuth);
                let resp = self
                    .tabs
                    .get(self.active_tab_ix)
                    .and_then(|t| t.response.clone());
                self.inspector.update(cx, |insp, cx| {
                    insp.update_context(active_req, auth, vars, resp, window, cx);
                });
                self.schedule_debounced_session_emit(window, cx);
            }
            ApiRequestPaneEvent::SaveRequest(_) => self.save_active_request(window, cx),
            ApiRequestPaneEvent::SendRequest(req) => self.execute_request(req, window, cx),
            ApiRequestPaneEvent::OpenLoadTest(_) => self.open_load_test_for_active(cx),
            ApiRequestPaneEvent::UpdateVariable {
                key,
                value,
                scope,
                secret,
            } => {
                self.save_variable(key, value, scope, secret, window, cx);
            }
            ApiRequestPaneEvent::SelectEnvironment(id) => {
                self.env_explicitly_none = id.is_none();
                self.active_env_id = id;
                self.sync_children(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiRequestPaneEvent::OpenVariablesInspector => {
                self.inspector_visible = true;
                self.inspector.update(cx, |insp, cx| {
                    insp.show_variables_tab(cx);
                });
                cx.emit(ApiWorkspaceEvent::SessionChanged);
                cx.notify();
            }
            ApiRequestPaneEvent::UiPrefsChanged => {
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiRequestPaneEvent::CloseTab(ix) => {
                if ix < self.tabs.len() {
                    self.tabs.remove(ix);
                    if self.active_tab_ix >= self.tabs.len() {
                        self.active_tab_ix = self.tabs.len().saturating_sub(1);
                    }
                    self.sync_children(window, cx);
                    cx.emit(ApiWorkspaceEvent::SessionChanged);
                }
            }
            ApiRequestPaneEvent::SelectTab(ix) => {
                self.active_tab_ix = ix.min(self.tabs.len().saturating_sub(1));
                self.center_mode = CenterMode::Request;
                self.sync_children(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiRequestPaneEvent::NewRequestTab => self.open_new_request_tab(window, cx),
            ApiRequestPaneEvent::CurlPasted(parsed) => {
                if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
                    let col_id = tab.request.collection_id.clone();
                    tab.request = parsed;
                    tab.request.collection_id = col_id;
                    tab.dirty = true;
                }
                self.sync_children(window, cx);
                cx.emit(ApiWorkspaceEvent::SessionChanged);
            }
            ApiRequestPaneEvent::WsConnect(url) => {
                let tab_id = self.tabs.get(self.active_tab_ix).map(|t| t.id);
                let headers: Vec<KeyValueRow> = self
                    .tabs
                    .get(self.active_tab_ix)
                    .map(|t| t.request.headers.clone())
                    .unwrap_or_default();
                let task = self.tokio.spawn(cx, async move {
                    connect_websocket(&url, headers)
                        .await
                        .map_err(|e| e.to_string())
                });
                cx.spawn_in(window, async move |this, cx| {
                    if let Ok((handle, mut rx)) = task.await {
                        let handle = Arc::new(handle);
                        let _ = this.update_in(cx, |ws, window, cx| {
                            ws.ws_handle = Some(handle.clone());
                            if let Some(id) = tab_id
                                && let Some(tab) = ws.tabs.iter_mut().find(|t| t.id == id)
                            {
                                tab.ws_connected = true;
                            }
                            ws.sync_children(window, cx);
                        });
                        while let Some(msg) = rx.recv().await {
                            let ok = this
                                .update_in(cx, |ws, window, cx| {
                                    if let Some(id) = tab_id
                                        && let Some(tab) = ws.tabs.iter_mut().find(|t| t.id == id)
                                    {
                                        tab.ws_messages.push(msg);
                                    }
                                    ws.sync_children(window, cx);
                                })
                                .is_ok();
                            if !ok {
                                break;
                            }
                        }
                    }
                })
                .detach();
            }
            ApiRequestPaneEvent::WsDisconnect => {
                if let Some(h) = self.ws_handle.take() {
                    let task = self.tokio.spawn(cx, async move {
                        let _ = h.close().await;
                    });
                    task.detach();
                }
                if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
                    tab.ws_connected = false;
                }
                self.sync_children(window, cx);
            }
            ApiRequestPaneEvent::WsSend(payload) => {
                if let Some(h) = self.ws_handle.clone() {
                    let task = self.tokio.spawn(cx, async move {
                        let _ = h.send_text(payload).await;
                    });
                    task.detach();
                }
            }
            ApiRequestPaneEvent::SseConnect(url) => {
                let tab_id = self.tabs.get(self.active_tab_ix).map(|t| t.id);
                let headers = self
                    .tabs
                    .get(self.active_tab_ix)
                    .map(|t| t.request.headers.clone())
                    .unwrap_or_default();
                let cancel = Arc::new(AtomicBool::new(false));
                self.sse_cancel = Some(cancel.clone());
                if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
                    tab.sse_connected = true;
                }
                self.sync_children(window, cx);
                let (tx, mut rx) = tokio::sync::mpsc::channel(64);
                let _sse_task = self.tokio.spawn(cx, async move {
                    let _ = stream_sse(&url, headers, tx, cancel, 500, true).await;
                });
                cx.spawn_in(window, async move |this, cx| {
                    while let Some(ev) = rx.recv().await {
                        let ok = this
                            .update_in(cx, |ws, window, cx| {
                                if let Some(id) = tab_id
                                    && let Some(tab) = ws.tabs.iter_mut().find(|t| t.id == id)
                                {
                                    tab.sse_events.push(ev);
                                }
                                ws.sync_children(window, cx);
                            })
                            .is_ok();
                        if !ok {
                            break;
                        }
                    }
                    let _ = this.update_in(cx, |ws, window, cx| {
                        if let Some(id) = tab_id
                            && let Some(tab) = ws.tabs.iter_mut().find(|t| t.id == id)
                        {
                            tab.sse_connected = false;
                        }
                        ws.sync_children(window, cx);
                    });
                })
                .detach();
            }
            ApiRequestPaneEvent::SseDisconnect => {
                if let Some(c) = self.sse_cancel.take() {
                    c.store(true, Ordering::Relaxed);
                }
                if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
                    tab.sse_connected = false;
                }
                self.sync_children(window, cx);
            }
        }
    }
}

impl Render for ApiWorkspaceView {
    fn render(&mut self, _: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let center = match self.center_mode {
            CenterMode::Request => self.request_pane.clone().into_any_element(),
            CenterMode::Runner => self.runner_view.clone().into_any_element(),
            CenterMode::LoadTest => self.load_view.clone().into_any_element(),
        };

        let mut split = h_resizable("qdx-api-main-split").with_state(&self.main_split);
        if self.sidebar_visible {
            split = split.child(
                resizable_panel()
                    .size(px(244.0))
                    .size_range(px(184.0)..px(400.0))
                    .child(self.sidebar.clone()),
            );
        }
        split = split.child(resizable_panel().child(div().size_full().min_w_0().child(center)));
        if self.inspector_visible {
            split = split.child(
                resizable_panel()
                    .size(px(284.0))
                    .size_range(px(220.0)..px(460.0))
                    .child(self.inspector.clone()),
            );
        }
        div().size_full().min_w_0().child(split)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_labels_cover_all_http_methods_and_protocols() {
        assert_eq!(method_short_label(&HttpMethod::Get, ProtocolKind::Http), "GET");
        assert_eq!(method_short_label(&HttpMethod::Post, ProtocolKind::Http), "POST");
        assert_eq!(method_short_label(&HttpMethod::Put, ProtocolKind::Http), "PUT");
        assert_eq!(method_short_label(&HttpMethod::Patch, ProtocolKind::Http), "PTCH");
        assert_eq!(method_short_label(&HttpMethod::Delete, ProtocolKind::Http), "DEL");
        assert_eq!(method_short_label(&HttpMethod::Head, ProtocolKind::Http), "HEAD");
        assert_eq!(method_short_label(&HttpMethod::Options, ProtocolKind::Http), "OPT");
        assert_eq!(
            method_short_label(&HttpMethod::Custom("TRACE".into()), ProtocolKind::Http),
            "HTTP"
        );
        assert_eq!(method_short_label(&HttpMethod::Post, ProtocolKind::Graphql), "GQL");
        assert_eq!(method_short_label(&HttpMethod::Get, ProtocolKind::Websocket), "WS");
        assert_eq!(method_short_label(&HttpMethod::Get, ProtocolKind::Sse), "SSE");
        assert_eq!(method_short_label(&HttpMethod::Post, ProtocolKind::Grpc), "gRPC");
    }
}
