use std::sync::Arc;
use std::time::Duration;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{
        Editor, EditorState, Input, InputEvent, InputState, TextDecorationCollection, Textarea,
        TextareaState,
    },
    menu::{DropdownMenu as _, PopupMenuItem},
    resizable::{ResizableState, resizable_panel, v_resizable},
    scroll::ScrollableElement as _,
    spinner::Spinner,
    tab::{Tab, TabBar},
    text::{TextView, TextViewState},
    v_flex,
};
use gpui_kit::{
    Anchor, AnyElement, AppContext as _, Bounds, ClipboardItem, Context, Entity, EventEmitter,
    Focusable as _, FontWeight, Hsla, ImageSource, InteractiveElement as _, IntoElement,
    KeyDownEvent, MouseDownEvent, MouseMoveEvent, ParentElement as _, Pixels, Render,
    SharedString, StatefulInteractiveElement as _, Styled as _, StyledText, Subscription, Window,
    anchored, deferred, div, point, prelude::FluentBuilder as _, px, relative,
};
use qdx_api::import::{is_curl_command, parse_curl};
use qdx_api::model::{
    ApiRequestSpec, ApiResponse, AuthConfig, BodySpec, DbAssertionSpec, Environment, HttpMethod,
    KeyValueRow, ProtocolKind, RawBodyLanguage, VariableScope,
};
use qdx_api::protocols::{SseEvent, WsMessageEntry};
use qdx_api::vars::{SECRET_MASK, VariableContext};
use qdx_core::EnvironmentTag;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::syntax::{
    ResponseBodyMode, ResponseFormat, detect_response_format, html_preview_body,
    pretty_format_body, qdx_highlighter_factory, response_format_language,
    scan_template_var_spans, template_var_decorations, template_var_highlights, text_preview_body,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum RequestSubTab {
    Params,
    Auth,
    Headers,
    #[default]
    Body,
    PreRequest,
    PostResponse,
    Settings,
    DbCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum ResponseSubTab {
    #[default]
    Body,
    Headers,
    Cookies,
    Tests,
    Console,
    Timing,
    Examples,
}

/// Target scope when creating or updating a `{{variable}}` from the popover or inspector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableWriteScope {
    Environment,
    Collection,
    Global,
}

impl VariableWriteScope {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Environment => "Env",
            Self::Collection => "Collection",
            Self::Global => "Globals",
        }
    }

    pub const fn badge(self) -> &'static str {
        match self {
            Self::Environment => "E",
            Self::Collection => "C",
            Self::Global => "G",
        }
    }
}

#[derive(Debug, Clone)]
struct VarPopoverState {
    key: String,
    anchor_bounds: Bounds<Pixels>,
    scope: VariableScope,
    target_scope: VariableWriteScope,
    is_secret: bool,
    preview_text: String,
    dirty: bool,
    hovered: bool,
    env_picker_open: bool,
    dismiss_seq: u64,
}

#[derive(Debug, Clone)]
pub enum ApiRequestPaneEvent {
    RequestChanged(ApiRequestSpec),
    SaveRequest(ApiRequestSpec),
    SendRequest(ApiRequestSpec),
    OpenLoadTest(ApiRequestSpec),
    CloseTab(usize),
    SelectTab(usize),
    NewRequestTab,
    CurlPasted(ApiRequestSpec),
    UpdateVariable {
        key: String,
        value: String,
        scope: VariableWriteScope,
        secret: bool,
    },
    SelectEnvironment(Option<String>),
    OpenVariablesInspector,
    UiPrefsChanged,
    WsConnect(String),
    WsDisconnect,
    WsSend(String),
    SseConnect(String),
    SseDisconnect,
}

#[derive(Debug, Clone)]
pub struct ApiRequestTab {
    pub id: uuid::Uuid,
    pub request: ApiRequestSpec,
    pub dirty: bool,
    pub loading: bool,
    pub response: Option<ApiResponse>,
    pub error: Option<String>,
    pub draft_rationale: Option<String>,
    pub ws_connected: bool,
    pub ws_messages: Vec<WsMessageEntry>,
    pub sse_connected: bool,
    pub sse_events: Vec<SseEvent>,
}

/// Center HTTP/GraphQL/WS/SSE/gRPC request builder and response viewer.
pub struct ApiRequestPaneView {
    tabs: Vec<ApiRequestTab>,
    active_ix: usize,
    vars: VariableContext,
    envs: Vec<Environment>,
    active_env_id: Option<String>,
    var_popover: Option<VarPopoverState>,
    req_sub_tab: RequestSubTab,
    resp_sub_tab: ResponseSubTab,
    resp_body_mode: ResponseBodyMode,
    resp_format_override: ResponseFormat,
    resp_soft_wrap: bool,
    resp_copied_recently: bool,
    resp_html_truncated: bool,
    last_var_colors: Option<(Hsla, Hsla)>,
    suppress_sync: bool,

    url_input: Entity<TextareaState>,
    var_popover_input: Entity<InputState>,
    body_editor: Entity<EditorState>,
    body_var_decorations: TextDecorationCollection,
    pre_editor: Entity<EditorState>,
    post_editor: Entity<EditorState>,
    response_editor: Entity<EditorState>,
    response_html_view: Entity<TextViewState>,
    auth_token_input: Entity<InputState>,
    auth_user_input: Entity<InputState>,
    kv_key_input: Entity<InputState>,
    kv_val_input: Entity<InputState>,
    kv_edit_input: Entity<InputState>,
    /// Active inline key/value cell edit: `(is_params, row_ix, is_key)`.
    editing_kv: Option<(bool, usize, bool)>,
    ws_msg_input: Entity<InputState>,
    db_profile_input: Entity<InputState>,
    db_query_input: Entity<InputState>,
    split_state: Entity<ResizableState>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ApiRequestPaneEvent> for ApiRequestPaneView {}

impl ApiRequestPaneView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let hl_factory = qdx_highlighter_factory();
        let url_input = cx.new(|cx| {
            TextareaState::new(window, cx)
                .rows(1)
                .soft_wrap(false)
                .submit_on_enter(true)
                .placeholder("https://{{baseUrl}}/v1/orders  (or paste a curl command)")
        });
        let var_popover_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Enter variable value…"));
        let body_editor = cx.new(|cx| {
            let mut s = EditorState::new(window, cx)
                .line_number(true)
                .soft_wrap(true);
            s.set_highlighter_factory(hl_factory.clone(), cx);
            s.set_highlighter("json", cx);
            s
        });
        let body_var_decorations = body_editor
            .update(cx, |s, cx| s.create_decorations_collection(Vec::new(), cx));
        let pre_editor = cx.new(|cx| {
            let mut s = EditorState::new(window, cx).line_number(true);
            s.set_highlighter_factory(hl_factory.clone(), cx);
            s.set_highlighter("javascript", cx);
            s
        });
        let post_editor = cx.new(|cx| {
            let mut s = EditorState::new(window, cx).line_number(true);
            s.set_highlighter_factory(hl_factory.clone(), cx);
            s.set_highlighter("javascript", cx);
            s
        });
        let response_editor = cx.new(|cx| {
            let mut s = EditorState::new(window, cx)
                .line_number(true)
                .soft_wrap(true);
            s.set_highlighter_factory(hl_factory.clone(), cx);
            s.set_highlighter("json", cx);
            s
        });
        let response_html_view = cx.new(|cx| TextViewState::html("", cx));
        let auth_token_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Token / password / API key (supports {{var}})")
                .masked(true)
        });
        let auth_user_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Username or header name"));
        let kv_key_input = cx.new(|cx| InputState::new(window, cx).placeholder("Key"));
        let kv_val_input = cx.new(|cx| InputState::new(window, cx).placeholder("Value"));
        let kv_edit_input = cx.new(|cx| InputState::new(window, cx));
        let ws_msg_input = cx.new(|cx| InputState::new(window, cx).placeholder("Message payload…"));
        let db_profile_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("qdx profile name"));
        let db_query_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("SELECT count(*) FROM orders WHERE id = 1")
        });
        let split_state = cx.new(|_| ResizableState::default());

        let mut subs = Vec::new();
        subs.push(cx.subscribe_in(
            &var_popover_input,
            window,
            |this, _, event: &InputEvent, _, cx| {
                if this.suppress_sync {
                    return;
                }
                match event {
                    InputEvent::Change => {
                        if let Some(p) = this.var_popover.as_mut() {
                            p.dirty = true;
                            cx.notify();
                        }
                    }
                    InputEvent::PressEnter { .. } => {
                        this.commit_var_popover(cx);
                    }
                    _ => {}
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &url_input,
            window,
            |this, state, event: &InputEvent, window, cx| {
                if this.suppress_sync {
                    return;
                }
                match event {
                    InputEvent::PressEnter { shift: false, .. } => {
                        if let Some(tab) = this.tabs.get(this.active_ix)
                            && tab.request.protocol == ProtocolKind::Http
                            && !tab.loading
                        {
                            cx.emit(ApiRequestPaneEvent::SendRequest(tab.request.clone()));
                        }
                    }
                    InputEvent::Change => {
                        let raw_val = state.read(cx).value().to_string();
                        if is_curl_command(&raw_val)
                            && let Ok(parsed) = parse_curl(&raw_val)
                        {
                            cx.emit(ApiRequestPaneEvent::CurlPasted(parsed));
                            return;
                        }
                        let val = if raw_val.contains('\n') || raw_val.contains('\r') {
                            let clean: String =
                                raw_val.chars().filter(|c| *c != '\n' && *c != '\r').collect();
                            this.suppress_sync = true;
                            state.update(cx, |s, cx| s.set_value(clean.clone(), window, cx));
                            this.suppress_sync = false;
                            clean
                        } else {
                            raw_val
                        };
                        if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                            tab.request.url = val;
                            tab.dirty = true;
                            cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                        }
                        this.sync_var_decorations(cx);
                    }
                    _ => {}
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &body_editor,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if this.suppress_sync || !matches!(event, InputEvent::Change) {
                    return;
                }
                let text = state.read(cx).value().to_string();
                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                    match &mut tab.request.body {
                        BodySpec::Graphql { query, .. } => *query = text,
                        BodySpec::Grpc { payload_json, .. } => *payload_json = text,
                        BodySpec::Raw { content, .. } => *content = text,
                        _ => {
                            tab.request.body = BodySpec::Raw {
                                content: text,
                                language: RawBodyLanguage::Json,
                            };
                        }
                    }
                    tab.dirty = true;
                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                }
                this.sync_var_decorations(cx);
            },
        ));
        subs.push(cx.subscribe_in(
            &pre_editor,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if this.suppress_sync || !matches!(event, InputEvent::Change) {
                    return;
                }
                let text = state.read(cx).value().to_string();
                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                    tab.request.scripts.pre_request = text;
                    tab.dirty = true;
                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                }
            },
        ));
        subs.push(cx.subscribe_in(
            &post_editor,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if this.suppress_sync || !matches!(event, InputEvent::Change) {
                    return;
                }
                let text = state.read(cx).value().to_string();
                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                    tab.request.scripts.post_response = text;
                    tab.dirty = true;
                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                }
            },
        ));

        subs.push(cx.subscribe_in(
            &kv_edit_input,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if this.suppress_sync {
                    return;
                }
                match event {
                    InputEvent::Change => {
                        let val = state.read(cx).value().to_string();
                        this.apply_kv_edit(&val, cx);
                    }
                    InputEvent::PressEnter { .. } | InputEvent::Blur => {
                        this.commit_kv_edit(cx);
                    }
                    _ => {}
                }
            },
        ));

        Self {
            tabs: Vec::new(),
            active_ix: 0,
            vars: VariableContext::default(),
            envs: Vec::new(),
            active_env_id: None,
            var_popover: None,
            req_sub_tab: RequestSubTab::Body,
            resp_sub_tab: ResponseSubTab::Body,
            resp_body_mode: ResponseBodyMode::Pretty,
            resp_format_override: ResponseFormat::Auto,
            resp_soft_wrap: true,
            resp_copied_recently: false,
            resp_html_truncated: false,
            last_var_colors: None,
            suppress_sync: false,
            url_input,
            var_popover_input,
            body_editor,
            body_var_decorations,
            pre_editor,
            post_editor,
            response_editor,
            response_html_view,
            auth_token_input,
            auth_user_input,
            kv_key_input,
            kv_val_input,
            kv_edit_input,
            editing_kv: None,
            ws_msg_input,
            db_profile_input,
            db_query_input,
            split_state,
            _subscriptions: subs,
        }
    }

    pub fn set_environments(
        &mut self,
        envs: Vec<Environment>,
        active_env_id: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.envs != envs || self.active_env_id != active_env_id {
            self.envs = envs;
            self.active_env_id = active_env_id;
            cx.notify();
        }
    }

    pub fn restore_ui_prefs(
        &mut self,
        req_sub_tab: &str,
        resp_body_mode: &str,
        resp_soft_wrap: bool,
        cx: &mut Context<Self>,
    ) {
        self.req_sub_tab = match req_sub_tab {
            "params" => RequestSubTab::Params,
            "auth" => RequestSubTab::Auth,
            "headers" => RequestSubTab::Headers,
            "pre_request" => RequestSubTab::PreRequest,
            "post_response" => RequestSubTab::PostResponse,
            "settings" => RequestSubTab::Settings,
            "db_check" => RequestSubTab::DbCheck,
            _ => RequestSubTab::Body,
        };
        self.resp_body_mode = match resp_body_mode {
            "raw" => ResponseBodyMode::Raw,
            "preview" => ResponseBodyMode::Preview,
            _ => ResponseBodyMode::Pretty,
        };
        self.resp_soft_wrap = resp_soft_wrap;
        cx.notify();
    }

    #[must_use]
    pub fn ui_prefs(&self) -> (&'static str, &'static str, bool) {
        let sub = match self.req_sub_tab {
            RequestSubTab::Params => "params",
            RequestSubTab::Auth => "auth",
            RequestSubTab::Headers => "headers",
            RequestSubTab::Body => "body",
            RequestSubTab::PreRequest => "pre_request",
            RequestSubTab::PostResponse => "post_response",
            RequestSubTab::Settings => "settings",
            RequestSubTab::DbCheck => "db_check",
        };
        let mode = match self.resp_body_mode {
            ResponseBodyMode::Pretty => "pretty",
            ResponseBodyMode::Raw => "raw",
            ResponseBodyMode::Preview => "preview",
        };
        (sub, mode, self.resp_soft_wrap)
    }

    fn active_env(&self) -> Option<&Environment> {
        self.active_env_id
            .as_deref()
            .and_then(|id| self.envs.iter().find(|e| e.id == id))
    }

    fn env_dot_color(tag: EnvironmentTag, cx: &Context<Self>) -> Hsla {
        match tag {
            EnvironmentTag::Local => cx.theme().success,
            EnvironmentTag::Development => cx.theme().info,
            EnvironmentTag::Staging => cx.theme().warning,
            EnvironmentTag::Prod => cx.theme().danger,
        }
    }

    fn default_write_scope(&self, scope: VariableScope) -> VariableWriteScope {
        match scope {
            VariableScope::Environment => VariableWriteScope::Environment,
            VariableScope::Collection => VariableWriteScope::Collection,
            VariableScope::Globals => VariableWriteScope::Global,
            _ => {
                if self.active_env_id.is_some() {
                    VariableWriteScope::Environment
                } else if self
                    .tabs
                    .get(self.active_ix)
                    .is_some_and(|t| !t.request.collection_id.is_empty())
                {
                    VariableWriteScope::Collection
                } else {
                    VariableWriteScope::Global
                }
            }
        }
    }

    fn resolve_var_popover_fields(
        &self,
        key: &str,
    ) -> (VariableScope, bool, String, String, VariableWriteScope) {
        let spans = self.vars.inspect_template(&format!("{{{{{key}}}}}"));
        let (scope, is_secret, preview_text, current_val) = if let Some(s) = spans.first() {
            let val = if s.scope == VariableScope::Unresolved {
                String::new()
            } else if s.is_secret {
                self.vars
                    .lookup(key)
                    .map(|(v, _)| v)
                    .unwrap_or_default()
            } else {
                s.resolved_preview.clone()
            };
            (s.scope, s.is_secret, s.resolved_preview.clone(), val)
        } else {
            (VariableScope::Unresolved, false, String::new(), String::new())
        };
        let target_scope = self.default_write_scope(scope);
        (scope, is_secret, preview_text, current_val, target_scope)
    }

    pub fn open_var_popover(
        &mut self,
        key: String,
        anchor_bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Some(p) = self.var_popover.as_mut()
            && p.key == key
            && (p.dirty || p.env_picker_open)
        {
            p.anchor_bounds = anchor_bounds;
            p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
            cx.notify();
            return;
        }
        let (scope, is_secret, preview_text, current_val, target_scope) =
            self.resolve_var_popover_fields(&key);
        let dismiss_seq = self
            .var_popover
            .as_ref()
            .map_or(1, |p| p.dismiss_seq.wrapping_add(1));

        self.suppress_sync = true;
        self.var_popover_input.update(cx, |input, cx| {
            input.set_masked(is_secret, window, cx);
            input.set_value(current_val, window, cx);
        });
        self.suppress_sync = false;

        self.var_popover = Some(VarPopoverState {
            key,
            anchor_bounds,
            scope,
            target_scope,
            is_secret,
            preview_text,
            dirty: false,
            hovered: false,
            env_picker_open: false,
            dismiss_seq,
        });
        cx.notify();
    }

    fn refresh_open_var_popover(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((key, dirty)) = self
            .var_popover
            .as_ref()
            .map(|p| (p.key.clone(), p.dirty))
        else {
            return;
        };
        if dirty {
            return;
        }
        let (scope, is_secret, preview_text, current_val, target_scope) =
            self.resolve_var_popover_fields(&key);
        self.suppress_sync = true;
        self.var_popover_input.update(cx, |input, cx| {
            input.set_masked(is_secret, window, cx);
            input.set_value(current_val, window, cx);
        });
        self.suppress_sync = false;
        if let Some(p) = self.var_popover.as_mut()
            && p.key == key
        {
            p.scope = scope;
            p.target_scope = target_scope;
            p.is_secret = is_secret;
            p.preview_text = preview_text;
        }
    }

    fn schedule_var_popover_dismiss(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(p) = self.var_popover.as_mut() else {
            return;
        };
        if p.hovered
            || p.dirty
            || p.env_picker_open
            || self
                .var_popover_input
                .read(cx)
                .focus_handle(cx)
                .is_focused(window)
        {
            return;
        }
        p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
        let seq = p.dismiss_seq;
        cx.spawn_in(window, async move |this, cx| {
            cx.background_executor()
                .timer(Duration::from_millis(220))
                .await;
            let _ = this.update_in(cx, |pane, window, cx| {
                let focused = pane
                    .var_popover_input
                    .read(cx)
                    .focus_handle(cx)
                    .is_focused(window);
                if let Some(p) = &pane.var_popover
                    && p.dismiss_seq == seq
                    && !p.hovered
                    && !p.dirty
                    && !p.env_picker_open
                    && !focused
                {
                    pane.var_popover = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn commit_var_popover(&mut self, cx: &mut Context<Self>) {
        let Some(p) = self.var_popover.clone() else {
            return;
        };
        if p.scope == VariableScope::Dynamic {
            return;
        }
        let value = self.var_popover_input.read(cx).value().to_string();
        cx.emit(ApiRequestPaneEvent::UpdateVariable {
            key: p.key,
            value,
            scope: p.target_scope,
            secret: p.is_secret,
        });
        self.var_popover = None;
        cx.notify();
    }

    fn handle_template_hover_candidates(
        &mut self,
        candidates: Vec<(String, Bounds<Pixels>)>,
        mouse_pos: gpui_kit::Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for (key, bounds) in candidates {
            if bounds.contains(&mouse_pos) {
                if let Some(p) = self.var_popover.as_mut() {
                    if p.key == key {
                        p.anchor_bounds = bounds;
                        p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
                        return;
                    }
                    if p.dirty || p.env_picker_open {
                        return;
                    }
                }
                self.open_var_popover(key, bounds, window, cx);
                return;
            }
        }
        self.schedule_var_popover_dismiss(window, cx);
    }

    fn render_var_popover(&self, pop: VarPopoverState, cx: &mut Context<Self>) -> AnyElement {
        let resolved = pop.scope != VariableScope::Unresolved;
        let accent = if resolved {
            cx.theme().info
        } else {
            cx.theme().danger
        };
        let is_dynamic = pop.scope == VariableScope::Dynamic;
        let save_primary = pop.dirty || !resolved;
        let (scope_badge, scope_color) = match pop.scope {
            VariableScope::Environment => ("E", cx.theme().success),
            VariableScope::Collection => ("C", cx.theme().info),
            VariableScope::Globals => ("G", cx.theme().warning),
            VariableScope::Dynamic => ("D", cx.theme().primary),
            VariableScope::Unresolved => ("!", cx.theme().danger),
            _ => (pop.target_scope.badge(), cx.theme().muted_foreground),
        };
        let active_env_ref = self.active_env();
        let active_env_name = active_env_ref.map(|e| e.name.clone());
        let active_env_label = active_env_name.as_deref().unwrap_or("No env");
        let active_env_dot = active_env_ref
            .map(|e| Self::env_dot_color(e.env_tag, cx))
            .unwrap_or(cx.theme().muted_foreground);
        let selectable_envs: Vec<Environment> = self
            .envs
            .iter()
            .filter(|e| !e.is_globals)
            .cloned()
            .collect();
        let can_switch_env = !is_dynamic && !selectable_envs.is_empty();
        let scope_text = match pop.scope {
            VariableScope::Environment => match &active_env_name {
                Some(name) => format!("Environment · {name}"),
                None => "Environment".to_string(),
            },
            VariableScope::Collection => "Collection".to_string(),
            VariableScope::Globals => "Globals".to_string(),
            VariableScope::Dynamic => "Dynamic (read-only)".to_string(),
            VariableScope::Unresolved => "Unresolved".to_string(),
            other => other.label().to_string(),
        };

        let compact_env_trigger = || {
            Button::new("api-var-popover-env-trigger")
                .xsmall()
                .min_w_0()
                .when(pop.env_picker_open, |b| b.secondary())
                .when(!pop.env_picker_open, |b| b.ghost())
                .tooltip("Switch active environment")
                .accessibility_label("Switch active environment")
                .child(
                    h_flex()
                        .min_w_0()
                        .gap_1()
                        .items_center()
                        .child(
                            div()
                                .size_2()
                                .rounded_full()
                                .flex_shrink_0()
                                .bg(active_env_dot),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .truncate()
                                .child(SharedString::from(active_env_label.to_string())),
                        )
                        .child(
                            Icon::new(LucideIcon::ChevronsUpDown)
                                .xsmall()
                                .flex_shrink_0()
                                .text_color(cx.theme().muted_foreground),
                        ),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(p) = this.var_popover.as_mut() {
                        p.env_picker_open = !p.env_picker_open;
                        p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
                        cx.notify();
                    }
                }))
        };

        let footer_left: AnyElement = if pop.scope == VariableScope::Environment && can_switch_env {
            Button::new("api-var-popover-env-trigger")
                .xsmall()
                .min_w_0()
                .when(pop.env_picker_open, |b| b.secondary())
                .when(!pop.env_picker_open, |b| b.ghost())
                .tooltip("Switch active environment")
                .accessibility_label("Switch active environment")
                .child(
                    h_flex()
                        .min_w_0()
                        .gap_1p5()
                        .items_center()
                        .child(
                            div()
                                .size_4()
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .justify_center()
                                .rounded(cx.theme().radius)
                                .bg(scope_color.opacity(0.18))
                                .text_color(scope_color)
                                .text_xs()
                                .font_weight(FontWeight::BOLD)
                                .child(scope_badge),
                        )
                        .child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .truncate()
                                .child(scope_text),
                        )
                        .child(
                            Icon::new(LucideIcon::ChevronsUpDown)
                                .xsmall()
                                .flex_shrink_0()
                                .text_color(cx.theme().muted_foreground),
                        ),
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    if let Some(p) = this.var_popover.as_mut() {
                        p.env_picker_open = !p.env_picker_open;
                        p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
                        cx.notify();
                    }
                }))
                .into_any_element()
        } else if !resolved {
            h_flex()
                .min_w_0()
                .gap_1p5()
                .items_center()
                .child(
                    div()
                        .size_4()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(cx.theme().radius)
                        .bg(scope_color.opacity(0.18))
                        .text_color(scope_color)
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .child(scope_badge),
                )
                .child(
                    Button::new("api-var-popover-scope")
                        .ghost()
                        .xsmall()
                        .flex_shrink_0()
                        .label(format!("Save to: {}", pop.target_scope.label()))
                        .tooltip("Cycle target scope")
                        .on_click(cx.listener(|this, _, _, cx| {
                            if let Some(p) = this.var_popover.as_mut() {
                                p.target_scope = match p.target_scope {
                                    VariableWriteScope::Environment => {
                                        VariableWriteScope::Collection
                                    }
                                    VariableWriteScope::Collection => VariableWriteScope::Global,
                                    VariableWriteScope::Global => VariableWriteScope::Environment,
                                };
                                cx.notify();
                            }
                        })),
                )
                .when(can_switch_env, |el| el.child(compact_env_trigger()))
                .into_any_element()
        } else {
            h_flex()
                .min_w_0()
                .gap_1p5()
                .items_center()
                .child(
                    div()
                        .size_4()
                        .flex_shrink_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(cx.theme().radius)
                        .bg(scope_color.opacity(0.18))
                        .text_color(scope_color)
                        .text_xs()
                        .font_weight(FontWeight::BOLD)
                        .child(scope_badge),
                )
                .child(
                    div()
                        .flex_shrink_0()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .truncate()
                        .child(scope_text),
                )
                .when(can_switch_env, |el| el.child(compact_env_trigger()))
                .into_any_element()
        };

        let card = v_flex()
            .id("api-var-popover")
            .w(px(360.0))
            .max_w(px(420.0))
            .p_2p5()
            .gap_2()
            .rounded(cx.theme().radius_lg)
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().popover)
            .shadow_lg()
            .on_hover(cx.listener(|this, hovered: &bool, window, cx| {
                if let Some(p) = this.var_popover.as_mut() {
                    p.hovered = *hovered;
                    p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
                }
                if !*hovered {
                    this.schedule_var_popover_dismiss(window, cx);
                }
            }))
            .on_mouse_down_out(cx.listener(|this, _: &MouseDownEvent, _, cx| {
                this.var_popover = None;
                cx.notify();
            }))
            .on_key_down(cx.listener(|this, ev: &KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape" {
                    if let Some(p) = this.var_popover.as_mut()
                        && p.env_picker_open
                    {
                        p.env_picker_open = false;
                        cx.notify();
                        return;
                    }
                    this.var_popover = None;
                    cx.notify();
                }
            }))
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .max_w_full()
                            .min_w_0()
                            .px_1p5()
                            .py_0p5()
                            .rounded(cx.theme().radius)
                            .bg(accent.opacity(0.15))
                            .text_color(accent)
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .truncate()
                            .child(format!("{{{{{}}}}}", pop.key)),
                    )
                    .child(
                        Button::new("api-var-popover-close")
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(Icon::new(LucideIcon::X).xsmall())
                            .tooltip("Close (Esc)")
                            .accessibility_label("Close variable popover")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.var_popover = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(if is_dynamic {
                v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_1()
                    .child(
                        div()
                            .w_full()
                            .min_w_0()
                            .px_2()
                            .py_1p5()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .truncate()
                            .child(SharedString::from(pop.preview_text)),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("Generated dynamically on each request."),
                    )
                    .into_any_element()
            } else {
                h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_1p5()
                    .items_center()
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.var_popover_input)
                                .id("api-var-popover-input")
                                .small()
                                .when(pop.is_secret, |i| i.mask_toggle()),
                        ),
                    )
                    .child(
                        Button::new("api-var-popover-save")
                            .small()
                            .flex_shrink_0()
                            .when(save_primary, |b| b.primary())
                            .when(!save_primary, |b| b.outline())
                            .icon(Icon::new(LucideIcon::Check).xsmall())
                            .tooltip("Save value (↵)")
                            .accessibility_label("Save variable value")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.commit_var_popover(cx);
                            })),
                    )
                    .into_any_element()
            })
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_1p5()
                            .items_center()
                            .child(footer_left),
                    )
                    .child(
                        Button::new("api-var-popover-inspect")
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .label("Variables →")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.var_popover = None;
                                cx.emit(ApiRequestPaneEvent::OpenVariablesInspector);
                                cx.notify();
                            })),
                    ),
            )
            .when(pop.env_picker_open && can_switch_env, |card| {
                let none_active = self.active_env_id.is_none();
                let muted = cx.theme().muted_foreground;
                let mono = cx.theme().mono_font_family.clone();
                card.child(
                    v_flex()
                        .id("api-var-popover-env-list")
                        .w_full()
                        .min_w_0()
                        .pt_1p5()
                        .gap_0p5()
                        .border_t_1()
                        .border_color(cx.theme().border)
                        .child(
                            div()
                                .px_1p5()
                                .pb_0p5()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(cx.theme().muted_foreground)
                                .child("Switch environment"),
                        )
                        .child(
                            v_flex()
                                .w_full()
                                .min_w_0()
                                .max_h(px(192.0))
                                .overflow_y_scrollbar()
                                .gap_0p5()
                                .child(
                                    Button::new("api-var-popover-env-none")
                                        .when(none_active, |b| b.secondary())
                                        .when(!none_active, |b| b.ghost())
                                        .xsmall()
                                        .w_full()
                                        .child(
                                            h_flex()
                                                .w_full()
                                                .min_w_0()
                                                .gap_1p5()
                                                .items_center()
                                                .child(
                                                    div()
                                                        .size_2()
                                                        .rounded_full()
                                                        .flex_shrink_0()
                                                        .bg(muted),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_xs()
                                                        .when(none_active, |d| {
                                                            d.font_weight(FontWeight::MEDIUM)
                                                        })
                                                        .truncate()
                                                        .child("No environment"),
                                                )
                                                .when(none_active, |r| {
                                                    r.child(
                                                        Icon::new(LucideIcon::Check)
                                                            .xsmall()
                                                            .flex_shrink_0(),
                                                    )
                                                }),
                                        )
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            let changed = this.active_env_id.is_some();
                                            if let Some(p) = this.var_popover.as_mut() {
                                                p.env_picker_open = false;
                                                if changed {
                                                    p.dirty = false;
                                                }
                                            }
                                            if changed {
                                                cx.emit(ApiRequestPaneEvent::SelectEnvironment(
                                                    None,
                                                ));
                                            }
                                            cx.notify();
                                        })),
                                )
                                .children(selectable_envs.iter().map(|env| {
                                    let id = env.id.clone();
                                    let is_active =
                                        self.active_env_id.as_deref() == Some(id.as_str());
                                    let dot = Self::env_dot_color(env.env_tag, cx);
                                    let preview = env_var_preview_for_key(env, &pop.key);
                                    let mono_font = mono.clone();
                                    Button::new(SharedString::from(format!(
                                        "api-var-popover-env-{id}"
                                    )))
                                    .when(is_active, |b| b.secondary())
                                    .when(!is_active, |b| b.ghost())
                                    .xsmall()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .gap_1p5()
                                            .items_center()
                                            .child(
                                                div()
                                                    .size_2()
                                                    .rounded_full()
                                                    .flex_shrink_0()
                                                    .bg(dot),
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
                                                    .child(SharedString::from(env.name.clone())),
                                            )
                                            .when_some(preview, |r, val| {
                                                let display = if val.is_empty() {
                                                    "(empty)".to_string()
                                                } else {
                                                    val
                                                };
                                                r.child(
                                                    div()
                                                        .max_w(px(148.0))
                                                        .min_w_0()
                                                        .font_family(mono_font)
                                                        .text_xs()
                                                        .text_color(cx.theme().muted_foreground)
                                                        .truncate()
                                                        .child(SharedString::from(display)),
                                                )
                                            })
                                            .when(is_active, |r| {
                                                r.child(
                                                    Icon::new(LucideIcon::Check)
                                                        .xsmall()
                                                        .flex_shrink_0(),
                                                )
                                            }),
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        let changed = this.active_env_id.as_deref()
                                            != Some(id.as_str());
                                        if let Some(p) = this.var_popover.as_mut() {
                                            p.env_picker_open = false;
                                            if changed {
                                                p.dirty = false;
                                            }
                                        }
                                        if changed {
                                            cx.emit(ApiRequestPaneEvent::SelectEnvironment(Some(
                                                id.clone(),
                                            )));
                                        }
                                        cx.notify();
                                    }))
                                })),
                        ),
                )
            });

        deferred(
            anchored()
                .attach(pop.anchor_bounds, Anchor::BottomLeft)
                .anchor(Anchor::TopLeft)
                .offset(point(px(0.0), px(6.0)))
                .child(card),
        )
        .with_priority(1)
        .into_any_element()
    }

    pub fn sync_tabs(
        &mut self,
        tabs: Vec<ApiRequestTab>,
        active_ix: usize,
        vars: VariableContext,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let prev_id = self.tabs.get(self.active_ix).map(|t| t.id);
        let prev_resp_sig = self
            .tabs
            .get(self.active_ix)
            .and_then(|t| t.response.as_ref())
            .map(|r| {
                (
                    r.status_code,
                    r.size_bytes,
                    r.timing.total_ms,
                    r.body_text.clone(),
                )
            });

        self.tabs = tabs;
        self.active_ix = active_ix.min(self.tabs.len().saturating_sub(1));
        self.vars = vars;

        let next_id = self.tabs.get(self.active_ix).map(|t| t.id);
        if prev_id != next_id {
            self.editing_kv = None;
        }
        let next_resp_sig = self
            .tabs
            .get(self.active_ix)
            .and_then(|t| t.response.as_ref())
            .map(|r| {
                (
                    r.status_code,
                    r.size_bytes,
                    r.timing.total_ms,
                    r.body_text.as_str(),
                )
            });
        let resp_changed = match (prev_resp_sig.as_ref(), next_resp_sig) {
            (None, None) => false,
            (Some(a), Some(b)) => {
                (a.0, a.1, a.2, a.3.as_str()) != b
            }
            _ => true,
        };

        if prev_id != next_id {
            self.resp_format_override = ResponseFormat::Auto;
            self.resp_copied_recently = false;
            if let Some(tab) = self.tabs.get(self.active_ix) {
                self.suppress_sync = true;
                let url = tab.request.url.clone();
                let body = match &tab.request.body {
                    BodySpec::Raw { content, .. } => content.clone(),
                    BodySpec::Graphql { query, .. } => query.clone(),
                    BodySpec::Grpc { payload_json, .. } => payload_json.clone(),
                    _ => String::new(),
                };
                let body_lang = body_syntax_lang(&tab.request.body);
                let pre = tab.request.scripts.pre_request.clone();
                let post = tab.request.scripts.post_response.clone();
                self.url_input.update(cx, |s, cx| s.set_value(url, window, cx));
                self.body_editor.update(cx, |s, cx| {
                    s.set_highlighter(body_lang, cx);
                    s.set_value(body, window, cx);
                });
                self.pre_editor
                    .update(cx, |s, cx| s.set_value(pre, window, cx));
                self.post_editor
                    .update(cx, |s, cx| s.set_value(post, window, cx));
                self.suppress_sync = false;
            }
        } else if resp_changed {
            self.resp_format_override = ResponseFormat::Auto;
            self.resp_copied_recently = false;
        }

        self.sync_var_decorations(cx);
        self.refresh_open_var_popover(window, cx);

        if prev_id != next_id || resp_changed {
            self.sync_response_viewer(window, cx);
        }
        cx.notify();
    }

    fn sync_var_decorations(&mut self, cx: &mut Context<Self>) {
        let info = cx.theme().info;
        let danger = cx.theme().danger;
        self.last_var_colors = Some((info, danger));

        let url = self.url_input.read(cx).value().to_string();
        let url_decos = template_var_decorations(&url, &self.vars, info, danger);
        self.url_input
            .update(cx, |s, cx| s.set_decorations(url_decos, cx));

        let body = self.body_editor.read(cx).value().to_string();
        let body_decos = template_var_decorations(&body, &self.vars, info, danger);
        self.body_var_decorations.set(body_decos, cx);
    }

    fn effective_response_format(&self, resp: &ApiResponse) -> ResponseFormat {
        if self.resp_format_override != ResponseFormat::Auto {
            return self.resp_format_override;
        }
        let content_type = resp
            .headers
            .iter()
            .find(|h| h.key.eq_ignore_ascii_case("content-type"))
            .map(|h| h.value.as_str());
        detect_response_format(content_type, &resp.body_text)
    }

    fn sync_response_viewer(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(resp) = self
            .tabs
            .get(self.active_ix)
            .and_then(|t| t.response.clone())
        else {
            self.resp_html_truncated = false;
            self.response_editor
                .update(cx, |s, cx| s.set_value(String::new(), window, cx));
            self.response_html_view
                .update(cx, |s, cx| s.set_text("", cx));
            return;
        };

        let effective_fmt = self.effective_response_format(&resp);
        match self.resp_body_mode {
            ResponseBodyMode::Pretty => {
                let text = pretty_format_body(&resp.body_text, effective_fmt);
                let lang = response_format_language(effective_fmt);
                self.resp_html_truncated = false;
                self.response_editor.update(cx, |s, cx| {
                    s.set_highlighter(lang, cx);
                    s.set_line_number(true, window, cx);
                    s.set_soft_wrap(self.resp_soft_wrap, window, cx);
                    s.set_value(text, window, cx);
                });
            }
            ResponseBodyMode::Raw => {
                self.resp_html_truncated = false;
                self.response_editor.update(cx, |s, cx| {
                    s.set_highlighter("text", cx);
                    s.set_line_number(true, window, cx);
                    s.set_soft_wrap(self.resp_soft_wrap, window, cx);
                    s.set_value(resp.body_text.clone(), window, cx);
                });
            }
            ResponseBodyMode::Preview => {
                if effective_fmt == ResponseFormat::Html {
                    let (html, truncated) = html_preview_body(&resp.body_text);
                    self.resp_html_truncated = truncated;
                    self.response_html_view
                        .update(cx, |s, cx| s.set_text(&html, cx));
                } else {
                    let text = text_preview_body(&resp.body_text, effective_fmt);
                    self.resp_html_truncated = false;
                    self.response_editor.update(cx, |s, cx| {
                        s.set_highlighter("text", cx);
                        s.set_line_number(false, window, cx);
                        s.set_soft_wrap(true, window, cx);
                        s.set_value(text, window, cx);
                    });
                }
            }
        }
    }

    fn set_method(&mut self, method: HttpMethod, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_ix)
            && tab.request.method != method
        {
            tab.request.method = method;
            tab.dirty = true;
            cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
            cx.notify();
        }
    }

    fn start_edit_kv(
        &mut self,
        is_params: bool,
        ix: usize,
        is_key: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.editing_kv == Some((is_params, ix, is_key)) {
            return;
        }
        if self.editing_kv.is_some() {
            self.commit_kv_edit(cx);
        }
        let current = self.tabs.get(self.active_ix).and_then(|tab| {
            let rows = if is_params {
                &tab.request.params
            } else {
                &tab.request.headers
            };
            rows.get(ix)
                .map(|row| if is_key { row.key.clone() } else { row.value.clone() })
        });
        let Some(text) = current else {
            return;
        };
        self.editing_kv = Some((is_params, ix, is_key));
        self.suppress_sync = true;
        self.kv_edit_input.update(cx, |input, cx| {
            input.set_value(text, window, cx);
            input.focus(window, cx);
        });
        self.suppress_sync = false;
        cx.notify();
    }

    fn apply_kv_edit(&mut self, raw: &str, cx: &mut Context<Self>) {
        let Some((is_params, ix, is_key)) = self.editing_kv else {
            return;
        };
        if is_key && raw.trim().is_empty() {
            return;
        }
        if let Some(tab) = self.tabs.get_mut(self.active_ix) {
            let target = if is_params {
                &mut tab.request.params
            } else {
                &mut tab.request.headers
            };
            if let Some(row) = target.get_mut(ix) {
                let changed = if is_key {
                    let trimmed = raw.trim().to_string();
                    if row.key != trimmed {
                        row.key = trimmed;
                        true
                    } else {
                        false
                    }
                } else if row.value != raw {
                    row.value = raw.to_string();
                    true
                } else {
                    false
                };
                if changed {
                    tab.dirty = true;
                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                    cx.notify();
                }
            }
        }
    }

    fn commit_kv_edit(&mut self, cx: &mut Context<Self>) {
        if self.editing_kv.is_none() {
            return;
        }
        let val = self.kv_edit_input.read(cx).value().to_string();
        self.apply_kv_edit(&val, cx);
        self.editing_kv = None;
        cx.notify();
    }

    fn render_kv_editor(
        &mut self,
        is_params: bool,
        rows: &[KeyValueRow],
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        v_flex()
            .w_full()
            .min_w_0()
            .p_3()
            .gap_1p5()
            .children(rows.iter().enumerate().map(|(ix, r)| {
                let key = r.key.clone();
                let val = r.value.clone();
                let enabled = r.enabled;
                let editing_key = self.editing_kv == Some((is_params, ix, true));
                let editing_val = self.editing_kv == Some((is_params, ix, false));
                let prefix = if is_params { "p" } else { "h" };
                h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .items_center()
                    .py_0p5()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        Checkbox::new(SharedString::from(format!("api-kv-{prefix}-{ix}")))
                            .flex_shrink_0()
                            .checked(enabled)
                            .on_click(cx.listener(move |this, checked: &bool, _, cx| {
                                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                                    let target = if is_params {
                                        &mut tab.request.params
                                    } else {
                                        &mut tab.request.headers
                                    };
                                    if let Some(row) = target.get_mut(ix) {
                                        row.enabled = *checked;
                                    }
                                    tab.dirty = true;
                                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                                    cx.notify();
                                }
                            })),
                    )
                    .child(if editing_key {
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.kv_edit_input).xsmall())
                            .into_any_element()
                    } else {
                        div()
                            .id(SharedString::from(format!("api-kv-key-{prefix}-{ix}")))
                            .flex_1()
                            .min_w_0()
                            .px_1()
                            .rounded(cx.theme().radius)
                            .cursor_text()
                            .hover(|s| s.bg(cx.theme().list_hover.opacity(0.6)))
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .truncate()
                            .on_mouse_down(
                                gpui_kit::MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.start_edit_kv(is_params, ix, true, window, cx);
                                }),
                            )
                            .child(render_var_text(
                                key,
                                &format!("kv-{prefix}-{ix}-k"),
                                &self.vars,
                                cx,
                            ))
                            .into_any_element()
                    })
                    .child(if editing_val {
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(Input::new(&self.kv_edit_input).xsmall())
                            .into_any_element()
                    } else {
                        div()
                            .id(SharedString::from(format!("api-kv-val-{prefix}-{ix}")))
                            .flex_1()
                            .min_w_0()
                            .px_1()
                            .rounded(cx.theme().radius)
                            .cursor_text()
                            .hover(|s| s.bg(cx.theme().list_hover.opacity(0.6)))
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .truncate()
                            .on_mouse_down(
                                gpui_kit::MouseButton::Left,
                                cx.listener(move |this, _, window, cx| {
                                    this.start_edit_kv(is_params, ix, false, window, cx);
                                }),
                            )
                            .child(render_var_text(
                                val,
                                &format!("kv-{prefix}-{ix}-v"),
                                &self.vars,
                                cx,
                            ))
                            .into_any_element()
                    })
                    .child(
                        Button::new(SharedString::from(format!("api-kv-del-{prefix}-{ix}")))
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(Icon::new(LucideIcon::X).xsmall())
                            .tooltip("Remove row")
                            .accessibility_label("Remove row")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if matches!(this.editing_kv, Some((ep, _, _)) if ep == is_params) {
                                    this.editing_kv = None;
                                }
                                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                                    let target = if is_params {
                                        &mut tab.request.params
                                    } else {
                                        &mut tab.request.headers
                                    };
                                    if ix < target.len() {
                                        target.remove(ix);
                                    }
                                    tab.dirty = true;
                                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                                    cx.notify();
                                }
                            })),
                    )
            }))
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .pt_2()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_24().child(Input::new(&self.kv_key_input).xsmall()))
                    .child(div().flex_1().min_w_24().child(Input::new(&self.kv_val_input).xsmall()))
                    .child(
                        Button::new(if is_params { "api-add-param" } else { "api-add-header" })
                            .outline()
                            .xsmall()
                            .flex_shrink_0()
                            .label("Add")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let k = this.kv_key_input.read(cx).value().trim().to_string();
                                let v = this.kv_val_input.read(cx).value().to_string();
                                if k.is_empty() {
                                    return;
                                }
                                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                                    let target = if is_params {
                                        &mut tab.request.params
                                    } else {
                                        &mut tab.request.headers
                                    };
                                    target.push(KeyValueRow::new(k, v));
                                    tab.dirty = true;
                                    cx.emit(ApiRequestPaneEvent::RequestChanged(
                                        tab.request.clone(),
                                    ));
                                    cx.notify();
                                }
                            })),
                    ),
            )
    }

    fn render_auth_editor(&mut self, auth: &AuthConfig, cx: &mut Context<Self>) -> impl IntoElement {
        let mode_ix = match auth {
            AuthConfig::Inherit => 0,
            AuthConfig::NoAuth => 1,
            AuthConfig::Bearer { .. } => 2,
            AuthConfig::Basic { .. } => 3,
            AuthConfig::ApiKey { .. } => 4,
            _ => 0,
        };
        v_flex()
            .w_full()
            .min_w_0()
            .p_3()
            .gap_3()
            .child(
                TabBar::new("api-auth-mode")
                    .segmented()
                    .xsmall()
                    .menu(true)
                    .selected_index(mode_ix)
                    .child(Tab::new().label("Inherit"))
                    .child(Tab::new().label("None"))
                    .child(Tab::new().label("Bearer"))
                    .child(Tab::new().label("Basic"))
                    .child(Tab::new().label("API key"))
                    .on_click(cx.listener(|this, ix, _, cx| {
                        if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                            tab.request.auth = match *ix {
                                1 => AuthConfig::NoAuth,
                                2 => AuthConfig::Bearer {
                                    token: this.auth_token_input.read(cx).value().to_string(),
                                    vault_ref: None,
                                },
                                3 => AuthConfig::Basic {
                                    username: this.auth_user_input.read(cx).value().to_string(),
                                    password: this.auth_token_input.read(cx).value().to_string(),
                                    vault_ref: None,
                                },
                                4 => AuthConfig::ApiKey {
                                    key: this.auth_user_input.read(cx).value().to_string(),
                                    value: this.auth_token_input.read(cx).value().to_string(),
                                    location: qdx_api::model::ApiKeyLocation::Header,
                                    vault_ref: None,
                                },
                                _ => AuthConfig::Inherit,
                            };
                            tab.dirty = true;
                            cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
                            cx.notify();
                        }
                    })),
            )
            .when(matches!(auth, AuthConfig::Basic { .. } | AuthConfig::ApiKey { .. }), |el| {
                el.child(div().w_full().min_w_0().child(Input::new(&self.auth_user_input).small()))
            })
            .when(
                matches!(
                    auth,
                    AuthConfig::Bearer { .. } | AuthConfig::Basic { .. } | AuthConfig::ApiKey { .. }
                ),
                |el| {
                    el.child(div().w_full().min_w_0().child(Input::new(&self.auth_token_input).small().mask_toggle()))
                        .child(
                            h_flex().child(
                                Button::new("api-auth-apply")
                                    .outline()
                                    .xsmall()
                                    .flex_shrink_0()
                                    .label("Apply credentials")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                                            let u = this.auth_user_input.read(cx).value().to_string();
                                            let t = this.auth_token_input.read(cx).value().to_string();
                                            match &mut tab.request.auth {
                                                AuthConfig::Bearer { token, vault_ref } => {
                                                    *token = t;
                                                    *vault_ref = None;
                                                }
                                                AuthConfig::Basic {
                                                    username,
                                                    password,
                                                    vault_ref,
                                                } => {
                                                    *username = u;
                                                    *password = t;
                                                    *vault_ref = None;
                                                }
                                                AuthConfig::ApiKey {
                                                    key,
                                                    value,
                                                    vault_ref,
                                                    ..
                                                } => {
                                                    *key = u;
                                                    *value = t;
                                                    *vault_ref = None;
                                                }
                                                _ => {}
                                            }
                                            tab.dirty = true;
                                            cx.emit(ApiRequestPaneEvent::RequestChanged(
                                                tab.request.clone(),
                                            ));
                                            cx.notify();
                                        }
                                    })),
                            ),
                        )
                },
            )
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child("Saved credentials are stored in the OS Keychain Vault, never in SQLite."),
            )
    }

    fn render_response(&mut self, tab: &ApiRequestTab, cx: &mut Context<Self>) -> impl IntoElement {
        if tab.loading {
            return h_flex()
                .size_full()
                .gap_2()
                .items_center()
                .justify_center()
                .child(Spinner::new().small())
                .child(
                    div()
                        .text_sm()
                        .text_color(cx.theme().muted_foreground)
                        .child("Sending request…"),
                )
                .into_any_element();
        }
        if let Some(err) = &tab.error {
            return div()
                .w_full()
                .min_w_0()
                .p_4()
                .child(Alert::error("api-req-error", err.clone()))
                .into_any_element();
        }
        let Some(resp) = &tab.response else {
            return div()
                .size_full()
                .p_6()
                .child(render_empty_state(
                    "Ready to send",
                    Some("Enter a URL or paste a curl command, then press Send (⌘↵)."),
                ))
                .into_any_element();
        };

        let status_color = if resp.status_code < 300 {
            cx.theme().success
        } else if resp.status_code < 400 {
            cx.theme().info
        } else if resp.status_code < 500 {
            cx.theme().warning
        } else {
            cx.theme().danger
        };
        let passed = resp.test_results.iter().filter(|t| t.passed).count();
        let total_tests = resp.test_results.len();
        let sub_ix = match self.resp_sub_tab {
            ResponseSubTab::Body => 0,
            ResponseSubTab::Headers => 1,
            ResponseSubTab::Cookies => 2,
            ResponseSubTab::Tests => 3,
            ResponseSubTab::Console => 4,
            ResponseSubTab::Timing => 5,
            ResponseSubTab::Examples => 6,
        };

        v_flex()
            .size_full()
            .min_w_0()
            .child(
                TabBar::new("api-resp-tabs")
                    .underline()
                    .xsmall()
                    .menu(true)
                    .w_full()
                    .min_w_0()
                    .px_2()
                    .bg(cx.theme().group_box)
                    .selected_index(sub_ix)
                    .child(Tab::new().label("Body"))
                    .child(Tab::new().label(format!("Headers ({})", resp.headers.len())))
                    .child(Tab::new().label(format!("Cookies ({})", resp.cookies.len())))
                    .child(Tab::new().label(if total_tests > 0 {
                        format!("Tests ({passed}/{total_tests})")
                    } else {
                        "Tests".into()
                    }))
                    .child(Tab::new().label(format!("Console ({})", resp.console_logs.len())))
                    .child(Tab::new().label("Timing"))
                    .child(Tab::new().label("Examples"))
                    .suffix(
                        h_flex()
                            .pl_2()
                            .pr_1()
                            .gap_2p5()
                            .items_center()
                            .flex_shrink_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .font_features(tabular_nums())
                            .text_xs()
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(status_color)
                                    .child(format!("{} {}", resp.status_code, resp.status_text)),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("{} ms", resp.timing.total_ms)),
                            )
                            .child(
                                div()
                                    .flex_shrink_0()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format_bytes(resp.size_bytes)),
                            ),
                    )
                    .on_click(cx.listener(|this, ix, _, cx| {
                        this.resp_sub_tab = match *ix {
                            1 => ResponseSubTab::Headers,
                            2 => ResponseSubTab::Cookies,
                            3 => ResponseSubTab::Tests,
                            4 => ResponseSubTab::Console,
                            5 => ResponseSubTab::Timing,
                            6 => ResponseSubTab::Examples,
                            _ => ResponseSubTab::Body,
                        };
                        cx.notify();
                    })),
            )
            .child(
                if self.resp_sub_tab == ResponseSubTab::Body {
                    let effective_fmt = self.effective_response_format(resp);
                    let mode_ix = match self.resp_body_mode {
                        ResponseBodyMode::Pretty => 0,
                        ResponseBodyMode::Raw => 1,
                        ResponseBodyMode::Preview => 2,
                    };
                    let fmt_ix = match effective_fmt {
                        ResponseFormat::Html => 1,
                        ResponseFormat::Xml => 2,
                        ResponseFormat::Text | ResponseFormat::JavaScript => 3,
                        ResponseFormat::Json | ResponseFormat::Auto => 0,
                    };
                    let is_html_preview = self.resp_body_mode == ResponseBodyMode::Preview
                        && effective_fmt == ResponseFormat::Html;
                    let raw_for_copy = resp.body_text.clone();
                    let wrap_active = self.resp_soft_wrap;
                    let copied = self.resp_copied_recently;
                    let truncated = self.resp_html_truncated;

                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .w_full()
                        .child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .flex_wrap()
                                .px_2()
                                .py_1p5()
                                .gap_x_2()
                                .gap_y_1()
                                .items_center()
                                .justify_between()
                                .border_b_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().background)
                                .child(
                                    TabBar::new("api-body-mode")
                                        .segmented()
                                        .xsmall()
                                        .menu(true)
                                        .min_w_0()
                                        .selected_index(mode_ix)
                                        .child(Tab::new().label("Pretty"))
                                        .child(Tab::new().label("Raw"))
                                        .child(Tab::new().label("Preview"))
                                        .on_click(cx.listener(|this, ix, window, cx| {
                                            this.resp_body_mode = match *ix {
                                                1 => ResponseBodyMode::Raw,
                                                2 => ResponseBodyMode::Preview,
                                                _ => ResponseBodyMode::Pretty,
                                            };
                                            this.sync_response_viewer(window, cx);
                                            cx.emit(ApiRequestPaneEvent::UiPrefsChanged);
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    h_flex()
                                        .min_w_0()
                                        .flex_wrap()
                                        .gap_1p5()
                                        .items_center()
                                        .child(
                                            TabBar::new("api-body-format")
                                                .segmented()
                                                .xsmall()
                                                .menu(true)
                                                .min_w_0()
                                                .selected_index(fmt_ix)
                                                .child(Tab::new().label("JSON"))
                                                .child(Tab::new().label("HTML"))
                                                .child(Tab::new().label("XML"))
                                                .child(Tab::new().label("Text"))
                                                .on_click(cx.listener(|this, ix, window, cx| {
                                                    this.resp_format_override = match *ix {
                                                        1 => ResponseFormat::Html,
                                                        2 => ResponseFormat::Xml,
                                                        3 => ResponseFormat::Text,
                                                        _ => ResponseFormat::Json,
                                                    };
                                                    this.sync_response_viewer(window, cx);
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new("api-resp-wrap")
                                                .xsmall()
                                                .flex_shrink_0()
                                                .disabled(is_html_preview)
                                                .when(wrap_active, |b| b.secondary())
                                                .when(!wrap_active, |b| b.ghost())
                                                .tooltip("Toggle word wrap")
                                                .label("Wrap")
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.resp_soft_wrap = !this.resp_soft_wrap;
                                                    this.sync_response_viewer(window, cx);
                                                    cx.emit(ApiRequestPaneEvent::UiPrefsChanged);
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new("api-resp-copy")
                                                .outline()
                                                .xsmall()
                                                .flex_shrink_0()
                                                .icon(
                                                    Icon::new(if copied {
                                                        LucideIcon::Check
                                                    } else {
                                                        LucideIcon::Copy
                                                    })
                                                    .xsmall(),
                                                )
                                                .label(if copied { "Copied" } else { "Copy" })
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    cx.write_to_clipboard(ClipboardItem::new_string(
                                                        raw_for_copy.clone(),
                                                    ));
                                                    this.resp_copied_recently = true;
                                                    cx.notify();
                                                })),
                                        ),
                                ),
                        )
                        .child(
                            div().flex_1().min_h_0().min_w_0().w_full().child(
                                if is_html_preview {
                                    v_flex()
                                        .size_full()
                                        .min_h_0()
                                        .min_w_0()
                                        .overflow_y_scrollbar()
                                        .p_4()
                                        .gap_3()
                                        .bg(cx.theme().background)
                                        .when(truncated, |el| {
                                            el.child(Alert::info(
                                                "api-html-truncated",
                                                "HTML preview truncated at 512 KB. Switch to Raw or Pretty to inspect the full body.",
                                            ))
                                        })
                                        .child(
                                            TextView::new(&self.response_html_view)
                                                .selectable(true)
                                                .image_source(|_| {
                                                    ImageSource::Custom(Arc::new(|_, _| None))
                                                })
                                                .on_link_click(|url, _, _, cx| {
                                                    if url.starts_with("https://")
                                                        || url.starts_with("http://")
                                                    {
                                                        cx.open_url(url);
                                                    }
                                                }),
                                        )
                                        .into_any_element()
                                } else {
                                    Editor::new(&self.response_editor)
                                        .readonly(true)
                                        .bordered(false)
                                        .h_full()
                                        .into_any_element()
                                },
                            ),
                        )
                        .into_any_element()
                } else {
                    div()
                        .flex_1()
                        .min_h_0()
                        .min_w_0()
                        .w_full()
                        .overflow_scrollbar()
                        .child(match self.resp_sub_tab {
                            ResponseSubTab::Body => unreachable!(),
                            ResponseSubTab::Headers => v_flex()
                            .min_w_0()
                            .p_3()
                            .gap_1()
                            .children(resp.headers.iter().map(|h| {
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .gap_3()
                                    .py_0p5()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_xs()
                                    .child(
                                        div()
                                            .w(px(144.0))
                                            .max_w(relative(0.45))
                                            .flex_shrink_0()
                                            .font_weight(FontWeight::MEDIUM)
                                            .truncate()
                                            .child(SharedString::from(h.key.clone())),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_color(cx.theme().muted_foreground)
                                            .truncate()
                                            .child(SharedString::from(h.value.clone())),
                                    )
                            }))
                            .into_any_element(),
                        ResponseSubTab::Cookies => v_flex()
                            .min_w_0()
                            .p_3()
                            .gap_1()
                            .children(resp.cookies.iter().map(|c| {
                                div()
                                    .min_w_0()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_xs()
                                    .py_1()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .truncate()
                                    .child(format!("{} (domain={}, path={})", c.name, c.domain, c.path))
                            }))
                            .into_any_element(),
                        ResponseSubTab::Tests => {
                            if resp.test_results.is_empty() {
                                div()
                                    .p_4()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("No test assertions ran for this request.")
                                    .into_any_element()
                            } else {
                                v_flex()
                                    .min_w_0()
                                    .p_3()
                                    .gap_1p5()
                                    .children(resp.test_results.iter().map(|t| {
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .gap_2()
                                            .items_center()
                                            .text_xs()
                                            .child(
                                                Icon::new(if t.passed {
                                                    LucideIcon::Check
                                                } else {
                                                    LucideIcon::X
                                                })
                                                .xsmall()
                                                .flex_shrink_0()
                                                .text_color(if t.passed {
                                                    cx.theme().success
                                                } else {
                                                    cx.theme().danger
                                                }),
                                            )
                                            .child(
                                                div()
                                                    .flex_shrink_0()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .child(SharedString::from(t.name.clone())),
                                            )
                                            .when_some(t.error.as_ref(), |el, e| {
                                                el.child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_color(cx.theme().danger)
                                                        .truncate()
                                                        .child(SharedString::from(e.clone())),
                                                )
                                            })
                                    }))
                                    .into_any_element()
                            }
                        }
                        ResponseSubTab::Console => v_flex()
                            .min_w_0()
                            .p_3()
                            .gap_1()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .children(resp.console_logs.iter().map(|c| {
                                div()
                                    .min_w_0()
                                    .py_0p5()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(SharedString::from(c.message.clone()))
                            }))
                            .into_any_element(),
                        ResponseSubTab::Timing => v_flex()
                            .min_w_0()
                            .p_3()
                            .gap_1p5()
                            .children([
                                ("TTFB", format!("{} ms", resp.timing.ttfb_ms)),
                                ("Download", format!("{} ms", resp.timing.download_ms)),
                                ("Total", format!("{} ms", resp.timing.total_ms)),
                                ("Protocol", resp.timing.http_version.clone()),
                                (
                                    "TLS",
                                    if resp.timing.tls_used {
                                        "Enabled".into()
                                    } else {
                                        "Plaintext".into()
                                    },
                                ),
                            ]
                            .into_iter()
                            .map(|(k, v)| {
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .gap_3()
                                    .py_0p5()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .text_xs()
                                    .child(
                                        div()
                                            .w_24()
                                            .flex_shrink_0()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(k),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .font_features(tabular_nums())
                                            .truncate()
                                            .child(v),
                                    )
                            }))
                            .into_any_element(),
                        ResponseSubTab::Examples => v_flex()
                            .min_w_0()
                            .p_3()
                            .gap_1p5()
                            .children(tab.request.examples.iter().map(|ex| {
                                let ex_color = if ex.status_code < 300 {
                                    cx.theme().success
                                } else if ex.status_code < 400 {
                                    cx.theme().info
                                } else if ex.status_code < 500 {
                                    cx.theme().warning
                                } else {
                                    cx.theme().danger
                                };
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .gap_3()
                                    .py_1()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .text_xs()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .font_features(tabular_nums())
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(ex_color)
                                            .child(ex.status_code.to_string()),
                                    )
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .truncate()
                                            .child(SharedString::from(ex.name.clone())),
                                    )
                            }))
                            .into_any_element(),
                    })
                    .into_any_element()
                },
            )
            .into_any_element()
    }
}

fn env_var_preview_for_key(env: &Environment, key: &str) -> Option<String> {
    let var = env
        .variables
        .iter()
        .rev()
        .find(|v| v.enabled && v.key == key)?;
    if var.secret || var.vault_ref.is_some() {
        return Some(SECRET_MASK.to_string());
    }
    if !var.value.is_empty() {
        return Some(var.value.clone());
    }
    if let Some(init) = &var.initial_value
        && !init.is_empty()
    {
        return Some(init.clone());
    }
    Some(String::new())
}

fn body_syntax_lang(spec: &BodySpec) -> &'static str {
    match spec {
        BodySpec::Raw { language, .. } => match language {
            RawBodyLanguage::Json => "json",
            RawBodyLanguage::Xml => "xml",
            RawBodyLanguage::Html => "html",
            RawBodyLanguage::Javascript => "javascript",
            RawBodyLanguage::Text => "text",
        },
        BodySpec::Graphql { .. } => "graphql",
        BodySpec::Grpc { .. } => "json",
        _ => "text",
    }
}

fn render_var_text(
    text: String,
    id_prefix: &str,
    vars: &VariableContext,
    cx: &Context<ApiRequestPaneView>,
) -> AnyElement {
    if !text.contains("{{") {
        return SharedString::from(text).into_any_element();
    }
    let spans = scan_template_var_spans(&text, vars);
    if spans.is_empty() {
        let runs = template_var_highlights(&text, vars, cx.theme().info, cx.theme().danger);
        return StyledText::new(text).with_highlights(runs).into_any_element();
    }
    let mut row = h_flex().items_center().min_w_0().overflow_hidden();
    let mut cursor = 0usize;
    for (idx, (range, resolved)) in spans.into_iter().enumerate() {
        if range.start > cursor {
            row = row.child(SharedString::from(text[cursor..range.start].to_string()));
        }
        let chip_text = text[range.start..range.end].to_string();
        let key = text[range.start + 2..range.end - 2].trim().to_string();
        let color = if resolved {
            cx.theme().info
        } else {
            cx.theme().danger
        };
        let key_click = key.clone();
        let key_hover = key.clone();
        row = row.child(
            div()
                .id(SharedString::from(format!("api-var-chip-{id_prefix}-{idx}-{key}")))
                .px_1()
                .rounded(cx.theme().radius)
                .bg(color.opacity(0.16))
                .text_color(color)
                .font_weight(FontWeight::MEDIUM)
                .flex_shrink_0()
                .on_mouse_move(cx.listener(move |this, ev: &MouseMoveEvent, window, cx| {
                    if let Some(p) = this.var_popover.as_mut() {
                        if p.key == key_hover {
                            p.dismiss_seq = p.dismiss_seq.wrapping_add(1);
                            return;
                        }
                        if p.dirty || p.env_picker_open {
                            return;
                        }
                    }
                    let bounds = Bounds::new(
                        point(ev.position.x, ev.position.y - px(8.0)),
                        gpui_kit::size(px(16.0), px(18.0)),
                    );
                    this.open_var_popover(key_hover.clone(), bounds, window, cx);
                }))
                .on_hover(cx.listener(|this, hovered: &bool, window, cx| {
                    if !*hovered {
                        this.schedule_var_popover_dismiss(window, cx);
                    }
                }))
                .on_mouse_down(
                    gpui_kit::MouseButton::Left,
                    cx.listener(move |this, ev: &MouseDownEvent, window, cx| {
                        let bounds = Bounds::new(
                            point(ev.position.x, ev.position.y - px(8.0)),
                            gpui_kit::size(px(16.0), px(18.0)),
                        );
                        this.open_var_popover(key_click.clone(), bounds, window, cx);
                        cx.stop_propagation();
                    }),
                )
                .child(SharedString::from(chip_text)),
        );
        cursor = range.end;
    }
    if cursor < text.len() {
        row = row.child(SharedString::from(text[cursor..].to_string()));
    }
    row.into_any_element()
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

impl Render for ApiRequestPaneView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.last_var_colors != Some((cx.theme().info, cx.theme().danger)) {
            self.sync_var_decorations(cx);
        }
        let Some(tab) = self.tabs.get(self.active_ix).cloned() else {
            return v_flex()
                .size_full()
                .p_6()
                .gap_3()
                .items_center()
                .justify_center()
                .child(render_empty_state(
                    "No request open",
                    Some("Select a request in the sidebar or create a new one."),
                ))
                .child(
                    Button::new("api-empty-new-req")
                        .outline()
                        .small()
                        .icon(Icon::new(LucideIcon::Plus).xsmall())
                        .label("New request")
                        .on_click(cx.listener(|_, _, _, cx| {
                            cx.emit(ApiRequestPaneEvent::NewRequestTab);
                        })),
                )
                .into_any_element();
        };

        let has_vars = tab.request.url.contains("{{");
        let resolved_url = if has_vars {
            self.vars
                .public_view()
                .interpolate(&tab.request.url)
                .ok()
                .map(|u| {
                    let s = qdx_core::sanitize_uri(&u);
                    if s == "[INVALID_OR_REDACTED_URI]" { u } else { s }
                })
        } else {
            None
        };
        let req_sub_ix = match self.req_sub_tab {
            RequestSubTab::Params => 0,
            RequestSubTab::Auth => 1,
            RequestSubTab::Headers => 2,
            RequestSubTab::Body => 3,
            RequestSubTab::PreRequest => 4,
            RequestSubTab::PostResponse => 5,
            RequestSubTab::Settings => 6,
            RequestSubTab::DbCheck => 7,
        };
        let is_ws = tab.request.protocol == ProtocolKind::Websocket;
        let is_sse = tab.request.protocol == ProtocolKind::Sse;

        v_flex()
            .size_full()
            .min_w_0()
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_2()
                    .py_1()
                    .gap_1()
                    .items_center()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().tab_bar)
                    .child(
                        h_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_1()
                            .overflow_x_scrollbar()
                            .children(self.tabs.iter().enumerate().map(|(ix, t)| {
                                let active = ix == self.active_ix;
                                h_flex()
                                    .id(SharedString::from(format!("api-tab-{ix}")))
                                    .flex_shrink_0()
                                    .px_2()
                                    .py_1()
                                    .gap_1p5()
                                    .items_center()
                                    .rounded(cx.theme().radius)
                                    .when(active, |s| s.bg(cx.theme().tab_active))
                                    .hover(|s| s.bg(cx.theme().list_hover))
                                    .on_click(cx.listener(move |_, _, _, cx| {
                                        cx.emit(ApiRequestPaneEvent::SelectTab(ix));
                                    }))
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(crate::api::method_color(
                                                &t.request.method,
                                                t.request.protocol,
                                                cx,
                                            ))
                                            .child(crate::api::method_short_label(
                                                &t.request.method,
                                                t.request.protocol,
                                            )),
                                    )
                                    .child(
                                        div()
                                            .min_w_0()
                                            .text_xs()
                                            .max_w_32()
                                            .truncate()
                                            .child(SharedString::from(format!(
                                                "{}{}",
                                                t.request.name,
                                                if t.dirty { " •" } else { "" }
                                            ))),
                                    )
                                    .child(
                                        Button::new(SharedString::from(format!("api-tab-close-{ix}")))
                                            .ghost()
                                            .xsmall()
                                            .flex_shrink_0()
                                            .icon(Icon::new(LucideIcon::X).xsmall())
                                            .tooltip("Close tab")
                                            .accessibility_label("Close tab")
                                            .on_click(cx.listener(move |_, _, _, cx| {
                                                cx.emit(ApiRequestPaneEvent::CloseTab(ix));
                                            })),
                                    )
                            })),
                    )
                    .child(
                        Button::new("api-tab-new")
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(Icon::new(LucideIcon::Plus).xsmall())
                            .tooltip("New request tab")
                            .accessibility_label("New request tab")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ApiRequestPaneEvent::NewRequestTab);
                            })),
                    ),
            )
            .when_some(tab.draft_rationale.as_ref(), |el, rationale| {
                el.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .px_3()
                        .pt_2()
                        .child(Alert::info("api-mcp-draft-banner", format!("MCP draft · {rationale}"))),
                )
            })
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .px_3()
                    .py_2()
                    .gap_x_1p5()
                    .gap_y_1p5()
                    .items_center()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child({
                        let is_http = tab.request.protocol == ProtocolKind::Http;
                        let current_method = tab.request.method.clone();
                        let m_text = if is_http {
                            current_method.as_str().to_string()
                        } else {
                            tab.request.protocol.label().to_string()
                        };
                        let m_color =
                            crate::api::method_color(&current_method, tab.request.protocol, cx);
                        let btn = Button::new("api-method-btn")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .tooltip(if is_http {
                                "Select HTTP method"
                            } else {
                                "Protocol"
                            })
                            .accessibility_label(format!("HTTP method {m_text}"))
                            .child(
                                h_flex()
                                    .gap_1()
                                    .items_center()
                                    .child(
                                        div()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .text_color(m_color)
                                            .child(m_text),
                                    )
                                    .when(is_http, |row| {
                                        row.child(
                                            Icon::new(LucideIcon::ChevronDown)
                                                .xsmall()
                                                .text_color(cx.theme().muted_foreground),
                                        )
                                    }),
                            );
                        if is_http {
                            let view = cx.entity();
                            let methods = [
                                HttpMethod::Get,
                                HttpMethod::Post,
                                HttpMethod::Put,
                                HttpMethod::Patch,
                                HttpMethod::Delete,
                                HttpMethod::Head,
                                HttpMethod::Options,
                            ];
                            btn.dropdown_menu(move |mut menu, _, _| {
                                for method in &methods {
                                    let is_selected = *method == current_method;
                                    let label_method = method.clone();
                                    let selected_method = method.clone();
                                    let view = view.clone();
                                    menu = menu.item(
                                        PopupMenuItem::element(move |_, cx| {
                                            let color = crate::api::method_color(
                                                &label_method,
                                                ProtocolKind::Http,
                                                cx,
                                            );
                                            div()
                                                .font_family(cx.theme().mono_font_family.clone())
                                                .font_weight(FontWeight::SEMIBOLD)
                                                .text_xs()
                                                .text_color(color)
                                                .child(label_method.as_str().to_string())
                                        })
                                        .checked(is_selected)
                                        .on_click(move |_, _, cx| {
                                            let m = selected_method.clone();
                                            view.update(cx, |pane, cx| {
                                                pane.set_method(m, cx);
                                            });
                                        }),
                                    );
                                }
                                menu
                            })
                            .into_any_element()
                        } else {
                            btn.into_any_element()
                        }
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(160.0))
                            .font_family(cx.theme().mono_font_family.clone())
                            .on_mouse_move(cx.listener(|this, ev: &MouseMoveEvent, window, cx| {
                                let url = this.url_input.read(cx).value().to_string();
                                if !url.contains("{{") {
                                    this.schedule_var_popover_dismiss(window, cx);
                                    return;
                                }
                                let candidates: Vec<(String, Bounds<Pixels>)> = {
                                    let input = this.url_input.read(cx);
                                    scan_template_var_spans(&url, &this.vars)
                                        .into_iter()
                                        .filter_map(|(r, _)| {
                                            let b = input.range_to_bounds(&r)?;
                                            let key = url[r.start + 2..r.end - 2].trim().to_string();
                                            Some((key, b))
                                        })
                                        .collect()
                                };
                                this.handle_template_hover_candidates(
                                    candidates,
                                    ev.position,
                                    window,
                                    cx,
                                );
                            }))
                            .child(Textarea::new(&self.url_input).small().h(px(28.0))),
                    )
                    .child(if is_ws {
                        if tab.ws_connected {
                            Button::new("api-ws-disconnect")
                                .danger()
                                .small()
                                .flex_shrink_0()
                                .label("Disconnect")
                                .on_click(cx.listener(|_, _, _, cx| {
                                    cx.emit(ApiRequestPaneEvent::WsDisconnect);
                                }))
                        } else {
                            let url = tab.request.url.clone();
                            Button::new("api-ws-connect")
                                .primary()
                                .small()
                                .flex_shrink_0()
                                .label("Connect")
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.emit(ApiRequestPaneEvent::WsConnect(url.clone()));
                                }))
                        }
                    } else if is_sse {
                        if tab.sse_connected {
                            Button::new("api-sse-stop")
                                .danger()
                                .small()
                                .flex_shrink_0()
                                .label("Disconnect")
                                .on_click(cx.listener(|_, _, _, cx| {
                                    cx.emit(ApiRequestPaneEvent::SseDisconnect);
                                }))
                        } else {
                            let url = tab.request.url.clone();
                            Button::new("api-sse-start")
                                .primary()
                                .small()
                                .flex_shrink_0()
                                .label("Stream")
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.emit(ApiRequestPaneEvent::SseConnect(url.clone()));
                                }))
                        }
                    } else {
                        let req_send = tab.request.clone();
                        Button::new("api-send-btn")
                            .primary()
                            .small()
                            .flex_shrink_0()
                            .disabled(tab.loading)
                            .icon(Icon::new(LucideIcon::Send).xsmall())
                            .tooltip("Send request (⌘↵)")
                            .label(if tab.loading { "Sending…" } else { "Send" })
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.emit(ApiRequestPaneEvent::SendRequest(req_send.clone()));
                            }))
                    })
                    .child({
                        let req_save = tab.request.clone();
                        Button::new("api-save-btn")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .icon(Icon::new(LucideIcon::Save).xsmall())
                            .tooltip("Save request (⌘S)")
                            .accessibility_label("Save request")
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.emit(ApiRequestPaneEvent::SaveRequest(req_save.clone()));
                            }))
                    })
                    .child({
                        let req_load = tab.request.clone();
                        Button::new("api-load-btn")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .tooltip("Open load test view for this request")
                            .label("Load…")
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.emit(ApiRequestPaneEvent::OpenLoadTest(req_load.clone()));
                            }))
                    }),
            )
            .when_some(resolved_url, |el, preview| {
                let full = format!("→ {preview}");
                el.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .px_3()
                        .py_1()
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().group_box)
                        .font_family(cx.theme().mono_font_family.clone())
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .truncate()
                        .child(render_var_text(full, "url-preview", &self.vars, cx)),
                )
            })
            .child(
                div().flex_1().min_h_0().min_w_0().w_full().child(
                    v_resizable("api-request-split")
                        .with_state(&self.split_state)
                        .child(
                            resizable_panel().size(px(230.0)).size_range(px(120.0)..px(460.0)).child(
                                v_flex()
                                    .size_full()
                                    .min_w_0()
                                    .child(
                                        TabBar::new("api-req-subtabs")
                                            .underline()
                                            .xsmall()
                                            .menu(true)
                                            .w_full()
                                            .min_w_0()
                                            .px_2()
                                            .selected_index(req_sub_ix)
                                            .child(Tab::new().label(format!(
                                                "Params ({})",
                                                tab.request.params.len()
                                            )))
                                            .child(Tab::new().label("Auth"))
                                            .child(Tab::new().label(format!(
                                                "Headers ({})",
                                                tab.request.headers.len()
                                            )))
                                            .child(Tab::new().label("Body"))
                                            .child(Tab::new().label("Pre-request"))
                                            .child(Tab::new().label("Post-response"))
                                            .child(Tab::new().label("Settings"))
                                            .child(Tab::new().label("DB check"))
                                            .on_click(cx.listener(|this, ix, _, cx| {
                                                this.req_sub_tab = match *ix {
                                                    0 => RequestSubTab::Params,
                                                    1 => RequestSubTab::Auth,
                                                    2 => RequestSubTab::Headers,
                                                    3 => RequestSubTab::Body,
                                                    4 => RequestSubTab::PreRequest,
                                                    5 => RequestSubTab::PostResponse,
                                                    6 => RequestSubTab::Settings,
                                                    _ => RequestSubTab::DbCheck,
                                                };
                                                cx.emit(ApiRequestPaneEvent::UiPrefsChanged);
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        if matches!(
                                            self.req_sub_tab,
                                            RequestSubTab::Body
                                                | RequestSubTab::PreRequest
                                                | RequestSubTab::PostResponse
                                        ) {
                                            match self.req_sub_tab {
                                                RequestSubTab::Body => {
                                                    let is_raw_or_none = matches!(
                                                        tab.request.body,
                                                        BodySpec::Raw { .. } | BodySpec::None
                                                    );
                                                    let body_lang_ix = match &tab.request.body {
                                                        BodySpec::Raw { language, .. } => {
                                                            match language {
                                                                RawBodyLanguage::Xml => 1,
                                                                RawBodyLanguage::Html => 2,
                                                                RawBodyLanguage::Javascript => 3,
                                                                RawBodyLanguage::Text => 4,
                                                                RawBodyLanguage::Json => 0,
                                                            }
                                                        }
                                                        _ => 0,
                                                    };
                                                    let body_label = match &tab.request.body {
                                                        BodySpec::Graphql { .. } => "GraphQL",
                                                        BodySpec::Grpc { .. } => "gRPC (JSON)",
                                                        _ => "",
                                                    };
                                                    v_flex()
                                                        .flex_1()
                                                        .min_h_0()
                                                        .min_w_0()
                                                        .w_full()
                                                        .child(
                                                            h_flex()
                                                                .w_full()
                                                                .min_w_0()
                                                                .flex_wrap()
                                                                .px_2()
                                                                .py_1()
                                                                .gap_x_2()
                                                                .gap_y_1()
                                                                .items_center()
                                                                .justify_between()
                                                                .border_b_1()
                                                                .border_color(cx.theme().border)
                                                                .child(if is_raw_or_none {
                                                                    TabBar::new("api-req-body-lang")
                                                                        .segmented()
                                                                        .xsmall()
                                                                        .menu(true)
                                                                        .min_w_0()
                                                                        .selected_index(body_lang_ix)
                                                                        .child(Tab::new().label("JSON"))
                                                                        .child(Tab::new().label("XML"))
                                                                        .child(Tab::new().label("HTML"))
                                                                        .child(Tab::new().label("JS"))
                                                                        .child(Tab::new().label("Text"))
                                                                        .on_click(cx.listener(
                                                                            |this, ix, _, cx| {
                                                                                let lang = match *ix {
                                                                                    1 => RawBodyLanguage::Xml,
                                                                                    2 => RawBodyLanguage::Html,
                                                                                    3 => RawBodyLanguage::Javascript,
                                                                                    4 => RawBodyLanguage::Text,
                                                                                    _ => RawBodyLanguage::Json,
                                                                                };
                                                                                let hl = match lang {
                                                                                    RawBodyLanguage::Xml => "xml",
                                                                                    RawBodyLanguage::Html => "html",
                                                                                    RawBodyLanguage::Javascript => "javascript",
                                                                                    RawBodyLanguage::Text => "text",
                                                                                    RawBodyLanguage::Json => "json",
                                                                                };
                                                                                if let Some(t) = this.tabs.get_mut(this.active_ix) {
                                                                                    let content = match &t.request.body {
                                                                                        BodySpec::Raw { content, .. } => content.clone(),
                                                                                        _ => this.body_editor.read(cx).value().to_string(),
                                                                                    };
                                                                                    t.request.body = BodySpec::Raw {
                                                                                        content,
                                                                                        language: lang,
                                                                                    };
                                                                                    t.dirty = true;
                                                                                    cx.emit(ApiRequestPaneEvent::RequestChanged(t.request.clone()));
                                                                                }
                                                                                this.body_editor.update(cx, |s, cx| {
                                                                                    s.set_highlighter(hl, cx);
                                                                                });
                                                                                cx.notify();
                                                                            },
                                                                        ))
                                                                        .into_any_element()
                                                                } else {
                                                                    div()
                                                                        .text_xs()
                                                                        .text_color(cx.theme().muted_foreground)
                                                                        .child(body_label)
                                                                        .into_any_element()
                                                                })
                                                                .child(
                                                                    Button::new("api-req-body-format")
                                                                        .ghost()
                                                                        .xsmall()
                                                                        .flex_shrink_0()
                                                                        .label("Format")
                                                                        .tooltip("Format request body")
                                                                        .on_click(cx.listener(
                                                                            |this, _, window, cx| {
                                                                                let raw = this.body_editor.read(cx).value().to_string();
                                                                                let fmt = this
                                                                                    .tabs
                                                                                    .get(this.active_ix)
                                                                                    .map(|t| match &t.request.body {
                                                                                        BodySpec::Raw { language: RawBodyLanguage::Xml, .. } => ResponseFormat::Xml,
                                                                                        BodySpec::Raw { language: RawBodyLanguage::Html, .. } => ResponseFormat::Html,
                                                                                        BodySpec::Raw { language: RawBodyLanguage::Text, .. } => ResponseFormat::Text,
                                                                                        BodySpec::Raw { language: RawBodyLanguage::Javascript, .. } => ResponseFormat::JavaScript,
                                                                                        _ => ResponseFormat::Json,
                                                                                    })
                                                                                    .unwrap_or(ResponseFormat::Json);
                                                                                let formatted = pretty_format_body(&raw, fmt);
                                                                                if formatted != raw {
                                                                                    this.suppress_sync = true;
                                                                                    this.body_editor.update(cx, |s, cx| {
                                                                                        s.set_value(formatted.clone(), window, cx);
                                                                                    });
                                                                                    this.suppress_sync = false;
                                                                                    if let Some(t) = this.tabs.get_mut(this.active_ix) {
                                                                                        match &mut t.request.body {
                                                                                            BodySpec::Raw { content, .. } => *content = formatted,
                                                                                            BodySpec::Grpc { payload_json, .. } => *payload_json = formatted,
                                                                                            _ => {}
                                                                                        }
                                                                                        t.dirty = true;
                                                                                        cx.emit(ApiRequestPaneEvent::RequestChanged(t.request.clone()));
                                                                                    }
                                                                                    this.sync_var_decorations(cx);
                                                                                    cx.notify();
                                                                                }
                                                                            },
                                                                        )),
                                                                ),
                                                        )
                                                        .child(
                                                            div()
                                                                .flex_1()
                                                                .min_h_0()
                                                                .min_w_0()
                                                                .w_full()
                                                                .on_mouse_move(cx.listener(
                                                                    |this, ev: &MouseMoveEvent, window, cx| {
                                                                        let text = this
                                                                            .body_editor
                                                                            .read(cx)
                                                                            .value()
                                                                            .to_string();
                                                                        if !text.contains("{{") {
                                                                            this.schedule_var_popover_dismiss(window, cx);
                                                                            return;
                                                                        }
                                                                        let candidates: Vec<(String, Bounds<Pixels>)> = {
                                                                            let editor = this.body_editor.read(cx);
                                                                            scan_template_var_spans(&text, &this.vars)
                                                                                .into_iter()
                                                                                .filter_map(|(r, _)| {
                                                                                    let b = editor.range_to_bounds(&r)?;
                                                                                    let key = text[r.start + 2..r.end - 2]
                                                                                        .trim()
                                                                                        .to_string();
                                                                                    Some((key, b))
                                                                                })
                                                                                .collect()
                                                                        };
                                                                        this.handle_template_hover_candidates(
                                                                            candidates,
                                                                            ev.position,
                                                                            window,
                                                                            cx,
                                                                        );
                                                                    },
                                                                ))
                                                                .child(
                                                                    Editor::new(&self.body_editor)
                                                                        .bordered(false)
                                                                        .h_full(),
                                                                ),
                                                        )
                                                        .into_any_element()
                                                }
                                                RequestSubTab::PreRequest => div()
                                                    .flex_1()
                                                    .min_h_0()
                                                    .min_w_0()
                                                    .w_full()
                                                    .child(
                                                        Editor::new(&self.pre_editor)
                                                            .bordered(false)
                                                            .h_full(),
                                                    )
                                                    .into_any_element(),
                                                RequestSubTab::PostResponse => div()
                                                    .flex_1()
                                                    .min_h_0()
                                                    .min_w_0()
                                                    .w_full()
                                                    .child(
                                                        Editor::new(&self.post_editor)
                                                            .bordered(false)
                                                            .h_full(),
                                                    )
                                                    .into_any_element(),
                                                _ => unreachable!(),
                                            }
                                        } else {
                                            div()
                                                .flex_1()
                                                .min_h_0()
                                                .min_w_0()
                                                .w_full()
                                                .overflow_y_scrollbar()
                                                .child(match self.req_sub_tab {
                                                    RequestSubTab::Params => self
                                                        .render_kv_editor(
                                                            true,
                                                            &tab.request.params,
                                                            cx,
                                                        )
                                                        .into_any_element(),
                                                    RequestSubTab::Auth => self
                                                        .render_auth_editor(&tab.request.auth, cx)
                                                        .into_any_element(),
                                                    RequestSubTab::Headers => self
                                                        .render_kv_editor(
                                                            false,
                                                            &tab.request.headers,
                                                            cx,
                                                        )
                                                        .into_any_element(),
                                                    RequestSubTab::Settings => v_flex()
                                                    .min_w_0()
                                                    .p_3()
                                                    .gap_2()
                                                    .child(
                                                        Checkbox::new("api-set-tls")
                                                            .checked(tab.request.settings.verify_tls)
                                                            .label("Verify TLS certificates")
                                                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                                                if let Some(t) = this.tabs.get_mut(this.active_ix) {
                                                                    t.request.settings.verify_tls = *v;
                                                                    t.dirty = true;
                                                                    cx.emit(ApiRequestPaneEvent::RequestChanged(t.request.clone()));
                                                                    cx.notify();
                                                                }
                                                            })),
                                                    )
                                                    .child(
                                                        Checkbox::new("api-set-redir")
                                                            .checked(tab.request.settings.follow_redirects)
                                                            .label("Follow redirects (strips auth/cookies cross-origin)")
                                                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                                                if let Some(t) = this.tabs.get_mut(this.active_ix) {
                                                                    t.request.settings.follow_redirects = *v;
                                                                    t.dirty = true;
                                                                    cx.emit(ApiRequestPaneEvent::RequestChanged(t.request.clone()));
                                                                    cx.notify();
                                                                }
                                                            })),
                                                    )
                                                    .child(
                                                        Checkbox::new("api-set-jar")
                                                            .checked(tab.request.settings.use_cookie_jar)
                                                            .label("Use cookie jar")
                                                            .on_click(cx.listener(|this, v: &bool, _, cx| {
                                                                if let Some(t) = this.tabs.get_mut(this.active_ix) {
                                                                    t.request.settings.use_cookie_jar = *v;
                                                                    t.dirty = true;
                                                                    cx.emit(ApiRequestPaneEvent::RequestChanged(t.request.clone()));
                                                                    cx.notify();
                                                                }
                                                            })),
                                                    )
                                                    .into_any_element(),
                                                RequestSubTab::DbCheck => v_flex()
                                                    .min_w_0()
                                                    .p_3()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(cx.theme().muted_foreground)
                                                            .child("Read-only SQL assertion executed against a configured qdx profile after this request."),
                                                    )
                                                    .child(div().w_full().min_w_0().child(Input::new(&self.db_profile_input).small()))
                                                    .child(div().w_full().min_w_0().child(Input::new(&self.db_query_input).small()))
                                                    .child(
                                                        h_flex().child(
                                                            Button::new("api-db-assert-add")
                                                                .outline()
                                                                .xsmall()
                                                                .flex_shrink_0()
                                                                .label("Add DB assertion")
                                                                .on_click(cx.listener(|this, _, _, cx| {
                                                                    let prof = this.db_profile_input.read(cx).value().trim().to_string();
                                                                    let query = this.db_query_input.read(cx).value().trim().to_string();
                                                                    if prof.is_empty() || query.is_empty() {
                                                                        return;
                                                                    }
                                                                    if let Some(t) = this.tabs.get_mut(this.active_ix) {
                                                                        t.request.db_assertions.push(DbAssertionSpec {
                                                                            label: format!("{prof}: assertion"),
                                                                            profile_name: prof,
                                                                            query,
                                                                            ..DbAssertionSpec::default()
                                                                        });
                                                                        t.dirty = true;
                                                                        cx.emit(ApiRequestPaneEvent::RequestChanged(t.request.clone()));
                                                                        cx.notify();
                                                                    }
                                                                })),
                                                        ),
                                                    )
                                                    .children(tab.request.db_assertions.iter().map(|a| {
                                                        div()
                                                            .min_w_0()
                                                            .truncate()
                                                            .text_xs()
                                                            .font_family(cx.theme().mono_font_family.clone())
                                                            .child(format!("[{}] {}", a.profile_name, a.query))
                                                    }))
                                                    .into_any_element(),
                                                    _ => unreachable!(),
                                                })
                                                .into_any_element()
                                        },
                                    ),
                            ),
                        )
                        .child(resizable_panel().child(if is_ws {
                            v_flex()
                                .size_full()
                                .min_w_0()
                                .p_3()
                                .gap_2()
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .gap_2()
                                        .child(div().flex_1().min_w_0().child(Input::new(&self.ws_msg_input).small()))
                                        .child(
                                            Button::new("api-ws-send")
                                                .outline()
                                                .small()
                                                .flex_shrink_0()
                                                .disabled(!tab.ws_connected)
                                                .label("Send message")
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let msg = this.ws_msg_input.read(cx).value().to_string();
                                                    cx.emit(ApiRequestPaneEvent::WsSend(msg));
                                                })),
                                        ),
                                )
                                .child(
                                    div().flex_1().min_h_0().min_w_0().overflow_y_scrollbar().child(
                                        if tab.ws_messages.is_empty() {
                                            render_empty_state(
                                                "No messages yet",
                                                Some("Connect to a WebSocket endpoint to send and inspect messages."),
                                            )
                                            .into_any_element()
                                        } else {
                                            v_flex()
                                                .min_w_0()
                                                .gap_1()
                                                .children(tab.ws_messages.iter().map(|m| {
                                                    div()
                                                        .min_w_0()
                                                        .font_family(cx.theme().mono_font_family.clone())
                                                        .text_xs()
                                                        .child(SharedString::from(m.payload.clone()))
                                                }))
                                                .into_any_element()
                                        },
                                    ),
                                )
                                .into_any_element()
                        } else if is_sse {
                            div()
                                .size_full()
                                .min_w_0()
                                .p_3()
                                .overflow_y_scrollbar()
                                .child(if tab.sse_events.is_empty() {
                                    render_empty_state(
                                        "No events yet",
                                        Some("Start streaming an SSE endpoint to inspect incoming events."),
                                    )
                                    .into_any_element()
                                } else {
                                    v_flex()
                                        .min_w_0()
                                        .gap_1()
                                        .children(tab.sse_events.iter().map(|ev| {
                                            div()
                                                .min_w_0()
                                                .font_family(cx.theme().mono_font_family.clone())
                                                .text_xs()
                                                .child(SharedString::from(format!(
                                                    "{}: {}",
                                                    ev.event.as_deref().unwrap_or("message"),
                                                    ev.data
                                                )))
                                        }))
                                        .into_any_element()
                                })
                                .into_any_element()
                        } else {
                            self.render_response(&tab, cx).into_any_element()
                        })),
                ),
            )
            .when_some(self.var_popover.clone(), |root, pop| {
                root.child(self.render_var_popover(pop, cx))
            })
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_api::model::EnvVariable;

    #[test]
    fn env_var_preview_handles_precedence_secrets_and_fallbacks() {
        let env = Environment {
            name: "dev".into(),
            variables: vec![
                EnvVariable::plain("host", "old.example.com"),
                EnvVariable::plain("host", "new.example.com"),
                EnvVariable {
                    key: "host".into(),
                    value: "disabled.example.com".into(),
                    enabled: false,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "from_init".into(),
                    value: String::new(),
                    initial_value: Some("init.example.com".into()),
                    enabled: true,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "empty_val".into(),
                    value: String::new(),
                    enabled: true,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "api_key".into(),
                    value: "super-secret".into(),
                    secret: true,
                    enabled: true,
                    ..EnvVariable::default()
                },
                EnvVariable {
                    key: "vault_key".into(),
                    value: "should-not-leak".into(),
                    vault_ref: Some("api:env:1:var:vault_key".into()),
                    enabled: true,
                    ..EnvVariable::default()
                },
            ],
            ..Environment::default()
        };

        assert_eq!(
            env_var_preview_for_key(&env, "host"),
            Some("new.example.com".to_string())
        );
        assert_eq!(
            env_var_preview_for_key(&env, "from_init"),
            Some("init.example.com".to_string())
        );
        assert_eq!(
            env_var_preview_for_key(&env, "empty_val"),
            Some(String::new())
        );
        assert_eq!(
            env_var_preview_for_key(&env, "api_key"),
            Some(SECRET_MASK.to_string())
        );
        assert_eq!(
            env_var_preview_for_key(&env, "vault_key"),
            Some(SECRET_MASK.to_string())
        );
        assert_eq!(env_var_preview_for_key(&env, "missing"), None);
    }
}
