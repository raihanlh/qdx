use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Editor, EditorState, Input, InputEvent, InputState},
    resizable::{ResizableState, resizable_panel, v_resizable},
    scroll::ScrollableElement as _,
    spinner::Spinner,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, Entity, EventEmitter, FontWeight, InteractiveElement as _,
    IntoElement, ParentElement as _, Render, SharedString, StatefulInteractiveElement as _,
    Styled as _, Subscription, Window, div, prelude::FluentBuilder as _, px,
};
use qdx_api::import::{is_curl_command, parse_curl};
use qdx_api::model::{
    ApiRequestSpec, ApiResponse, AuthConfig, BodySpec, DbAssertionSpec, HttpMethod, KeyValueRow,
    ProtocolKind, RawBodyLanguage,
};
use qdx_api::protocols::{SseEvent, WsMessageEntry};
use qdx_api::vars::VariableContext;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;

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
    req_sub_tab: RequestSubTab,
    resp_sub_tab: ResponseSubTab,
    pretty_body: bool,
    suppress_sync: bool,

    url_input: Entity<InputState>,
    body_editor: Entity<EditorState>,
    pre_editor: Entity<EditorState>,
    post_editor: Entity<EditorState>,
    auth_token_input: Entity<InputState>,
    auth_user_input: Entity<InputState>,
    kv_key_input: Entity<InputState>,
    kv_val_input: Entity<InputState>,
    ws_msg_input: Entity<InputState>,
    db_profile_input: Entity<InputState>,
    db_query_input: Entity<InputState>,
    split_state: Entity<ResizableState>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ApiRequestPaneEvent> for ApiRequestPaneView {}

impl ApiRequestPaneView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let url_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("https://{{baseUrl}}/v1/orders  (or paste a curl command)")
        });
        let body_editor = cx.new(|cx| EditorState::new(window, cx));
        let pre_editor = cx.new(|cx| EditorState::new(window, cx));
        let post_editor = cx.new(|cx| EditorState::new(window, cx));
        let auth_token_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Token / password / API key (supports {{var}})")
                .masked(true)
        });
        let auth_user_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Username or header name"));
        let kv_key_input = cx.new(|cx| InputState::new(window, cx).placeholder("Key"));
        let kv_val_input = cx.new(|cx| InputState::new(window, cx).placeholder("Value"));
        let ws_msg_input = cx.new(|cx| InputState::new(window, cx).placeholder("Message payload…"));
        let db_profile_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("qdx profile name"));
        let db_query_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("SELECT count(*) FROM orders WHERE id = 1")
        });
        let split_state = cx.new(|_| ResizableState::default());

        let mut subs = Vec::new();
        subs.push(cx.subscribe_in(
            &url_input,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if this.suppress_sync || !matches!(event, InputEvent::Change) {
                    return;
                }
                let val = state.read(cx).value().to_string();
                if is_curl_command(&val)
                    && let Ok(parsed) = parse_curl(&val)
                {
                    cx.emit(ApiRequestPaneEvent::CurlPasted(parsed));
                    return;
                }
                if let Some(tab) = this.tabs.get_mut(this.active_ix) {
                    tab.request.url = val;
                    tab.dirty = true;
                    cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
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

        Self {
            tabs: Vec::new(),
            active_ix: 0,
            vars: VariableContext::default(),
            req_sub_tab: RequestSubTab::Body,
            resp_sub_tab: ResponseSubTab::Body,
            pretty_body: true,
            suppress_sync: false,
            url_input,
            body_editor,
            pre_editor,
            post_editor,
            auth_token_input,
            auth_user_input,
            kv_key_input,
            kv_val_input,
            ws_msg_input,
            db_profile_input,
            db_query_input,
            split_state,
            _subscriptions: subs,
        }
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
        self.tabs = tabs;
        self.active_ix = active_ix.min(self.tabs.len().saturating_sub(1));
        self.vars = vars;
        let next_id = self.tabs.get(self.active_ix).map(|t| t.id);

        if prev_id != next_id
            && let Some(tab) = self.tabs.get(self.active_ix)
        {
            self.suppress_sync = true;
            let url = tab.request.url.clone();
            let body = match &tab.request.body {
                BodySpec::Raw { content, .. } => content.clone(),
                BodySpec::Graphql { query, .. } => query.clone(),
                BodySpec::Grpc { payload_json, .. } => payload_json.clone(),
                _ => String::new(),
            };
            let pre = tab.request.scripts.pre_request.clone();
            let post = tab.request.scripts.post_response.clone();
            self.url_input.update(cx, |s, cx| s.set_value(url, window, cx));
            self.body_editor
                .update(cx, |s, cx| s.set_value(body, window, cx));
            self.pre_editor
                .update(cx, |s, cx| s.set_value(pre, window, cx));
            self.post_editor
                .update(cx, |s, cx| s.set_value(post, window, cx));
            self.suppress_sync = false;
        }
        cx.notify();
    }

    fn cycle_method(&mut self, cx: &mut Context<Self>) {
        if let Some(tab) = self.tabs.get_mut(self.active_ix) {
            tab.request.method = match tab.request.method {
                HttpMethod::Get => HttpMethod::Post,
                HttpMethod::Post => HttpMethod::Put,
                HttpMethod::Put => HttpMethod::Patch,
                HttpMethod::Patch => HttpMethod::Delete,
                HttpMethod::Delete => HttpMethod::Head,
                HttpMethod::Head => HttpMethod::Options,
                _ => HttpMethod::Get,
            };
            tab.dirty = true;
            cx.emit(ApiRequestPaneEvent::RequestChanged(tab.request.clone()));
            cx.notify();
        }
    }

    fn render_kv_editor(
        &mut self,
        is_params: bool,
        rows: &[KeyValueRow],
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        v_flex()
            .w_full()
            .p_3()
            .gap_1p5()
            .children(rows.iter().enumerate().map(|(ix, r)| {
                let key = r.key.clone();
                let val = r.value.clone();
                let enabled = r.enabled;
                h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .items_center()
                    .py_0p5()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        Checkbox::new(SharedString::from(format!(
                            "api-kv-{}-{ix}",
                            if is_params { "p" } else { "h" }
                        )))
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
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .truncate()
                            .child(SharedString::from(key)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .truncate()
                            .child(SharedString::from(val)),
                    )
                    .child(
                        Button::new(SharedString::from(format!(
                            "api-kv-del-{}-{ix}",
                            if is_params { "p" } else { "h" }
                        )))
                        .ghost()
                        .xsmall()
                        .flex_shrink_0()
                        .icon(Icon::new(LucideIcon::X).xsmall())
                        .tooltip("Remove row")
                        .accessibility_label("Remove row")
                        .on_click(cx.listener(move |this, _, _, cx| {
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
                    .pt_2()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.kv_key_input).xsmall()))
                    .child(div().flex_1().min_w_0().child(Input::new(&self.kv_val_input).xsmall()))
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
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .overflow_scrollbar()
                    .child(match self.resp_sub_tab {
                        ResponseSubTab::Body => {
                            let body_display = if self.pretty_body {
                                serde_json::from_str::<serde_json::Value>(&resp.body_text)
                                    .ok()
                                    .and_then(|v| serde_json::to_string_pretty(&v).ok())
                                    .unwrap_or_else(|| resp.body_text.clone())
                            } else {
                                resp.body_text.clone()
                            };
                            v_flex()
                                .min_w_0()
                                .p_3()
                                .gap_2()
                                .child(
                                    h_flex()
                                        .justify_end()
                                        .child(
                                            TabBar::new("api-body-pretty")
                                                .segmented()
                                                .xsmall()
                                                .selected_index(usize::from(!self.pretty_body))
                                                .child(Tab::new().label("Pretty"))
                                                .child(Tab::new().label("Raw"))
                                                .on_click(cx.listener(|this, ix, _, cx| {
                                                    this.pretty_body = *ix == 0;
                                                    cx.notify();
                                                })),
                                        ),
                                )
                                .child(
                                    div()
                                        .min_w_0()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .text_xs()
                                        .child(SharedString::from(body_display)),
                                )
                                .into_any_element()
                        }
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
                                            .w_40()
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
                    }),
            )
            .into_any_element()
    }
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
                                            .text_color(cx.theme().muted_foreground)
                                            .child(t.request.method.short_label().to_string()),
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
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(
                        Button::new("api-method-btn")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .tooltip("Cycle HTTP method")
                            .label(if tab.request.protocol == ProtocolKind::Http {
                                tab.request.method.as_str().to_string()
                            } else {
                                tab.request.protocol.label().to_string()
                            })
                            .on_click(cx.listener(|this, _, _, cx| this.cycle_method(cx))),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .child(Input::new(&self.url_input).small()),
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
                        .child(format!("→ {preview}")),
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
                                                cx.notify();
                                            })),
                                    )
                                    .child(
                                        div().flex_1().min_h_0().min_w_0().w_full().overflow_y_scrollbar().child(
                                            match self.req_sub_tab {
                                                RequestSubTab::Params => self
                                                    .render_kv_editor(true, &tab.request.params, cx)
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
                                                RequestSubTab::Body => div()
                                                    .size_full()
                                                    .p_2()
                                                    .child(Editor::new(&self.body_editor).h_full())
                                                    .into_any_element(),
                                                RequestSubTab::PreRequest => div()
                                                    .size_full()
                                                    .p_2()
                                                    .child(Editor::new(&self.pre_editor).h_full())
                                                    .into_any_element(),
                                                RequestSubTab::PostResponse => div()
                                                    .size_full()
                                                    .p_2()
                                                    .child(Editor::new(&self.post_editor).h_full())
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
                                            },
                                        ),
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
            .into_any_element()
    }
}
