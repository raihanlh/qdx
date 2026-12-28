use std::collections::BTreeSet;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Editor, EditorState, Input, InputEvent, InputState},
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    AppContext as _, ClipboardItem, Context, Entity, EventEmitter, FontWeight, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, Subscription, Window, div,
    prelude::FluentBuilder as _,
};
use qdx_api::codegen::generate_snippet;
use qdx_api::model::{
    ApiRequestSpec, ApiResponse, AuthConfig, BodySpec, CodegenLanguage, VariableScope,
};
use qdx_api::vars::{SECRET_MASK, VariableContext};

use crate::api::request_pane::VariableWriteScope;
use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::syntax::qdx_highlighter_factory;

#[derive(Debug, Clone)]
pub enum ApiInspectorEvent {
    UpdateVariable {
        key: String,
        value: String,
        scope: VariableWriteScope,
        secret: bool,
    },
    UiPrefsChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum InspectorTab {
    #[default]
    Variables,
    Code,
    Timing,
}

/// Right-hand inspector drawer for the API workbench showing resolved
/// variables (with secret reveal), code snippet generators, and phase timing.
pub struct ApiInspectorView {
    active_tab: InspectorTab,
    request: Option<ApiRequestSpec>,
    effective_auth: AuthConfig,
    vars: VariableContext,
    response: Option<ApiResponse>,
    code_lang: CodegenLanguage,
    code_editor: Entity<EditorState>,
    code_soft_wrap: bool,
    cached_snippet: String,
    mask_secrets: bool,
    revealed_keys: BTreeSet<String>,
    copied_recently: bool,
    has_active_env: bool,
    has_collection: bool,
    editing_var: Option<(String, VariableWriteScope, bool)>,
    edit_input: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ApiInspectorEvent> for ApiInspectorView {}

impl ApiInspectorView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let hl_factory = qdx_highlighter_factory();
        let code_editor = cx.new(|cx| {
            let mut s = EditorState::new(window, cx)
                .line_number(false)
                .soft_wrap(true);
            s.set_highlighter_factory(hl_factory, cx);
            s.set_highlighter("shell", cx);
            s
        });
        let edit_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Enter value…"));
        let edit_sub = cx.subscribe_in(&edit_input, window, |this, _, event: &InputEvent, _, cx| {
            if matches!(event, InputEvent::PressEnter { .. }) {
                this.commit_var_edit(cx);
            }
        });
        Self {
            active_tab: InspectorTab::Variables,
            request: None,
            effective_auth: AuthConfig::NoAuth,
            vars: VariableContext::default(),
            response: None,
            code_lang: CodegenLanguage::Curl,
            code_editor,
            code_soft_wrap: true,
            cached_snippet: String::new(),
            mask_secrets: true,
            revealed_keys: BTreeSet::new(),
            copied_recently: false,
            has_active_env: false,
            has_collection: false,
            editing_var: None,
            edit_input,
            _subscriptions: vec![edit_sub],
        }
    }

    pub fn set_scope_availability(&mut self, has_active_env: bool, has_collection: bool) {
        self.has_active_env = has_active_env;
        self.has_collection = has_collection;
    }

    pub fn show_variables_tab(&mut self, cx: &mut Context<Self>) {
        self.active_tab = InspectorTab::Variables;
        cx.emit(ApiInspectorEvent::UiPrefsChanged);
        cx.notify();
    }

    pub fn restore_ui_prefs(
        &mut self,
        inspector_tab: &str,
        code_lang: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.active_tab = match inspector_tab {
            "code" => InspectorTab::Code,
            "timing" => InspectorTab::Timing,
            _ => InspectorTab::Variables,
        };
        self.code_lang = match code_lang {
            "httpie" => CodegenLanguage::Httpie,
            "fetch" => CodegenLanguage::JsFetch,
            "reqwest" => CodegenLanguage::RustReqwest,
            "go" => CodegenLanguage::GoNetHttp,
            "python" => CodegenLanguage::PythonRequests,
            _ => CodegenLanguage::Curl,
        };
        self.sync_code_editor(window, cx);
        cx.notify();
    }

    #[must_use]
    pub fn ui_prefs(&self) -> (&'static str, &'static str) {
        let tab = match self.active_tab {
            InspectorTab::Variables => "variables",
            InspectorTab::Code => "code",
            InspectorTab::Timing => "timing",
        };
        let lang = match self.code_lang {
            CodegenLanguage::Curl => "curl",
            CodegenLanguage::Httpie => "httpie",
            CodegenLanguage::JsFetch => "fetch",
            CodegenLanguage::RustReqwest => "reqwest",
            CodegenLanguage::GoNetHttp => "go",
            CodegenLanguage::PythonRequests => "python",
        };
        (tab, lang)
    }

    fn default_write_scope(&self, scope: VariableScope) -> VariableWriteScope {
        match scope {
            VariableScope::Environment => VariableWriteScope::Environment,
            VariableScope::Collection => VariableWriteScope::Collection,
            VariableScope::Globals => VariableWriteScope::Global,
            _ => {
                if self.has_active_env {
                    VariableWriteScope::Environment
                } else if self.has_collection {
                    VariableWriteScope::Collection
                } else {
                    VariableWriteScope::Global
                }
            }
        }
    }

    fn start_var_edit(
        &mut self,
        key: String,
        scope: VariableWriteScope,
        is_secret: bool,
        current_value: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.edit_input.update(cx, |input, cx| {
            input.set_masked(is_secret, window, cx);
            input.set_value(current_value, window, cx);
        });
        self.editing_var = Some((key, scope, is_secret));
        cx.notify();
    }

    fn commit_var_edit(&mut self, cx: &mut Context<Self>) {
        let Some((key, scope, secret)) = self.editing_var.take() else {
            return;
        };
        let value = self.edit_input.read(cx).value().to_string();
        cx.emit(ApiInspectorEvent::UpdateVariable {
            key,
            value,
            scope,
            secret,
        });
        cx.notify();
    }

    pub fn update_context(
        &mut self,
        request: Option<ApiRequestSpec>,
        effective_auth: AuthConfig,
        vars: VariableContext,
        response: Option<ApiResponse>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.request = request;
        self.effective_auth = effective_auth;
        self.vars = vars;
        self.response = response;
        self.copied_recently = false;
        self.sync_code_editor(window, cx);
        cx.notify();
    }

    fn sync_code_editor(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(req) = &self.request else {
            if !self.cached_snippet.is_empty() {
                self.cached_snippet.clear();
                self.code_editor
                    .update(cx, |s, cx| s.set_value(String::new(), window, cx));
            }
            return;
        };
        let snippet = generate_snippet(
            req,
            &self.effective_auth,
            &self.vars,
            self.code_lang,
            self.mask_secrets,
        );
        let hl_lang = match self.code_lang {
            CodegenLanguage::Curl | CodegenLanguage::Httpie => "shell",
            CodegenLanguage::JsFetch => "javascript",
            CodegenLanguage::RustReqwest => "rust",
            CodegenLanguage::GoNetHttp => "go",
            CodegenLanguage::PythonRequests => "python",
        };
        let changed = self.cached_snippet != snippet;
        self.cached_snippet = snippet.clone();
        self.code_editor.update(cx, |s, cx| {
            s.set_highlighter(hl_lang, cx);
            s.set_soft_wrap(self.code_soft_wrap, window, cx);
            if changed {
                s.set_value(snippet, window, cx);
            }
        });
    }

    fn render_variables(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(req) = &self.request else {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No request selected",
                    Some("Open a request to inspect resolved {{variables}}."),
                ))
                .into_any_element();
        };

        let mut spans = self.vars.inspect_template(&req.url);
        for p in req.params.iter().filter(|p| p.enabled) {
            spans.extend(self.vars.inspect_template(&p.key));
            spans.extend(self.vars.inspect_template(&p.value));
        }
        for h in req.headers.iter().filter(|h| h.enabled) {
            spans.extend(self.vars.inspect_template(&h.key));
            spans.extend(self.vars.inspect_template(&h.value));
        }
        let body_text = match &req.body {
            BodySpec::Raw { content, .. } => Some(content.as_str()),
            BodySpec::Graphql { query, .. } => Some(query.as_str()),
            BodySpec::Grpc { payload_json, .. } => Some(payload_json.as_str()),
            _ => None,
        };
        if let Some(body) = body_text
            && body.len() <= 128 * 1024
        {
            spans.extend(self.vars.inspect_template(body));
        }
        let mut seen = BTreeSet::new();
        spans.retain(|s| seen.insert(s.key.clone()));

        if spans.is_empty() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No template variables",
                    Some("Use {{baseUrl}} or {{$guid}} in the URL or headers."),
                ))
                .into_any_element();
        }

        v_flex()
            .w_full()
            .min_w_0()
            .children(spans.into_iter().map(|span| {
                let is_secret = span.is_secret;
                let revealed = self.revealed_keys.contains(&span.key);
                let display_value = if is_secret && !revealed {
                    SECRET_MASK.to_string()
                } else if is_secret && revealed {
                    self.vars
                        .lookup(&span.key)
                        .map(|(v, _)| v)
                        .unwrap_or(span.resolved_preview.clone())
                } else {
                    span.resolved_preview.clone()
                };
                let key_for_toggle = span.key.clone();
                let key_for_edit = span.key.clone();
                let edit_scope = self.default_write_scope(span.scope);
                let is_dynamic = span.scope == VariableScope::Dynamic;
                let is_editing = self
                    .editing_var
                    .as_ref()
                    .is_some_and(|(k, _, _)| k == &span.key);
                let raw_edit_val = if span.scope == VariableScope::Unresolved {
                    String::new()
                } else if is_secret {
                    self.vars
                        .lookup(&span.key)
                        .map(|(v, _)| v)
                        .unwrap_or_default()
                } else {
                    span.resolved_preview.clone()
                };
                let resolved = span.scope != VariableScope::Unresolved;
                let badge_color = if resolved {
                    cx.theme().info
                } else {
                    cx.theme().danger
                };
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_3()
                    .py_2()
                    .gap_2()
                    .items_center()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                h_flex()
                                    .gap_2()
                                    .items_center()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .flex()
                                            .child(
                                                div()
                                                    .max_w_full()
                                                    .min_w_0()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(cx.theme().radius)
                                                    .bg(badge_color.opacity(0.15))
                                                    .text_color(badge_color)
                                                    .font_family(cx.theme().mono_font_family.clone())
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .truncate()
                                                    .child(format!("{{{{{}}}}}", span.key)),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(badge_color)
                                            .child(span.scope.label()),
                                    ),
                            )
                            .child(if is_editing {
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .pt_1()
                                    .gap_1()
                                    .items_center()
                                    .child(
                                        div().flex_1().min_w_0().child(
                                            Input::new(&self.edit_input)
                                                .id("api-insp-var-edit-input")
                                                .xsmall()
                                                .when(is_secret, |i| i.mask_toggle()),
                                        ),
                                    )
                                    .child(
                                        Button::new("api-insp-var-edit-save")
                                            .primary()
                                            .xsmall()
                                            .flex_shrink_0()
                                            .icon(Icon::new(LucideIcon::Check).xsmall())
                                            .tooltip("Save value (↵)")
                                            .accessibility_label("Save variable value")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.commit_var_edit(cx);
                                            })),
                                    )
                                    .child(
                                        Button::new("api-insp-var-edit-cancel")
                                            .ghost()
                                            .xsmall()
                                            .flex_shrink_0()
                                            .icon(Icon::new(LucideIcon::X).xsmall())
                                            .tooltip("Cancel")
                                            .accessibility_label("Cancel editing variable")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.editing_var = None;
                                                cx.notify();
                                            })),
                                    )
                                    .into_any_element()
                            } else {
                                div()
                                    .min_w_0()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(SharedString::from(display_value))
                                    .into_any_element()
                            }),
                    )
                    .when(!is_dynamic && !is_editing, |row| {
                        row.child(
                            Button::new(SharedString::from(format!("api-insp-edit-{}", span.key)))
                                .ghost()
                                .xsmall()
                                .flex_shrink_0()
                                .icon(Icon::new(LucideIcon::Pencil).xsmall())
                                .tooltip("Edit variable value")
                                .accessibility_label("Edit variable value")
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.start_var_edit(
                                        key_for_edit.clone(),
                                        edit_scope,
                                        is_secret,
                                        raw_edit_val.clone(),
                                        window,
                                        cx,
                                    );
                                })),
                        )
                    })
                    .when(is_secret, |row| {
                        row.child(
                            Button::new(SharedString::from(format!(
                                "api-insp-reveal-{}",
                                span.key
                            )))
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(
                                Icon::new(if revealed {
                                    LucideIcon::EyeOff
                                } else {
                                    LucideIcon::Eye
                                })
                                .xsmall(),
                            )
                            .tooltip(if revealed {
                                "Hide secret value"
                            } else {
                                "Reveal secret value"
                            })
                            .accessibility_label(if revealed {
                                "Hide secret value"
                            } else {
                                "Reveal secret value"
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if !this.revealed_keys.remove(&key_for_toggle) {
                                    this.revealed_keys.insert(key_for_toggle.clone());
                                }
                                cx.notify();
                            })),
                        )
                    })
            }))
            .into_any_element()
    }

    fn render_code(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        if self.request.is_none() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No request selected",
                    Some("Open a request to generate client code snippets."),
                ))
                .into_any_element();
        }

        let lang_ix = match self.code_lang {
            CodegenLanguage::Curl => 0,
            CodegenLanguage::Httpie => 1,
            CodegenLanguage::JsFetch => 2,
            CodegenLanguage::RustReqwest => 3,
            CodegenLanguage::GoNetHttp => 4,
            CodegenLanguage::PythonRequests => 5,
        };
        let snippet_for_copy = self.cached_snippet.clone();
        let wrap_active = self.code_soft_wrap;

        v_flex()
            .size_full()
            .min_w_0()
            .min_h_0()
            .gap_2()
            .p_2p5()
            .child(
                TabBar::new("api-codegen-lang")
                    .segmented()
                    .xsmall()
                    .menu(true)
                    .w_full()
                    .min_w_0()
                    .selected_index(lang_ix)
                    .child(Tab::new().label("cURL"))
                    .child(Tab::new().label("HTTPie"))
                    .child(Tab::new().label("fetch"))
                    .child(Tab::new().label("reqwest"))
                    .child(Tab::new().label("Go"))
                    .child(Tab::new().label("Python"))
                    .on_click(cx.listener(|this, ix, window, cx| {
                        this.code_lang = match *ix {
                            1 => CodegenLanguage::Httpie,
                            2 => CodegenLanguage::JsFetch,
                            3 => CodegenLanguage::RustReqwest,
                            4 => CodegenLanguage::GoNetHttp,
                            5 => CodegenLanguage::PythonRequests,
                            _ => CodegenLanguage::Curl,
                        };
                        this.copied_recently = false;
                        this.sync_code_editor(window, cx);
                        cx.emit(ApiInspectorEvent::UiPrefsChanged);
                        cx.notify();
                    })),
            )
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .gap_x_2()
                    .gap_y_1p5()
                    .justify_between()
                    .items_center()
                    .child(
                        div().min_w_0().child(
                            Checkbox::new("codegen-mask-secrets")
                                .checked(self.mask_secrets)
                                .label("Mask secrets")
                                .on_click(cx.listener(|this, checked: &bool, window, cx| {
                                    this.mask_secrets = *checked;
                                    this.copied_recently = false;
                                    this.sync_code_editor(window, cx);
                                    cx.notify();
                                })),
                        ),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .flex_shrink_0()
                            .child(
                                Button::new("codegen-wrap-btn")
                                    .xsmall()
                                    .flex_shrink_0()
                                    .when(wrap_active, |b| b.secondary())
                                    .when(!wrap_active, |b| b.ghost())
                                    .tooltip("Toggle word wrap")
                                    .label("Wrap")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.code_soft_wrap = !this.code_soft_wrap;
                                        this.sync_code_editor(window, cx);
                                        cx.notify();
                                    })),
                            )
                            .child(
                                Button::new("codegen-copy-btn")
                                    .outline()
                                    .xsmall()
                                    .flex_shrink_0()
                                    .icon(
                                        Icon::new(if self.copied_recently {
                                            LucideIcon::Check
                                        } else {
                                            LucideIcon::Copy
                                        })
                                        .xsmall(),
                                    )
                                    .label(if self.copied_recently { "Copied" } else { "Copy" })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.write_to_clipboard(ClipboardItem::new_string(
                                            snippet_for_copy.clone(),
                                        ));
                                        this.copied_recently = true;
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().group_box)
                    .overflow_hidden()
                    .child(
                        Editor::new(&self.code_editor)
                            .readonly(true)
                            .bordered(false)
                            .h_full(),
                    ),
            )
            .into_any_element()
    }

    fn render_timing(&self, cx: &Context<Self>) -> impl IntoElement {
        let Some(resp) = &self.response else {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No response timing yet",
                    Some("Send a request to inspect TTFB, download time, and TLS details."),
                ))
                .into_any_element();
        };

        let t = &resp.timing;
        let total = t.total_ms.max(1) as f32;
        let ttfb_frac = (t.ttfb_ms as f32 / total).clamp(0.02, 1.0);
        let dl_frac = (t.download_ms as f32 / total).clamp(0.0, 1.0);

        v_flex()
            .w_full()
            .min_w_0()
            .p_3()
            .gap_3()
            .child(timing_row("Status", format!("{} {}", resp.status_code, resp.status_text), cx))
            .child(timing_row("Protocol", if t.http_version.is_empty() { "—".into() } else { t.http_version.clone() }, cx))
            .child(timing_row("TLS", if t.tls_used { "Enabled".into() } else { "Plaintext".into() }, cx))
            .child(timing_row("Remote address", t.remote_addr.clone().unwrap_or_else(|| "—".into()), cx))
            .child(timing_row("Response size", format_bytes(resp.size_bytes), cx))
            .child(
                v_flex()
                    .pt_2()
                    .gap_2()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(phase_bar("TTFB", t.ttfb_ms, ttfb_frac, cx.theme().chart_1, cx))
                    .child(phase_bar("Download", t.download_ms, dl_frac, cx.theme().chart_2, cx))
                    .child(phase_bar("Total", t.total_ms, 1.0, cx.theme().success, cx)),
            )
            .into_any_element()
    }
}

fn timing_row(label: &str, value: String, cx: &Context<ApiInspectorView>) -> impl IntoElement {
    h_flex()
        .w_full()
        .justify_between()
        .items_center()
        .gap_2()
        .min_w_0()
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .flex_shrink_0()
                .child(label.to_string()),
        )
        .child(
            div()
                .min_w_0()
                .font_family(cx.theme().mono_font_family.clone())
                .font_features(tabular_nums())
                .text_xs()
                .truncate()
                .child(SharedString::from(value)),
        )
}

fn phase_bar(
    label: &str,
    ms: u64,
    frac: f32,
    color: gpui_kit::Hsla,
    cx: &Context<ApiInspectorView>,
) -> impl IntoElement {
    v_flex()
        .w_full()
        .min_w_0()
        .gap_1()
        .child(
            h_flex()
                .justify_between()
                .text_xs()
                .child(div().text_color(cx.theme().muted_foreground).child(label.to_string()))
                .child(
                    div()
                        .font_family(cx.theme().mono_font_family.clone())
                        .font_features(tabular_nums())
                        .child(format!("{ms} ms")),
                ),
        )
        .child(
            div()
                .w_full()
                .h_2()
                .rounded_full()
                .bg(cx.theme().muted)
                .overflow_hidden()
                .child(div().h_full().w(gpui_kit::relative(frac)).bg(color).rounded_full()),
        )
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

impl Render for ApiInspectorView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let tab_ix = match self.active_tab {
            InspectorTab::Variables => 0,
            InspectorTab::Code => 1,
            InspectorTab::Timing => 2,
        };
        v_flex()
            .size_full()
            .min_w_0()
            .bg(cx.theme().sidebar)
            .border_l_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_2()
                    .py_1p5()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().tab_bar)
                    .child(
                        TabBar::new("api-inspector-tabs")
                            .segmented()
                            .xsmall()
                            .menu(true)
                            .w_full()
                            .min_w_0()
                            .selected_index(tab_ix)
                            .child(Tab::new().label("Variables"))
                            .child(Tab::new().label("Code"))
                            .child(Tab::new().label("Timing"))
                            .on_click(cx.listener(|this, ix, _, cx| {
                                this.active_tab = match *ix {
                                    1 => InspectorTab::Code,
                                    2 => InspectorTab::Timing,
                                    _ => InspectorTab::Variables,
                                };
                                cx.emit(ApiInspectorEvent::UiPrefsChanged);
                                cx.notify();
                            })),
                    ),
            )
            .child(if self.active_tab == InspectorTab::Code {
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .child(self.render_code(cx).into_any_element())
                    .into_any_element()
            } else {
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(match self.active_tab {
                        InspectorTab::Variables => self.render_variables(cx).into_any_element(),
                        InspectorTab::Timing => self.render_timing(cx).into_any_element(),
                        InspectorTab::Code => unreachable!(),
                    })
                    .into_any_element()
            })
    }
}
