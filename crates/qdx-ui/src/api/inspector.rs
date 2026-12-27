use std::collections::BTreeSet;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    ClipboardItem, Context, FontWeight, IntoElement, ParentElement as _, Render, SharedString,
    Styled as _, Window, div, prelude::FluentBuilder as _,
};
use qdx_api::codegen::generate_snippet;
use qdx_api::model::{ApiRequestSpec, ApiResponse, AuthConfig, CodegenLanguage};
use qdx_api::vars::{SECRET_MASK, VariableContext};

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;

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
    mask_secrets: bool,
    revealed_keys: BTreeSet<String>,
    copied_recently: bool,
}

impl ApiInspectorView {
    pub fn new(_window: &mut Window, _cx: &mut Context<Self>) -> Self {
        Self {
            active_tab: InspectorTab::Variables,
            request: None,
            effective_auth: AuthConfig::NoAuth,
            vars: VariableContext::default(),
            response: None,
            code_lang: CodegenLanguage::Curl,
            mask_secrets: true,
            revealed_keys: BTreeSet::new(),
            copied_recently: false,
        }
    }

    pub fn update_context(
        &mut self,
        request: Option<ApiRequestSpec>,
        effective_auth: AuthConfig,
        vars: VariableContext,
        response: Option<ApiResponse>,
        cx: &mut Context<Self>,
    ) {
        self.request = request;
        self.effective_auth = effective_auth;
        self.vars = vars;
        self.response = response;
        self.copied_recently = false;
        cx.notify();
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
        for h in req.headers.iter().filter(|h| h.enabled) {
            spans.extend(self.vars.inspect_template(&h.value));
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
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .truncate()
                                            .child(format!("{{{{{}}}}}", span.key)),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(span.scope.label()),
                                    ),
                            )
                            .child(
                                div()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(SharedString::from(display_value)),
                            ),
                    )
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
        let Some(req) = &self.request else {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No request selected",
                    Some("Open a request to generate client code snippets."),
                ))
                .into_any_element();
        };

        let langs = [
            CodegenLanguage::Curl,
            CodegenLanguage::Httpie,
            CodegenLanguage::JsFetch,
            CodegenLanguage::RustReqwest,
            CodegenLanguage::GoNetHttp,
            CodegenLanguage::PythonRequests,
        ];
        let snippet = generate_snippet(
            req,
            &self.effective_auth,
            &self.vars,
            self.code_lang,
            self.mask_secrets,
        );
        let snippet_for_copy = snippet.clone();

        v_flex()
            .w_full()
            .h_full()
            .gap_2()
            .p_3()
            .child(
                h_flex()
                    .flex_wrap()
                    .gap_1()
                    .children(langs.into_iter().map(|lang| {
                        let selected = self.code_lang == lang;
                        Button::new(SharedString::from(format!("codegen-lang-{}", lang.label())))
                            .xsmall()
                            .when(selected, |b| b.secondary())
                            .when(!selected, |b| b.ghost())
                            .label(match lang {
                                CodegenLanguage::JsFetch => "fetch",
                                CodegenLanguage::RustReqwest => "reqwest",
                                CodegenLanguage::GoNetHttp => "Go",
                                CodegenLanguage::PythonRequests => "Python",
                                other => other.label(),
                            })
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.code_lang = lang;
                                this.copied_recently = false;
                                cx.notify();
                            }))
                    })),
            )
            .child(
                h_flex()
                    .min_w_0()
                    .gap_2()
                    .justify_between()
                    .items_center()
                    .child(
                        Checkbox::new("codegen-mask-secrets")
                            .checked(self.mask_secrets)
                            .label("Keep secret placeholders")
                            .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                this.mask_secrets = *checked;
                                this.copied_recently = false;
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
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .w_full()
                    .p_2p5()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().group_box)
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_xs()
                    .overflow_scrollbar()
                    .child(SharedString::from(snippet)),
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
                    .px_2()
                    .py_1p5()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().tab_bar)
                    .child(
                        TabBar::new("api-inspector-tabs")
                            .segmented()
                            .xsmall()
                            .w_full()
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
                                cx.notify();
                            })),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(match self.active_tab {
                        InspectorTab::Variables => self.render_variables(cx).into_any_element(),
                        InspectorTab::Code => self.render_code(cx).into_any_element(),
                        InspectorTab::Timing => self.render_timing(cx).into_any_element(),
                    }),
            )
    }
}
