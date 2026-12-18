use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    scroll::ScrollableElement as _,
    setting::{
        NumberFieldOptions, SelectIndex, SettingField, SettingGroup, SettingItem, SettingPage,
        Settings,
    },
    v_flex,
};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, Entity, EventEmitter, FontWeight, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, Subscription, Window, div,
    prelude::FluentBuilder as _, px,
};
use qdx_core::{
    ActivityLogStore, AppSettings, ConnectionProfile, DEFAULT_MCP_PORT, McpActivityEntry,
    ProfileStore, SettingsStore,
};
use qdx_mcp::current_mcp_bearer_token;
use qdx_mcp::installer::{
    McpClientEndpoint, McpClientTarget, McpConfigFormat, install_client, is_client_detected,
    is_client_installed, manual_setup_snippet_for, remove_client, resolve_qdx_command,
};
use qdx_mcp::tls::export_public_cert;

#[derive(Debug, Clone)]
pub enum SettingsControllerEvent {
    SettingsChanged(AppSettings),
    ToggleMcpDaemon(bool),
    OpenImportDbeaver,
}

/// Shared state entity driving `gpui_kit::component::setting::Settings` pages.
pub struct SettingsController {
    pub settings: AppSettings,
    pub store: Arc<SettingsStore>,
    pub profile_store: Arc<ProfileStore>,
    pub profiles: Vec<ConnectionProfile>,
    pub mcp_running_addr: Option<String>,
    pub mcp_active_clients: usize,
    pub mcp_status_note: Option<String>,
    pub activity_drawer_open: bool,
    pub manual_snippet_open: bool,
    pub more_agents_open: bool,
    pub manual_format: McpConfigFormat,
    pub recent_activity: Vec<McpActivityEntry>,
    pub default_page_ix: usize,
}

impl EventEmitter<SettingsControllerEvent> for SettingsController {}

impl SettingsController {
    pub fn new(
        settings: AppSettings,
        store: Arc<SettingsStore>,
        profile_store: Arc<ProfileStore>,
        profiles: Vec<ConnectionProfile>,
    ) -> Self {
        let recent_activity = ActivityLogStore::with_dir(profile_store.config_dir())
            .list_recent(30)
            .unwrap_or_default();
        Self {
            settings,
            store,
            profile_store,
            profiles,
            mcp_running_addr: None,
            mcp_active_clients: 0,
            mcp_status_note: None,
            activity_drawer_open: false,
            manual_snippet_open: false,
            more_agents_open: false,
            manual_format: McpConfigFormat::JsonMcpServers,
            recent_activity,
            default_page_ix: 0,
        }
    }

    pub fn persist_and_emit(&mut self, cx: &mut Context<Self>) {
        let _ = self.store.save(&self.settings);
        cx.emit(SettingsControllerEvent::SettingsChanged(
            self.settings.clone(),
        ));
        cx.notify();
    }

    pub fn refresh_activity(&mut self, cx: &mut Context<Self>) {
        self.recent_activity = ActivityLogStore::with_dir(self.profile_store.config_dir())
            .list_recent(30)
            .unwrap_or_default();
        cx.notify();
    }

    pub fn current_endpoint(&self) -> McpClientEndpoint {
        if self.settings.mcp.enabled {
            let scheme = if self.settings.mcp.allow_remote_tls {
                "https"
            } else {
                "http"
            };
            let url = self
                .mcp_running_addr
                .clone()
                .map(|a| format!("{scheme}://{a}/mcp"))
                .unwrap_or_else(|| {
                    format!(
                        "{scheme}://127.0.0.1:{}/mcp",
                        self.settings.mcp.preferred_port
                    )
                });
            McpClientEndpoint::Http {
                url,
                bearer_token: None,
            }
        } else {
            McpClientEndpoint::Stdio {
                command: resolve_qdx_command(),
                args: vec!["mcp".into()],
            }
        }
    }

    pub fn endpoint_for_install(&self) -> McpClientEndpoint {
        match self.current_endpoint() {
            McpClientEndpoint::Http { url, .. } => {
                let token = current_mcp_bearer_token(
                    &self.profile_store,
                    self.settings.mcp.auto_generate_token,
                )
                .map(|s| s.expose().to_string());
                McpClientEndpoint::Http {
                    url,
                    bearer_token: token,
                }
            }
            stdio => stdio,
        }
    }
}

fn render_harness_rows(
    targets: &[McpClientTarget],
    ctrl: &Entity<SettingsController>,
    cx: &App,
) -> gpui_kit::AnyElement {
    let border_color = cx.theme().border;
    let bg_color = cx.theme().background;
    let muted_bg = cx.theme().muted;
    let muted_fg = cx.theme().muted_foreground;
    let success_fg = cx.theme().success;
    let mono_font = cx.theme().mono_font_family.clone();

    v_flex()
        .w_full()
        .rounded(cx.theme().radius_lg)
        .border_1()
        .border_color(border_color)
        .bg(bg_color)
        .overflow_hidden()
        .children(targets.iter().enumerate().map(|(ix, target)| {
            let target = *target;
            let installed = is_client_installed(target);
            let detected = !installed && is_client_detected(target);
            let cfg_display = target.config_display_path();
            let c_btn = ctrl.clone();

            v_flex()
                .w_full()
                .when(ix > 0, |row| row.border_t_1().border_color(border_color))
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .gap_3()
                        .px_3()
                        .py_1()
                        .child(
                            v_flex()
                                .gap_0()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(target.display_name()),
                                        )
                                        .when(installed, |row| {
                                            row.child(
                                                h_flex()
                                                    .gap_1()
                                                    .items_center()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(cx.theme().radius)
                                                    .bg(muted_bg)
                                                    .child(
                                                        Icon::new(LucideIcon::Check)
                                                            .xsmall()
                                                            .text_color(success_fg),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(success_fg)
                                                            .child("Enabled"),
                                                    ),
                                            )
                                        })
                                        .when(detected, |row| {
                                            row.child(
                                                div()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(cx.theme().radius)
                                                    .bg(muted_bg)
                                                    .text_xs()
                                                    .text_color(muted_fg)
                                                    .child("Detected"),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family(mono_font.clone())
                                        .text_color(muted_fg)
                                        .truncate()
                                        .child(cfg_display),
                                ),
                        )
                        .child({
                            let btn = Button::new(SharedString::from(format!(
                                "mcp-client-btn-{}",
                                target.id()
                            )))
                            .xsmall()
                            .tooltip(if installed {
                                SharedString::from(format!(
                                    "Remove qdx from {}",
                                    target.display_name()
                                ))
                            } else {
                                SharedString::from(format!("Add qdx to {}", target.display_name()))
                            })
                            .label(if installed { "Disable" } else { "Enable" })
                            .on_click(move |_, _, cx| {
                                let install_ep = c_btn.read(cx).endpoint_for_install();
                                let res = if installed {
                                    remove_client(target).map(|_| {
                                        format!(
                                            "Disabled qdx in {} — restart it to reload tools.",
                                            target.display_name()
                                        )
                                    })
                                } else {
                                    install_client(target, &install_ep).map(|p| {
                                        format!(
                                            "Enabled qdx for {} ({}) — restart it to load tools.",
                                            target.display_name(),
                                            p.display()
                                        )
                                    })
                                };
                                c_btn.update(cx, |s, cx| {
                                    s.mcp_status_note = Some(match res {
                                        Ok(msg) => msg,
                                        Err(err) => err.to_string(),
                                    });
                                    cx.notify();
                                });
                            });
                            if installed {
                                btn.ghost()
                            } else {
                                btn.outline()
                            }
                        }),
                )
        }))
        .into_any_element()
}

/// Dialog view wrapping `gpui_kit::component::setting::Settings` with all 9 categories.
pub struct SettingsDialogView {
    controller: Entity<SettingsController>,
    open_nonce: u64,
    harness_search: Entity<InputState>,
    _subscriptions: Vec<Subscription>,
}

impl SettingsDialogView {
    #[must_use]
    pub fn new(
        controller: Entity<SettingsController>,
        open_nonce: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let harness_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter coding agents…"));
        let search_sub = cx.subscribe_in(&harness_search, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        Self {
            controller,
            open_nonce,
            harness_search,
            _subscriptions: vec![search_sub],
        }
    }

    fn build_pages(&self, cx: &App) -> Vec<SettingPage> {
        let ctrl = self.controller.clone();
        let state = ctrl.read(cx).clone_snapshot();

        // 1. General
        let general = SettingPage::new("General")
            .icon(Icon::new(LucideIcon::Settings2))
            .default_open(state.default_page_ix == 0)
            .group(
                SettingGroup::new()
                    .title("Workspace & Execution")
                    .item(
                        SettingItem::new(
                            "Restore tabs on launch",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.general.restore_tabs_on_launch
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.general.restore_tabs_on_launch = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Reopen previously active tabs when launching qdx."),
                    )
                    .item(
                        SettingItem::new(
                            "Default row cap",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 10.0,
                                    max: 100_000.0,
                                    step: 100.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.general.default_row_limit as f64
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.general.default_row_limit =
                                                val.round().clamp(10.0, 100_000.0) as usize;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(1000.0),
                        )
                        .description("Maximum rows loaded per query result set."),
                    )
                    .item(
                        SettingItem::new(
                            "Default query timeout (ms)",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 500.0,
                                    max: 120_000.0,
                                    step: 1000.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.general.default_timeout_ms as f64
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.general.default_timeout_ms =
                                                val.round().clamp(500.0, 120_000.0) as u64;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(10_000.0),
                        )
                        .description("Statement timeout applied to PostgreSQL and MongoDB runs."),
                    ),
            );

        // 2. Table
        let table = SettingPage::new("Table")
            .icon(Icon::new(LucideIcon::Table))
            .group(
                SettingGroup::new()
                    .title("Data Grid")
                    .item(
                        SettingItem::new(
                            "Compact row density",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.table.compact_density
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.table.compact_density = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Keep tabular rows compact for scanning large result sets."),
                    )
                    .item(
                        SettingItem::new(
                            "Zebra-striped rows",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.table.striped_rows
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.table.striped_rows = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Alternating subtle row background dividers."),
                    )
                    .item(
                        SettingItem::new(
                            "Muted NULL indicators",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.table.show_null_badges
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.table.show_null_badges = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Visually distinguish NULL values from empty strings."),
                    ),
            );

        // 3. Editor
        let editor = SettingPage::new("Editor")
            .icon(Icon::new(LucideIcon::Code))
            .group(
                SettingGroup::new()
                    .title("Query Editor")
                    .item(
                        SettingItem::new(
                            "Show line numbers",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.editor.show_line_numbers
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.editor.show_line_numbers = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Display a synced line-number gutter in SQL/MQL editors."),
                    )
                    .item(
                        SettingItem::new(
                            "Indent size (spaces)",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 2.0,
                                    max: 8.0,
                                    step: 2.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| f64::from(c.read(cx).settings.editor.tab_size)
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.editor.tab_size =
                                                val.round().clamp(2.0, 8.0) as u8;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(2.0),
                        )
                        .description("Indentation width used when formatting queries."),
                    ),
            );

        // 4. Fonts & Themes
        let appearance = SettingPage::new("Fonts & Themes")
            .icon(Icon::new(LucideIcon::Palette))
            .group(
                SettingGroup::new()
                    .title("Theme & Typography")
                    .item(
                        SettingItem::new(
                            "Dark mode",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.appearance.dark_mode
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        let mode = if val {
                                            gpui_kit::component::ThemeMode::Dark
                                        } else {
                                            gpui_kit::component::ThemeMode::Light
                                        };
                                        gpui_kit::component::Theme::change(mode, None, cx);
                                        c.update(cx, |s, cx| {
                                            s.settings.appearance.dark_mode = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Switch between dark and light workbench theme tokens."),
                    )
                    .item(
                        SettingItem::new(
                            "Monospace editor font size",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 10.0,
                                    max: 24.0,
                                    step: 1.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| {
                                        f64::from(c.read(cx).settings.appearance.mono_font_size)
                                    }
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.appearance.mono_font_size =
                                                val.round().clamp(10.0, 24.0) as u16;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(12.0),
                        )
                        .description("Base monospace size for SQL/MQL and JSON viewers."),
                    ),
            );

        // 5. Security
        let security = SettingPage::new("Security")
            .icon(Icon::new(LucideIcon::ShieldCheck))
            .group(
                SettingGroup::new()
                    .title("Execution Guardrails & Secret Hygiene")
                    .item(
                        SettingItem::new(
                            "Approval needed for unsafe query",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| {
                                        c.read(cx)
                                            .settings
                                            .security
                                            .approval_needed_for_unsafe_query
                                    }
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.security.approval_needed_for_unsafe_query =
                                                val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Require AlertDialog confirmation for Mutating or Destructive queries and all prod writes.")
                        .keywords(["danger", "confirm", "alert"]),
                    )
                    .item(
                        SettingItem::new(
                            "Default prod profiles to readonly",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.security.default_prod_readonly
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.security.default_prod_readonly = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Automatically lock new production profiles to read-only."),
                    )
                    .item(
                        SettingItem::new(
                            "Redact URIs in UI & logs",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.security.redact_uris_in_ui
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.security.redact_uris_in_ui = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Passwords remain exclusively in the OS Keychain (com.qdx.credentials)."),
                    ),
            );

        // 6. Connections
        let connections = SettingPage::new("Connections")
            .icon(Icon::new(LucideIcon::Database))
            .group(
                SettingGroup::new()
                    .title("Configured Profiles & Import")
                    .item(SettingItem::render({
                        let c = ctrl.clone();
                        let profiles = state.profiles.clone();
                        move |_, window, cx| {
                            let c_imp = c.clone();
                            v_flex()
                                .gap_2()
                                .w_full()
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "{} saved profile(s) in connections.toml",
                                                    profiles.len()
                                                )),
                                        )
                                        .child(
                                            Button::new("settings-import-dbeaver")
                                                .outline()
                                                .small()
                                                .icon(Icon::new(LucideIcon::Download).xsmall())
                                                .label("Import from DBeaver…")
                                                .on_click({
                                                    let c_evt = c_imp.clone();
                                                    move |_, window, cx| {
                                                        window.close_dialog(cx);
                                                        c_evt.update(cx, |_, cx| {
                                                            cx.emit(
                                                                SettingsControllerEvent::OpenImportDbeaver,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                )
                                .children(profiles.iter().map(|p| {
                                    h_flex()
                                        .justify_between()
                                        .px_2p5()
                                        .py_1p5()
                                        .rounded(cx.theme().radius)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .bg(cx.theme().background)
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(format!(
                                                    "{} ({} · {})",
                                                    p.name,
                                                    p.driver.display_name(),
                                                    p.env
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(if p.readonly { "readonly" } else { "read/write" }),
                                        )
                                }))
                                .when(false, |x| {
                                    let _ = window;
                                    x
                                })
                        }
                    })),
            );

        // 7. Keymap
        let keymap = SettingPage::new("Keymap")
            .icon(Icon::new(LucideIcon::Keyboard))
            .group(
                SettingGroup::new()
                    .title("Keyboard Shortcuts")
                    .item(SettingItem::render(|_, _, cx| {
                        let pairs = [
                            ("Command Palette", "⌘K"),
                            ("Settings", "⌘,"),
                            ("New Query Tab", "⌘T"),
                            ("Close Tab", "⌘W"),
                            ("Run Query", "⌘↵"),
                            ("Run Selection", "⌘⇧↵"),
                            ("Explain Plan", "⌘⇧E"),
                            ("Save Query", "⌘S"),
                            ("Toggle Sidebar", "⌘B"),
                            ("Toggle Inspector", "⌘I"),
                            ("Toggle Readonly Lock", "⌘⇧L"),
                        ];
                        v_flex()
                            .gap_1()
                            .w_full()
                            .children(pairs.into_iter().map(|(label, key)| {
                                h_flex()
                                    .justify_between()
                                    .py_1()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(div().text_xs().child(label))
                                    .child(
                                        div()
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded(cx.theme().radius)
                                            .bg(cx.theme().muted)
                                            .text_xs()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .child(key),
                                    )
                            }))
                    })),
            );

        // 8. MCP (Compact MCP Server bar + Coding Agent Integrations above the fold, then Port & Security)
        let mcp = SettingPage::new("MCP")
            .icon(Icon::new(LucideIcon::Plug))
            .default_open(state.default_page_ix == 7)
            .group(
                SettingGroup::new()
                    .title("MCP Server")
                    .item(
                        SettingItem::new(
                            "Enable MCP Server",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.mcp.enabled
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.mcp.enabled = val;
                                            let _ = s.store.save(&s.settings);
                                            cx.emit(SettingsControllerEvent::SettingsChanged(
                                                s.settings.clone(),
                                            ));
                                            cx.emit(SettingsControllerEvent::ToggleMcpDaemon(val));
                                            cx.notify();
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("Run a local Streamable HTTP MCP daemon alongside stdio (`qdx mcp`).")
                        .keywords(["mcp", "server", "daemon", "http"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let c_act = c.clone();
                                let status_text = match &snap.mcp_running_addr {
                                    Some(addr) => format!(
                                        "MCP Server is Running on {addr} ({} active client(s))",
                                        snap.mcp_active_clients
                                    ),
                                    None => "MCP HTTP Server is stopped (stdio CLI ready via `qdx mcp`)".into(),
                                };
                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                h_flex()
                                                    .gap_2()
                                                    .items_center()
                                                    .child(div().size_2().rounded_full().bg(
                                                        if snap.mcp_running_addr.is_some() {
                                                            cx.theme().success
                                                        } else {
                                                            cx.theme().danger
                                                        },
                                                    ))
                                                    .child(div().text_xs().child(status_text)),
                                            )
                                            .child(
                                                Button::new("mcp-activity-toggle")
                                                    .outline()
                                                    .xsmall()
                                                    .icon(Icon::new(LucideIcon::Activity).xsmall())
                                                    .label(format!(
                                                        "Activity ({})",
                                                        snap.recent_activity.len()
                                                    ))
                                                    .on_click(move |_, _, cx| {
                                                        c_act.update(cx, |s, cx| {
                                                            s.activity_drawer_open =
                                                                !s.activity_drawer_open;
                                                            s.refresh_activity(cx);
                                                        });
                                                    }),
                                            ),
                                    )
                                    .when(snap.activity_drawer_open, |box_col| {
                                        box_col.child(
                                            div()
                                                .w_full()
                                                .max_h(px(140.0))
                                                .overflow_y_scrollbar()
                                                .p_2()
                                                .rounded(cx.theme().radius)
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().background)
                                                .child(if snap.recent_activity.is_empty() {
                                                    div()
                                                        .text_xs()
                                                        .text_color(cx.theme().muted_foreground)
                                                        .child("No recorded MCP tool invocations yet.")
                                                        .into_any_element()
                                                } else {
                                                    v_flex()
                                                        .gap_1()
                                                        .children(snap.recent_activity.iter().map(|e| {
                                                            h_flex()
                                                                .justify_between()
                                                                .text_xs()
                                                                .child(
                                                                    div()
                                                                        .font_family(
                                                                            cx.theme()
                                                                                .mono_font_family
                                                                                .clone(),
                                                                        )
                                                                        .child(format!(
                                                                            "{} {}",
                                                                            e.tool,
                                                                            e.target
                                                                                .as_deref()
                                                                                .unwrap_or("")
                                                                        )),
                                                                )
                                                                .child(
                                                                    div()
                                                                        .text_color(if e.ok {
                                                                            cx.theme().success
                                                                        } else {
                                                                            cx.theme().danger
                                                                        })
                                                                        .child(format!(
                                                                            "{} · {} ms",
                                                                            if e.ok { "ok" } else { "err" },
                                                                            e.latency_ms
                                                                        )),
                                                                )
                                                        }))
                                                        .into_any_element()
                                                }),
                                        )
                                    })
                            }
                        })
                        .keywords(["activity", "status", "clients", "running"]),
                    ),
            )
            .group(
                SettingGroup::new()
                    .title("Coding Agent Integrations")
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            let search_input = self.harness_search.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let endpoint = c.read(cx).current_endpoint();
                                let transport_label = match &endpoint {
                                    McpClientEndpoint::Http { url, .. } => {
                                        format!("HTTP · {url}")
                                    }
                                    McpClientEndpoint::Stdio { .. } => "Stdio · qdx mcp".to_string(),
                                };
                                let search_query =
                                    search_input.read(cx).value().trim().to_ascii_lowercase();
                                let enabled_count = McpClientTarget::all()
                                    .iter()
                                    .filter(|t| is_client_installed(**t))
                                    .count();

                                let primary_matches: Vec<McpClientTarget> = McpClientTarget::primary()
                                    .iter()
                                    .copied()
                                    .filter(|t| {
                                        search_query.is_empty()
                                            || t.display_name()
                                                .to_ascii_lowercase()
                                                .contains(&search_query)
                                            || t.id().contains(&search_query)
                                    })
                                    .collect();
                                let secondary_matches: Vec<McpClientTarget> =
                                    McpClientTarget::secondary()
                                        .iter()
                                        .copied()
                                        .filter(|t| {
                                            search_query.is_empty()
                                                || t.display_name()
                                                    .to_ascii_lowercase()
                                                    .contains(&search_query)
                                                || t.id().contains(&search_query)
                                        })
                                        .collect();
                                let show_secondary = snap.more_agents_open
                                    || (!search_query.is_empty() && !secondary_matches.is_empty());

                                let snippet =
                                    manual_setup_snippet_for(snap.manual_format, &endpoint);
                                let c_more = c.clone();
                                let c_man = c.clone();
                                let c_copy = c.clone();

                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .child(
                                                        div()
                                                            .px_2()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().muted)
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(if enabled_count > 0 {
                                                                cx.theme().success
                                                            } else {
                                                                cx.theme().muted_foreground
                                                            })
                                                            .child(format!(
                                                                "{enabled_count} enabled"
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .px_2()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().muted)
                                                            .text_xs()
                                                            .font_family(
                                                                cx.theme()
                                                                    .mono_font_family
                                                                    .clone(),
                                                            )
                                                            .text_color(cx.theme().muted_foreground)
                                                            .child(transport_label),
                                                    )
                                                    .child(
                                                        Button::new("mcp-manual-setup-btn")
                                                            .outline()
                                                            .xsmall()
                                                            .icon(
                                                                Icon::new(
                                                                    if snap.manual_snippet_open {
                                                                        LucideIcon::ChevronDown
                                                                    } else {
                                                                        LucideIcon::ChevronRight
                                                                    },
                                                                )
                                                                .xsmall(),
                                                            )
                                                            .label("Manual Setup")
                                                            .on_click(move |_, _, cx| {
                                                                c_man.update(cx, |s, cx| {
                                                                    s.manual_snippet_open =
                                                                        !s.manual_snippet_open;
                                                                    cx.notify();
                                                                });
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div().w(px(180.0)).child(
                                                    Input::new(&search_input)
                                                        .id("mcp-harness-search")
                                                        .small()
                                                        .prefix(
                                                            Icon::new(LucideIcon::Search).xsmall(),
                                                        )
                                                        .cleanable(true),
                                                ),
                                            ),
                                    )
                                    .when(snap.manual_snippet_open, |col| {
                                        let copy_text = snippet.clone();
                                        let formats = [
                                            ("mcp-manual-fmt-json", McpConfigFormat::JsonMcpServers),
                                            ("mcp-manual-fmt-codex", McpConfigFormat::CodexToml),
                                            (
                                                "mcp-manual-fmt-opencode",
                                                McpConfigFormat::OpenCodeJson,
                                            ),
                                            ("mcp-manual-fmt-vscode", McpConfigFormat::VsCodeJson),
                                        ];
                                        col.child(
                                            v_flex()
                                                .gap_2()
                                                .p_2p5()
                                                .rounded(cx.theme().radius_lg)
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().background)
                                                .child(
                                                    h_flex()
                                                        .justify_between()
                                                        .items_center()
                                                        .gap_2()
                                                        .child(h_flex().gap_1().children(
                                                            formats.into_iter().map(|(id, fmt)| {
                                                                let c_fmt = c.clone();
                                                                let active =
                                                                    snap.manual_format == fmt;
                                                                let b = Button::new(id)
                                                                    .xsmall()
                                                                    .label(fmt.label())
                                                                    .on_click(move |_, _, cx| {
                                                                        c_fmt.update(
                                                                            cx,
                                                                            |s, cx| {
                                                                                s.manual_format =
                                                                                    fmt;
                                                                                cx.notify();
                                                                            },
                                                                        );
                                                                    });
                                                                if active {
                                                                    b.outline()
                                                                } else {
                                                                    b.ghost()
                                                                }
                                                            }),
                                                        ))
                                                        .child(
                                                            Button::new("mcp-copy-manual-snippet")
                                                                .ghost()
                                                                .xsmall()
                                                                .icon(
                                                                    Icon::new(LucideIcon::Copy)
                                                                        .xsmall(),
                                                                )
                                                                .label("Copy snippet")
                                                                .on_click(move |_, _, cx| {
                                                                    cx.write_to_clipboard(
                                                                        ClipboardItem::new_string(
                                                                            copy_text.clone(),
                                                                        ),
                                                                    );
                                                                    c_copy.update(cx, |s, cx| {
                                                                        s.mcp_status_note = Some(
                                                                            "Copied MCP snippet to clipboard"
                                                                                .into(),
                                                                        );
                                                                        cx.notify();
                                                                    });
                                                                }),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .p_2()
                                                        .rounded(cx.theme().radius)
                                                        .bg(cx.theme().group_box)
                                                        .text_xs()
                                                        .font_family(
                                                            cx.theme().mono_font_family.clone(),
                                                        )
                                                        .child(snippet),
                                                ),
                                        )
                                    })
                                    .when(!primary_matches.is_empty(), |col| {
                                        col.child(render_harness_rows(&primary_matches, &c, cx))
                                    })
                                    .when(!secondary_matches.is_empty(), |col| {
                                        let sec_enabled = McpClientTarget::secondary()
                                            .iter()
                                            .filter(|t| is_client_installed(**t))
                                            .count();
                                        let more_label = if sec_enabled > 0 {
                                            format!(
                                                "More coding agents ({}) · {sec_enabled} enabled",
                                                secondary_matches.len()
                                            )
                                        } else {
                                            format!(
                                                "More coding agents ({})",
                                                secondary_matches.len()
                                            )
                                        };
                                        col.child(
                                            h_flex()
                                                .justify_between()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    Button::new("mcp-more-agents-toggle")
                                                        .ghost()
                                                        .xsmall()
                                                        .icon(
                                                            Icon::new(if show_secondary {
                                                                LucideIcon::ChevronDown
                                                            } else {
                                                                LucideIcon::ChevronRight
                                                            })
                                                            .xsmall(),
                                                        )
                                                        .label(more_label)
                                                        .on_click(move |_, _, cx| {
                                                            c_more.update(cx, |s, cx| {
                                                                s.more_agents_open =
                                                                    !s.more_agents_open;
                                                                cx.notify();
                                                            });
                                                        }),
                                                ),
                                        )
                                        .when(show_secondary, |inner| {
                                            inner.child(render_harness_rows(
                                                &secondary_matches,
                                                &c,
                                                cx,
                                            ))
                                        })
                                    })
                                    .when(
                                        primary_matches.is_empty() && secondary_matches.is_empty(),
                                        |col| {
                                            col.child(
                                                div()
                                                    .p_3()
                                                    .rounded(cx.theme().radius)
                                                    .border_1()
                                                    .border_color(cx.theme().border)
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child("No coding agents match that filter."),
                                            )
                                        },
                                    )
                                    .when_some(snap.mcp_status_note.clone(), |col, note| {
                                        col.child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(note),
                                        )
                                    })
                                    .when(snap.mcp_status_note.is_none(), |col| {
                                        col.child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child("Adds qdx to each agent's MCP config while preserving existing servers. Restart an agent after changing its setup."),
                                        )
                                    })
                            }
                        })
                        .keywords([
                            "claude",
                            "codex",
                            "cursor",
                            "antigravity",
                            "opencode",
                            "vscode",
                            "windsurf",
                            "cline",
                            "kiro",
                            "manual setup",
                        ]),
                    ),
            )
            .group(
                SettingGroup::new()
                    .title("Port & Security")
                    .item(
                        SettingItem::new(
                            "Preferred Port",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 1024.0,
                                    max: 65535.0,
                                    step: 1.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| f64::from(c.read(cx).settings.mcp.preferred_port)
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.mcp.preferred_port =
                                                val.round().clamp(1024.0, 65535.0) as u16;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(f64::from(DEFAULT_MCP_PORT)),
                        )
                        .description("Default 28430 (unassigned by IANA; automatically falls back to next available port).")
                        .keywords(["port", "28430"]),
                    )
                    .item(
                        SettingItem::new(
                            "Auto-generate Access Token for qdx-mcp",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.mcp.auto_generate_token
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.mcp.auto_generate_token = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Stores a local bearer token in your vault for HTTP mode; disable to read QDX_MCP_ACCESS_TOKEN.")
                        .keywords(["token", "bearer", "keychain"]),
                    )
                    .item(
                        SettingItem::new(
                            "Allow remote access (TLS)",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.mcp.allow_remote_tls
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.mcp.allow_remote_tls = val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("OFF by default (binds strictly to 127.0.0.1). Enable to generate a self-signed TLS cert.")
                        .keywords(["tls", "remote", "certificate"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                if !snap.settings.mcp.allow_remote_tls {
                                    return div().into_any_element();
                                }
                                let c_exp = c.clone();
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .w_full()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(
                                                snap.mcp_status_note
                                                    .clone()
                                                    .unwrap_or_else(|| {
                                                        "Export public TLS cert PEM for remote MCP clients".into()
                                                    }),
                                            ),
                                    )
                                    .child(
                                        Button::new("mcp-export-cert-btn")
                                            .outline()
                                            .xsmall()
                                            .label("Export Certificate…")
                                            .on_click(move |_, _, cx| {
                                                c_exp.update(cx, |s, cx| {
                                                    let dir = s.profile_store.config_dir();
                                                    let dest = dirs::download_dir()
                                                        .unwrap_or_else(|| dir.to_path_buf())
                                                        .join("qdx-mcp-cert.pem");
                                                    match export_public_cert(dir, &dest) {
                                                        Ok(p) => {
                                                            s.mcp_status_note = Some(format!(
                                                                "Exported public cert to {}",
                                                                p.display()
                                                            ));
                                                        }
                                                        Err(err) => {
                                                            s.mcp_status_note =
                                                                Some(err.to_string());
                                                        }
                                                    }
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .into_any_element()
                            }
                        })
                        .keywords(["export certificate", "pem", "tls"]),
                    )
                    .item(
                        SettingItem::new(
                            "Approval needed for unsafe query",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| {
                                        c.read(cx)
                                            .settings
                                            .security
                                            .approval_needed_for_unsafe_query
                                    }
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.settings.security.approval_needed_for_unsafe_query =
                                                val;
                                            s.persist_and_emit(cx);
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Enforces AlertDialog review before executing any unsafe or agent-drafted query."),
                    ),
            );

        // 9. About
        let about = SettingPage::new("About")
            .icon(Icon::new(LucideIcon::Info))
            .group(
                SettingGroup::new()
                    .title("qdx — Universal Database Workbench")
                    .item(SettingItem::render(|_, _, cx| {
                        v_flex()
                            .gap_1()
                            .text_xs()
                            .child(format!("Version {}", env!("CARGO_PKG_VERSION")))
                            .child("Offline-first · Zero telemetry · OS Keychain credential storage")
                            .child(
                                div()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Drivers: PostgreSQL, MongoDB (SQLite/MySQL/Redis/ClickHouse/DuckDB coming soon)"),
                            )
                    })),
            );

        vec![
            general,
            table,
            editor,
            appearance,
            security,
            connections,
            keymap,
            mcp,
            about,
        ]
    }
}

impl SettingsController {
    fn clone_snapshot(&self) -> ControllerSnapshot {
        ControllerSnapshot {
            settings: self.settings.clone(),
            profiles: self.profiles.clone(),
            mcp_running_addr: self.mcp_running_addr.clone(),
            mcp_active_clients: self.mcp_active_clients,
            mcp_status_note: self.mcp_status_note.clone(),
            activity_drawer_open: self.activity_drawer_open,
            manual_snippet_open: self.manual_snippet_open,
            more_agents_open: self.more_agents_open,
            manual_format: self.manual_format,
            recent_activity: self.recent_activity.clone(),
            default_page_ix: self.default_page_ix,
        }
    }
}

#[derive(Clone)]
struct ControllerSnapshot {
    settings: AppSettings,
    profiles: Vec<ConnectionProfile>,
    mcp_running_addr: Option<String>,
    mcp_active_clients: usize,
    mcp_status_note: Option<String>,
    activity_drawer_open: bool,
    manual_snippet_open: bool,
    more_agents_open: bool,
    manual_format: McpConfigFormat,
    recent_activity: Vec<McpActivityEntry>,
    default_page_ix: usize,
}

impl Render for SettingsDialogView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let default_ix = self.controller.read(cx).default_page_ix;
        let pages = self.build_pages(cx);
        div().w_full().h(px(650.0)).child(
            Settings::new(SharedString::from(format!(
                "qdx-settings-panel-{}",
                self.open_nonce
            )))
            .sidebar_width(px(210.0))
            .default_selected_index(SelectIndex {
                page_ix: default_ix,
                group_ix: None,
            })
            .pages(pages),
        )
    }
}
