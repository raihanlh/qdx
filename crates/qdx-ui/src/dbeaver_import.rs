use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, Entity, EventEmitter, FontWeight, IntoElement, ParentElement as _,
    Render, SharedString, Styled as _, Window, div, prelude::FluentBuilder as _, px, svg,
};
use qdx_core::{
    DbeaverDiscoveryResult, DbeaverImportReport, EnvironmentTag, ProfileStore,
    default_dbeaver_workspace_paths, discover_dbeaver_workspace, driver_catalog,
    import_dbeaver_candidates,
};

use crate::results_grid::render_empty_state;

#[derive(Debug, Clone)]
pub enum DbeaverImportEvent {
    Imported(DbeaverImportReport),
    Cancelled,
}

/// Modal dialog body for scanning and selectively importing DBeaver connections.
pub struct DbeaverImportView {
    store: Arc<ProfileStore>,
    path_input: Entity<InputState>,
    discovery: Option<DbeaverDiscoveryResult>,
    scan_error: Option<String>,
    selected_ids: HashSet<String>,
    import_passwords: bool,
    replace_existing: bool,
}

impl EventEmitter<DbeaverImportEvent> for DbeaverImportView {}

impl DbeaverImportView {
    pub fn new(store: Arc<ProfileStore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let default_path = default_dbeaver_workspace_paths()
            .into_iter()
            .find(|p| p.join("data-sources.json").exists())
            .or_else(|| default_dbeaver_workspace_paths().into_iter().next())
            .map(|p| p.display().to_string())
            .unwrap_or_default();

        let path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("~/Library/DBeaverData/workspace6/General/.dbeaver")
                .default_value(default_path)
        });

        let mut view = Self {
            store,
            path_input,
            discovery: None,
            scan_error: None,
            selected_ids: HashSet::new(),
            import_passwords: true,
            replace_existing: false,
        };
        view.scan(cx);
        view
    }

    pub fn scan(&mut self, cx: &mut Context<Self>) {
        self.scan_error = None;
        self.selected_ids.clear();
        let raw_path = self.path_input.read(cx).value().trim().to_string();
        let override_path = (!raw_path.is_empty()).then(|| PathBuf::from(raw_path));

        match discover_dbeaver_workspace(override_path.as_deref()) {
            Ok(res) => {
                for c in &res.candidates {
                    if c.driver_kind.is_some() {
                        self.selected_ids.insert(c.id.clone());
                    }
                }
                self.discovery = Some(res);
            }
            Err(err) => {
                self.discovery = None;
                self.scan_error = Some(err.to_string());
            }
        }
        cx.notify();
    }

    fn perform_import(&mut self, cx: &mut Context<Self>) {
        let Some(discovery) = &self.discovery else {
            return;
        };
        let ids: Vec<String> = self.selected_ids.iter().cloned().collect();
        match import_dbeaver_candidates(
            &self.store,
            discovery,
            &ids,
            self.import_passwords,
            self.replace_existing,
        ) {
            Ok(report) => {
                cx.emit(DbeaverImportEvent::Imported(report));
            }
            Err(err) => {
                self.scan_error = Some(err.to_string());
                cx.notify();
            }
        }
    }

    fn logo_for_catalog_id(id: &str) -> &'static str {
        driver_catalog()
            .iter()
            .find(|d| d.id == id)
            .map_or("drivers/postgres.svg", |d| d.svg_asset_path)
    }
}

impl Render for DbeaverImportView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let selected_supported_count = self
            .discovery
            .as_ref()
            .map(|d| {
                d.candidates
                    .iter()
                    .filter(|c| c.driver_kind.is_some() && self.selected_ids.contains(&c.id))
                    .count()
            })
            .unwrap_or(0);

        v_flex()
            .gap_3()
            .w_full()
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .child(
                        div().flex_1().min_w_0().child(
                            Input::new(&self.path_input)
                                .id("dbeaver-path-input")
                                .small(),
                        ),
                    )
                    .child(
                        Button::new("dbeaver-scan-btn")
                            .outline()
                            .small()
                            .icon(Icon::new(LucideIcon::Search).xsmall())
                            .label("Scan")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.scan(cx);
                            })),
                    ),
            )
            .when_some(self.scan_error.as_ref(), |col, err| {
                col.child(
                    Alert::warning("dbeaver-scan-warn", SharedString::from(err.clone())).small(),
                )
            })
            .when_some(self.discovery.as_ref(), |col, disc| {
                col.when_some(disc.credentials_note.as_ref(), |inner, note| {
                    inner.child(
                        Alert::info("dbeaver-creds-note", SharedString::from(note.clone())).small(),
                    )
                })
                .child(if disc.candidates.is_empty() {
                    div()
                        .h(px(200.0))
                        .child(render_empty_state(
                            "No connections found",
                            Some(
                                "Select a DBeaver .dbeaver directory containing data-sources.json.",
                            ),
                        ))
                        .into_any_element()
                } else {
                    div()
                        .w_full()
                        .h(px(240.0))
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().group_box)
                        .overflow_y_scrollbar()
                        .child(
                            v_flex()
                                .p_2()
                                .gap_1p5()
                                .children(disc.candidates.iter().map(|c| {
                                    let id = c.id.clone();
                                    let supported = c.driver_kind.is_some();
                                    let checked = supported && self.selected_ids.contains(&c.id);
                                    let logo = Self::logo_for_catalog_id(c.catalog_id);
                                    let env_color = match c.env {
                                        EnvironmentTag::Local => cx.theme().success,
                                        EnvironmentTag::Development => cx.theme().info,
                                        EnvironmentTag::Staging => cx.theme().warning,
                                        EnvironmentTag::Prod => cx.theme().danger,
                                    };
                                    let endpoint = match c.port {
                                        Some(p) => format!("{}:{p}", c.host),
                                        None => c.host.clone(),
                                    };
                                    h_flex()
                                        .justify_between()
                                        .items_center()
                                        .gap_2()
                                        .px_2p5()
                                        .py_1p5()
                                        .rounded(cx.theme().radius)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .bg(cx.theme().background)
                                        .child(
                                            h_flex()
                                                .gap_2()
                                                .items_center()
                                                .flex_1()
                                                .min_w_0()
                                                .child(
                                                    Checkbox::new(SharedString::from(format!(
                                                        "dbeaver-chk-{}",
                                                        c.id
                                                    )))
                                                    .checked(checked)
                                                    .disabled(!supported)
                                                    .on_click(cx.listener(
                                                        move |this, next, _, cx| {
                                                            if *next {
                                                                this.selected_ids
                                                                    .insert(id.clone());
                                                            } else {
                                                                this.selected_ids.remove(&id);
                                                            }
                                                            cx.notify();
                                                        },
                                                    )),
                                                )
                                                .child(
                                                    svg()
                                                        .path(logo)
                                                        .size_4()
                                                        .text_color(cx.theme().foreground),
                                                )
                                                .child(
                                                    v_flex()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_weight(FontWeight::MEDIUM)
                                                                .truncate()
                                                                .child(c.name.clone()),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .text_color(
                                                                    cx.theme().muted_foreground,
                                                                )
                                                                .truncate()
                                                                .child(format!(
                                                                    "{endpoint} · {}",
                                                                    c.raw_driver
                                                                )),
                                                        ),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .gap_1p5()
                                                .items_center()
                                                .child(div().size_2().rounded_full().bg(env_color))
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(cx.theme().muted_foreground)
                                                        .child(c.env.as_str()),
                                                )
                                                .when(c.show_all_databases, |b| {
                                                    b.child(
                                                        div()
                                                            .px_1p5()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().muted)
                                                            .text_xs()
                                                            .text_color(cx.theme().muted_foreground)
                                                            .child("All DBs"),
                                                    )
                                                })
                                                .when(!supported, |b| {
                                                    b.child(
                                                        div()
                                                            .px_1p5()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().muted)
                                                            .text_xs()
                                                            .text_color(cx.theme().muted_foreground)
                                                            .child("Coming soon"),
                                                    )
                                                }),
                                        )
                                })),
                        )
                        .into_any_element()
                })
            })
            .child(
                v_flex()
                    .gap_1()
                    .child(
                        Checkbox::new("dbeaver-import-passwords")
                            .checked(self.import_passwords)
                            .label(
                                "Import saved passwords to OS Keychain (decrypted in memory only)",
                            )
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.import_passwords = *checked;
                                cx.notify();
                            })),
                    )
                    .child(
                        Checkbox::new("dbeaver-replace-existing")
                            .checked(self.replace_existing)
                            .label("Overwrite existing qdx profiles with matching names")
                            .on_click(cx.listener(|this, checked, _, cx| {
                                this.replace_existing = *checked;
                                cx.notify();
                            })),
                    ),
            )
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .pt_2()
                    .child(
                        Button::new("dbeaver-cancel-btn")
                            .ghost()
                            .label("Cancel")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(DbeaverImportEvent::Cancelled);
                            })),
                    )
                    .child(
                        Button::new("dbeaver-import-confirm-btn")
                            .primary()
                            .label(format!("Import ({selected_supported_count})"))
                            .disabled(selected_supported_count == 0)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.perform_import(cx);
                            })),
                    ),
            )
    }
}
