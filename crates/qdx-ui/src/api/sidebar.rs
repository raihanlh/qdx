use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputEvent, InputState},
    popover::Popover,
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::{
    Anchor, AppContext as _, Context, Entity, EventEmitter, FontWeight, InteractiveElement as _,
    IntoElement, MouseButton, ParentElement as _, Render, SharedString,
    StatefulInteractiveElement as _, StyleRefinement, Styled as _, Subscription, Window, div,
    prelude::FluentBuilder as _, px, relative,
};
use qdx_api::mock::MockRequestLog;
use qdx_api::model::{
    ApiHistoryEntry, CollectionTree, CookieRecord, DEFAULT_MOCK_PORT, Environment, Folder,
    HttpMethod, ProtocolKind,
};
use qdx_api::store::ApiStore;
use qdx_core::EnvironmentTag;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::runtime::MAX_PERSISTED_EXPANDED_IDS;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum ApiSidebarSection {
    #[default]
    Collections,
    Environments,
    History,
    Cookies,
    Mock,
}

impl ApiSidebarSection {
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::Collections => "collections",
            Self::Environments => "environments",
            Self::History => "history",
            Self::Cookies => "cookies",
            Self::Mock => "mock",
        }
    }

    #[must_use]
    pub fn from_key(key: &str) -> Self {
        match key {
            "environments" => Self::Environments,
            "history" => Self::History,
            "cookies" => Self::Cookies,
            "mock" => Self::Mock,
            _ => Self::Collections,
        }
    }

    pub const fn filter_placeholder(self) -> Option<&'static str> {
        match self {
            Self::Collections => Some("Filter requests…"),
            Self::Environments => Some("Filter variables…"),
            Self::History => Some("Filter history…"),
            Self::Cookies => Some("Filter cookies…"),
            Self::Mock => None,
        }
    }
}

fn env_var_matches(v: &qdx_api::model::EnvVariable, q: &str) -> bool {
    q.is_empty()
        || v.key.to_ascii_lowercase().contains(q)
        || (!v.secret && v.value.to_ascii_lowercase().contains(q))
}

fn history_entry_matches(entry: &ApiHistoryEntry, q: &str) -> bool {
    q.is_empty()
        || entry.url_redacted.to_ascii_lowercase().contains(q)
        || entry.request_name.to_ascii_lowercase().contains(q)
        || entry.method.as_str().to_ascii_lowercase().contains(q)
        || entry
            .status_code
            .is_some_and(|c| c.to_string().contains(q))
}

fn cookie_matches(c: &CookieRecord, q: &str) -> bool {
    q.is_empty()
        || c.name.to_ascii_lowercase().contains(q)
        || c.domain.to_ascii_lowercase().contains(q)
        || c.path.to_ascii_lowercase().contains(q)
}

#[derive(Debug, Clone)]
pub enum ApiSidebarEvent {
    SelectEnvironment(Option<String>),
    OpenRequest(String),
    NewRequest {
        collection_id: String,
        folder_id: Option<String>,
    },
    NewCollection,
    NewFolder {
        collection_id: String,
        parent_folder_id: Option<String>,
    },
    RunCollection {
        collection_id: String,
        folder_id: Option<String>,
    },
    LoadTestRequest(String),
    LoadTestCollection {
        collection_id: String,
        folder_id: Option<String>,
    },
    DuplicateRequest(String),
    TogglePinCollection {
        collection_id: String,
        pinned: bool,
    },
    DeleteCollection(String),
    DeleteRequest(String),
    /// Move this collection (with its folders and requests) into another workspace.
    MoveCollectionToWorkspace(String),
    /// Copy this collection into another workspace, keeping the source intact.
    DuplicateCollectionToWorkspace(String),
    /// Move this environment into another workspace (never offered for Globals).
    MoveEnvironmentToWorkspace(String),
    /// Copy this environment into another workspace, keeping the source intact.
    DuplicateEnvironmentToWorkspace(String),
    /// Delete this environment from the current workspace.
    DeleteEnvironment(String),
    OpenImportPostman,
    ExportDir,
    OpenHistory(ApiHistoryEntry),
    EnvironmentsChanged,
    CookiesChanged,
    SessionStateChanged,
    StartMock {
        collection_id: String,
        port: u16,
    },
    StopMock,
}

/// Left sidebar for the API workbench: Environment switcher pill, live search,
/// Collections tree, Environments editor, History, Cookie Jar, and Mock server controls.
pub struct ApiSidebarView {
    api_store: Arc<ApiStore>,
    section: ApiSidebarSection,
    trees: Vec<CollectionTree>,
    envs: Vec<Environment>,
    active_env_id: Option<String>,
    history: Vec<ApiHistoryEntry>,
    cookies: Vec<CookieRecord>,
    mock_url: Option<String>,
    mock_logs: Vec<MockRequestLog>,
    mock_collection_id: Option<String>,
    expanded_ids: BTreeSet<String>,
    has_saved_expanded: bool,
    selected_env_edit_id: Option<String>,
    open_context_menu: Option<String>,

    filter_input: Entity<InputState>,
    new_env_name_input: Entity<InputState>,
    new_var_key_input: Entity<InputState>,
    new_var_val_input: Entity<InputState>,
    new_var_secret: bool,
    mock_port_input: Entity<InputState>,
    filters: HashMap<ApiSidebarSection, String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ApiSidebarEvent> for ApiSidebarView {}

impl ApiSidebarView {
    pub fn new(api_store: Arc<ApiStore>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let filter_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder(
                ApiSidebarSection::Collections
                    .filter_placeholder()
                    .unwrap_or("Filter…"),
            )
        });
        let new_env_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("New environment name"));
        let new_var_key_input = cx.new(|cx| InputState::new(window, cx).placeholder("KEY"));
        let new_var_val_input = cx.new(|cx| InputState::new(window, cx).placeholder("value"));
        let mock_port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .default_value(DEFAULT_MOCK_PORT.to_string())
                .placeholder("28432")
        });

        let sub = cx.subscribe_in(
            &filter_input,
            window,
            |this, state, event: &InputEvent, _, cx| {
                if matches!(event, InputEvent::Change) {
                    let value = state.read(cx).value().to_string();
                    if value.is_empty() {
                        this.filters.remove(&this.section);
                    } else {
                        this.filters.insert(this.section, value);
                    }
                    cx.notify();
                }
            },
        );

        Self {
            api_store,
            section: ApiSidebarSection::Collections,
            trees: Vec::new(),
            envs: Vec::new(),
            active_env_id: None,
            history: Vec::new(),
            cookies: Vec::new(),
            mock_url: None,
            mock_logs: Vec::new(),
            mock_collection_id: None,
            expanded_ids: BTreeSet::new(),
            has_saved_expanded: false,
            selected_env_edit_id: None,
            open_context_menu: None,
            filter_input,
            new_env_name_input,
            new_var_key_input,
            new_var_val_input,
            new_var_secret: false,
            mock_port_input,
            filters: HashMap::new(),
            _subscriptions: vec![sub],
        }
    }

    fn current_filter(&self) -> String {
        self.filters
            .get(&self.section)
            .cloned()
            .unwrap_or_default()
    }

    fn current_filter_lower(&self) -> String {
        self.current_filter().trim().to_ascii_lowercase()
    }

    pub fn restore_session(
        &mut self,
        section: ApiSidebarSection,
        expanded_ids: Vec<String>,
        has_saved_expanded: bool,
        selected_env_edit_id: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.section = section;
        self.expanded_ids = expanded_ids
            .into_iter()
            .take(MAX_PERSISTED_EXPANDED_IDS)
            .collect();
        self.has_saved_expanded = has_saved_expanded;
        self.selected_env_edit_id = selected_env_edit_id;
        if let Some(ph) = section.filter_placeholder() {
            let saved = self.current_filter();
            self.filter_input.update(cx, |input, cx| {
                input.set_placeholder(ph, window, cx);
                input.set_value(saved, window, cx);
            });
        }
        cx.notify();
    }

    #[must_use]
    pub fn session_state(&self) -> (ApiSidebarSection, Vec<String>, bool, Option<String>) {
        (
            self.section,
            self.expanded_ids
                .iter()
                .take(MAX_PERSISTED_EXPANDED_IDS)
                .cloned()
                .collect(),
            self.has_saved_expanded,
            self.selected_env_edit_id.clone(),
        )
    }

    fn set_section(
        &mut self,
        sec: ApiSidebarSection,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.section = sec;
        self.open_context_menu = None;
        if let Some(ph) = sec.filter_placeholder() {
            let saved = self.current_filter();
            self.filter_input.update(cx, |input, cx| {
                input.set_placeholder(ph, window, cx);
                input.set_value(saved, window, cx);
            });
        }
        cx.emit(ApiSidebarEvent::SessionStateChanged);
        cx.notify();
    }

    #[allow(clippy::too_many_arguments)]
    pub fn set_data(
        &mut self,
        trees: Vec<CollectionTree>,
        envs: Vec<Environment>,
        active_env_id: Option<String>,
        history: Vec<ApiHistoryEntry>,
        cookies: Vec<CookieRecord>,
        mock_url: Option<String>,
        mock_logs: Vec<MockRequestLog>,
        cx: &mut Context<Self>,
    ) {
        if !self.has_saved_expanded && self.expanded_ids.is_empty() && trees.len() <= 5 {
            for t in &trees {
                self.expanded_ids.insert(t.collection.id.clone());
            }
        }
        if self.mock_collection_id.is_none() {
            self.mock_collection_id = trees.first().map(|t| t.collection.id.clone());
        }
        if self.selected_env_edit_id.is_none() {
            self.selected_env_edit_id = active_env_id
                .clone()
                .or_else(|| envs.first().map(|e| e.id.clone()));
        }
        self.trees = trees;
        self.envs = envs;
        self.active_env_id = active_env_id;
        self.history = history;
        self.cookies = cookies;
        self.mock_url = mock_url;
        self.mock_logs = mock_logs;
        cx.notify();
    }

    fn toggle_expand(&mut self, id: &str, cx: &mut Context<Self>) {
        self.has_saved_expanded = true;
        if !self.expanded_ids.remove(id) {
            self.expanded_ids.insert(id.to_string());
        }
        cx.emit(ApiSidebarEvent::SessionStateChanged);
        cx.notify();
    }

    fn env_dot_color(tag: EnvironmentTag, cx: &Context<Self>) -> gpui_kit::Hsla {
        match tag {
            EnvironmentTag::Local => cx.theme().success,
            EnvironmentTag::Development => cx.theme().info,
            EnvironmentTag::Staging => cx.theme().warning,
            EnvironmentTag::Prod => cx.theme().danger,
        }
    }

    fn render_collections(&self, cx: &mut Context<Self>) -> impl IntoElement {
        if self.trees.is_empty() {
            return v_flex()
                .w_full()
                .p_4()
                .gap_3()
                .items_center()
                .child(render_empty_state(
                    "No collections yet",
                    Some("Import a collection or create one to start sending requests."),
                ))
                .child(
                    Button::new("api-empty-import-btn")
                        .outline()
                        .xsmall()
                        .icon(Icon::new(LucideIcon::Download).xsmall())
                        .label("Import Postman…")
                        .on_click(cx.listener(|_, _, _, cx| {
                            cx.emit(ApiSidebarEvent::OpenImportPostman);
                        })),
                )
                .into_any_element();
        }

        let q = self.current_filter_lower();
        let mut pinned_entries = Vec::new();
        let mut unpinned_entries = Vec::new();
        for tree in &self.trees {
            let col_name = &tree.collection.name;
            let matching_reqs: Vec<_> = tree
                .requests
                .iter()
                .filter(|r| {
                    q.is_empty()
                        || r.name.to_ascii_lowercase().contains(&q)
                        || r.url.to_ascii_lowercase().contains(&q)
                        || col_name.to_ascii_lowercase().contains(&q)
                })
                .collect();
            if !q.is_empty() && matching_reqs.is_empty() {
                continue;
            }
            if tree.collection.pinned {
                pinned_entries.push((tree, matching_reqs));
            } else {
                unpinned_entries.push((tree, matching_reqs));
            }
        }

        let mut rows = Vec::new();
        if !pinned_entries.is_empty() {
            rows.push(
                div()
                    .id("api-col-section-pinned")
                    .px_2()
                    .pt_1()
                    .pb_0p5()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(cx.theme().muted_foreground)
                    .child("Pinned")
                    .into_any_element(),
            );
            for (tree, matching_reqs) in &pinned_entries {
                self.push_collection_tree(tree, matching_reqs, &q, &mut rows, cx);
            }
            if !unpinned_entries.is_empty() {
                rows.push(
                    div()
                        .id("api-col-section-collections")
                        .w_full()
                        .mt_1()
                        .pt_1p5()
                        .px_2()
                        .pb_0p5()
                        .border_t_1()
                        .border_color(cx.theme().sidebar_border)
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(cx.theme().muted_foreground)
                        .child("Collections")
                        .into_any_element(),
                );
            }
        }
        for (tree, matching_reqs) in &unpinned_entries {
            self.push_collection_tree(tree, matching_reqs, &q, &mut rows, cx);
        }

        if !q.is_empty() && rows.is_empty() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No matching requests",
                    Some("Try a different search term or clear the filter."),
                ))
                .into_any_element();
        }

        v_flex()
            .w_full()
            .min_w_0()
            .px_1p5()
            .py_1()
            .gap_0p5()
            .children(rows)
            .into_any_element()
    }

    fn push_collection_tree(
        &self,
        tree: &CollectionTree,
        matching_reqs: &[&qdx_api::model::ApiRequestSpec],
        q: &str,
        rows: &mut Vec<gpui_kit::AnyElement>,
        cx: &mut Context<Self>,
    ) {
        let col_id = tree.collection.id.clone();
        let col_name = tree.collection.name.clone();
        let col_name_header = col_name.clone();
        let pinned = tree.collection.pinned;
        let expanded = !q.is_empty() || self.expanded_ids.contains(&col_id);
        let col_id_toggle = col_id.clone();
        let col_id_pin = col_id.clone();
        let col_id_menu_pin = col_id.clone();
        let col_id_new = col_id.clone();
        let col_id_folder = col_id.clone();
        let col_id_run = col_id.clone();
        let col_id_load = col_id.clone();
        let col_id_del = col_id.clone();
        let col_id_move = col_id.clone();
        let col_id_dup = col_id.clone();
        let row_group = SharedString::from(format!("api-col-grp-{col_id}"));
        let pin_label = if pinned {
            "Unpin collection"
        } else {
            "Pin collection"
        };
        let pin_color = if pinned {
            cx.theme().primary
        } else {
            cx.theme().muted_foreground
        };
        let view = cx.entity();

        let col_row = h_flex()
            .id(SharedString::from(format!("api-col-{col_id}")))
            .group(row_group.clone())
            .w_full()
            .pl_2()
            .pr_1()
            .py_0p5()
            .gap_1()
            .items_center()
            .rounded(cx.theme().radius)
            .hover(|s| s.bg(cx.theme().list_hover))
            .child(
                h_flex()
                    .id(SharedString::from(format!("api-col-toggle-{col_id}")))
                    .flex_1()
                    .min_w_0()
                    .py_0p5()
                    .gap_1p5()
                    .items_center()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.toggle_expand(&col_id_toggle, cx);
                    }))
                    .child(
                        Icon::new(if expanded {
                            LucideIcon::ChevronDown
                        } else {
                            LucideIcon::ChevronRight
                        })
                        .xsmall()
                        .flex_shrink_0()
                        .text_color(cx.theme().muted_foreground),
                    )
                    .child(
                        Icon::new(LucideIcon::Folder)
                            .xsmall()
                            .flex_shrink_0()
                            .text_color(cx.theme().muted_foreground),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .truncate()
                            .child(SharedString::from(col_name)),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .font_features(tabular_nums())
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(tree.requests.len().to_string()),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .when(!pinned, |d| {
                        d.opacity(0.0)
                            .group_hover(row_group.clone(), |s| s.opacity(1.0))
                    })
                    .child(
                        Button::new(SharedString::from(format!("api-col-pin-{col_id}")))
                            .ghost()
                            .xsmall()
                            .icon(Icon::new(LucideIcon::Pin).xsmall().text_color(pin_color))
                            .tooltip(pin_label)
                            .accessibility_label(pin_label)
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.emit(ApiSidebarEvent::TogglePinCollection {
                                    collection_id: col_id_pin.clone(),
                                    pinned: !pinned,
                                });
                            })),
                    ),
            );

        let ctx_key = format!("col:{col_id}");
        let col_wrapped = self.wrap_row_context_menu(
            ctx_key,
            col_row,
            move |ctx_pop, cx| {
                let fg = cx.theme().foreground;
                let primary_fg = cx.theme().primary;
                let danger_fg = cx.theme().danger;
                let v_pin = view.clone();
                let v1 = view.clone();
                let v2 = view.clone();
                let v3 = view.clone();
                let v4 = view.clone();
                let v5 = view.clone();
                let v6 = view.clone();
                let v7 = view.clone();
                let cp_pin = ctx_pop.clone();
                let cp1 = ctx_pop.clone();
                let cp2 = ctx_pop.clone();
                let cp3 = ctx_pop.clone();
                let cp4 = ctx_pop.clone();
                let cp5 = ctx_pop.clone();
                let cp6 = ctx_pop.clone();
                let cp7 = ctx_pop.clone();
                let c_pin = col_id_menu_pin.clone();
                let c1 = col_id_new.clone();
                let c2 = col_id_folder.clone();
                let c3 = col_id_run.clone();
                let c4 = col_id_load.clone();
                let c5 = col_id_del.clone();
                let c6 = col_id_move.clone();
                let c7 = col_id_dup.clone();

                ctx_menu_container(col_name_header.clone(), cx)
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-pin-{c_pin}"),
                            LucideIcon::Pin,
                            if pinned { primary_fg } else { fg },
                            pin_label,
                            fg,
                            pinned,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp_pin.update(cx, |st, cx| st.dismiss(window, cx));
                            v_pin.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::TogglePinCollection {
                                    collection_id: c_pin.clone(),
                                    pinned: !pinned,
                                });
                            });
                        }),
                    )
                    .child(ctx_divider(cx))
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-new-req-{c1}"),
                            LucideIcon::Plus,
                            fg,
                            "New request",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp1.update(cx, |st, cx| st.dismiss(window, cx));
                            v1.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::NewRequest {
                                    collection_id: c1.clone(),
                                    folder_id: None,
                                });
                            });
                        }),
                    )
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-new-folder-{c2}"),
                            LucideIcon::Folder,
                            fg,
                            "New folder",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp2.update(cx, |st, cx| st.dismiss(window, cx));
                            v2.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::NewFolder {
                                    collection_id: c2.clone(),
                                    parent_folder_id: None,
                                });
                            });
                        }),
                    )
                    .child(ctx_divider(cx))
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-run-{c3}"),
                            LucideIcon::Play,
                            fg,
                            "Run collection",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp3.update(cx, |st, cx| st.dismiss(window, cx));
                            v3.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::RunCollection {
                                    collection_id: c3.clone(),
                                    folder_id: None,
                                });
                            });
                        }),
                    )
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-load-{c4}"),
                            LucideIcon::Activity,
                            fg,
                            "Load test…",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp4.update(cx, |st, cx| st.dismiss(window, cx));
                            v4.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::LoadTestCollection {
                                    collection_id: c4.clone(),
                                    folder_id: None,
                                });
                            });
                        }),
                    )
                    .child(ctx_divider(cx))
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-move-ws-{c6}"),
                            LucideIcon::ArrowUpRight,
                            fg,
                            "Move to workspace…",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp6.update(cx, |st, cx| st.dismiss(window, cx));
                            v6.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::MoveCollectionToWorkspace(c6.clone()));
                            });
                        }),
                    )
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-dup-ws-{c7}"),
                            LucideIcon::Files,
                            fg,
                            "Duplicate to workspace…",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp7.update(cx, |st, cx| st.dismiss(window, cx));
                            v7.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::DuplicateCollectionToWorkspace(
                                    c7.clone(),
                                ));
                            });
                        }),
                    )
                    .child(ctx_divider(cx))
                    .child(
                        ctx_row_btn(
                            format!("api-col-ctx-delete-{c5}"),
                            LucideIcon::Trash,
                            danger_fg,
                            "Delete collection",
                            danger_fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp5.update(cx, |st, cx| st.dismiss(window, cx));
                            v5.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::DeleteCollection(c5.clone()));
                            });
                        }),
                    )
                    .into_any_element()
            },
            cx,
        );
        rows.push(col_wrapped);

        if expanded {
            self.push_folder_children(tree, None, 1, q, rows, cx);
            for req in matching_reqs.iter().filter(|r| r.folder_id.is_none()) {
                rows.push(self.render_request_row(req, 1, cx));
            }
        }
    }

    fn push_folder_children(
        &self,
        tree: &CollectionTree,
        parent: Option<&str>,
        depth: usize,
        q: &str,
        out: &mut Vec<gpui_kit::AnyElement>,
        cx: &mut Context<Self>,
    ) {
        let folders: Vec<&Folder> = tree
            .folders
            .iter()
            .filter(|f| f.parent_folder_id.as_deref() == parent)
            .collect();
        for folder in folders {
            let fid = folder.id.clone();
            let cid = tree.collection.id.clone();
            let expanded = !q.is_empty() || self.expanded_ids.contains(&fid);
            let fid_t = fid.clone();
            let fid_r = fid.clone();
            let fid_l = fid.clone();
            let fid_n = fid.clone();
            let cid_n = cid.clone();
            let cid_r = cid.clone();
            let cid_l = cid.clone();
            let view = cx.entity();

            let fld_name_header = folder.name.clone();
            let row = h_flex()
                .id(SharedString::from(format!("api-fld-{fid}")))
                .w_full()
                .min_w_0()
                .pl(gpui_kit::px(8.0 + depth.min(5) as f32 * 12.0))
                .pr_2()
                .py_1()
                .gap_1p5()
                .items_center()
                .rounded(cx.theme().radius)
                .hover(|s| s.bg(cx.theme().list_hover))
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.toggle_expand(&fid_t, cx);
                }))
                .child(
                    Icon::new(if expanded {
                        LucideIcon::ChevronDown
                    } else {
                        LucideIcon::ChevronRight
                    })
                    .xsmall()
                    .flex_shrink_0()
                    .text_color(cx.theme().muted_foreground),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .truncate()
                        .child(SharedString::from(folder.name.clone())),
                );

            let ctx_key = format!("fld:{fid}");
            let wrapped = self.wrap_row_context_menu(
                ctx_key,
                row,
                move |ctx_pop, cx| {
                    let fg = cx.theme().foreground;
                    let primary_fg = cx.theme().primary;
                    let v1 = view.clone();
                    let v2 = view.clone();
                    let v3 = view.clone();
                    let cp1 = ctx_pop.clone();
                    let cp2 = ctx_pop.clone();
                    let cp3 = ctx_pop.clone();
                    let c1 = cid_n.clone();
                    let f1 = fid_n.clone();
                    let c2 = cid_r.clone();
                    let f2 = fid_r.clone();
                    let c3 = cid_l.clone();
                    let f3 = fid_l.clone();

                    ctx_menu_container(fld_name_header.clone(), cx)
                        .child(
                            ctx_row_btn(
                                format!("api-fld-ctx-new-req-{f1}"),
                                LucideIcon::Plus,
                                fg,
                                "New request",
                                fg,
                                false,
                                primary_fg,
                            )
                            .on_click(move |_, window, cx| {
                                cp1.update(cx, |st, cx| st.dismiss(window, cx));
                                v1.update(cx, |this, cx| {
                                    this.open_context_menu = None;
                                    cx.emit(ApiSidebarEvent::NewRequest {
                                        collection_id: c1.clone(),
                                        folder_id: Some(f1.clone()),
                                    });
                                });
                            }),
                        )
                        .child(
                            ctx_row_btn(
                                format!("api-fld-ctx-run-{f2}"),
                                LucideIcon::Play,
                                fg,
                                "Run folder",
                                fg,
                                false,
                                primary_fg,
                            )
                            .on_click(move |_, window, cx| {
                                cp2.update(cx, |st, cx| st.dismiss(window, cx));
                                v2.update(cx, |this, cx| {
                                    this.open_context_menu = None;
                                    cx.emit(ApiSidebarEvent::RunCollection {
                                        collection_id: c2.clone(),
                                        folder_id: Some(f2.clone()),
                                    });
                                });
                            }),
                        )
                        .child(
                            ctx_row_btn(
                                format!("api-fld-ctx-load-{f3}"),
                                LucideIcon::Activity,
                                fg,
                                "Load test folder…",
                                fg,
                                false,
                                primary_fg,
                            )
                            .on_click(move |_, window, cx| {
                                cp3.update(cx, |st, cx| st.dismiss(window, cx));
                                v3.update(cx, |this, cx| {
                                    this.open_context_menu = None;
                                    cx.emit(ApiSidebarEvent::LoadTestCollection {
                                        collection_id: c3.clone(),
                                        folder_id: Some(f3.clone()),
                                    });
                                });
                            }),
                        )
                        .into_any_element()
                },
                cx,
            );
            out.push(wrapped);

            if expanded {
                self.push_folder_children(tree, Some(&fid), depth + 1, q, out, cx);
                for req in tree.requests.iter().filter(|r| {
                    r.folder_id.as_deref() == Some(&fid)
                        && (q.is_empty()
                            || r.name.to_ascii_lowercase().contains(q)
                            || r.url.to_ascii_lowercase().contains(q))
                }) {
                    out.push(self.render_request_row(req, depth + 1, cx));
                }
            }
        }
    }

    fn render_request_row(
        &self,
        req: &qdx_api::model::ApiRequestSpec,
        depth: usize,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let rid = req.id.clone();
        let rid_open = rid.clone();
        let rid_load = rid.clone();
        let rid_dup = rid.clone();
        let rid_del = rid.clone();
        let view = cx.entity();
        let m_label = crate::api::method_short_label(&req.method, req.protocol);
        let m_color = crate::api::method_color(&req.method, req.protocol, cx);

        let req_name_header = req.name.clone();
        let req_row = h_flex()
            .id(SharedString::from(format!("api-req-{rid}")))
            .w_full()
            .min_w_0()
            .pl(gpui_kit::px(12.0 + depth.min(5) as f32 * 12.0))
            .pr_2()
            .py_1()
            .gap_1p5()
            .items_center()
            .rounded(cx.theme().radius)
            .hover(|s| s.bg(cx.theme().list_hover))
            .on_click(cx.listener(move |_, _, _, cx| {
                cx.emit(ApiSidebarEvent::OpenRequest(rid_open.clone()));
            }))
            .child(
                div()
                    .w_10()
                    .flex_shrink_0()
                    .font_family(cx.theme().mono_font_family.clone())
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(m_color)
                    .child(m_label),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_xs()
                    .truncate()
                    .child(SharedString::from(req.name.clone())),
            );

        let ctx_key = format!("req:{rid}");
        self.wrap_row_context_menu(
            ctx_key,
            req_row,
            move |ctx_pop, cx| {
                let fg = cx.theme().foreground;
                let primary_fg = cx.theme().primary;
                let danger_fg = cx.theme().danger;
                let v1 = view.clone();
                let v2 = view.clone();
                let v3 = view.clone();
                let cp1 = ctx_pop.clone();
                let cp2 = ctx_pop.clone();
                let cp3 = ctx_pop.clone();
                let r1 = rid_load.clone();
                let r2 = rid_dup.clone();
                let r3 = rid_del.clone();

                ctx_menu_container(req_name_header.clone(), cx)
                    .child(
                        ctx_row_btn(
                            format!("api-req-ctx-load-{r1}"),
                            LucideIcon::Activity,
                            fg,
                            "Load test…",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp1.update(cx, |st, cx| st.dismiss(window, cx));
                            v1.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::LoadTestRequest(r1.clone()));
                            });
                        }),
                    )
                    .child(
                        ctx_row_btn(
                            format!("api-req-ctx-dup-{r2}"),
                            LucideIcon::Files,
                            fg,
                            "Duplicate",
                            fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp2.update(cx, |st, cx| st.dismiss(window, cx));
                            v2.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::DuplicateRequest(r2.clone()));
                            });
                        }),
                    )
                    .child(ctx_divider(cx))
                    .child(
                        ctx_row_btn(
                            format!("api-req-ctx-delete-{r3}"),
                            LucideIcon::Trash,
                            danger_fg,
                            "Delete request",
                            danger_fg,
                            false,
                            primary_fg,
                        )
                        .on_click(move |_, window, cx| {
                            cp3.update(cx, |st, cx| st.dismiss(window, cx));
                            v3.update(cx, |this, cx| {
                                this.open_context_menu = None;
                                cx.emit(ApiSidebarEvent::DeleteRequest(r3.clone()));
                            });
                        }),
                    )
                    .into_any_element()
            },
            cx,
        )
    }

    fn render_environments(&mut self, cx: &mut Context<Self>) -> impl IntoElement {
        let q = self.current_filter_lower();
        let selected_env = self
            .selected_env_edit_id
            .as_deref()
            .and_then(|id| self.envs.iter().find(|e| e.id == id))
            .cloned();
        let visible_envs: Vec<&Environment> = self
            .envs
            .iter()
            .filter(|env| {
                q.is_empty()
                    || env.name.to_ascii_lowercase().contains(&q)
                    || env.variables.iter().any(|v| env_var_matches(v, &q))
                    || self.selected_env_edit_id.as_deref() == Some(env.id.as_str())
            })
            .collect();

        v_flex()
            .w_full()
            .min_w_0()
            .p_2()
            .gap_2()
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_1()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.new_env_name_input).xsmall()))
                    .child(
                        Button::new("api-env-add")
                            .outline()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(Icon::new(LucideIcon::Plus).xsmall())
                            .tooltip("Create environment")
                            .accessibility_label("Create environment")
                            .on_click(cx.listener(|this, _, _, cx| {
                                let name = this.new_env_name_input.read(cx).value().trim().to_string();
                                if name.is_empty() {
                                    return;
                                }
                                let lower = name.to_ascii_lowercase();
                                let tag = if lower.contains("prod") {
                                    EnvironmentTag::Prod
                                } else if lower.contains("stag") || lower.contains("stg") {
                                    EnvironmentTag::Staging
                                } else if lower.contains("dev") {
                                    EnvironmentTag::Development
                                } else {
                                    EnvironmentTag::Local
                                };
                                let env = Environment {
                                    name,
                                    env_tag: tag,
                                    ..Environment::default()
                                };
                                if this.api_store.upsert_environment(&env).is_ok() {
                                    this.selected_env_edit_id = Some(env.id);
                                    cx.emit(ApiSidebarEvent::EnvironmentsChanged);
                                }
                            })),
                    ),
            )
            .children(visible_envs.into_iter().map(|env| {
                let id = env.id.clone();
                let is_sel = self.selected_env_edit_id.as_deref() == Some(&id);
                let is_active = self.active_env_id.as_deref() == Some(&id);
                let id_sel = id.clone();
                let id_act = id.clone();
                let id_act_menu = id_act.clone();
                let id_move = id.clone();
                let id_dup = id.clone();
                let id_del = id.clone();
                let is_globals = env.is_globals;
                let dot = Self::env_dot_color(env.env_tag, cx);
                let view = cx.entity();
                let env_name_header = env.name.clone();
                let env_row = h_flex()
                    .id(SharedString::from(format!("api-env-row-{id}")))
                    .w_full()
                    .px_2()
                    .py_1()
                    .gap_1p5()
                    .items_center()
                    .rounded(cx.theme().radius)
                    .when(is_sel, |s| s.bg(cx.theme().sidebar_accent))
                    .hover(|s| s.bg(cx.theme().list_hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected_env_edit_id = Some(id_sel.clone());
                        cx.emit(ApiSidebarEvent::SessionStateChanged);
                        cx.notify();
                    }))
                    .child(div().size_2().rounded_full().flex_shrink_0().bg(dot))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .when(is_active, |d| d.font_weight(FontWeight::MEDIUM))
                            .truncate()
                            .child(SharedString::from(env.name.clone())),
                    )
                    .child(
                        Button::new(SharedString::from(format!("api-env-use-{id}")))
                            .when(is_active, |b| b.secondary())
                            .when(!is_active, |b| b.ghost())
                            .xsmall()
                            .flex_shrink_0()
                            .disabled(is_active)
                            .label(if is_active { "Active" } else { "Use" })
                            .on_click(cx.listener(move |_, _, _, cx| {
                                cx.emit(ApiSidebarEvent::SelectEnvironment(Some(id_act.clone())));
                            })),
                    );

                let ctx_key = format!("env:{id}");
                self.wrap_row_context_menu(
                    ctx_key,
                    env_row,
                    move |ctx_pop, cx| {
                        let fg = cx.theme().foreground;
                        let primary_fg = cx.theme().primary;
                        let danger_fg = cx.theme().danger;
                        let v_act = view.clone();
                        let v_dup = view.clone();
                        let v_move = view.clone();
                        let v_del = view.clone();
                        let cp_act = ctx_pop.clone();
                        let cp_dup = ctx_pop.clone();
                        let cp_move = ctx_pop.clone();
                        let cp_del = ctx_pop.clone();
                        let id_act_menu = id_act_menu.clone();
                        let id_dup_menu = id_dup.clone();
                        let id_move_menu = id_move.clone();
                        let id_del_menu = id_del.clone();

                        ctx_menu_container(env_name_header.clone(), cx)
                            .child(
                                ctx_row_btn(
                                    format!("api-env-ctx-active-{id_act_menu}"),
                                    LucideIcon::Check,
                                    if is_active { primary_fg } else { fg },
                                    "Set active",
                                    fg,
                                    is_active,
                                    primary_fg,
                                )
                                .on_click(move |_, window, cx| {
                                    cp_act.update(cx, |st, cx| st.dismiss(window, cx));
                                    v_act.update(cx, |this, cx| {
                                        this.open_context_menu = None;
                                        cx.emit(ApiSidebarEvent::SelectEnvironment(Some(
                                            id_act_menu.clone(),
                                        )));
                                    });
                                }),
                            )
                            .child(ctx_divider(cx))
                            .child(
                                ctx_row_btn(
                                    format!("api-env-ctx-dup-ws-{id_dup_menu}"),
                                    LucideIcon::Files,
                                    fg,
                                    "Duplicate to workspace…",
                                    fg,
                                    false,
                                    primary_fg,
                                )
                                .on_click(move |_, window, cx| {
                                    cp_dup.update(cx, |st, cx| st.dismiss(window, cx));
                                    v_dup.update(cx, |this, cx| {
                                        this.open_context_menu = None;
                                        cx.emit(ApiSidebarEvent::DuplicateEnvironmentToWorkspace(
                                            id_dup_menu.clone(),
                                        ));
                                    });
                                }),
                            )
                            .when(!is_globals, |col| {
                                col.child(
                                    ctx_row_btn(
                                        format!("api-env-ctx-move-ws-{id_move_menu}"),
                                        LucideIcon::ArrowUpRight,
                                        fg,
                                        "Move to workspace…",
                                        fg,
                                        false,
                                        primary_fg,
                                    )
                                    .on_click(move |_, window, cx| {
                                        cp_move.update(cx, |st, cx| st.dismiss(window, cx));
                                        v_move.update(cx, |this, cx| {
                                            this.open_context_menu = None;
                                            cx.emit(ApiSidebarEvent::MoveEnvironmentToWorkspace(
                                                id_move_menu.clone(),
                                            ));
                                        });
                                    }),
                                )
                                .child(ctx_divider(cx))
                                .child(
                                    ctx_row_btn(
                                        format!("api-env-ctx-delete-{id_del_menu}"),
                                        LucideIcon::Trash,
                                        danger_fg,
                                        "Delete environment",
                                        danger_fg,
                                        false,
                                        primary_fg,
                                    )
                                    .on_click(move |_, window, cx| {
                                        cp_del.update(cx, |st, cx| st.dismiss(window, cx));
                                        v_del.update(cx, |this, cx| {
                                            this.open_context_menu = None;
                                            cx.emit(ApiSidebarEvent::DeleteEnvironment(
                                                id_del_menu.clone(),
                                            ));
                                        });
                                    }),
                                )
                            })
                            .into_any_element()
                    },
                    cx,
                )
            }))
            .when_some(selected_env, |el, env| {
                let eid = env.id.clone();
                let filtered_vars: Vec<_> = env
                    .variables
                    .iter()
                    .filter(|v| env_var_matches(v, &q))
                    .collect();
                el.child(
                    v_flex()
                        .pt_2()
                        .gap_1p5()
                        .border_t_1()
                        .border_color(cx.theme().border)
                        .child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .truncate()
                                .child(format!("Variables · {}", env.name)),
                        )
                        .when(!q.is_empty() && filtered_vars.is_empty(), |col| {
                            col.child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("No matching variables."),
                            )
                        })
                        .children(filtered_vars.into_iter().map(|v| {
                            h_flex()
                                .w_full()
                                .py_1()
                                .gap_1p5()
                                .items_center()
                                .border_b_1()
                                .border_color(cx.theme().sidebar_border)
                                .text_xs()
                                .min_w_0()
                                .when(!v.enabled, |r| r.opacity(0.5))
                                .child(
                                    div()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .min_w_0()
                                        .truncate()
                                        .flex_1()
                                        .child(SharedString::from(v.key.clone())),
                                )
                                .child(
                                    div()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .text_color(cx.theme().muted_foreground)
                                        .min_w_0()
                                        .truncate()
                                        .flex_1()
                                        .child(if v.secret {
                                            "••••••••".to_string()
                                        } else {
                                            v.value.clone()
                                        }),
                                )
                        }))
                        .child(
                            v_flex()
                                .w_full()
                                .min_w_0()
                                .gap_1()
                                .pt_1()
                                .child(div().w_full().min_w_0().child(Input::new(&self.new_var_key_input).xsmall()))
                                .child(div().w_full().min_w_0().child(Input::new(&self.new_var_val_input).xsmall()))
                                .child(
                                    h_flex()
                                        .w_full()
                                        .flex_wrap()
                                        .gap_x_2()
                                        .gap_y_1p5()
                                        .justify_between()
                                        .items_center()
                                        .min_w_0()
                                        .child(
                                            Checkbox::new("api-env-var-secret")
                                                .checked(self.new_var_secret)
                                                .label("Vault secret")
                                                .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                                    this.new_var_secret = *checked;
                                                    cx.notify();
                                                })),
                                        )
                                        .child(
                                            Button::new("api-env-var-save")
                                                .outline()
                                                .xsmall()
                                                .flex_shrink_0()
                                                .label("Set")
                                                .on_click(cx.listener(move |this, _, _, cx| {
                                                    let key = this
                                                        .new_var_key_input
                                                        .read(cx)
                                                        .value()
                                                        .trim()
                                                        .to_string();
                                                    let val = this
                                                        .new_var_val_input
                                                        .read(cx)
                                                        .value()
                                                        .to_string();
                                                    if key.is_empty() {
                                                        return;
                                                    }
                                                    let _ = this.api_store.set_env_variable(
                                                        &eid,
                                                        &key,
                                                        &val,
                                                        this.new_var_secret,
                                                    );
                                                    cx.emit(ApiSidebarEvent::EnvironmentsChanged);
                                                })),
                                        ),
                                ),
                        ),
                )
            })
    }

    fn render_history(&self, cx: &mut Context<Self>) -> impl IntoElement {
        if self.history.is_empty() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No history yet",
                    Some("Sent requests appear here with redacted URLs."),
                ))
                .into_any_element();
        }
        let q = self.current_filter_lower();
        let filtered: Vec<&ApiHistoryEntry> = self
            .history
            .iter()
            .filter(|entry| history_entry_matches(entry, &q))
            .collect();
        if !q.is_empty() && filtered.is_empty() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No matching history",
                    Some("Try a different search term or clear the filter."),
                ))
                .into_any_element();
        }
        v_flex()
            .w_full()
            .min_w_0()
            .px_1p5()
            .py_1()
            .gap_0p5()
            .children(filtered.into_iter().map(|entry| {
                let e = entry.clone();
                let m_color = crate::api::method_color(&entry.method, entry.protocol, cx);
                let (status_str, status_color) = match entry.status_code {
                    Some(c) if c < 300 => (c.to_string(), cx.theme().success),
                    Some(c) if c < 400 => (c.to_string(), cx.theme().info),
                    Some(c) if c < 500 => (c.to_string(), cx.theme().warning),
                    Some(c) => (c.to_string(), cx.theme().danger),
                    None => ("ERR".into(), cx.theme().danger),
                };
                h_flex()
                    .id(SharedString::from(format!("api-hist-{}", entry.id)))
                    .w_full()
                    .min_w_0()
                    .px_2()
                    .py_1p5()
                    .gap_1p5()
                    .items_center()
                    .rounded(cx.theme().radius)
                    .hover(|s| s.bg(cx.theme().list_hover))
                    .on_click(cx.listener(move |_, _, _, cx| {
                        cx.emit(ApiSidebarEvent::OpenHistory(e.clone()));
                    }))
                    .child(
                        div()
                            .w_10()
                            .flex_shrink_0()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(m_color)
                            .child(crate::api::method_short_label(&entry.method, entry.protocol)),
                    )
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_xs()
                                    .truncate()
                                    .child(SharedString::from(entry.url_redacted.clone())),
                            )
                            .child(
                                h_flex()
                                    .gap_2()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .font_features(tabular_nums())
                                    .text_xs()
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(status_color)
                                            .child(status_str),
                                    )
                                    .child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(format!("{} ms", entry.elapsed_ms)),
                                    ),
                            ),
                    )
            }))
            .into_any_element()
    }

    fn render_cookies(&self, cx: &mut Context<Self>) -> impl IntoElement {
        if self.cookies.is_empty() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "Cookie jar is empty",
                    Some("Response cookies are stored encrypted in the Vault."),
                ))
                .into_any_element();
        }
        let q = self.current_filter_lower();
        let filtered: Vec<&CookieRecord> = self
            .cookies
            .iter()
            .filter(|c| cookie_matches(c, &q))
            .collect();
        if !q.is_empty() && filtered.is_empty() {
            return div()
                .p_4()
                .child(render_empty_state(
                    "No matching cookies",
                    Some("Try a different search term or clear the filter."),
                ))
                .into_any_element();
        }
        v_flex()
            .w_full()
            .min_w_0()
            .p_2()
            .gap_1p5()
            .when(q.is_empty(), |col| {
                col.child(
                    h_flex()
                        .justify_end()
                        .child(
                            Button::new("api-cookies-clear")
                                .ghost()
                                .xsmall()
                                .flex_shrink_0()
                                .label("Clear all")
                                .on_click(cx.listener(|this, _, _, cx| {
                                    let _ = this.api_store.clear_cookies();
                                    cx.emit(ApiSidebarEvent::CookiesChanged);
                                })),
                        ),
                )
            })
            .children(filtered.into_iter().map(|c| {
                let cid = c.id.clone();
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_2()
                    .py_1()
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
                                div()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_xs()
                                    .truncate()
                                    .child(SharedString::from(c.name.clone())),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(format!("{}{}", c.domain, c.path)),
                            ),
                    )
                    .child(
                        Button::new(SharedString::from(format!("api-ck-del-{cid}")))
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(Icon::new(LucideIcon::Trash).xsmall())
                            .tooltip("Delete cookie")
                            .accessibility_label("Delete cookie")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                let _ = this.api_store.delete_cookie(&cid);
                                cx.emit(ApiSidebarEvent::CookiesChanged);
                            })),
                    )
            }))
            .into_any_element()
    }

    fn render_mock(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_running = self.mock_url.is_some();
        v_flex()
            .w_full()
            .min_w_0()
            .p_3()
            .gap_2p5()
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child("Serves saved example responses on 127.0.0.1."),
            )
            .child(
                h_flex()
                    .w_full()
                    .flex_wrap()
                    .gap_2()
                    .items_center()
                    .min_w_0()
                    .child(
                        div()
                            .w_20()
                            .flex_shrink_0()
                            .font_features(tabular_nums())
                            .child(Input::new(&self.mock_port_input).xsmall()),
                    )
                    .child(if is_running {
                        Button::new("api-mock-stop")
                            .danger()
                            .xsmall()
                            .flex_shrink_0()
                            .label("Stop")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ApiSidebarEvent::StopMock);
                            }))
                    } else {
                        Button::new("api-mock-start")
                            .primary()
                            .xsmall()
                            .flex_shrink_0()
                            .disabled(self.mock_collection_id.is_none())
                            .label("Start")
                            .on_click(cx.listener(|this, _, _, cx| {
                                let Some(col_id) = this.mock_collection_id.clone() else {
                                    return;
                                };
                                let port = this
                                    .mock_port_input
                                    .read(cx)
                                    .value()
                                    .trim()
                                    .parse::<u16>()
                                    .unwrap_or(DEFAULT_MOCK_PORT);
                                cx.emit(ApiSidebarEvent::StartMock {
                                    collection_id: col_id,
                                    port,
                                });
                            }))
                    }),
            )
            .when_some(self.mock_url.as_ref(), |el, url| {
                el.child(
                    div()
                        .min_w_0()
                        .font_family(cx.theme().mono_font_family.clone())
                        .font_features(tabular_nums())
                        .text_xs()
                        .text_color(cx.theme().success)
                        .truncate()
                        .child(SharedString::from(url.clone())),
                )
            })
            .children(self.mock_logs.iter().rev().take(40).map(|log| {
                h_flex()
                    .w_full()
                    .gap_1p5()
                    .text_xs()
                    .font_family(cx.theme().mono_font_family.clone())
                    .font_features(tabular_nums())
                    .min_w_0()
                    .child(
                        div()
                            .flex_shrink_0()
                            .text_color(cx.theme().muted_foreground)
                            .child(log.status_code.to_string()),
                    )
                    .child(
                        div()
                            .flex_shrink_0()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(crate::api::method_color(
                                &HttpMethod::parse_lossy(&log.method),
                                ProtocolKind::Http,
                                cx,
                            ))
                            .child(log.method.clone()),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .child(SharedString::from(log.path.clone())),
                    )
            }))
    }
    fn wrap_row_context_menu<T: IntoElement + 'static>(
        &self,
        ctx_key: String,
        trigger: T,
        content_builder: impl Fn(
                Entity<gpui_kit::component::popover::PopoverState>,
                &gpui_kit::App,
            ) -> gpui_kit::AnyElement
            + 'static,
        cx: &mut Context<Self>,
    ) -> gpui_kit::AnyElement {
        let ctx_open = self.open_context_menu.as_deref() == Some(ctx_key.as_str());
        let mut row_trigger_style = StyleRefinement::default();
        row_trigger_style.size.width = Some(relative(1.0).into());
        let view_for_open = cx.entity();
        let key_for_open = ctx_key.clone();
        Popover::new(SharedString::from(format!("api-ctx-popover-{ctx_key}")))
            .mouse_button(MouseButton::Right)
            .anchor(Anchor::LeftCenter)
            .offset(px(4.0))
            .trigger_style(row_trigger_style)
            .open(ctx_open)
            .on_open_change(move |open, _, cx| {
                let key = key_for_open.clone();
                view_for_open.update(cx, |this, cx| {
                    if *open {
                        this.open_context_menu = Some(key);
                    } else if this.open_context_menu.as_deref() == Some(key.as_str()) {
                        this.open_context_menu = None;
                    }
                    cx.notify();
                });
            })
            .trigger(ContextMenuTrigger::new(trigger))
            .content(move |_, _, cx| {
                let ctx_pop = cx.entity();
                content_builder(ctx_pop, cx)
            })
            .into_any_element()
    }
}

struct ContextMenuTrigger {
    inner: gpui_kit::AnyElement,
    selected: bool,
}

impl ContextMenuTrigger {
    fn new(inner: impl IntoElement + 'static) -> Self {
        Self {
            inner: inner.into_any_element(),
            selected: false,
        }
    }
}

impl gpui_kit::component::Selectable for ContextMenuTrigger {
    fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }

    fn is_selected(&self) -> bool {
        self.selected
    }
}

impl gpui_kit::RenderOnce for ContextMenuTrigger {
    fn render(self, _: &mut Window, _: &mut gpui_kit::App) -> impl IntoElement {
        self.inner
    }
}

impl IntoElement for ContextMenuTrigger {
    type Element = gpui_kit::AnyElement;

    fn into_element(self) -> Self::Element {
        self.inner
    }
}

fn ctx_menu_container(title: String, cx: &gpui_kit::App) -> gpui_kit::Div {
    v_flex().w(px(216.0)).gap_0p5().child(
        div()
            .px_2()
            .py_1()
            .text_xs()
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(cx.theme().muted_foreground)
            .truncate()
            .child(title),
    )
}

fn ctx_divider(cx: &gpui_kit::App) -> gpui_kit::Div {
    div().my_1().h(px(1.0)).w_full().bg(cx.theme().border)
}

fn ctx_row_btn(
    id: String,
    icon: LucideIcon,
    icon_color: gpui_kit::Hsla,
    label: &str,
    label_color: gpui_kit::Hsla,
    trailing_check: bool,
    primary_fg: gpui_kit::Hsla,
) -> Button {
    Button::new(SharedString::from(id))
        .ghost()
        .small()
        .w_full()
        .child(
            h_flex()
                .flex_1()
                .w_full()
                .min_w_0()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    h_flex()
                        .flex_1()
                        .min_w_0()
                        .items_center()
                        .gap_2()
                        .child(Icon::new(icon).xsmall().text_color(icon_color))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .text_color(label_color)
                                .truncate()
                                .child(label.to_string()),
                        ),
                )
                .when(trailing_check, |r| {
                    r.child(Icon::new(LucideIcon::Check).xsmall().text_color(primary_fg))
                }),
        )
}

impl Render for ApiSidebarView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active_env = self
            .active_env_id
            .as_deref()
            .and_then(|id| self.envs.iter().find(|e| e.id == id));
        let env_label = active_env
            .map(|e| e.name.clone())
            .unwrap_or_else(|| "No environment".into());
        let env_dot = active_env
            .map(|e| Self::env_dot_color(e.env_tag, cx))
            .unwrap_or(cx.theme().muted_foreground);
        let envs_for_pop = self.envs.clone();
        let active_env_for_pop = self.active_env_id.clone();
        let view_for_pop = cx.entity();

        v_flex()
            .size_full()
            .min_w_0()
            .bg(cx.theme().sidebar)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                v_flex()
                    .w_full()
                    .p_2()
                    .gap_1p5()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .child(
                        h_flex()
                            .w_full()
                            .justify_between()
                            .items_center()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(cx.theme().muted_foreground)
                                    .child("API"),
                            )
                            .child(
                                h_flex()
                                    .gap_0p5()
                                    .items_center()
                                    .flex_shrink_0()
                                    .child(
                                        Button::new("api-sidebar-import")
                                            .ghost()
                                            .xsmall()
                                            .icon(Icon::new(LucideIcon::Download).xsmall())
                                            .tooltip("Import Postman, cURL, or OpenAPI…")
                                            .accessibility_label("Import Postman, cURL, or OpenAPI")
                                            .on_click(cx.listener(|_, _, _, cx| {
                                                cx.emit(ApiSidebarEvent::OpenImportPostman);
                                            })),
                                    )
                                    .child(
                                        Button::new("api-sidebar-export")
                                            .ghost()
                                            .xsmall()
                                            .icon(Icon::new(LucideIcon::Upload).xsmall())
                                            .tooltip("Export collections to YAML…")
                                            .accessibility_label("Export collections to YAML")
                                            .on_click(cx.listener(|_, _, _, cx| {
                                                cx.emit(ApiSidebarEvent::ExportDir);
                                            })),
                                    )
                                    .child(
                                        Button::new("api-sidebar-new-col")
                                            .ghost()
                                            .xsmall()
                                            .icon(Icon::new(LucideIcon::Plus).xsmall())
                                            .tooltip("New collection")
                                            .accessibility_label("New collection")
                                            .on_click(cx.listener(|_, _, _, cx| {
                                                cx.emit(ApiSidebarEvent::NewCollection);
                                            })),
                                    ),
                            ),
                    )
                    .child(
                        Popover::new("api-env-switcher-popover")
                            .trigger(
                                Button::new("api-env-switcher-btn")
                                    .outline()
                                    .xsmall()
                                    .w_full()
                                    .accessibility_label("Active environment")
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .justify_between()
                                            .items_center()
                                            .gap_1p5()
                                            .min_w_0()
                                            .child(
                                                h_flex()
                                                    .flex_1()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .min_w_0()
                                                    .child(
                                                        div()
                                                            .size_2()
                                                            .rounded_full()
                                                            .flex_shrink_0()
                                                            .bg(env_dot),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .text_xs()
                                                            .truncate()
                                                            .child(SharedString::from(env_label)),
                                                    ),
                                            )
                                            .child(
                                                Icon::new(LucideIcon::ChevronDown)
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .text_color(cx.theme().muted_foreground),
                                            ),
                                    ),
                            )
                            .content(move |_, _, cx| {
                                let v_none = view_for_pop.clone();
                                let none_active = active_env_for_pop.is_none();
                                let muted = cx.theme().muted_foreground;
                                let success = cx.theme().success;
                                let info = cx.theme().info;
                                let warning = cx.theme().warning;
                                let danger = cx.theme().danger;
                                v_flex()
                                    .w(px(208.0))
                                    .p_1()
                                    .gap_0p5()
                                    .child(
                                        Button::new("api-env-opt-none")
                                            .when(none_active, |b| b.secondary())
                                            .when(!none_active, |b| b.ghost())
                                            .xsmall()
                                            .w_full()
                                            .child(
                                                h_flex()
                                                    .w_full()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .min_w_0()
                                                    .child(div().size_2().rounded_full().flex_shrink_0().bg(muted))
                                                    .child(div().flex_1().min_w_0().text_xs().truncate().child("No environment"))
                                                    .when(none_active, |r| {
                                                        r.child(Icon::new(LucideIcon::Check).xsmall().flex_shrink_0())
                                                    }),
                                            )
                                            .on_click(move |_, _, cx| {
                                                v_none.update(cx, |_, cx| {
                                                    cx.emit(ApiSidebarEvent::SelectEnvironment(None));
                                                });
                                            }),
                                    )
                                    .children(envs_for_pop.iter().map(|env| {
                                        let v_e = view_for_pop.clone();
                                        let id = env.id.clone();
                                        let is_act = active_env_for_pop.as_deref() == Some(&id);
                                        let dot = match env.env_tag {
                                            EnvironmentTag::Local => success,
                                            EnvironmentTag::Development => info,
                                            EnvironmentTag::Staging => warning,
                                            EnvironmentTag::Prod => danger,
                                        };
                                        Button::new(SharedString::from(format!("api-env-opt-{id}")))
                                            .when(is_act, |b| b.secondary())
                                            .when(!is_act, |b| b.ghost())
                                            .xsmall()
                                            .w_full()
                                            .child(
                                                h_flex()
                                                    .w_full()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .min_w_0()
                                                    .child(div().size_2().rounded_full().flex_shrink_0().bg(dot))
                                                    .child(div().flex_1().min_w_0().text_xs().truncate().child(SharedString::from(env.name.clone())))
                                                    .when(is_act, |r| {
                                                        r.child(Icon::new(LucideIcon::Check).xsmall().flex_shrink_0())
                                                    }),
                                            )
                                            .on_click(move |_, _, cx| {
                                                v_e.update(cx, |_, cx| {
                                                    cx.emit(ApiSidebarEvent::SelectEnvironment(
                                                        Some(id.clone()),
                                                    ));
                                                });
                                            })
                                    }))
                            }),
                    )
                    .when(self.section.filter_placeholder().is_some(), |col| {
                        col.child(
                            Input::new(&self.filter_input)
                                .id("api-sidebar-filter")
                                .xsmall()
                                .prefix(Icon::new(LucideIcon::Search).xsmall())
                                .cleanable(true),
                        )
                    }),
            )
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(match self.section {
                        ApiSidebarSection::Collections => {
                            self.render_collections(cx).into_any_element()
                        }
                        ApiSidebarSection::Environments => {
                            self.render_environments(cx).into_any_element()
                        }
                        ApiSidebarSection::History => self.render_history(cx).into_any_element(),
                        ApiSidebarSection::Cookies => self.render_cookies(cx).into_any_element(),
                        ApiSidebarSection::Mock => self.render_mock(cx).into_any_element(),
                    }),
            )
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_1p5()
                    .py_1()
                    .gap_0p5()
                    .justify_around()
                    .border_t_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().tab_bar)
                    .children([
                        (ApiSidebarSection::Collections, "Collections", LucideIcon::Folder),
                        (ApiSidebarSection::Environments, "Environments", LucideIcon::Layers),
                        (ApiSidebarSection::History, "History", LucideIcon::Clock),
                        (ApiSidebarSection::Cookies, "Cookies", LucideIcon::Cookie),
                        (ApiSidebarSection::Mock, "Mock server", LucideIcon::Server),
                    ]
                    .into_iter()
                    .map(|(sec, label, icon)| {
                        let active = self.section == sec;
                        Button::new(SharedString::from(format!("api-sb-sec-{label}")))
                            .xsmall()
                            .when(active, |b| b.secondary())
                            .when(!active, |b| b.ghost())
                            .icon(Icon::new(icon).xsmall())
                            .tooltip(label)
                            .accessibility_label(label)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.set_section(sec, window, cx);
                            }))
                    })),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_api::model::EnvVariable;

    #[test]
    fn filter_placeholder_tracks_searchable_sections() {
        assert_eq!(
            ApiSidebarSection::Collections.filter_placeholder(),
            Some("Filter requests…")
        );
        assert_eq!(
            ApiSidebarSection::Environments.filter_placeholder(),
            Some("Filter variables…")
        );
        assert_eq!(
            ApiSidebarSection::History.filter_placeholder(),
            Some("Filter history…")
        );
        assert_eq!(
            ApiSidebarSection::Cookies.filter_placeholder(),
            Some("Filter cookies…")
        );
        assert_eq!(ApiSidebarSection::Mock.filter_placeholder(), None);
    }

    #[test]
    fn env_var_matches_searches_keys_and_plain_values_only() {
        let plain = EnvVariable::plain("webfront_url", "auth.example.com");
        let secret = EnvVariable {
            key: "sso_token".into(),
            value: "top-secret-value".into(),
            secret: true,
            ..EnvVariable::default()
        };
        assert!(env_var_matches(&plain, ""));
        assert!(env_var_matches(&plain, "webfront"));
        assert!(env_var_matches(&plain, "example.com"));
        assert!(!env_var_matches(&plain, "missing"));

        assert!(env_var_matches(&secret, "sso_"));
        assert!(!env_var_matches(&secret, "top-secret"));
    }

    #[test]
    fn history_and_cookie_matchers_filter_expected_fields() {
        let entry = ApiHistoryEntry {
            request_name: "RequestJWT".into(),
            method: HttpMethod::Post,
            url_redacted: "https://auth.example.com/api/jwt/public".into(),
            status_code: Some(200),
            ..ApiHistoryEntry::default()
        };
        assert!(history_entry_matches(&entry, ""));
        assert!(history_entry_matches(&entry, "requestjwt"));
        assert!(history_entry_matches(&entry, "post"));
        assert!(history_entry_matches(&entry, "example.com"));
        assert!(history_entry_matches(&entry, "200"));
        assert!(!history_entry_matches(&entry, "404"));

        let cookie = CookieRecord {
            name: "session_id".into(),
            domain: "auth.example.com".into(),
            path: "/api".into(),
            value: "super-secret-cookie".into(),
            ..CookieRecord::default()
        };
        assert!(cookie_matches(&cookie, ""));
        assert!(cookie_matches(&cookie, "session"));
        assert!(cookie_matches(&cookie, "example"));
        assert!(cookie_matches(&cookie, "/api"));
        assert!(!cookie_matches(&cookie, "super-secret"));
    }
}
