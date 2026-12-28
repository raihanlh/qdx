use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Selectable as _, Sizable as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Editor, EditorState, Input, InputEvent, InputState},
    menu::DropdownMenu as _,
    resizable::{ResizableState, resizable_panel, v_resizable},
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    table::{DataTable, TableEvent, TableState},
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, Entity, EventEmitter, FontWeight, InteractiveElement as _,
    IntoElement, ParentElement as _, Render, SharedString, Styled as _, Subscription, Window, div,
    prelude::FluentBuilder as _, px, relative,
};
use qdx_core::{
    DataValue, DriverKind, EnvironmentTag, ForeignKeyInfo, ObjectSchema, QueryClassification,
    QueryResultKind, QueryRiskLevel, SchemaTree, classify_query, extract_named_params,
    format_query,
};

use crate::model::{
    ResultSubTab, TabKind, ViewMode, WorkspaceTab, query_templates, quote_pg_ident,
};
use crate::results_grid::{
    MAX_JSON_CARDS, QueryTableDelegate, prepare_json_documents, render_cached_json_documents,
    render_empty_state, render_explain_plan, render_results_loading,
};

#[derive(Default)]
struct JsonDocsCache {
    key: Option<(uuid::Uuid, usize, usize, String)>,
    has_result: bool,
    docs: Vec<SharedString>,
    total_matched: usize,
}

#[derive(Debug, Clone)]
pub struct TabsSnapshot {
    pub tabs: Vec<WorkspaceTab>,
    pub active_ix: usize,
    pub driver: Option<DriverKind>,
    pub env: EnvironmentTag,
    pub readonly: bool,
    pub schema_tree: Option<Arc<SchemaTree>>,
}

#[derive(Debug, Clone)]
pub enum QueryPaneEvent {
    SelectTab(usize),
    CloseTab(usize),
    NewQueryTab,
    OpenInQuery {
        namespace: String,
        container: String,
    },
    RunActiveQuery,
    RunActiveSelection,
    ExplainActiveQuery,
    SaveActiveQuery,
    DismissDraft(String),
    RunBrowseFilter(String),
    ToggleViewMode(ViewMode),
    ToggleScratchpad,
    SelectedRow {
        row: Option<Vec<DataValue>>,
    },
    UpdateParam {
        name: String,
        value: String,
    },
    ExportActiveResult,
    EditorHeightChanged(f32),
    ScratchpadHeightChanged(f32),
    QueryTextEdited,
}

/// Center workbench holding unified Browse & Query tabs, smart SQL/MQL editor,
/// FK-aware join/`$lookup` hint bar, named `:param` strip, and virtualized results.
pub struct QueryPaneView {
    tabs: Vec<WorkspaceTab>,
    active_tab_ix: usize,
    active_driver: Option<DriverKind>,
    active_editor_lang: &'static str,
    active_env: EnvironmentTag,
    active_readonly: bool,
    schema_tree: Option<Arc<SchemaTree>>,

    browse_filter_input: Entity<InputState>,
    result_search_input: Entity<InputState>,
    editor_state: Entity<EditorState>,
    scratchpad_state: Entity<EditorState>,
    table_state: Entity<TableState<QueryTableDelegate>>,
    editor_split: Entity<ResizableState>,
    scratchpad_split: Entity<ResizableState>,
    last_editor_height: f32,
    last_scratchpad_height: f32,
    param_inputs: HashMap<String, (Entity<InputState>, Subscription)>,
    suppress_editor_sync: bool,
    last_table_source: Option<(uuid::Uuid, usize, usize)>,
    last_table_loading: Option<bool>,
    json_cache: JsonDocsCache,
    cached_classification: Option<(DriverKind, EnvironmentTag, String, QueryClassification)>,
    cached_params: Option<(String, Vec<String>)>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<QueryPaneEvent> for QueryPaneView {}

impl QueryPaneView {
    pub fn new(
        editor_height: f32,
        scratchpad_height: f32,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let browse_filter_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Filter SQL (e.g. id = 1, WHERE ..., ORDER BY id DESC, LIMIT 50)")
        });
        let result_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter loaded rows…"));
        let hl_factory = crate::syntax::qdx_highlighter_factory();
        let editor_state = cx.new(|cx| {
            let mut s = EditorState::new(window, cx)
                .line_number(true)
                .placeholder("Write SQL, a MongoDB JSON command, or Redis commands… (⌘↵ to run)");
            s.set_highlighter_factory(hl_factory.clone(), cx);
            s.set_highlighter("sql", cx);
            s
        });
        let scratchpad_state = cx.new(|cx| {
            let mut s = EditorState::new(window, cx)
                .line_number(true)
                .placeholder("Scratchpad query…");
            s.set_highlighter_factory(hl_factory, cx);
            s.set_highlighter("sql", cx);
            s
        });

        let table_state = cx.new(|cx| {
            TableState::new(QueryTableDelegate::new(), window, cx)
                .col_resizable(true)
                .row_selectable(true)
        });

        let editor_split = cx.new(|_| ResizableState::default());
        let scratchpad_split = cx.new(|_| ResizableState::default());

        let mut subs = Vec::new();
        subs.push(
            cx.subscribe_in(&browse_filter_input, window, |_, state, event, _, cx| {
                if matches!(event, InputEvent::PressEnter { .. }) {
                    let text = state.read(cx).value().to_string();
                    cx.emit(QueryPaneEvent::RunBrowseFilter(text));
                }
            }),
        );
        subs.push(
            cx.subscribe_in(&result_search_input, window, |this, state, event, _, cx| {
                if matches!(event, InputEvent::Change) {
                    let filter = state.read(cx).value().to_string();
                    this.table_state.update(cx, |tbl, cx| {
                        tbl.delegate_mut().set_filter(&filter);
                        tbl.refresh(cx);
                    });
                    cx.notify();
                }
            }),
        );
        subs.push(
            cx.subscribe_in(&editor_state, window, |this, state, event, window, cx| {
                if this.suppress_editor_sync {
                    return;
                }
                if matches!(event, InputEvent::Change) {
                    let text = state.read(cx).value().to_string();
                    if let Some(tab) = this.tabs.get_mut(this.active_tab_ix)
                        && matches!(tab.kind, TabKind::Query | TabKind::Draft { .. })
                    {
                        tab.query_text = text.clone();
                    }
                    this.sync_param_inputs(&text, window, cx);
                    cx.emit(QueryPaneEvent::QueryTextEdited);
                    cx.notify();
                }
            }),
        );
        subs.push(cx.subscribe_in(
            &scratchpad_state,
            window,
            |this, state, event, window, cx| {
                if this.suppress_editor_sync {
                    return;
                }
                if matches!(event, InputEvent::Change) {
                    let text = state.read(cx).value().to_string();
                    if let Some(tab) = this.tabs.get_mut(this.active_tab_ix)
                        && matches!(tab.kind, TabKind::Browse { .. })
                    {
                        tab.query_text = text.clone();
                    }
                    this.sync_param_inputs(&text, window, cx);
                    cx.emit(QueryPaneEvent::QueryTextEdited);
                    cx.notify();
                }
            },
        ));
        subs.push(cx.subscribe(&table_state, |_, state, event, cx| {
            if let TableEvent::SelectRow(row_ix) = event {
                let row = state
                    .read(cx)
                    .delegate()
                    .row_at(*row_ix)
                    .map(<[DataValue]>::to_vec);
                cx.emit(QueryPaneEvent::SelectedRow { row });
            }
        }));
        subs.push(cx.observe(&editor_split, |this, state, cx| {
            if let Some(&first_h) = state.read(cx).sizes().first() {
                let h: f32 = first_h.into();
                if h >= 90.0 && (h - this.last_editor_height).abs() >= 1.0 {
                    this.last_editor_height = h;
                    cx.emit(QueryPaneEvent::EditorHeightChanged(h));
                }
            }
        }));
        subs.push(cx.observe(&scratchpad_split, |this, state, cx| {
            if let Some(&first_h) = state.read(cx).sizes().first() {
                let h: f32 = first_h.into();
                if h >= 80.0 && (h - this.last_scratchpad_height).abs() >= 1.0 {
                    this.last_scratchpad_height = h;
                    cx.emit(QueryPaneEvent::ScratchpadHeightChanged(h));
                }
            }
        }));

        Self {
            tabs: Vec::new(),
            active_tab_ix: 0,
            active_driver: None,
            active_editor_lang: "sql",
            active_env: EnvironmentTag::Local,
            active_readonly: true,
            schema_tree: None,
            browse_filter_input,
            result_search_input,
            editor_state,
            scratchpad_state,
            table_state,
            editor_split,
            scratchpad_split,
            last_editor_height: editor_height,
            last_scratchpad_height: scratchpad_height,
            param_inputs: HashMap::new(),
            suppress_editor_sync: false,
            last_table_source: None,
            last_table_loading: Some(false),
            json_cache: JsonDocsCache::default(),
            cached_classification: None,
            cached_params: None,
            _subscriptions: subs,
        }
    }

    pub fn sync_tabs(
        &mut self,
        snapshot: TabsSnapshot,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.tabs = snapshot.tabs;
        self.active_tab_ix = snapshot.active_ix;
        self.active_driver = snapshot.driver;
        self.active_env = snapshot.env;
        self.active_readonly = snapshot.readonly;
        self.schema_tree = snapshot.schema_tree;

        self.suppress_editor_sync = true;
        if let Some(tab) = self.tabs.get(self.active_tab_ix).cloned() {
            let next_lang = driver_syntax_lang(tab.driver);
            if next_lang != self.active_editor_lang {
                self.active_editor_lang = next_lang;
                self.editor_state
                    .update(cx, |s, cx| s.set_highlighter(next_lang, cx));
                self.scratchpad_state
                    .update(cx, |s, cx| s.set_highlighter(next_lang, cx));
            }
            let filter_placeholder = match tab.driver {
                DriverKind::Postgres
                | DriverKind::Sqlite
                | DriverKind::ClickHouse
                | DriverKind::Mysql
                | DriverKind::MariaDb
                | DriverKind::DuckDb => {
                    "Filter SQL (e.g. id = 1, WHERE ..., ORDER BY id DESC, LIMIT 50)"
                }
                DriverKind::Mongo => "Filter JSON (e.g. { status: 'active' } or status: 'active')",
                // The browse filter is the server-side key pattern.
                DriverKind::Redis => "Filter keys by pattern (e.g. users:* or *:admin)",
            };
            self.browse_filter_input.update(cx, |s, cx| {
                s.set_placeholder(filter_placeholder, window, cx);
                if s.value() != tab.filter_text.as_str() {
                    s.set_value(tab.filter_text.clone(), window, cx);
                }
            });
            match tab.kind {
                TabKind::Query | TabKind::Draft { .. } => {
                    self.editor_state.update(cx, |s, cx| {
                        if s.value() != tab.query_text.as_str() {
                            s.set_value(tab.query_text.clone(), window, cx);
                        }
                    });
                }
                TabKind::Browse { .. } => {
                    self.scratchpad_state.update(cx, |s, cx| {
                        if s.value() != tab.query_text.as_str() {
                            s.set_value(tab.query_text.clone(), window, cx);
                        }
                    });
                }
            }
            self.sync_param_inputs(&tab.query_text, window, cx);
            self.refresh_active_table(cx);
        } else {
            self.refresh_active_table(cx);
        }
        self.suppress_editor_sync = false;
        cx.notify();
    }

    fn refresh_active_table(&mut self, cx: &mut Context<Self>) {
        let is_loading = self
            .tabs
            .get(self.active_tab_ix)
            .is_some_and(|t| t.is_loading);

        let next_source = self.tabs.get(self.active_tab_ix).and_then(|tab| {
            let result_ix = match tab.active_sub_tab {
                ResultSubTab::Result(ix) => ix,
                _ => 0,
            };
            (!tab.results.is_empty() && tab.results.get(result_ix).is_some()).then_some((
                tab.id,
                Arc::as_ptr(&tab.results) as usize,
                result_ix,
            ))
        });

        let source_changed = self.last_table_source != next_source;
        let loading_changed = self.last_table_loading != Some(is_loading);

        if !source_changed && !loading_changed {
            return;
        }

        if source_changed {
            let filter = self.result_search_input.read(cx).value().to_string();
            let tabular_and_pks = self.tabs.get(self.active_tab_ix).and_then(|tab| {
                let (_, _, result_ix) = next_source?;
                let pks = tab
                    .object_schema
                    .as_ref()
                    .map(|s| s.primary_key.clone())
                    .unwrap_or_default();
                let tab_data = tab.results.get(result_ix)?.as_tabular()?;
                Some((tab_data, pks))
            });

            self.table_state.update(cx, |tbl, cx| {
                tbl.delegate_mut().set_loading(is_loading);
                if let Some((tab_data, pks)) = tabular_and_pks {
                    tbl.delegate_mut().set_data(tab_data, pks, &filter);
                } else {
                    tbl.delegate_mut().set_data(
                        qdx_core::TabularResult {
                            columns: Vec::new(),
                            rows: Vec::new(),
                            total_rows: None,
                            truncated: false,
                        },
                        Vec::new(),
                        &filter,
                    );
                }
                tbl.refresh(cx);
            });
            self.last_table_source = next_source;
            self.last_table_loading = Some(is_loading);
            return;
        }

        self.table_state.update(cx, |tbl, cx| {
            tbl.delegate_mut().set_loading(is_loading);
            tbl.refresh(cx);
        });
        self.last_table_loading = Some(is_loading);
    }

    fn ensure_json_cache(&mut self, cx: &gpui_kit::App) {
        let Some(tab) = self.tabs.get(self.active_tab_ix) else {
            return;
        };
        if tab.is_loading || tab.view_mode != ViewMode::Json {
            return;
        }
        let ResultSubTab::Result(result_ix) = tab.active_sub_tab else {
            return;
        };
        let search_filter = self.result_search_input.read(cx).value();
        let results_ptr = if tab.results.is_empty() {
            0
        } else {
            Arc::as_ptr(&tab.results) as usize
        };
        let needs_rebuild = match &self.json_cache.key {
            Some((id, ptr, ix, filter)) => {
                *id != tab.id
                    || *ptr != results_ptr
                    || *ix != result_ix
                    || filter.as_str() != search_filter.as_ref()
            }
            None => true,
        };
        if !needs_rebuild {
            return;
        }
        let active_result = tab.results.get(result_ix);
        let (docs, total_matched) =
            prepare_json_documents(active_result, search_filter.as_ref(), MAX_JSON_CARDS);
        self.json_cache = JsonDocsCache {
            key: Some((tab.id, results_ptr, result_ix, search_filter.to_string())),
            has_result: active_result.is_some(),
            docs: docs.into_iter().map(SharedString::from).collect(),
            total_matched,
        };
    }

    fn ensure_query_analysis(&mut self) {
        let Some(tab) = self.tabs.get(self.active_tab_ix) else {
            return;
        };
        let params_dirty = match &self.cached_params {
            Some((q, _)) => q != &tab.query_text,
            None => true,
        };
        if params_dirty {
            let params = extract_named_params(&tab.query_text);
            self.cached_params = Some((tab.query_text.clone(), params));
        }

        if matches!(tab.kind, TabKind::Query | TabKind::Draft { .. }) {
            let class_dirty = match &self.cached_classification {
                Some((driver, env, q, _)) => {
                    *driver != tab.driver || *env != self.active_env || q != &tab.query_text
                }
                None => true,
            };
            if class_dirty {
                let classification = classify_query(tab.driver, &tab.query_text, self.active_env);
                self.cached_classification = Some((
                    tab.driver,
                    self.active_env,
                    tab.query_text.clone(),
                    classification,
                ));
            }
        }
    }

    fn sync_param_inputs(&mut self, query: &str, window: &mut Window, cx: &mut Context<Self>) {
        let names = extract_named_params(query);
        let active_names: HashSet<String> = names.iter().cloned().collect();
        self.param_inputs.retain(|k, _| active_names.contains(k));

        for name in names {
            if !self.param_inputs.contains_key(&name) {
                let default_val = self
                    .tabs
                    .get(self.active_tab_ix)
                    .and_then(|t| t.param_values.get(&name).cloned())
                    .unwrap_or_default();
                let name_clone = name.clone();
                let input = cx.new(|cx| {
                    InputState::new(window, cx)
                        .placeholder(format!(":{name_clone}"))
                        .default_value(default_val)
                });
                let sub = cx.subscribe_in(&input, window, move |_, state, event, _, cx| {
                    if matches!(event, InputEvent::Change) {
                        cx.emit(QueryPaneEvent::UpdateParam {
                            name: name_clone.clone(),
                            value: state.read(cx).value().to_string(),
                        });
                    }
                });
                self.param_inputs.insert(name, (input, sub));
            }
        }
    }

    #[must_use]
    pub fn export_query_texts(&self) -> HashMap<uuid::Uuid, String> {
        self.tabs
            .iter()
            .map(|t| (t.id, t.query_text.clone()))
            .collect()
    }

    pub fn current_editor_text(&self, cx: &gpui_kit::App) -> String {
        match self.tabs.get(self.active_tab_ix).map(|t| &t.kind) {
            Some(TabKind::Query | TabKind::Draft { .. }) => {
                self.editor_state.read(cx).value().to_string()
            }
            Some(TabKind::Browse { .. }) => self.scratchpad_state.read(cx).value().to_string(),
            None => String::new(),
        }
    }

    /// Returns the non-empty selected text range in the query editor, or falls back to full query text.
    #[must_use]
    pub fn current_selection_or_query(&self, cx: &gpui_kit::App) -> String {
        if matches!(
            self.tabs.get(self.active_tab_ix).map(|t| &t.kind),
            Some(TabKind::Query | TabKind::Draft { .. })
        ) {
            let selected = self.editor_state.read(cx).selected_value();
            if !selected.trim().is_empty() {
                return selected.to_string();
            }
        }
        self.current_editor_text(cx)
    }

    pub fn insert_snippet(
        &mut self,
        snippet: &str,
        replace: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let is_query = matches!(
            self.tabs.get(self.active_tab_ix).map(|t| &t.kind),
            Some(TabKind::Query | TabKind::Draft { .. })
        );
        let target = if is_query {
            &self.editor_state
        } else {
            &self.scratchpad_state
        };
        let next_val = if replace {
            snippet.to_string()
        } else {
            let cur = target.read(cx).value().to_string();
            if cur.trim().is_empty() {
                snippet.to_string()
            } else {
                format!("{}\n{}", cur.trim_end(), snippet)
            }
        };
        target.update(cx, |s, cx| {
            s.set_value(next_val.clone(), window, cx);
        });
        self.sync_param_inputs(&next_val, window, cx);
        if let Some(tab) = self.tabs.get_mut(self.active_tab_ix) {
            tab.query_text = next_val;
        }
        cx.notify();
    }

    #[doc(hidden)]
    #[must_use]
    pub fn param_input_count(&self) -> usize {
        self.param_inputs.len()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn table_is_loading(&self, cx: &gpui_kit::App) -> bool {
        self.table_state.read(cx).delegate().is_loading()
    }

    #[doc(hidden)]
    #[must_use]
    pub fn debug_active_tab_state(&self) -> (usize, usize, ViewMode, Option<String>) {
        let Some(tab) = self.tabs.get(self.active_tab_ix) else {
            return (0, 0, ViewMode::Table, None);
        };
        let row_count = tab
            .results
            .first()
            .and_then(qdx_core::QueryResult::row_count_and_truncated)
            .map_or(0, |(rows, _)| rows);
        (
            self.tabs.len(),
            row_count,
            tab.view_mode,
            tab.last_error.clone(),
        )
    }

    fn format_active_query(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let cur = self.current_editor_text(cx);
        let driver = self
            .tabs
            .get(self.active_tab_ix)
            .map_or(DriverKind::Postgres, |t| t.driver);
        if let Ok(formatted) = format_query(driver, &cur) {
            self.insert_snippet(&formatted, true, window, cx);
        }
    }

    fn render_tab_strip(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let view = cx.entity();
        h_flex()
            .w_full()
            .items_center()
            .border_b_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().tab_bar)
            .px_2()
            .gap_1()
            .child(
                div().flex_1().min_w_0().child(
                    TabBar::new("workbench-tabs")
                        .underline()
                        .small()
                        .selected_index(self.active_tab_ix)
                        .children(self.tabs.iter().enumerate().map(|(ix, tab)| {
                            let prefix_icon = match (&tab.kind, tab.driver) {
                                (
                                    TabKind::Browse { .. },
                                    DriverKind::Postgres
                                    | DriverKind::Sqlite
                                    | DriverKind::ClickHouse
                                    | DriverKind::Mysql
                                    | DriverKind::MariaDb
                                    | DriverKind::DuckDb,
                                ) => LucideIcon::Table,
                                (TabKind::Browse { .. }, DriverKind::Mongo) => LucideIcon::Braces,
                                (TabKind::Browse { .. }, DriverKind::Redis) => LucideIcon::Database,
                                (TabKind::Query, _) => LucideIcon::Terminal,
                                (TabKind::Draft { .. }, _) => LucideIcon::Sparkles,
                            };
                            let view_close = view.clone();
                            Tab::new()
                                .label(tab.title.clone())
                                .prefix(Icon::new(prefix_icon).xsmall())
                                .suffix(
                                    Button::new(SharedString::from(format!(
                                        "close-tab-{}",
                                        tab.id
                                    )))
                                    .ghost()
                                    .xsmall()
                                    .icon(Icon::new(LucideIcon::X).xsmall())
                                    .on_click(
                                        move |_, _, cx| {
                                            view_close.update(cx, |_, cx| {
                                                cx.emit(QueryPaneEvent::CloseTab(ix));
                                            });
                                        },
                                    ),
                                )
                        }))
                        .on_click(cx.listener(|_, ix, _, cx| {
                            cx.emit(QueryPaneEvent::SelectTab(*ix));
                        })),
                ),
            )
            .child(
                Button::new("new-query-tab-btn")
                    .ghost()
                    .xsmall()
                    .icon(Icon::new(LucideIcon::Plus).xsmall())
                    .tooltip("New query tab (⌘T)")
                    .on_click(cx.listener(|_, _, _, cx| {
                        cx.emit(QueryPaneEvent::NewQueryTab);
                    })),
            )
    }

    fn render_join_hint_bar(
        &self,
        tab: &WorkspaceTab,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let chips = build_join_hints(
            tab.driver,
            tab.object_schema.as_deref(),
            self.schema_tree.as_deref(),
        );

        if chips.is_empty() {
            return None;
        }

        Some(
            h_flex()
                .gap_1p5()
                .px_3()
                .py_1()
                .border_b_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().muted)
                .child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child("Hints:"),
                )
                .children(chips.into_iter().enumerate().map(|(ix, (label, snippet))| {
                    Button::new(("hint-chip", ix))
                        .outline()
                        .xsmall()
                        .label(label)
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.insert_snippet(&snippet, false, window, cx);
                        }))
                })),
        )
    }

    fn render_params_strip(
        &self,
        tab: &WorkspaceTab,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement> {
        let params = match &self.cached_params {
            Some((q, params)) if q == &tab.query_text => params.as_slice(),
            _ => &[],
        };
        if params.is_empty() {
            return None;
        }
        Some(
            h_flex()
                .gap_2()
                .px_3()
                .py_1p5()
                .border_b_1()
                .border_color(cx.theme().border)
                .bg(cx.theme().group_box)
                .child(
                    div()
                        .text_xs()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(cx.theme().muted_foreground)
                        .child("Parameters"),
                )
                .children(params.iter().filter_map(|name| {
                    let (input, _) = self.param_inputs.get(name)?;
                    Some(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .child(
                                div()
                                    .text_xs()
                                    .font_family(cx.theme().mono_font_family.clone())
                                    .text_color(cx.theme().primary)
                                    .child(format!(":{name}")),
                            )
                            .child(div().w_32().child(Input::new(input).xsmall())),
                    )
                })),
        )
    }

    fn render_results_section(
        &self,
        tab: &WorkspaceTab,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let active_sub = tab.active_sub_tab;
        let result_ix = match active_sub {
            ResultSubTab::Result(ix) => ix,
            _ => 0,
        };
        let active_result = tab.results.get(result_ix);

        let sub_tab_index = match active_sub {
            ResultSubTab::Result(ix) => ix,
            ResultSubTab::Explain => tab.results.len().max(1),
            ResultSubTab::History => tab.results.len().max(1) + 1,
        };

        let result_tabs_count = tab.results.len().max(1);

        v_flex()
            .size_full()
            .min_h_0()
            .child(
                // Sub-tabs + view mode toggle + in-result search + export
                h_flex()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_1()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .child(
                        TabBar::new("result-sub-tabs")
                            .segmented()
                            .xsmall()
                            .selected_index(sub_tab_index)
                            .children((0..result_tabs_count).map(|ix| {
                                Tab::new().label(if result_tabs_count == 1 {
                                    "Results".to_string()
                                } else {
                                    format!("Result {}", ix + 1)
                                })
                            }))
                            .child(Tab::new().label("Explain plan"))
                            .child(Tab::new().label(format!("History ({})", tab.history.len())))
                            .on_click(cx.listener(move |this, ix, _, cx| {
                                if let Some(t) = this.tabs.get_mut(this.active_tab_ix) {
                                    if *ix < result_tabs_count {
                                        t.active_sub_tab = ResultSubTab::Result(*ix);
                                    } else if *ix == result_tabs_count {
                                        t.active_sub_tab = ResultSubTab::Explain;
                                    } else {
                                        t.active_sub_tab = ResultSubTab::History;
                                    }
                                }
                                this.refresh_active_table(cx);
                                cx.notify();
                            })),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                div().w_48().child(
                                    Input::new(&self.result_search_input)
                                        .xsmall()
                                        .prefix(Icon::new(LucideIcon::Search).xsmall())
                                        .cleanable(true),
                                ),
                            )
                            .child(
                                TabBar::new("view-mode-switch")
                                    .segmented()
                                    .xsmall()
                                    .selected_index(match tab.view_mode {
                                        ViewMode::Table => 0,
                                        ViewMode::Json => 1,
                                    })
                                    .child(Tab::new().label("Table"))
                                    .child(Tab::new().label("JSON"))
                                    .on_click(cx.listener(|_, ix, _, cx| {
                                        let mode = if *ix == 0 {
                                            ViewMode::Table
                                        } else {
                                            ViewMode::Json
                                        };
                                        cx.emit(QueryPaneEvent::ToggleViewMode(mode));
                                    })),
                            )
                            .child(
                                Button::new("export-csv-json")
                                    .outline()
                                    .xsmall()
                                    .icon(Icon::new(LucideIcon::Download).xsmall())
                                    .label("Export…")
                                    .tooltip("Export results to CSV, HTML, JSON, SQL, or clipboard")
                                    .disabled(active_result.is_none())
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.emit(QueryPaneEvent::ExportActiveResult);
                                    })),
                            ),
                    ),
            )
            .when_some(tab.last_error.as_ref(), |col, err| {
                col.child(
                    div()
                        .px_3()
                        .py_2()
                        .border_b_1()
                        .border_color(cx.theme().danger.opacity(0.35))
                        .bg(cx.theme().danger.opacity(0.14))
                        .text_xs()
                        .text_color(cx.theme().danger)
                        .child(err.clone()),
                )
            })
            .child(div().flex_1().min_h_0().w_full().child(match active_sub {
                ResultSubTab::Explain => {
                    render_explain_plan(tab.explain_plan.as_ref(), cx).into_any_element()
                }
                ResultSubTab::History => self.render_history(tab, cx).into_any_element(),
                ResultSubTab::Result(_) => {
                    if tab.is_loading {
                        let loading_label = match tab.kind {
                            TabKind::Browse { .. } => "Loading rows…",
                            _ => "Running query…",
                        };
                        match tab.view_mode {
                            ViewMode::Table => DataTable::new(&self.table_state)
                                .stripe(true)
                                .bordered(false)
                                .into_any_element(),
                            ViewMode::Json => {
                                render_results_loading(loading_label, cx).into_any_element()
                            }
                        }
                    } else if let Some(res) = active_result
                        && let QueryResultKind::Mutation(m) = &res.result
                    {
                        div()
                            .size_full()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(render_empty_state(
                                SharedString::from(m.summary.clone()),
                                Some(SharedString::from(format!(
                                    "Completed in {} ms",
                                    res.elapsed_ms
                                ))),
                            ))
                            .into_any_element()
                    } else {
                        match tab.view_mode {
                            ViewMode::Table => DataTable::new(&self.table_state)
                                .stripe(true)
                                .bordered(false)
                                .into_any_element(),
                            ViewMode::Json => render_cached_json_documents(
                                self.json_cache.has_result,
                                &self.json_cache.docs,
                                self.json_cache.total_matched,
                                cx,
                            ),
                        }
                    }
                }
            }))
    }

    fn render_history(&self, tab: &WorkspaceTab, cx: &mut Context<Self>) -> impl IntoElement {
        if tab.history.is_empty() {
            return div()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .child(render_empty_state(
                    "No query history yet",
                    Some("Queries executed in this tab appear here for one-click restore."),
                ))
                .into_any_element();
        }
        div()
            .size_full()
            .overflow_y_scrollbar()
            .child(
                v_flex()
                    .gap_2()
                    .p_3()
                    .children(tab.history.iter().rev().map(|entry| {
                        let query_restore = entry.query.clone();
                        h_flex()
                            .justify_between()
                            .gap_2()
                            .p_2()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .child(
                                v_flex()
                                    .flex_1()
                                    .min_w_0()
                                    .gap_0p5()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .truncate()
                                            .child(entry.query.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(format!(
                                                "{} row(s) · {} ms",
                                                entry.row_count, entry.elapsed_ms
                                            )),
                                    ),
                            )
                            .child(
                                Button::new(SharedString::from(format!(
                                    "restore-history-{}",
                                    entry.id
                                )))
                                .outline()
                                .xsmall()
                                .label("Restore")
                                .on_click(cx.listener(
                                    move |this, _, window, cx| {
                                        this.insert_snippet(&query_restore, true, window, cx);
                                    },
                                )),
                            )
                    })),
            )
            .into_any_element()
    }
}

/// Join-hint chips offered for the active tab: `(chip label, inserted snippet)`.
///
/// Every server-supplied name is quoted before it reaches the editor: PostgreSQL identifiers
/// double any embedded `"` and MongoDB names are JSON-serialized, so a crafted catalog name can
/// never terminate the identifier/string literal and inject statements or pipeline stages.
#[must_use]
fn build_join_hints(
    driver: DriverKind,
    object_schema: Option<&ObjectSchema>,
    schema_tree: Option<&SchemaTree>,
) -> Vec<(String, String)> {
    let mut chips: Vec<(String, String)> = Vec::new();
    match driver {
        // Both quote identifiers by doubling the `"`, SQLite and DuckDB as strictly as
        // PostgreSQL; DuckDB declares foreign keys like PostgreSQL.
        DriverKind::Postgres | DriverKind::Sqlite | DriverKind::DuckDb => {
            if let Some(schema) = object_schema {
                for fk in &schema.foreign_keys {
                    let label = format!("+ JOIN {}.{}", fk.referenced_table, fk.referenced_column);
                    let snippet = format!(
                        "JOIN {}.{} ON {}.{} = {}.{}",
                        quote_pg_ident(&fk.referenced_schema),
                        quote_pg_ident(&fk.referenced_table),
                        quote_pg_ident(&schema.name),
                        quote_pg_ident(&fk.column),
                        quote_pg_ident(&fk.referenced_table),
                        quote_pg_ident(&fk.referenced_column)
                    );
                    chips.push((label, snippet));
                }
            }
        }
        DriverKind::Mongo => {
            if let Some(tree) = schema_tree {
                for ns in &tree.namespaces {
                    for cont in &ns.containers {
                        if chips.len() >= 4 {
                            break;
                        }
                        let label = format!("+ $lookup {}", cont.name);
                        let snippet = serde_json::to_string_pretty(&serde_json::json!({
                            "$lookup": {
                                "from": &cont.name,
                                "localField": format!("{}_id", cont.name.trim_end_matches('s')),
                                "foreignField": "_id",
                                "as": &cont.name
                            }
                        }))
                        .unwrap_or_default();
                        chips.push((label, snippet));
                    }
                }
            }
        }
        // MySQL and MariaDB quote names with backticks, doubling an embedded one; the
        // foreign keys come from the same catalog as PostgreSQL's.
        DriverKind::Mysql | DriverKind::MariaDb => {
            if let Some(schema) = object_schema {
                for fk in &schema.foreign_keys {
                    let label = format!("+ JOIN {}.{}", fk.referenced_table, fk.referenced_column);
                    let snippet = format!(
                        "JOIN {}.{} ON {}.{} = {}.{}",
                        quote_mysql_ident(&fk.referenced_schema),
                        quote_mysql_ident(&fk.referenced_table),
                        quote_mysql_ident(&schema.name),
                        quote_mysql_ident(&fk.column),
                        quote_mysql_ident(&fk.referenced_table),
                        quote_mysql_ident(&fk.referenced_column)
                    );
                    chips.push((label, snippet));
                }
            }
        }
        // A keyspace has no foreign keys: there is nothing to suggest. Nor has an OLAP
        // store: ClickHouse declares no references between its tables.
        DriverKind::Redis | DriverKind::ClickHouse => {}
    }
    chips
}

/// Quotes an identifier the way MySQL and MariaDB read one: with backticks, an embedded
/// backtick doubled.
#[must_use]
fn quote_mysql_ident(ident: &str) -> String {
    format!("`{}`", ident.replace('`', "``"))
}

impl Render for QueryPaneView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.ensure_json_cache(cx);
        self.ensure_query_analysis();

        let Some(tab) = self.tabs.get(self.active_tab_ix) else {
            return v_flex()
                .size_full()
                .bg(cx.theme().background)
                .child(self.render_tab_strip(cx))
                .child(
                    v_flex()
                        .flex_1()
                        .items_center()
                        .justify_center()
                        .gap_3()
                        .child(render_empty_state(
                            "Select a table or open a query tab",
                            Some("Pick an object in the sidebar or press ⌘T to start querying."),
                        ))
                        .child(
                            Button::new("empty-new-query-btn")
                                .outline()
                                .small()
                                .icon(Icon::new(LucideIcon::Terminal).xsmall())
                                .label("New query tab")
                                .on_click(cx.listener(|_, _, _, cx| {
                                    cx.emit(QueryPaneEvent::NewQueryTab);
                                })),
                        ),
                )
                .into_any_element();
        };

        let view_entity = cx.entity();
        let driver = tab.driver;
        let templates = query_templates(driver);

        v_flex()
            .size_full()
            .min_w_0()
            .min_h_0()
            .bg(cx.theme().background)
            .child(self.render_tab_strip(cx))
            .child(match &tab.kind {
                TabKind::Browse {
                    namespace,
                    container,
                } => {
                    let ns = namespace.clone();
                    let cont = container.clone();
                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .child(
                            // Two-line Postman-style browse header:
                            // Row 1: database > object breadcrumb + secondary actions
                            // Row 2: full-width inline filter input + primary Filter button
                            v_flex()
                                .gap_1p5()
                                .px_3()
                                .py_2()
                                .border_b_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().group_box)
                                .child(
                                    h_flex()
                                        .w_full()
                                        .min_w_0()
                                        .flex_wrap()
                                        .justify_between()
                                        .items_center()
                                        .gap_x_2()
                                        .gap_y_1()
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .min_w_0()
                                                .gap_1p5()
                                                .items_center()
                                                .when_some(tab.database.as_ref(), |row, db| {
                                                    row.child(
                                                        h_flex()
                                                            .gap_1()
                                                            .items_center()
                                                            .flex_shrink_0()
                                                            .px_1p5()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .border_1()
                                                            .border_color(cx.theme().border)
                                                            .bg(cx.theme().muted)
                                                            .child(
                                                                Icon::new(LucideIcon::Database)
                                                                    .xsmall()
                                                                    .text_color(cx.theme().primary),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(cx.theme().foreground)
                                                                    .child(db.clone()),
                                                            ),
                                                    )
                                                    .child(
                                                        Icon::new(LucideIcon::ChevronRight)
                                                            .xsmall()
                                                            .flex_shrink_0()
                                                            .text_color(cx.theme().muted_foreground),
                                                    )
                                                })
                                                .child(
                                                    div()
                                                        .min_w_0()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(cx.theme().foreground)
                                                        .truncate()
                                                        .child(format!("{ns}.{cont}")),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .gap_1()
                                                .items_center()
                                                .child(
                                                    Button::new("browse-toggle-scratchpad")
                                                        .ghost()
                                                        .xsmall()
                                                        .selected(tab.scratchpad_open)
                                                        .icon(Icon::new(LucideIcon::Code).xsmall())
                                                        .label("Scratchpad")
                                                        .on_click(cx.listener(|_, _, _, cx| {
                                                            cx.emit(QueryPaneEvent::ToggleScratchpad);
                                                        })),
                                                )
                                                .child(
                                                    Button::new("browse-open-in-query")
                                                        .ghost()
                                                        .xsmall()
                                                        .icon(
                                                            Icon::new(LucideIcon::ArrowUpRight)
                                                                .xsmall(),
                                                        )
                                                        .label("Open in query")
                                                        .on_click(cx.listener(move |_, _, _, cx| {
                                                            cx.emit(QueryPaneEvent::OpenInQuery {
                                                                namespace: ns.clone(),
                                                                container: cont.clone(),
                                                            });
                                                        })),
                                                ),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .w_full()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            div().flex_1().min_w_0().child(
                                                Input::new(&self.browse_filter_input)
                                                    .id("browse-inline-filter")
                                                    .small()
                                                    .prefix(Icon::new(LucideIcon::Search).xsmall())
                                                    .cleanable(true),
                                            ),
                                        )
                                        .child(
                                            Button::new("browse-apply-filter")
                                                .primary()
                                                .small()
                                                .label("Filter")
                                                .loading(tab.is_loading)
                                                .on_click(cx.listener(|this, _, _, cx| {
                                                    let text = this
                                                        .browse_filter_input
                                                        .read(cx)
                                                        .value()
                                                        .to_string();
                                                    cx.emit(QueryPaneEvent::RunBrowseFilter(text));
                                                })),
                                        ),
                                ),
                        )
                        .child(if tab.scratchpad_open {
                            v_resizable("browse-scratchpad-split")
                                .with_state(&self.scratchpad_split)
                                .child(
                                    resizable_panel()
                                        .size(px(150.0))
                                        .size_range(px(96.0)..px(420.0))
                                        .child(
                                            v_flex()
                                                .size_full()
                                                .border_b_1()
                                                .border_color(cx.theme().border)
                                                .child(
                                                    h_flex()
                                                        .justify_between()
                                                        .px_3()
                                                        .py_1()
                                                        .bg(cx.theme().muted)
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .text_color(cx.theme().muted_foreground)
                                                                .child("Scratchpad"),
                                                        )
                                                        .child(
                                                            Button::new("scratchpad-run")
                                                                .primary()
                                                                .xsmall()
                                                                .icon(Icon::new(LucideIcon::Play).xsmall())
                                                                .label("Run")
                                                                .on_click(cx.listener(|_, _, _, cx| {
                                                                    cx.emit(QueryPaneEvent::RunActiveQuery);
                                                                })),
                                                        ),
                                                )
                                                .child(
                                                    div().flex_1().min_h_0().child(
                                                        Editor::new(&self.scratchpad_state)
                                                            .h(relative(1.0))
                                                            .bordered(false),
                                                    ),
                                                ),
                                        ),
                                )
                                .child(resizable_panel().child(self.render_results_section(tab, cx)))
                                .into_any_element()
                        } else {
                            div()
                                .flex_1()
                                .min_h_0()
                                .child(self.render_results_section(tab, cx))
                                .into_any_element()
                        })
                        .into_any_element()
                }
                TabKind::Query | TabKind::Draft { .. } => {
                    let view_tmpl = view_entity.clone();
                    let templates_owned: Vec<(String, String)> = templates
                        .into_iter()
                        .map(|(l, q)| (l.to_string(), q.to_string()))
                        .collect();
                    let classification = self
                        .cached_classification
                        .as_ref()
                        .filter(|(d, env, q, _)| {
                            *d == driver && *env == self.active_env && q == &tab.query_text
                        })
                        .map(|(_, _, _, c)| c);
                    let risk = classification.map_or(QueryRiskLevel::SafeRead, |c| c.risk);
                    let risk_color = match risk {
                        QueryRiskLevel::SafeRead => cx.theme().success,
                        QueryRiskLevel::Mutating => cx.theme().warning,
                        QueryRiskLevel::Destructive => cx.theme().danger,
                    };
                    let (risk_bg, risk_border, risk_fg) = (
                        risk_color.opacity(0.16),
                        risk_color.opacity(0.32),
                        risk_color,
                    );
                    let draft_banner = match &tab.kind {
                        TabKind::Draft {
                            draft_id,
                            rationale,
                        } => Some((draft_id.clone(), rationale.clone())),
                        _ => None,
                    };

                    v_flex()
                        .flex_1()
                        .min_h_0()
                        .when_some(draft_banner, |col, (draft_id, rationale)| {
                            col.child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .gap_2()
                                    .px_3()
                                    .py_1p5()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().group_box)
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .items_center()
                                            .flex_1()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(cx.theme().radius)
                                                    .bg(cx.theme().primary)
                                                    .text_color(cx.theme().primary_foreground)
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .child("MCP Draft"),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .truncate()
                                                    .child(rationale),
                                            ),
                                    )
                                    .child(
                                        Button::new("dismiss-mcp-draft-btn")
                                            .ghost()
                                            .xsmall()
                                            .label("Dismiss")
                                            .on_click(cx.listener(move |_, _, _, cx| {
                                                cx.emit(QueryPaneEvent::DismissDraft(
                                                    draft_id.clone(),
                                                ));
                                            })),
                                    ),
                            )
                        })
                        .child(
                            // Query Action Toolbar
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .flex_wrap()
                                .justify_between()
                                .items_center()
                                .gap_x_2()
                                .gap_y_1p5()
                                .px_3()
                                .py_1p5()
                                .border_b_1()
                                .border_color(cx.theme().border)
                                .bg(cx.theme().group_box)
                                .child(
                                    h_flex()
                                        .min_w_0()
                                        .flex_wrap()
                                        .gap_1p5()
                                        .items_center()
                                        .child({
                                            let target_label = match tab.database.as_deref() {
                                                Some(db) => format!("{} / {db}", tab.profile_name),
                                                None => tab.profile_name.clone(),
                                            };
                                            div()
                                                .max_w_48()
                                                .min_w_0()
                                                .text_xs()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(cx.theme().radius)
                                                .bg(cx.theme().muted)
                                                .text_color(cx.theme().muted_foreground)
                                                .truncate()
                                                .child(format!(
                                                    "{target_label} · {}",
                                                    if self.active_readonly {
                                                        "readonly"
                                                    } else {
                                                        "rw"
                                                    }
                                                ))
                                        })
                                        .child(
                                            div()
                                                .id("query-risk-badge")
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(cx.theme().radius)
                                                .border_1()
                                                .border_color(risk_border)
                                                .bg(risk_bg)
                                                .text_color(risk_fg)
                                                .child(risk.label()),
                                        )
                                        .child(
                                            Button::new("query-templates-menu")
                                                .outline()
                                                .xsmall()
                                                .label("Templates")
                                                .icon(Icon::new(LucideIcon::ChevronDown).xsmall())
                                                .dropdown_menu(move |mut menu, _, _| {
                                                    for (label, sql) in &templates_owned {
                                                        let v = view_tmpl.clone();
                                                        let q = sql.clone();
                                                        menu = menu.item(
                                                            gpui_kit::component::menu::PopupMenuItem::new(
                                                                label.clone(),
                                                            )
                                                            .on_click(move |_, window, cx| {
                                                                v.update(cx, |pane, cx| {
                                                                    pane.insert_snippet(&q, true, window, cx);
                                                                });
                                                            }),
                                                        );
                                                    }
                                                    menu
                                                }),
                                        )
                                        .child(
                                            Button::new("query-format-btn")
                                                .ghost()
                                                .xsmall()
                                                .label("Format")
                                                .on_click(cx.listener(|this, _, window, cx| {
                                                    this.format_active_query(window, cx);
                                                })),
                                        )
                                        .child(
                                            Button::new("query-save-btn")
                                                .ghost()
                                                .xsmall()
                                                .icon(Icon::new(LucideIcon::Bookmark).xsmall())
                                                .label("Save")
                                                .on_click(cx.listener(|_, _, _, cx| {
                                                    cx.emit(QueryPaneEvent::SaveActiveQuery);
                                                })),
                                        ),
                                )
                                .child(
                                    h_flex()
                                        .flex_wrap()
                                        .flex_shrink_0()
                                        .gap_1p5()
                                        .child(
                                            Button::new("query-explain-btn")
                                                .outline()
                                                .small()
                                                .label("Explain")
                                                .disabled(tab.is_loading)
                                                .on_click(cx.listener(|_, _, _, cx| {
                                                    cx.emit(QueryPaneEvent::ExplainActiveQuery);
                                                })),
                                        )
                                        .child(
                                            Button::new("query-run-selection-btn")
                                                .outline()
                                                .small()
                                                .label("Run Selection")
                                                .disabled(tab.is_loading)
                                                .on_click(cx.listener(|_, _, _, cx| {
                                                    cx.emit(QueryPaneEvent::RunActiveSelection);
                                                })),
                                        )
                                        .child(
                                            Button::new("query-run-btn")
                                                .primary()
                                                .small()
                                                .icon(Icon::new(LucideIcon::Play).xsmall())
                                                .label("Run")
                                                .loading(tab.is_loading)
                                                .on_click(cx.listener(|_, _, _, cx| {
                                                    cx.emit(QueryPaneEvent::RunActiveQuery);
                                                })),
                                        ),
                                ),
                        )
                        .when_some(self.render_join_hint_bar(tab, cx), |col, bar| col.child(bar))
                        .when_some(self.render_params_strip(tab, cx), |col, strip| col.child(strip))
                        .child(
                            v_resizable("query-editor-split")
                                .with_state(&self.editor_split)
                                .child(
                                    resizable_panel()
                                        .size(px(210.0))
                                        .size_range(px(110.0)..px(460.0))
                                        .child(
                                            div()
                                                .size_full()
                                                .border_b_1()
                                                .border_color(cx.theme().border)
                                                .child(
                                                    Editor::new(&self.editor_state)
                                                        .h(relative(1.0))
                                                        .bordered(false),
                                                ),
                                        ),
                                )
                                .child(resizable_panel().child(self.render_results_section(tab, cx))),
                        )
                        .into_any_element()
                }
            })
            .into_any_element()
    }
}

#[allow(dead_code)]
fn _fk_check(_: &ForeignKeyInfo) {}

fn driver_syntax_lang(driver: DriverKind) -> &'static str {
    match driver {
        DriverKind::Mongo => "json",
        DriverKind::Redis => "text",
        DriverKind::Postgres
        | DriverKind::Sqlite
        | DriverKind::ClickHouse
        | DriverKind::Mysql
        | DriverKind::MariaDb
        | DriverKind::DuckDb => "sql",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{ContainerKind, ContainerNode, NamespaceKind, NamespaceNode};

    #[test]
    fn postgres_join_hints_double_embedded_quotes() {
        let schema = ObjectSchema {
            namespace: "public".into(),
            name: "orders".into(),
            kind: ContainerKind::Table,
            fields: Vec::new(),
            primary_key: Vec::new(),
            foreign_keys: vec![
                ForeignKeyInfo {
                    name: "orders_user_fk".into(),
                    column: "user_id".into(),
                    referenced_schema: "public".into(),
                    referenced_table: "users".into(),
                    referenced_column: "id".into(),
                },
                ForeignKeyInfo {
                    name: "crafted".into(),
                    column: "user_id".into(),
                    referenced_schema: "pub\"lic".into(),
                    referenced_table: "users\"; DROP TABLE orders; --".into(),
                    referenced_column: "id".into(),
                },
            ],
            indexes: Vec::new(),
            estimated_rows: None,
            sampled_docs: None,
        };

        let hints = build_join_hints(DriverKind::Postgres, Some(&schema), None);
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].0, "+ JOIN users.id");
        assert_eq!(
            hints[0].1,
            "JOIN \"public\".\"users\" ON \"orders\".\"user_id\" = \"users\".\"id\""
        );
        // The crafted name is still one quoted identifier: its `"` is doubled, so it cannot
        // close the identifier and append `; DROP TABLE orders; --` as a statement.
        assert_eq!(
            hints[1].1,
            "JOIN \"pub\"\"lic\".\"users\"\"; DROP TABLE orders; --\" ON \"orders\".\"user_id\" = \"users\"\"; DROP TABLE orders; --\".\"id\""
        );
        // Every `"` in the snippet is part of a pair, so no identifier is left unclosed.
        assert_eq!(hints[1].1.matches('"').count() % 2, 0);

        // Without a loaded schema (query tabs) no hint is offered.
        assert!(build_join_hints(DriverKind::Postgres, None, None).is_empty());
    }

    #[test]
    fn mongo_lookup_hints_serialize_collection_names_as_json_strings() {
        let tree = SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "app".into(),
                kind: NamespaceKind::Database,
                containers: vec![
                    ContainerNode {
                        name: "users".into(),
                        kind: ContainerKind::Collection,
                        estimated_rows: Some(3),
                    },
                    ContainerNode {
                        name: "orders\", \"foreignField\": \"x".into(),
                        kind: ContainerKind::Collection,
                        estimated_rows: Some(4),
                    },
                ],
            }],
        };

        let hints = build_join_hints(DriverKind::Mongo, None, Some(&tree));
        assert_eq!(hints.len(), 2);
        assert_eq!(hints[0].0, "+ $lookup users");
        let clean: serde_json::Value = serde_json::from_str(&hints[0].1).unwrap();
        assert_eq!(clean["$lookup"]["from"], "users");
        assert_eq!(clean["$lookup"]["localField"], "user_id");
        assert_eq!(clean["$lookup"]["foreignField"], "_id");
        assert_eq!(clean["$lookup"]["as"], "users");

        // A collection name carrying quotes stays a single JSON string: the document still
        // parses and `foreignField` keeps its intended value instead of being overridden.
        let crafted: serde_json::Value = serde_json::from_str(&hints[1].1).unwrap();
        assert_eq!(
            crafted["$lookup"]["from"],
            "orders\", \"foreignField\": \"x"
        );
        assert_eq!(crafted["$lookup"]["foreignField"], "_id");
        assert_eq!(crafted["$lookup"]["as"], "orders\", \"foreignField\": \"x");
    }

    #[test]
    fn redis_offers_no_join_hints() {
        // A keyspace has no foreign keys, whatever its schema tree holds.
        let tree = SchemaTree {
            namespaces: vec![NamespaceNode {
                name: "0".into(),
                kind: NamespaceKind::Database,
                containers: vec![ContainerNode {
                    name: "users".into(),
                    kind: ContainerKind::KeyPrefix,
                    estimated_rows: Some(2),
                }],
            }],
        };
        assert!(build_join_hints(DriverKind::Redis, None, Some(&tree)).is_empty());
    }
}
