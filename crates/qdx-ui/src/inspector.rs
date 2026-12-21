use std::sync::Arc;

use gpui_kit::component::{
    ActiveTheme as _, Sizable as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, Entity, EventEmitter, FontWeight, IntoElement, ParentElement as _,
    Render, Styled as _, Window, div, prelude::FluentBuilder as _,
};
use qdx_core::{ColumnMeta, DataValue, ObjectSchema, StagedEdit};
use uuid::Uuid;

use crate::results_grid::render_empty_state;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorTab {
    Row,
    Schema,
}

#[derive(Debug, Clone)]
pub enum InspectorEvent {
    StageCellEdit(StagedEdit),
}

/// Right Inspector Drawer (`320px` default, `240px–520px`) displaying the selected row/document,
/// field/index/FK metadata, and inline cell edit staging when unlocked.
pub struct InspectorView {
    active_tab: InspectorTab,
    namespace: String,
    container: String,
    readonly: bool,
    columns: Vec<ColumnMeta>,
    selected_row: Option<Vec<DataValue>>,
    schema: Option<Arc<ObjectSchema>>,
    editing_col: Option<String>,
    edit_input: Entity<InputState>,
}

impl EventEmitter<InspectorEvent> for InspectorView {}

impl InspectorView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let edit_input = cx.new(|cx| InputState::new(window, cx).placeholder("New value…"));
        Self {
            active_tab: InspectorTab::Row,
            namespace: String::new(),
            container: String::new(),
            readonly: true,
            columns: Vec::new(),
            selected_row: None,
            schema: None,
            editing_col: None,
            edit_input,
        }
    }

    pub fn set_context(
        &mut self,
        namespace: String,
        container: String,
        readonly: bool,
        schema: Option<Arc<ObjectSchema>>,
        cx: &mut Context<Self>,
    ) {
        self.namespace = namespace;
        self.container = container;
        self.readonly = readonly;
        self.schema = schema;
        self.editing_col = None;
        cx.notify();
    }

    pub fn set_selected_row(
        &mut self,
        columns: Vec<ColumnMeta>,
        row: Option<Vec<DataValue>>,
        cx: &mut Context<Self>,
    ) {
        self.columns = columns;
        self.selected_row = row;
        self.editing_col = None;
        cx.notify();
    }

    fn start_editing(
        &mut self,
        col_name: String,
        current_value: &DataValue,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.readonly {
            return;
        }
        let val_str = if current_value.is_null() {
            String::new()
        } else {
            current_value.to_display_string()
        };
        self.editing_col = Some(col_name);
        self.edit_input.update(cx, |state, cx| {
            state.set_value(val_str, window, cx);
        });
        cx.notify();
    }

    fn commit_stage(&mut self, cx: &mut Context<Self>) {
        let Some(col_name) = self.editing_col.take() else {
            return;
        };
        let Some(row) = self.selected_row.as_ref() else {
            return;
        };
        let pk_names = self
            .schema
            .as_ref()
            .map(|s| s.primary_key.clone())
            .unwrap_or_else(|| {
                self.columns
                    .iter()
                    .filter(|c| c.is_primary_key || c.name == "id" || c.name == "_id")
                    .map(|c| c.name.clone())
                    .collect()
            });

        let primary_key: Vec<(String, DataValue)> = pk_names
            .iter()
            .filter_map(|pk| {
                self.columns
                    .iter()
                    .position(|c| &c.name == pk)
                    .and_then(|ix| row.get(ix))
                    .map(|val| (pk.clone(), val.clone()))
            })
            .collect();

        if primary_key.is_empty() {
            return;
        }

        let old_value = self
            .columns
            .iter()
            .position(|c| c.name == col_name)
            .and_then(|ix| row.get(ix))
            .cloned()
            .unwrap_or(DataValue::Null);

        let raw = self.edit_input.read(cx).value().to_string();
        let new_value = match old_value {
            DataValue::Int(_) => raw
                .trim()
                .parse::<i64>()
                .map_or_else(|_| DataValue::String(raw), DataValue::Int),
            DataValue::Float(_) => raw
                .trim()
                .parse::<f64>()
                .map_or_else(|_| DataValue::String(raw), DataValue::Float),
            DataValue::Bool(_) => raw
                .trim()
                .parse::<bool>()
                .map_or_else(|_| DataValue::String(raw), DataValue::Bool),
            _ if raw == "NULL" => DataValue::Null,
            _ => DataValue::String(raw),
        };

        cx.emit(InspectorEvent::StageCellEdit(StagedEdit {
            id: Uuid::new_v4(),
            namespace: self.namespace.clone(),
            container: self.container.clone(),
            primary_key,
            column: col_name,
            old_value,
            new_value,
        }));
        cx.notify();
    }

    fn render_row_inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(row) = self.selected_row.as_ref() else {
            return div()
                .size_full()
                .p_4()
                .flex()
                .items_center()
                .justify_center()
                .child(render_empty_state(
                    "No row selected",
                    Some("Select any row in the grid to inspect or edit fields."),
                ))
                .into_any_element();
        };

        let can_edit = !self.readonly && !self.container.is_empty();

        div()
            .size_full()
            .overflow_y_scrollbar()
            .child(
                v_flex()
                    .gap_2()
                    .p_3()
                    .children(self.columns.iter().enumerate().map(|(ix, col)| {
                        let val = row.get(ix).cloned().unwrap_or(DataValue::Null);
                        let is_editing = self.editing_col.as_deref() == Some(col.name.as_str());
                        let col_name = col.name.clone();
                        let col_type = col.data_type.clone();
                        let val_for_click = val.clone();

                        v_flex()
                            .gap_1()
                            .p_2()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .child(
                                h_flex()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(cx.theme().foreground)
                                            .child(col_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(col_type),
                                    ),
                            )
                            .child(if is_editing {
                                h_flex()
                                    .gap_1()
                                    .child(
                                        div().flex_1().child(Input::new(&self.edit_input).small()),
                                    )
                                    .child(
                                        Button::new("stage-cell-confirm")
                                            .primary()
                                            .xsmall()
                                            .label("Stage")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.commit_stage(cx);
                                            })),
                                    )
                                    .into_any_element()
                            } else {
                                h_flex()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_xs()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .text_color(if val.is_null() {
                                                cx.theme().muted_foreground
                                            } else {
                                                cx.theme().foreground
                                            })
                                            .child(val.to_display_string()),
                                    )
                                    .when(can_edit, |row_el| {
                                        row_el.child(
                                            Button::new(("edit-cell", ix))
                                                .ghost()
                                                .xsmall()
                                                .label("Edit")
                                                .on_click(cx.listener(
                                                    move |this, _, window, cx| {
                                                        this.start_editing(
                                                            col_name.clone(),
                                                            &val_for_click,
                                                            window,
                                                            cx,
                                                        );
                                                    },
                                                )),
                                        )
                                    })
                                    .into_any_element()
                            })
                    })),
            )
            .into_any_element()
    }

    fn render_schema_inspector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(schema) = self.schema.as_ref() else {
            return div()
                .size_full()
                .p_4()
                .flex()
                .items_center()
                .justify_center()
                .child(render_empty_state(
                    "No object metadata",
                    Some("Browse a table or collection to view columns and indexes."),
                ))
                .into_any_element();
        };

        div()
            .size_full()
            .overflow_y_scrollbar()
            .child(
                v_flex()
                    .gap_3()
                    .p_3()
                    .child(
                        v_flex()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("Fields ({})", schema.fields.len())),
                            )
                            .children(schema.fields.iter().map(|f| {
                                h_flex()
                                    .justify_between()
                                    .gap_2()
                                    .px_2()
                                    .py_1()
                                    .rounded(cx.theme().radius)
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .child(
                                        h_flex()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .child(f.name.clone()),
                                            )
                                            .when(f.is_primary_key, |el| {
                                                el.child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(cx.theme().primary)
                                                        .child("PK"),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(if f.nullable {
                                                format!("{}?", f.data_type)
                                            } else {
                                                f.data_type.clone()
                                            }),
                                    )
                            })),
                    )
                    .when(!schema.foreign_keys.is_empty(), |col| {
                        col.child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(cx.theme().muted_foreground)
                                        .child("Foreign keys"),
                                )
                                .children(schema.foreign_keys.iter().map(|fk| {
                                    div()
                                        .px_2()
                                        .py_1()
                                        .rounded(cx.theme().radius)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .text_xs()
                                        .child(format!(
                                            "{} → {}.{}.{}",
                                            fk.column,
                                            fk.referenced_schema,
                                            fk.referenced_table,
                                            fk.referenced_column
                                        ))
                                })),
                        )
                    })
                    .when(!schema.indexes.is_empty(), |col| {
                        col.child(
                            v_flex()
                                .gap_1()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(cx.theme().muted_foreground)
                                        .child("Indexes"),
                                )
                                .children(schema.indexes.iter().map(|idx| {
                                    div()
                                        .px_2()
                                        .py_1()
                                        .rounded(cx.theme().radius)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .text_xs()
                                        .child(format!(
                                            "{} ({}){}",
                                            idx.name,
                                            idx.columns.join(", "),
                                            if idx.is_unique { " · unique" } else { "" }
                                        ))
                                })),
                        )
                    }),
            )
            .into_any_element()
    }
}

impl Render for InspectorView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let selected_ix = match self.active_tab {
            InspectorTab::Row => 0,
            InspectorTab::Schema => 1,
        };

        v_flex()
            .size_full()
            .bg(cx.theme().sidebar)
            .border_l_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                h_flex()
                    .justify_between()
                    .items_center()
                    .px_3()
                    .py_1p5()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().tab_bar)
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(cx.theme().muted_foreground)
                            .child("Inspector"),
                    )
                    .child(
                        TabBar::new("inspector-tabs")
                            .segmented()
                            .small()
                            .selected_index(selected_ix)
                            .child(Tab::new().label("Row"))
                            .child(Tab::new().label("Schema"))
                            .on_click(cx.listener(|this, ix, _, cx| {
                                this.active_tab = if *ix == 0 {
                                    InspectorTab::Row
                                } else {
                                    InspectorTab::Schema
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
                    .child(match self.active_tab {
                        InspectorTab::Row => self.render_row_inspector(cx).into_any_element(),
                        InspectorTab::Schema => self.render_schema_inspector(cx).into_any_element(),
                    }),
            )
    }
}

#[allow(dead_code)]
fn _unused_disableable_check<T: gpui_kit::component::Disableable>() {}
