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
    Render, Styled as _, Window, div, prelude::FluentBuilder as _, relative,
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

/// `true` when the inspector is being re-pointed at a different object or schema. A row kept
/// from the previous context then no longer describes what is on screen.
fn context_changed(
    namespace: &str,
    container: &str,
    schema: Option<&ObjectSchema>,
    next_namespace: &str,
    next_container: &str,
    next_schema: Option<&ObjectSchema>,
) -> bool {
    namespace != next_namespace || container != next_container || schema != next_schema
}

/// `true` when the inspector is being re-pointed at another tab or connection. Rows belong to
/// exactly one tab of one connection: a row kept across that change would be shown, and its
/// edit staged, against whichever connection is active now.
fn origin_changed(
    profile_name: Option<&str>,
    tab_id: Option<Uuid>,
    next_profile_name: Option<&str>,
    next_tab_id: Option<Uuid>,
) -> bool {
    profile_name != next_profile_name || tab_id != next_tab_id
}

/// Primary-key column names allowed to address the selected row, or `None` when no key can be
/// verified.
///
/// The key is taken *only* from a loaded schema that declares a non-empty `primary_key`, and
/// only when every column of the selected row is a field of that schema (the row provably
/// belongs to the object the schema describes). A missing schema never yields a key: inferring
/// one from a column merely named `id`/`_id` can address many rows with a single staged edit.
#[must_use]
fn verified_primary_key(
    schema: Option<&ObjectSchema>,
    columns: &[ColumnMeta],
) -> Option<Vec<String>> {
    let schema = schema?;
    if schema.primary_key.is_empty() {
        return None;
    }
    columns
        .iter()
        .all(|c| schema.fields.iter().any(|f| f.name == c.name))
        .then(|| schema.primary_key.clone())
}

fn column_value<'a>(
    columns: &'a [ColumnMeta],
    row: &'a [DataValue],
    name: &str,
) -> Option<&'a DataValue> {
    columns
        .iter()
        .position(|c| c.name == name)
        .and_then(|ix| row.get(ix))
}

/// Builds the cell edit for `col_name` from the selected `row`, keyed by the verified schema
/// primary key. Returns `None` (nothing is staged) unless the *complete* key is present in the
/// row and the edited column is part of the same verified schema.
#[must_use]
fn build_staged_edit(
    namespace: &str,
    container: &str,
    schema: Option<&ObjectSchema>,
    columns: &[ColumnMeta],
    row: &[DataValue],
    col_name: &str,
    new_value: DataValue,
) -> Option<StagedEdit> {
    let pk_names = verified_primary_key(schema, columns)?;
    // A partial key would address every row sharing its values, so every column must resolve.
    let primary_key = pk_names
        .iter()
        .map(|pk| Some((pk.clone(), column_value(columns, row, pk)?.clone())))
        .collect::<Option<Vec<_>>>()?;
    let old_value = column_value(columns, row, col_name)?.clone();
    Some(StagedEdit {
        id: Uuid::new_v4(),
        namespace: namespace.to_string(),
        container: container.to_string(),
        primary_key,
        column: col_name.to_string(),
        old_value,
        new_value,
    })
}

/// Right Inspector Drawer (`320px` default, `240px–520px`) displaying the selected row/document,
/// field/index/FK metadata, and inline cell edit staging when unlocked.
pub struct InspectorView {
    active_tab: InspectorTab,
    /// Connection and tab whose rows the inspector shows; a selected row belongs to this pair.
    profile_name: Option<String>,
    tab_id: Option<Uuid>,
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
            profile_name: None,
            tab_id: None,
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

    /// Re-points the inspector at `namespace.container`, as shown by `tab_id` of the
    /// connection `profile_name`.
    ///
    /// The previously selected row belongs to the previous tab, connection, object and schema.
    /// Drop it (and its columns) whenever any of them changes, so an edit can never be keyed
    /// with one table's primary key and another table's row values, nor staged against a
    /// connection other than the one the row came from.
    pub fn set_context(
        &mut self,
        profile_name: Option<String>,
        tab_id: Option<Uuid>,
        namespace: String,
        container: String,
        readonly: bool,
        schema: Option<Arc<ObjectSchema>>,
        cx: &mut Context<Self>,
    ) {
        if origin_changed(
            self.profile_name.as_deref(),
            self.tab_id,
            profile_name.as_deref(),
            tab_id,
        ) || context_changed(
            &self.namespace,
            &self.container,
            self.schema.as_deref(),
            &namespace,
            &container,
            schema.as_deref(),
        )
        {
            self.columns.clear();
            self.selected_row = None;
        }
        self.profile_name = profile_name;
        self.tab_id = tab_id;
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

    /// The row the inspector currently shows, if any.
    #[cfg(test)]
    pub(crate) fn selected_row(&self) -> Option<&[DataValue]> {
        self.selected_row.as_deref()
    }

    fn start_editing(
        &mut self,
        col_name: String,
        current_value: &DataValue,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.readonly || self.verified_primary_key().is_none() {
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

    /// Schema-verified primary key for the selected row (see [`verified_primary_key`]).
    fn verified_primary_key(&self) -> Option<Vec<String>> {
        verified_primary_key(self.schema.as_deref(), &self.columns)
    }

    fn commit_stage(&mut self, cx: &mut Context<Self>) {
        let Some(col_name) = self.editing_col.take() else {
            return;
        };
        let Some(row) = self.selected_row.as_ref() else {
            return;
        };
        let schema = self.schema.as_deref();
        let columns = self.columns.as_slice();
        // Only a schema-declared primary key may address the row, and only when the row provably
        // belongs to the current schema. A missing schema never falls back to a column merely
        // named `id`/`_id`: that "key" is not unique and would update many rows at once.
        if verified_primary_key(schema, columns).is_none() {
            return;
        }

        let old_value = column_value(columns, row, &col_name)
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

        let Some(edit) = build_staged_edit(
            &self.namespace,
            &self.container,
            schema,
            columns,
            row,
            &col_name,
            new_value,
        ) else {
            return;
        };
        cx.emit(InspectorEvent::StageCellEdit(edit));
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

        // Edit only against a schema-verified primary key. Without one the controls are hidden
        // instead of keying an edit on a guessed (possibly non-unique) column.
        let can_edit = !self.readonly
            && !self.container.is_empty()
            && self.verified_primary_key().is_some();
        let edit_blocked = !self.readonly && !can_edit;

        div()
            .size_full()
            .min_w_0()
            .overflow_y_scrollbar()
            .child(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .p_3()
                    .when(edit_blocked, |col| {
                        col.child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Editing is unavailable: this object's primary key could not be verified from its schema."),
                        )
                    })
                    .children(self.columns.iter().enumerate().map(|(ix, col)| {
                        let val = row.get(ix).cloned().unwrap_or(DataValue::Null);
                        let is_editing = self.editing_col.as_deref() == Some(col.name.as_str());
                        let col_name = col.name.clone();
                        let col_type = col.data_type.clone();
                        let val_for_click = val.clone();

                        v_flex()
                            .w_full()
                            .min_w_0()
                            .gap_1()
                            .p_2()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .child(
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .text_xs()
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(cx.theme().foreground)
                                            .truncate()
                                            .child(col_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .max_w(relative(0.45))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .truncate()
                                            .child(col_type),
                                    ),
                            )
                            .child(if is_editing {
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .items_center()
                                    .gap_1()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .child(Input::new(&self.edit_input).small()),
                                    )
                                    .child(
                                        Button::new("stage-cell-confirm")
                                            .primary()
                                            .xsmall()
                                            .flex_shrink_0()
                                            .label("Stage")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.commit_stage(cx);
                                            })),
                                    )
                                    .into_any_element()
                            } else {
                                h_flex()
                                    .w_full()
                                    .min_w_0()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .child(
                                        div()
                                            .flex_1()
                                            .min_w_0()
                                            .overflow_hidden()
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
            .min_w_0()
            .overflow_y_scrollbar()
            .child(
                v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_3()
                    .p_3()
                    .child(
                        v_flex()
                            .w_full()
                            .min_w_0()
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
                                    .w_full()
                                    .min_w_0()
                                    .items_center()
                                    .justify_between()
                                    .gap_2()
                                    .px_2()
                                    .py_1()
                                    .rounded(cx.theme().radius)
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .min_w_0()
                                            .items_center()
                                            .gap_1()
                                            .child(
                                                div()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .font_weight(FontWeight::MEDIUM)
                                                    .truncate()
                                                    .child(f.name.clone()),
                                            )
                                            .when(f.is_primary_key, |el| {
                                                el.child(
                                                    div()
                                                        .flex_shrink_0()
                                                        .text_xs()
                                                        .text_color(cx.theme().primary)
                                                        .child("PK"),
                                                )
                                            }),
                                    )
                                    .child(
                                        div()
                                            .max_w(relative(0.45))
                                            .flex_shrink_0()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .truncate()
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
                                .w_full()
                                .min_w_0()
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
                                        .w_full()
                                        .min_w_0()
                                        .overflow_hidden()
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
                                .w_full()
                                .min_w_0()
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
                                        .w_full()
                                        .min_w_0()
                                        .overflow_hidden()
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
            .min_w_0()
            .bg(cx.theme().sidebar)
            .border_l_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .justify_between()
                    .items_center()
                    .px_3()
                    .py_1p5()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().tab_bar)
                    .child(
                        div()
                            .min_w_0()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(cx.theme().muted_foreground)
                            .truncate()
                            .child("Inspector"),
                    )
                    .child(
                        TabBar::new("inspector-tabs")
                            .segmented()
                            .xsmall()
                            .flex_shrink_0()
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

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::{Bounds, TestAppContext, WindowBounds, WindowOptions, px, size};
    use qdx_core::{ContainerKind, FieldInfo};

    fn field(name: &str, primary: bool) -> FieldInfo {
        FieldInfo {
            name: name.into(),
            data_type: "text".into(),
            nullable: false,
            default_value: None,
            is_primary_key: primary,
            comment: None,
        }
    }

    fn schema(name: &str, fields: Vec<FieldInfo>, primary_key: &[&str]) -> ObjectSchema {
        ObjectSchema {
            namespace: "public".into(),
            name: name.into(),
            kind: ContainerKind::Table,
            fields,
            primary_key: primary_key.iter().map(ToString::to_string).collect(),
            foreign_keys: Vec::new(),
            indexes: Vec::new(),
            estimated_rows: Some(25),
            sampled_docs: None,
        }
    }

    fn col(name: &str, primary: bool) -> ColumnMeta {
        ColumnMeta {
            name: name.into(),
            data_type: "text".into(),
            nullable: false,
            is_primary_key: primary,
        }
    }

    fn users_schema() -> ObjectSchema {
        schema(
            "users",
            vec![field("id", true), field("email", false)],
            &["id"],
        )
    }

    #[test]
    fn primary_key_is_only_trusted_from_a_loaded_schema() {
        // `id` is flagged primary in the result metadata, but without a schema there is no key.
        let columns = vec![col("id", true), col("email", false)];
        assert_eq!(verified_primary_key(None, &columns), None);

        // A schema whose declared key is empty (views, failed key lookup) yields nothing either.
        assert_eq!(
            verified_primary_key(Some(&schema("v", vec![field("id", false)], &[])), &columns),
            None
        );

        // Verified: declared key, and every row column is a field of the schema.
        assert_eq!(
            verified_primary_key(Some(&users_schema()), &columns),
            Some(vec!["id".to_string()])
        );

        // A row carrying a column the schema does not know does not belong to this object.
        let foreign_row = vec![col("id", true), col("total_cents", false)];
        assert_eq!(verified_primary_key(Some(&users_schema()), &foreign_row), None);

        // Composite keys are returned whole so the caller can require every part.
        let composite = schema(
            "members",
            vec![field("org_id", true), field("user_id", true)],
            &["org_id", "user_id"],
        );
        assert_eq!(
            verified_primary_key(
                Some(&composite),
                &[col("org_id", false), col("user_id", false)]
            ),
            Some(vec!["org_id".to_string(), "user_id".to_string()])
        );
    }

    #[test]
    fn staged_edit_requires_a_complete_verified_key() {
        let users = users_schema();
        let columns = vec![col("id", true), col("email", false)];
        let row = vec![DataValue::Int(7), DataValue::String("ada@example.com".into())];

        let edit = build_staged_edit(
            "public",
            "users",
            Some(&users),
            &columns,
            &row,
            "email",
            DataValue::String("pro@example.com".into()),
        )
        .expect("verified key stages an edit");
        assert_eq!(edit.primary_key, vec![("id".to_string(), DataValue::Int(7))]);
        assert_eq!(edit.column, "email");
        assert_eq!(edit.namespace, "public");
        assert_eq!(edit.container, "users");
        assert_eq!(edit.old_value, DataValue::String("ada@example.com".into()));

        // No schema: never fall back to the `id`/`_id` column of the row.
        assert!(build_staged_edit(
            "public",
            "users",
            None,
            &columns,
            &row,
            "email",
            DataValue::Null
        )
        .is_none());

        // The edited column must be part of the verified schema.
        assert!(build_staged_edit(
            "public",
            "users",
            Some(&users),
            &columns,
            &row,
            "total_cents",
            DataValue::Null
        )
        .is_none());

        // A truncated row is missing part of the key: nothing is staged rather than updating
        // every row that shares the partial key.
        let composite = schema(
            "members",
            vec![field("org_id", true), field("user_id", true), field("role", false)],
            &["org_id", "user_id"],
        );
        let member_cols = vec![col("org_id", false), col("user_id", false), col("role", false)];
        assert!(build_staged_edit(
            "public",
            "members",
            Some(&composite),
            &member_cols,
            &[DataValue::Int(1)],
            "role",
            DataValue::String("admin".into()),
        )
        .is_none());
        assert!(build_staged_edit(
            "public",
            "members",
            Some(&composite),
            &member_cols,
            &[DataValue::Int(1), DataValue::Int(2), DataValue::String("member".into())],
            "role",
            DataValue::String("admin".into()),
        )
        .is_some());
    }

    #[test]
    fn context_change_is_detected_for_object_or_schema() {
        let users = users_schema();
        assert!(!context_changed(
            "public",
            "users",
            Some(&users),
            "public",
            "users",
            Some(&users)
        ));
        assert!(context_changed(
            "public",
            "users",
            Some(&users),
            "public",
            "orders",
            Some(&users)
        ));
        assert!(context_changed(
            "public",
            "users",
            Some(&users),
            "billing",
            "users",
            Some(&users)
        ));
        assert!(context_changed(
            "public",
            "users",
            Some(&users),
            "public",
            "users",
            None
        ));
        assert!(context_changed(
            "public",
            "users",
            None,
            "public",
            "users",
            Some(&users)
        ));
        assert!(context_changed(
            "public",
            "users",
            Some(&users),
            "public",
            "users",
            Some(&schema(
                "users",
                vec![field("uuid", true), field("email", false)],
                &["uuid"]
            ))
        ));
    }

    #[test]
    fn origin_change_is_detected_for_tab_or_connection() {
        let tab_a = Uuid::new_v4();
        let tab_b = Uuid::new_v4();

        // Same tab of the same connection (re-render, lock toggle): nothing moved.
        assert!(!origin_changed(
            Some("staging-pg"),
            Some(tab_a),
            Some("staging-pg"),
            Some(tab_a)
        ));
        assert!(!origin_changed(None, None, None, None));

        // The same table opened in another tab: those are another tab's rows.
        assert!(origin_changed(
            Some("staging-pg"),
            Some(tab_a),
            Some("staging-pg"),
            Some(tab_b)
        ));
        // Another connection, whichever tab.
        assert!(origin_changed(
            Some("staging-pg"),
            Some(tab_a),
            Some("prod-pg"),
            Some(tab_a)
        ));
        assert!(origin_changed(None, Some(tab_a), Some("prod-pg"), Some(tab_a)));
        // Losing or gaining a tab.
        assert!(origin_changed(Some("staging-pg"), Some(tab_a), None, None));
        assert!(origin_changed(None, None, Some("staging-pg"), Some(tab_a)));
    }

    #[gpui_kit::test]
    async fn set_context_drops_the_row_when_the_tab_or_connection_changes(cx: &mut TestAppContext) {
        cx.update(|cx| gpui_kit::init(cx));
        let (handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            Default::default(),
                            size(px(640.0), px(480.0)),
                        ))),
                        ..Default::default()
                    },
                    cx,
                    |window, cx| cx.new(|cx| InspectorView::new(window, cx)),
                )
            })
            .expect("open inspector window");

        let selected = || Some(vec![DataValue::Int(7), DataValue::String("ada@example.com".into())]);
        let columns = || vec![col("id", true), col("email", false)];
        let users = || Some(Arc::new(users_schema()));
        let (tab_a, tab_b) = (Uuid::new_v4(), Uuid::new_v4());

        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_context(
                    Some("staging-pg".into()),
                    Some(tab_a),
                    "public".into(),
                    "users".into(),
                    false,
                    users(),
                    cx,
                );
                insp.set_selected_row(columns(), selected(), cx);
            });
        })
        .unwrap();
        cx.update(|cx| assert_eq!(view.read(cx).selected_row, selected()));

        // Same tab, connection and object (re-render, lock toggle): the selection is kept.
        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_context(
                    Some("staging-pg".into()),
                    Some(tab_a),
                    "public".into(),
                    "users".into(),
                    true,
                    users(),
                    cx,
                );
            });
        })
        .unwrap();
        cx.update(|cx| assert_eq!(view.read(cx).selected_row, selected()));

        // The same table in another tab: the row is that tab's, so it is dropped although
        // object and schema are identical.
        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_context(
                    Some("staging-pg".into()),
                    Some(tab_b),
                    "public".into(),
                    "users".into(),
                    false,
                    users(),
                    cx,
                );
            });
        })
        .unwrap();
        cx.update(|cx| {
            let insp = view.read(cx);
            assert!(insp.selected_row.is_none());
            assert!(insp.columns.is_empty());
        });

        // Re-selected in tab B, then the same tab re-pointed at another connection: dropped
        // again, so its primary key is never staged against that connection.
        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_selected_row(columns(), selected(), cx);
                insp.set_context(
                    Some("prod-pg".into()),
                    Some(tab_b),
                    "public".into(),
                    "users".into(),
                    false,
                    users(),
                    cx,
                );
            });
        })
        .unwrap();
        cx.update(|cx| {
            let insp = view.read(cx);
            assert!(insp.selected_row.is_none());
            assert!(insp.columns.is_empty());
            assert_eq!(insp.profile_name.as_deref(), Some("prod-pg"));
            assert_eq!(insp.tab_id, Some(tab_b));
        });
    }

    #[gpui_kit::test]
    async fn set_context_drops_the_row_of_the_previous_object(cx: &mut TestAppContext) {
        cx.update(|cx| gpui_kit::init(cx));
        let (handle, view) = cx
            .update(|cx| {
                gpui_kit::open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(Bounds::new(
                            Default::default(),
                            size(px(640.0), px(480.0)),
                        ))),
                        ..Default::default()
                    },
                    cx,
                    |window, cx| cx.new(|cx| InspectorView::new(window, cx)),
                )
            })
            .expect("open inspector window");

        let selected = || Some(vec![DataValue::Int(7), DataValue::String("ada@example.com".into())]);
        let columns = || vec![col("id", true), col("email", false)];

        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_context(
                    None,
                    None,
                    "public".into(),
                    "users".into(),
                    false,
                    Some(Arc::new(users_schema())),
                    cx,
                );
                insp.set_selected_row(columns(), selected(), cx);
            });
        })
        .unwrap();
        cx.update(|cx| {
            let insp = view.read(cx);
            assert_eq!(insp.selected_row, selected());
            assert_eq!(insp.columns.len(), 2);
        });

        // Same object and schema (re-render, lock toggle): the selection is kept.
        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_context(
                    None,
                    None,
                    "public".into(),
                    "users".into(),
                    true,
                    Some(Arc::new(users_schema())),
                    cx,
                );
            });
        })
        .unwrap();
        cx.update(|cx| assert_eq!(view.read(cx).selected_row, selected()));

        // Another table under the same inspector: the stale row and its columns are dropped, so
        // its values can never be keyed with the new object's primary key.
        cx.update_window(handle, |_, _, cx| {
            view.update(cx, |insp, cx| {
                insp.set_context(
                    None,
                    None,
                    "public".into(),
                    "orders".into(),
                    false,
                    Some(Arc::new(schema(
                        "orders",
                        vec![field("id", true), field("total_cents", false)],
                        &["id"],
                    ))),
                    cx,
                );
            });
        })
        .unwrap();
        cx.update(|cx| {
            let insp = view.read(cx);
            assert!(insp.selected_row.is_none());
            assert!(insp.columns.is_empty());
            assert_eq!(insp.container, "orders");
        });
    }
}
