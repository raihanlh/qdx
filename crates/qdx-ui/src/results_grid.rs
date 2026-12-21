use gpui_kit::component::{
    ActiveTheme as _, Sizable as _, Size,
    badge::Badge,
    empty::{Empty, EmptyDescription, EmptyHeader, EmptyTitle},
    h_flex,
    scroll::ScrollableElement as _,
    skeleton::Skeleton,
    spinner::Spinner,
    table::{Column, TableDelegate, TableState},
    v_flex,
};
use gpui_kit::{
    App, Context, FontWeight, InteractiveElement as _, IntoElement, ParentElement as _,
    SharedString, Styled as _, Window, div, prelude::FluentBuilder as _, px,
};
use qdx_core::{ColumnMeta, DataValue, ExplainNode, ExplainPlan, QueryResult, TabularResult};

/// Helper for rendering an empty-state placeholder using GPUI Component 0.11's compound `Empty`.
pub fn render_empty_state(
    title: impl Into<SharedString>,
    description: Option<impl Into<SharedString>>,
) -> Empty {
    let mut header = EmptyHeader::new().title(EmptyTitle::new().child(title.into()));
    if let Some(desc) = description {
        header = header.description(EmptyDescription::new().child(desc.into()));
    }
    Empty::new().header(header)
}

/// Renders a dedicated skeleton + spinner loading view while rows or queries are in flight.
pub fn render_results_loading(label: &str, cx: &gpui_kit::App) -> impl IntoElement {
    v_flex()
        .id("results-loading-state")
        .size_full()
        .items_center()
        .justify_center()
        .p_6()
        .gap_4()
        .child(
            h_flex()
                .gap_2()
                .items_center()
                .child(Spinner::new().small())
                .child(
                    div()
                        .text_sm()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(cx.theme().foreground)
                        .child(SharedString::from(label.to_string())),
                ),
        )
        .child(
            v_flex()
                .w_full()
                .max_w(px(560.0))
                .gap_2()
                .child(
                    h_flex()
                        .gap_2()
                        .child(Skeleton::new().w(px(120.0)).h_3())
                        .child(Skeleton::new().flex_1().h_3())
                        .child(Skeleton::new().w(px(140.0)).h_3()),
                )
                .child(Skeleton::new().secondary().w_full().h_6())
                .child(Skeleton::new().secondary().w_full().h_6())
                .child(Skeleton::new().secondary().w_full().h_6())
                .child(Skeleton::new().secondary().w_3_4().h_6()),
        )
}

fn format_cell_display(val: &DataValue) -> (SharedString, bool) {
    match val {
        DataValue::Null => (SharedString::new_static("NULL"), true),
        DataValue::Bool(true) => (SharedString::new_static("true"), false),
        DataValue::Bool(false) => (SharedString::new_static("false"), false),
        other => (SharedString::from(other.to_display_string()), false),
    }
}

/// Virtualized `TableDelegate` backing [`gpui_kit::component::table::DataTable`].
pub struct QueryTableDelegate {
    columns: Vec<ColumnMeta>,
    column_headers: Vec<(SharedString, SharedString, bool)>,
    rows: Vec<Vec<DataValue>>,
    display_rows: Vec<Vec<(SharedString, bool)>>,
    filtered_indices: Vec<usize>,
    filter_query: String,
    primary_keys: Vec<String>,
    loading: bool,
}

impl Default for QueryTableDelegate {
    fn default() -> Self {
        Self::new()
    }
}

impl QueryTableDelegate {
    #[must_use]
    pub fn new() -> Self {
        Self {
            columns: Vec::new(),
            column_headers: Vec::new(),
            rows: Vec::new(),
            display_rows: Vec::new(),
            filtered_indices: Vec::new(),
            filter_query: String::new(),
            primary_keys: Vec::new(),
            loading: false,
        }
    }

    pub fn set_loading(&mut self, loading: bool) {
        self.loading = loading;
    }

    #[must_use]
    pub fn is_loading(&self) -> bool {
        self.loading
    }

    pub fn set_data(&mut self, tabular: TabularResult, primary_keys: Vec<String>, filter: &str) {
        self.column_headers = tabular
            .columns
            .iter()
            .map(|col| {
                let is_pk = col.is_primary_key || primary_keys.contains(&col.name);
                (
                    SharedString::from(col.name.clone()),
                    SharedString::from(col.data_type.clone()),
                    is_pk,
                )
            })
            .collect();
        self.display_rows = tabular
            .rows
            .iter()
            .map(|row| row.iter().map(format_cell_display).collect())
            .collect();
        self.columns = tabular.columns;
        self.rows = tabular.rows;
        self.primary_keys = primary_keys;
        self.set_filter(filter);
    }

    pub fn set_filter(&mut self, filter: &str) {
        self.filter_query = filter.trim().to_ascii_lowercase();
        if self.filter_query.is_empty() {
            self.filtered_indices = (0..self.rows.len()).collect();
        } else {
            self.filtered_indices = self
                .display_rows
                .iter()
                .enumerate()
                .filter(|(_, row)| {
                    row.iter()
                        .any(|(text, _)| text.to_ascii_lowercase().contains(&self.filter_query))
                })
                .map(|(ix, _)| ix)
                .collect();
        }
    }

    #[must_use]
    pub fn row_at(&self, visible_row_ix: usize) -> Option<&[DataValue]> {
        let actual_ix = *self.filtered_indices.get(visible_row_ix)?;
        self.rows.get(actual_ix).map(Vec::as_slice)
    }

    #[must_use]
    pub fn columns_meta(&self) -> &[ColumnMeta] {
        &self.columns
    }
}

impl TableDelegate for QueryTableDelegate {
    fn columns_count(&self, _: &App) -> usize {
        self.columns.len()
    }

    fn rows_count(&self, _: &App) -> usize {
        self.filtered_indices.len()
    }

    fn column(&self, col_ix: usize, _: &App) -> Column {
        let Some((name, _, is_pk)) = self.column_headers.get(col_ix) else {
            return Column::new("col", "");
        };
        let mut c = Column::new(name.clone(), name.clone())
            .width(px(160.0))
            .min_width(px(90.0))
            .resizable(true);
        if *is_pk && col_ix == 0 {
            c = c.fixed_left();
        }
        c
    }

    fn render_th(
        &mut self,
        col_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let Some((name, data_type, is_pk)) = self.column_headers.get(col_ix) else {
            return div().into_any_element();
        };
        h_flex()
            .gap_1()
            .items_center()
            .w_full()
            .overflow_hidden()
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(cx.theme().foreground)
                    .truncate()
                    .child(name.clone()),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .truncate()
                    .child(data_type.clone()),
            )
            .when(*is_pk, |row| {
                row.child(
                    div()
                        .text_xs()
                        .px_1()
                        .rounded(cx.theme().radius)
                        .bg(cx.theme().muted)
                        .text_color(cx.theme().primary)
                        .child("PK"),
                )
            })
            .into_any_element()
    }

    fn render_td(
        &mut self,
        row_ix: usize,
        col_ix: usize,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        let (text, is_null) = self
            .filtered_indices
            .get(row_ix)
            .and_then(|&actual_ix| self.display_rows.get(actual_ix))
            .and_then(|row| row.get(col_ix))
            .map_or_else(
                || (SharedString::new_static("NULL"), true),
                |(text, is_null)| (text.clone(), *is_null),
            );
        let color = if is_null {
            cx.theme().muted_foreground
        } else {
            cx.theme().foreground
        };

        div()
            .w_full()
            .text_xs()
            .font_family(cx.theme().mono_font_family.clone())
            .text_color(color)
            .truncate()
            .child(text)
    }

    fn cell_label(&self, row_ix: usize, col_ix: usize, _: &App) -> Option<SharedString> {
        let actual_ix = *self.filtered_indices.get(row_ix)?;
        self.display_rows
            .get(actual_ix)
            .and_then(|r| r.get(col_ix))
            .map(|(text, _)| text.clone())
    }

    fn render_empty(
        &mut self,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        if self.loading {
            render_results_loading("Loading rows…", cx).into_any_element()
        } else {
            render_empty_state(
                "No rows returned",
                Some("Adjust the filter or run a query to populate this grid."),
            )
            .into_any_element()
        }
    }

    fn loading(&self, _: &App) -> bool {
        self.loading
    }

    fn render_loading(
        &mut self,
        _size: Size,
        _: &mut Window,
        cx: &mut Context<TableState<Self>>,
    ) -> impl IntoElement {
        render_results_loading("Loading rows…", cx)
    }
}

pub const MAX_JSON_CARDS: usize = 100;

fn row_to_json(columns: &[ColumnMeta], row: &[DataValue]) -> serde_json::Value {
    let mut map = serde_json::Map::with_capacity(columns.len());
    for (ix, col) in columns.iter().enumerate() {
        let val = row
            .get(ix)
            .map_or(serde_json::Value::Null, DataValue::to_json_value);
        map.insert(col.name.clone(), val);
    }
    serde_json::Value::Object(map)
}

/// Extracts up to `max_cards` formatted JSON documents and returns `(rendered_docs, total_matched)`.
#[must_use]
pub fn prepare_json_documents(
    result: Option<&QueryResult>,
    filter_query: &str,
    max_cards: usize,
) -> (Vec<String>, usize) {
    let Some(res) = result else {
        return (Vec::new(), 0);
    };
    let q = filter_query.trim().to_ascii_lowercase();
    if q.is_empty() {
        let (total_matched, docs) = match &res.result {
            qdx_core::QueryResultKind::Tabular(t) => {
                let total = t.rows.len();
                let docs = t
                    .rows
                    .iter()
                    .take(max_cards)
                    .map(|row| {
                        let val = row_to_json(&t.columns, row);
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())
                    })
                    .collect();
                (total, docs)
            }
            qdx_core::QueryResultKind::Documents(d) => {
                let total = d.documents.len();
                let docs = d
                    .documents
                    .iter()
                    .take(max_cards)
                    .map(|val| serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into()))
                    .collect();
                (total, docs)
            }
            qdx_core::QueryResultKind::Mutation(m) => {
                let docs = if max_cards > 0 {
                    let val = serde_json::json!({
                        "affected_rows": m.affected_rows,
                        "summary": m.summary,
                    });
                    vec![serde_json::to_string_pretty(&val).unwrap_or_else(|_| "{}".into())]
                } else {
                    Vec::new()
                };
                (1, docs)
            }
        };
        return (docs, total_matched);
    }

    let mut total_matched = 0usize;
    let mut docs = Vec::with_capacity(max_cards.min(16));
    let mut push_if_match = |val: &serde_json::Value| {
        let pretty = serde_json::to_string_pretty(val).unwrap_or_else(|_| "{}".into());
        if pretty.to_ascii_lowercase().contains(&q) {
            total_matched += 1;
            if docs.len() < max_cards {
                docs.push(pretty);
            }
        }
    };

    match &res.result {
        qdx_core::QueryResultKind::Tabular(t) => {
            for row in &t.rows {
                let val = row_to_json(&t.columns, row);
                push_if_match(&val);
            }
        }
        qdx_core::QueryResultKind::Documents(d) => {
            for val in &d.documents {
                push_if_match(val);
            }
        }
        qdx_core::QueryResultKind::Mutation(m) => {
            let val = serde_json::json!({
                "affected_rows": m.affected_rows,
                "summary": m.summary,
            });
            push_if_match(&val);
        }
    }
    (docs, total_matched)
}

/// Renders pre-formatted JSON/BSON document cards for Document / JSON view mode.
pub fn render_cached_json_documents(
    has_result: bool,
    docs: &[SharedString],
    total_matched: usize,
    cx: &gpui_kit::App,
) -> gpui_kit::AnyElement {
    if !has_result {
        return div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .child(render_empty_state(
                "No documents",
                Some("Run a query or select a table or collection."),
            ))
            .into_any_element();
    }

    if docs.is_empty() {
        return div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .child(render_empty_state("No matching documents", None::<&str>))
            .into_any_element();
    }

    let truncated_count = total_matched.saturating_sub(docs.len());

    div()
        .size_full()
        .overflow_y_scrollbar()
        .child(
            v_flex()
                .gap_2()
                .p_3()
                .when(truncated_count > 0, |col| {
                    col.child(
                        div()
                            .id("json-docs-truncated-banner")
                            .px_3()
                            .py_1p5()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().muted)
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(format!(
                                "Showing first {MAX_JSON_CARDS} of {total_matched} matching documents — narrow the filter or use Export for all rows."
                            )),
                    )
                })
                .children(docs.iter().enumerate().map(|(ix, pretty)| {
                    v_flex()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().group_box)
                        .child(
                            div()
                                .px_3()
                                .py_1p5()
                                .border_b_1()
                                .border_color(cx.theme().border)
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("Document #{}", ix + 1)),
                        )
                        .child(
                            div()
                                .p_3()
                                .text_xs()
                                .font_family(cx.theme().mono_font_family.clone())
                                .text_color(cx.theme().foreground)
                                .child(pretty.clone()),
                        )
                })),
        )
        .into_any_element()
}

/// Renders formatted JSON/BSON document cards for Document / JSON view mode.
pub fn render_json_documents(
    result: Option<&QueryResult>,
    filter_query: &str,
    cx: &gpui_kit::App,
) -> impl IntoElement {
    let (docs, total_matched) = prepare_json_documents(result, filter_query, MAX_JSON_CARDS);
    let shared_docs: Vec<SharedString> = docs.into_iter().map(SharedString::from).collect();
    render_cached_json_documents(result.is_some(), &shared_docs, total_matched, cx)
}

/// Renders a structured execution plan tree (`EXPLAIN FORMAT JSON` / Mongo `.explain()`).
pub fn render_explain_plan(plan: Option<&ExplainPlan>, cx: &gpui_kit::App) -> impl IntoElement {
    let Some(plan) = plan else {
        return div()
            .size_full()
            .flex()
            .items_center()
            .justify_center()
            .child(render_empty_state(
                "No explain plan",
                Some("Click Explain to inspect the query execution plan."),
            ))
            .into_any_element();
    };

    div()
        .size_full()
        .overflow_y_scrollbar()
        .child(
            v_flex()
                .gap_2()
                .p_3()
                .when_some(plan.execution_time_ms, |col, ms| {
                    col.child(
                        h_flex()
                            .gap_2()
                            .child(Badge::new().color(cx.theme().info))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!("Execution time: {ms:.2} ms")),
                            ),
                    )
                })
                .child(render_explain_node(&plan.root, 0, cx)),
        )
        .into_any_element()
}

fn render_explain_node(
    node: &ExplainNode,
    depth: usize,
    cx: &gpui_kit::App,
) -> gpui_kit::AnyElement {
    let metrics = [
        node.total_cost.map(|c| format!("cost {c:.1}")),
        node.estimated_rows.map(|r| format!("est {r} rows")),
        node.actual_time_ms.map(|t| format!("actual {t:.2} ms")),
        node.actual_rows.map(|r| format!("rows {r}")),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join(" · ");

    v_flex()
        .gap_1()
        .pl(px((depth as f32) * 16.0))
        .child(
            v_flex()
                .gap_0p5()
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
                            h_flex()
                                .gap_2()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(cx.theme().foreground)
                                        .child(node.operation.clone()),
                                )
                                .when_some(node.relation.as_ref(), |el, rel| {
                                    el.child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().primary)
                                            .child(rel.clone()),
                                    )
                                }),
                        )
                        .when(!metrics.is_empty(), |el| {
                            el.child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(metrics),
                            )
                        }),
                )
                .when_some(node.detail.as_ref(), |el, detail| {
                    el.child(
                        div()
                            .text_xs()
                            .font_family(cx.theme().mono_font_family.clone())
                            .text_color(cx.theme().muted_foreground)
                            .child(detail.clone()),
                    )
                }),
        )
        .children(
            node.children
                .iter()
                .map(|child| render_explain_node(child, depth + 1, cx)),
        )
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::QueryResultKind;

    #[test]
    fn prepare_json_documents_caps_rendered_cards_while_reporting_total() {
        let rows = (1..=500)
            .map(|i| vec![DataValue::Int(i), DataValue::String(format!("row-{i}"))])
            .collect();
        let res = QueryResult {
            statement_index: 0,
            elapsed_ms: 1,
            result: QueryResultKind::Tabular(TabularResult {
                columns: vec![
                    ColumnMeta {
                        name: "id".into(),
                        data_type: "int8".into(),
                        nullable: false,
                        is_primary_key: true,
                    },
                    ColumnMeta {
                        name: "label".into(),
                        data_type: "text".into(),
                        nullable: false,
                        is_primary_key: false,
                    },
                ],
                rows,
                total_rows: Some(500),
                truncated: false,
            }),
            warnings: Vec::new(),
        };

        let (docs, total) = prepare_json_documents(Some(&res), "", MAX_JSON_CARDS);
        assert_eq!(docs.len(), 100);
        assert_eq!(total, 500);

        let (filtered_docs, filtered_total) =
            prepare_json_documents(Some(&res), "row-42", MAX_JSON_CARDS);
        assert_eq!(filtered_docs.len(), 11); // row-42 and row-420..=row-429
        assert_eq!(filtered_total, 11);
        assert!(filtered_docs[0].contains("row-42"));
    }

    #[test]
    fn table_delegate_caches_display_cells_and_filters() {
        let mut delegate = QueryTableDelegate::new();
        let tabular = TabularResult {
            columns: vec![
                ColumnMeta {
                    name: "id".into(),
                    data_type: "int8".into(),
                    nullable: false,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "flag".into(),
                    data_type: "bool".into(),
                    nullable: false,
                    is_primary_key: false,
                },
                ColumnMeta {
                    name: "payload".into(),
                    data_type: "jsonb".into(),
                    nullable: true,
                    is_primary_key: false,
                },
            ],
            rows: vec![
                vec![DataValue::Int(1), DataValue::Bool(true), DataValue::Null],
                vec![
                    DataValue::Int(2),
                    DataValue::Bool(false),
                    DataValue::Json(serde_json::json!({"ok": true})),
                ],
            ],
            total_rows: Some(2),
            truncated: false,
        };

        delegate.set_data(tabular, vec!["id".into()], "");
        assert_eq!(delegate.column_headers.len(), 3);
        assert!(delegate.column_headers[0].2);
        assert!(!delegate.column_headers[1].2);

        assert_eq!(
            delegate.display_rows[0][0],
            (SharedString::from("1"), false)
        );
        assert_eq!(
            delegate.display_rows[0][1],
            (SharedString::from("true"), false)
        );
        assert_eq!(
            delegate.display_rows[0][2],
            (SharedString::from("NULL"), true)
        );
        assert_eq!(
            delegate.display_rows[1][1],
            (SharedString::from("false"), false)
        );
        assert_eq!(
            delegate.display_rows[1][2],
            (SharedString::from(r#"{"ok":true}"#), false)
        );

        delegate.set_filter("FALSE");
        assert_eq!(delegate.filtered_indices, vec![1]);
        assert_eq!(delegate.row_at(0).unwrap()[0], DataValue::Int(2));
    }
}
