use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    spinner::Spinner,
    v_flex,
};
use gpui_kit::{
    AppContext as _, ClipboardItem, Context, Entity, FontWeight, IntoElement, ParentElement as _,
    Render, SharedString, Styled as _, Window, div, prelude::FluentBuilder as _,
};
use qdx_api::model::{CollectionTree, RunnerConfig, RunnerReport};
use qdx_api::runner::{
    export_runner_json, export_runner_junit_xml, load_iteration_data, run_collection,
};
use qdx_api::store::ApiStore;
use qdx_core::ConnectionManager;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::runtime::TokioBridge;

/// Collection / folder runner view with iterations, delay, CSV/JSON data file,
/// live pass/fail test breakdown, and JUnit XML / JSON export.
pub struct CollectionRunnerView {
    api_store: Arc<ApiStore>,
    tokio: TokioBridge,
    db_manager: Option<Arc<ConnectionManager>>,
    tree: Option<CollectionTree>,
    folder_id: Option<String>,
    env_id: Option<String>,
    env_name: Option<String>,

    iterations_input: Entity<InputState>,
    delay_input: Entity<InputState>,
    data_path_input: Entity<InputState>,
    bail_on_failure: bool,

    running: bool,
    cancel: Arc<AtomicBool>,
    report: Option<RunnerReport>,
    error: Option<String>,
    copied_label: Option<&'static str>,
}

impl CollectionRunnerView {
    pub fn new(
        api_store: Arc<ApiStore>,
        tokio: TokioBridge,
        db_manager: Option<Arc<ConnectionManager>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let iterations_input =
            cx.new(|cx| InputState::new(window, cx).default_value("1").placeholder("1"));
        let delay_input =
            cx.new(|cx| InputState::new(window, cx).default_value("0").placeholder("0"));
        let data_path_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("Optional CSV or JSON data file path")
        });

        Self {
            api_store,
            tokio,
            db_manager,
            tree: None,
            folder_id: None,
            env_id: None,
            env_name: None,
            iterations_input,
            delay_input,
            data_path_input,
            bail_on_failure: false,
            running: false,
            cancel: Arc::new(AtomicBool::new(false)),
            report: None,
            error: None,
            copied_label: None,
        }
    }

    pub fn set_target(
        &mut self,
        tree: CollectionTree,
        folder_id: Option<String>,
        env_id: Option<String>,
        env_name: Option<String>,
        cx: &mut Context<Self>,
    ) {
        self.tree = Some(tree);
        self.folder_id = folder_id;
        self.env_id = env_id;
        self.env_name = env_name;
        self.report = None;
        self.error = None;
        self.copied_label = None;
        cx.notify();
    }

    fn start_run(&mut self, cx: &mut Context<Self>) {
        let Some(tree) = self.tree.clone() else {
            return;
        };
        let iterations = self
            .iterations_input
            .read(cx)
            .value()
            .trim()
            .parse::<usize>()
            .unwrap_or(1)
            .max(1);
        let delay_ms = self
            .delay_input
            .read(cx)
            .value()
            .trim()
            .parse::<u64>()
            .unwrap_or(0);
        let data_path = self.data_path_input.read(cx).value().trim().to_string();
        let iteration_data = if data_path.is_empty() {
            Vec::new()
        } else {
            match load_iteration_data(&PathBuf::from(data_path)) {
                Ok(rows) => rows,
                Err(err) => {
                    self.error = Some(err.to_string());
                    cx.notify();
                    return;
                }
            }
        };

        let (env_vars, mut secrets_vec) = match self.env_id.as_deref() {
            Some(id) => match self.api_store.resolve_environment_vars(id) {
                Ok((_, map, keys)) => {
                    let s: Vec<String> = keys.iter().filter_map(|k| map.get(k).cloned()).collect();
                    (map, s)
                }
                Err(_) => (BTreeMap::new(), Vec::new()),
            },
            None => (BTreeMap::new(), Vec::new()),
        };

        let mut col_vars = BTreeMap::new();
        for v in &tree.collection.variables {
            if !v.enabled || v.key.is_empty() {
                continue;
            }
            if let Some(vr) = &v.vault_ref {
                if let Ok(Some(sec)) = self.api_store.resolve_secret(vr) {
                    let s = sec.expose().to_string();
                    secrets_vec.push(s.clone());
                    col_vars.insert(v.key.clone(), s);
                } else if !v.value.is_empty() {
                    col_vars.insert(v.key.clone(), v.value.clone());
                }
            } else {
                let val = if !v.value.is_empty() {
                    v.value.clone()
                } else if !v.secret {
                    v.initial_value.clone().unwrap_or_default()
                } else {
                    String::new()
                };
                col_vars.insert(v.key.clone(), val);
            }
        }

        let mut global_vars = BTreeMap::new();
        if let Ok(Some(g)) = self.api_store.get_globals()
            && let Ok((_, map, keys)) = self.api_store.resolve_environment_vars(&g.id)
        {
            secrets_vec.extend(keys.iter().filter_map(|k| map.get(k).cloned()));
            global_vars = map;
        }

        let config = RunnerConfig {
            collection_id: tree.collection.id.clone(),
            folder_id: self.folder_id.clone(),
            environment_id: self.env_id.clone(),
            iterations,
            delay_ms,
            bail_on_failure: self.bail_on_failure,
            iteration_data,
            ..RunnerConfig::default()
        };

        let cancel = Arc::new(AtomicBool::new(false));
        self.cancel = cancel.clone();
        self.running = true;
        self.report = None;
        self.error = None;
        self.copied_label = None;
        cx.notify();

        let secret_store = self.api_store.secret_store().clone();
        let db_manager = self.db_manager.clone();
        let task = self.tokio.spawn(cx, async move {
            run_collection(
                &tree,
                &config,
                env_vars,
                col_vars,
                global_vars,
                secrets_vec,
                secret_store.as_ref(),
                db_manager.as_deref(),
                cancel,
            )
            .await
            .map_err(|e| e.to_string())
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |view, cx| {
                view.running = false;
                match result {
                    Ok(report) => view.report = Some(report),
                    Err(err) => view.error = Some(err),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn stop_run(&mut self, cx: &mut Context<Self>) {
        self.cancel.store(true, Ordering::Relaxed);
        cx.notify();
    }
}

impl Render for CollectionRunnerView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(tree) = &self.tree else {
            return div()
                .size_full()
                .p_6()
                .child(render_empty_state(
                    "No collection selected",
                    Some("Choose Run collection from a collection menu in the sidebar."),
                ))
                .into_any_element();
        };
        let target_label = match self.folder_id.as_deref() {
            Some(fid) => tree
                .folders
                .iter()
                .find(|f| f.id == fid)
                .map(|f| format!("{} / {}", tree.collection.name, f.name))
                .unwrap_or_else(|| tree.collection.name.clone()),
            None => tree.collection.name.clone(),
        };
        let env_label = self
            .env_name
            .clone()
            .unwrap_or_else(|| "No environment".into());

        v_flex()
            .size_full()
            .min_w_0()
            .bg(cx.theme().background)
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .px_4()
                    .py_2p5()
                    .gap_x_3()
                    .gap_y_1p5()
                    .justify_between()
                    .items_center()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(SharedString::from(format!("Run · {target_label}"))),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(SharedString::from(env_label)),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_2()
                            .items_center()
                            .flex_shrink_0()
                            .when_some(self.report.as_ref(), |row, rep| {
                                let junit = export_runner_junit_xml(rep);
                                let json = export_runner_json(rep).unwrap_or_default();
                                row.child(
                                    Button::new("runner-copy-junit")
                                        .outline()
                                        .xsmall()
                                        .label(if self.copied_label == Some("junit") {
                                            "Copied JUnit"
                                        } else {
                                            "Copy JUnit XML"
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                junit.clone(),
                                            ));
                                            this.copied_label = Some("junit");
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new("runner-copy-json")
                                        .outline()
                                        .xsmall()
                                        .label(if self.copied_label == Some("json") {
                                            "Copied JSON"
                                        } else {
                                            "Copy JSON"
                                        })
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                json.clone(),
                                            ));
                                            this.copied_label = Some("json");
                                            cx.notify();
                                        })),
                                )
                            })
                            .child(if self.running {
                                Button::new("runner-stop")
                                    .danger()
                                    .small()
                                    .icon(Icon::new(LucideIcon::Square).xsmall())
                                    .label("Stop")
                                    .on_click(cx.listener(|this, _, _, cx| this.stop_run(cx)))
                            } else {
                                Button::new("runner-start")
                                    .primary()
                                    .small()
                                    .icon(Icon::new(LucideIcon::Play).xsmall())
                                    .label("Run")
                                    .on_click(cx.listener(|this, _, _, cx| this.start_run(cx)))
                            }),
                    ),
            )
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .px_4()
                    .py_2()
                    .gap_3()
                    .flex_wrap()
                    .items_center()
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .child(labeled_input("Iterations", &self.iterations_input, true, cx))
                    .child(labeled_input("Delay (ms)", &self.delay_input, true, cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_48()
                            .child(labeled_input("Data file", &self.data_path_input, false, cx)),
                    )
                    .child(
                        Checkbox::new("runner-bail")
                            .checked(self.bail_on_failure)
                            .label("Stop on failure")
                            .on_click(cx.listener(|this, checked: &bool, _, cx| {
                                this.bail_on_failure = *checked;
                                cx.notify();
                            })),
                    ),
            )
            .when_some(self.error.as_ref(), |el, err| {
                el.child(div().px_4().pt_3().child(Alert::error("runner-error", err.clone())))
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .overflow_y_scrollbar()
                    .child(if self.running {
                        h_flex()
                            .p_6()
                            .gap_2()
                            .items_center()
                            .justify_center()
                            .child(Spinner::new().small())
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Running collection…"),
                            )
                            .into_any_element()
                    } else if let Some(report) = &self.report {
                        v_flex()
                            .w_full()
                            .child(
                                h_flex()
                                    .w_full()
                                    .px_4()
                                    .py_2p5()
                                    .gap_5()
                                    .flex_wrap()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(kpi("Requests", report.total_requests.to_string(), cx.theme().foreground, cx))
                                    .child(kpi(
                                        "Failed requests",
                                        report.failed_requests.to_string(),
                                        if report.failed_requests > 0 {
                                            cx.theme().danger
                                        } else {
                                            cx.theme().muted_foreground
                                        },
                                        cx,
                                    ))
                                    .child(kpi(
                                        "Tests passed",
                                        format!("{}/{}", report.passed_tests, report.total_tests),
                                        if report.failed_tests == 0 {
                                            cx.theme().success
                                        } else {
                                            cx.theme().warning
                                        },
                                        cx,
                                    ))
                                    .child(kpi(
                                        "Duration",
                                        format!("{} ms", report.duration_ms),
                                        cx.theme().foreground,
                                        cx,
                                    )),
                            )
                            .children(report.steps.iter().map(|step| {
                                let has_fail = step.error.is_some()
                                    || step.tests.iter().any(|t| !t.passed);
                                v_flex()
                                    .w_full()
                                    .px_4()
                                    .py_2()
                                    .gap_1()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .gap_2()
                                            .items_center()
                                            .justify_between()
                                            .child(
                                                h_flex()
                                                    .gap_2()
                                                    .items_center()
                                                    .min_w_0()
                                                    .flex_1()
                                                    .child(
                                                        div()
                                                            .w_10()
                                                            .flex_shrink_0()
                                                            .font_family(
                                                                cx.theme().mono_font_family.clone(),
                                                            )
                                                            .text_xs()
                                                            .font_weight(FontWeight::SEMIBOLD)
                                                            .text_color(crate::api::method_color(
                                                                &step.method,
                                                                qdx_api::model::ProtocolKind::Http,
                                                                cx,
                                                            ))
                                                            .child(crate::api::method_short_label(
                                                                &step.method,
                                                                qdx_api::model::ProtocolKind::Http,
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .min_w_0()
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .truncate()
                                                            .child(SharedString::from(
                                                                step.request_name.clone(),
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .font_family(
                                                                cx.theme().mono_font_family.clone(),
                                                            )
                                                            .text_xs()
                                                            .text_color(cx.theme().muted_foreground)
                                                            .truncate()
                                                            .child(SharedString::from(
                                                                step.url_redacted.clone(),
                                                            )),
                                                    ),
                                            )
                                            .child(
                                                h_flex()
                                                    .gap_3()
                                                    .flex_shrink_0()
                                                    .font_family(
                                                        cx.theme().mono_font_family.clone(),
                                                    )
                                                    .font_features(tabular_nums())
                                                    .text_xs()
                                                    .child(
                                                        div()
                                                            .text_color(if has_fail {
                                                                cx.theme().danger
                                                            } else {
                                                                cx.theme().success
                                                            })
                                                            .child(
                                                                step.status_code
                                                                    .map(|c| c.to_string())
                                                                    .unwrap_or_else(|| "ERR".into()),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_color(cx.theme().muted_foreground)
                                                            .child(format!("{} ms", step.elapsed_ms)),
                                                    ),
                                            ),
                                    )
                                    .when_some(step.error.as_ref(), |el, err| {
                                        el.child(
                                            div()
                                                .pl_12()
                                                .text_xs()
                                                .text_color(cx.theme().danger)
                                                .child(SharedString::from(err.clone())),
                                        )
                                    })
                                    .children(step.tests.iter().map(|t| {
                                        h_flex()
                                            .min_w_0()
                                            .pl_12()
                                            .gap_1p5()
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
                                            .child(div().flex_shrink_0().child(SharedString::from(t.name.clone())))
                                            .when_some(t.error.as_ref(), |el, e| {
                                                el.child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_color(cx.theme().danger)
                                                        .truncate()
                                                        .child(format!("· {e}")),
                                                )
                                            })
                                    }))
                            }))
                            .into_any_element()
                    } else {
                        div()
                            .p_6()
                            .child(render_empty_state(
                                "Ready to run",
                                Some("Configure iterations or a data file above, then click Run."),
                            ))
                            .into_any_element()
                    }),
            )
            .into_any_element()
    }
}

fn labeled_input(
    label: &str,
    state: &Entity<InputState>,
    narrow: bool,
    cx: &Context<CollectionRunnerView>,
) -> impl IntoElement {
    h_flex()
        .gap_1p5()
        .items_center()
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .flex_shrink_0()
                .child(label.to_string()),
        )
        .child(
            div()
                .when(narrow, |d| d.w_16().flex_shrink_0().font_features(tabular_nums()))
                .when(!narrow, |d| d.flex_1().min_w_0())
                .child(Input::new(state).xsmall()),
        )
}

fn kpi(
    label: &str,
    value: String,
    color: gpui_kit::Hsla,
    cx: &Context<CollectionRunnerView>,
) -> impl IntoElement {
    v_flex()
        .min_w_0()
        .gap_0p5()
        .child(
            div()
                .text_xs()
                .text_color(cx.theme().muted_foreground)
                .child(label.to_string()),
        )
        .child(
            div()
                .font_family(cx.theme().mono_font_family.clone())
                .font_features(tabular_nums())
                .text_sm()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(color)
                .child(value),
        )
}
