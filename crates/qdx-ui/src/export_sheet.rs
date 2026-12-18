use std::path::PathBuf;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    form::Field,
    h_flex,
    input::{Input, InputEvent, InputState},
    radio::{Radio, RadioGroup},
    scroll::ScrollableElement as _,
    switch::Switch,
    v_flex,
};
use gpui_kit::{
    AppContext as _, ClipboardItem, Context, Entity, EventEmitter, FontWeight, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, Subscription, Window, div,
    prelude::FluentBuilder as _, px,
};
use qdx_core::{
    CsvDelimiter, CsvQuoteStyle, ExportFileSummary, ExportFormat, ExportOptions, LineEnding,
    NullRepresentation, QueryResult, export_result_preview, export_result_to_string,
    sanitize_export_filename, write_export_file,
};

#[derive(Debug, Clone)]
pub enum ExportSheetEvent {
    Exported(ExportFileSummary),
    Copied { format: ExportFormat, rows: usize },
    Closed,
}

/// Customizable right-side export panel supporting CSV, HTML, JSON, JSONL, Markdown, TSV, and SQL.
pub struct ExportSheetView {
    result: QueryResult,
    columns: Vec<String>,
    total_rows: usize,
    truncated: bool,
    source_label: String,
    options: ExportOptions,
    selected_cols: Vec<bool>,
    advanced_open: bool,
    preview_open: bool,
    default_file_stem: String,
    path_input: Entity<InputState>,
    sql_table_input: Entity<InputState>,
    html_title_input: Entity<InputState>,
    max_rows_input: Entity<InputState>,
    export_error: Option<String>,
    last_export: Option<ExportFileSummary>,
    status_note: Option<String>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ExportSheetEvent> for ExportSheetView {}

impl ExportSheetView {
    pub fn new(
        result: QueryResult,
        source_label: String,
        default_file_stem: String,
        default_sql_table: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let columns: Vec<String> = result
            .tabular_columns()
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.name)
            .collect();
        let (total_rows, truncated) = result.row_count_and_truncated().unwrap_or((0, false));
        let selected_cols = vec![true; columns.len()];

        let safe_stem = sanitize_export_filename(&default_file_stem);
        let base_dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let initial_path = base_dir
            .join(format!("{safe_stem}.{}", ExportFormat::Csv.extension()))
            .display()
            .to_string();

        let sql_table = if default_sql_table.trim().is_empty() {
            "export_table".to_string()
        } else {
            default_sql_table
        };

        let path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("/path/to/export.csv")
                .default_value(&initial_path)
        });
        let sql_table_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("schema.table")
                .default_value(&sql_table)
        });
        let html_title_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Report title")
                .default_value(&source_label)
        });
        let max_rows_input = cx.new(|cx| InputState::new(window, cx).placeholder("All rows"));

        let mut subs = Vec::new();
        for watched in [
            &path_input,
            &sql_table_input,
            &html_title_input,
            &max_rows_input,
        ] {
            subs.push(cx.subscribe(watched, |this, _, event, cx| {
                if matches!(event, InputEvent::Change) {
                    this.export_error = None;
                    this.status_note = None;
                    cx.notify();
                }
            }));
        }

        Self {
            result,
            columns,
            total_rows,
            truncated,
            source_label: source_label.clone(),
            options: ExportOptions {
                sql_table_name: sql_table,
                html_title: source_label,
                ..Default::default()
            },
            selected_cols,
            advanced_open: false,
            preview_open: true,
            default_file_stem: safe_stem,
            path_input,
            sql_table_input,
            html_title_input,
            max_rows_input,
            export_error: None,
            last_export: None,
            status_note: None,
            _subscriptions: subs,
        }
    }

    fn effective_options(&self, cx: &gpui_kit::App) -> ExportOptions {
        let mut opts = self.options.clone();
        let selected: Vec<usize> = self
            .selected_cols
            .iter()
            .enumerate()
            .filter_map(|(ix, on)| (*on).then_some(ix))
            .collect();
        opts.selected_columns = Some(selected);

        let sql_table = self.sql_table_input.read(cx).value().trim().to_string();
        if !sql_table.is_empty() {
            opts.sql_table_name = sql_table;
        }
        opts.html_title = self.html_title_input.read(cx).value().trim().to_string();

        let max_raw = self.max_rows_input.read(cx).value().trim().to_string();
        opts.max_rows = if max_raw.is_empty() {
            None
        } else {
            max_raw.parse::<usize>().ok().filter(|n| *n > 0)
        };
        opts
    }

    fn set_format(&mut self, fmt: ExportFormat, window: &mut Window, cx: &mut Context<Self>) {
        self.options.format = fmt;
        self.export_error = None;
        self.status_note = None;

        let current = self.path_input.read(cx).value().trim().to_string();
        let updated = if current.is_empty() {
            format!("{}.{}", self.default_file_stem, fmt.extension())
        } else {
            let mut pb = PathBuf::from(&current);
            pb.set_extension(fmt.extension());
            pb.display().to_string()
        };
        self.path_input.update(cx, |input, cx| {
            input.set_value(updated, window, cx);
        });
        cx.notify();
    }

    fn browse_destination(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let current = PathBuf::from(self.path_input.read(cx).value().trim());
        let dir = current
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .or_else(dirs::download_dir)
            .or_else(dirs::home_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        let fallback_name = format!(
            "{}.{}",
            self.default_file_stem,
            self.options.format.extension()
        );
        let suggested = current
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| !n.is_empty())
            .unwrap_or(&fallback_name)
            .to_string();

        let rx = cx.prompt_for_new_path(&dir, Some(&suggested));
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(chosen))) = rx.await {
                let _ = this.update_in(cx, |view, window, cx| {
                    view.path_input.update(cx, |input, cx| {
                        input.set_value(chosen.display().to_string(), window, cx);
                    });
                    view.export_error = None;
                    cx.notify();
                });
            }
        })
        .detach();
    }

    pub fn perform_export(&mut self, cx: &mut Context<Self>) {
        let path_str = self.path_input.read(cx).value().trim().to_string();
        let opts = self.effective_options(cx);
        match write_export_file(PathBuf::from(path_str).as_path(), &self.result, &opts) {
            Ok(summary) => {
                self.export_error = None;
                self.status_note = None;
                self.last_export = Some(summary.clone());
                cx.emit(ExportSheetEvent::Exported(summary));
                cx.notify();
            }
            Err(err) => {
                self.export_error = Some(err.to_string());
                cx.notify();
            }
        }
    }

    pub fn perform_copy(&mut self, cx: &mut Context<Self>) {
        let opts = self.effective_options(cx);
        match export_result_to_string(&self.result, &opts) {
            Ok(content) => {
                let exported_rows = opts
                    .max_rows
                    .map_or(self.total_rows, |m| m.min(self.total_rows));
                cx.write_to_clipboard(ClipboardItem::new_string(content));
                self.export_error = None;
                self.status_note = Some(format!(
                    "Copied {exported_rows} rows as {} to clipboard.",
                    opts.format.label()
                ));
                cx.emit(ExportSheetEvent::Copied {
                    format: opts.format,
                    rows: exported_rows,
                });
                cx.notify();
            }
            Err(err) => {
                self.export_error = Some(err.to_string());
                cx.notify();
            }
        }
    }

    pub fn close(&mut self, cx: &mut Context<Self>) {
        cx.emit(ExportSheetEvent::Closed);
    }

    #[must_use]
    pub fn can_copy(&self) -> bool {
        self.selected_col_count() > 0 || self.columns.is_empty()
    }

    #[must_use]
    pub fn can_export(&self, cx: &gpui_kit::App) -> bool {
        self.can_copy() && !self.path_input.read(cx).value().trim().is_empty()
    }

    fn selected_col_count(&self) -> usize {
        self.selected_cols.iter().filter(|on| **on).count()
    }
}

fn format_icon(fmt: ExportFormat) -> LucideIcon {
    match fmt {
        ExportFormat::Csv | ExportFormat::Tsv => LucideIcon::Table,
        ExportFormat::Html | ExportFormat::Sql => LucideIcon::Code,
        ExportFormat::Json | ExportFormat::JsonLines => LucideIcon::Braces,
        ExportFormat::Markdown => LucideIcon::Files,
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

impl Render for ExportSheetView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let opts = self.effective_options(cx);
        let selected_count = self.selected_col_count();
        let total_cols = self.columns.len();
        let has_advanced = opts.has_advanced_overrides(total_cols);

        let delim_ix = Some(match self.options.delimiter {
            CsvDelimiter::Comma => 0,
            CsvDelimiter::Semicolon => 1,
            CsvDelimiter::Pipe => 2,
            CsvDelimiter::Tab => 3,
        });
        let quote_ix = Some(match self.options.quote_style {
            CsvQuoteStyle::Necessary => 0,
            CsvQuoteStyle::Always => 1,
        });
        let line_ending_ix = Some(match self.options.line_ending {
            LineEnding::Lf => 0,
            LineEnding::Crlf => 1,
        });
        let null_ix = Some(match self.options.null_repr {
            NullRepresentation::Empty => 0,
            NullRepresentation::UpperNull => 1,
            NullRepresentation::LowerNull => 2,
            NullRepresentation::Dash => 3,
        });
        let sql_batch_ix = Some(match self.options.sql_batch_size {
            1 => 0,
            50 => 1,
            _ => 2,
        });

        let preview_text = if self.preview_open {
            export_result_preview(&self.result, &opts, 5)
                .unwrap_or_else(|e| format!("Preview unavailable: {e}"))
        } else {
            String::new()
        };

        v_flex()
            .w_full()
            .gap_3()
            .pb_3()
            .child(
                h_flex()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .px_3()
                    .py_2()
                    .rounded(cx.theme().radius)
                    .bg(cx.theme().group_box)
                    .border_1()
                    .border_color(cx.theme().border)
                    .child(
                        v_flex()
                            .gap_0p5()
                            .min_w_0()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .truncate()
                                    .child(self.source_label.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(format!(
                                        "{} rows · {selected_count}/{total_cols} columns",
                                        self.total_rows
                                    )),
                            ),
                    )
                    .when(self.truncated, |row| {
                        row.child(
                            div()
                                .px_2()
                                .py_0p5()
                                .rounded(cx.theme().radius)
                                .bg(cx.theme().muted)
                                .text_xs()
                                .text_color(cx.theme().warning)
                                .child("Loaded page"),
                        )
                    }),
            )
            .when_some(self.export_error.as_ref(), |col, err| {
                col.child(
                    Alert::error("export-error-alert", SharedString::from(err.clone())).small(),
                )
            })
            .when_some(self.last_export.as_ref(), |col, summary| {
                let reveal_path = summary.path.clone();
                let open_path = summary.path.clone();
                col.child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .gap_2()
                        .p_2p5()
                        .rounded(cx.theme().radius)
                        .bg(cx.theme().group_box)
                        .border_1()
                        .border_color(cx.theme().border)
                        .child(
                            h_flex()
                                .gap_2()
                                .items_center()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    Icon::new(LucideIcon::Check)
                                        .xsmall()
                                        .text_color(cx.theme().success),
                                )
                                .child(
                                    v_flex()
                                        .min_w_0()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(format!(
                                                    "Exported {} rows ({})",
                                                    summary.rows_exported,
                                                    format_bytes(summary.bytes_written)
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_family(cx.theme().mono_font_family.clone())
                                                .text_color(cx.theme().muted_foreground)
                                                .truncate()
                                                .child(summary.path.display().to_string()),
                                        ),
                                ),
                        )
                        .child(
                            h_flex()
                                .gap_1()
                                .child(
                                    Button::new("export-reveal-btn")
                                        .ghost()
                                        .xsmall()
                                        .label("Reveal")
                                        .on_click(move |_, _, cx| {
                                            cx.reveal_path(&reveal_path);
                                        }),
                                )
                                .child(
                                    Button::new("export-open-btn")
                                        .outline()
                                        .xsmall()
                                        .icon(Icon::new(LucideIcon::ArrowUpRight).xsmall())
                                        .label("Open")
                                        .on_click(move |_, _, cx| {
                                            cx.open_with_system(&open_path);
                                        }),
                                ),
                        ),
                )
            })
            .when_some(self.status_note.as_ref(), |col, note| {
                col.child(
                    div()
                        .text_xs()
                        .text_color(cx.theme().success)
                        .child(note.clone()),
                )
            })
            .child(
                v_flex()
                    .gap_3()
                    .child(
                        v_flex()
                            .gap_1p5()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(FontWeight::MEDIUM)
                                    .child("Format"),
                            )
                            .child(
                                h_flex().flex_wrap().gap_1p5().children(
                                    ExportFormat::all().iter().copied().map(|fmt| {
                                        let active = self.options.format == fmt;
                                        let btn = Button::new(SharedString::from(format!(
                                            "export-fmt-{}",
                                            fmt.id()
                                        )))
                                        .small()
                                        .icon(Icon::new(format_icon(fmt)).xsmall())
                                        .label(fmt.label())
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            this.set_format(fmt, window, cx);
                                        }));
                                        if active {
                                            btn.outline()
                                        } else {
                                            btn.ghost()
                                        }
                                    }),
                                ),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(self.options.format.description()),
                            ),
                    )
                    .child(
                        Field::new().label("Save to file").child(
                            h_flex()
                                .gap_1p5()
                                .w_full()
                                .items_center()
                                .child(
                                    div().flex_1().min_w_0().child(
                                        Input::new(&self.path_input)
                                            .id("export-path-input")
                                            .small(),
                                    ),
                                )
                                .child(
                                    Button::new("export-choose-path-btn")
                                        .outline()
                                        .small()
                                        .icon(Icon::new(LucideIcon::Folder).xsmall())
                                        .label("Browse…")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.browse_destination(window, cx);
                                        })),
                                ),
                        ),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .when(
                                matches!(
                                    self.options.format,
                                    ExportFormat::Csv
                                        | ExportFormat::Tsv
                                        | ExportFormat::Html
                                        | ExportFormat::Markdown
                                ),
                                |col| {
                                    col.child(
                                        Switch::new("export-include-headers")
                                            .label("Include column headers")
                                            .checked(self.options.include_headers)
                                            .on_change(cx.listener(|this, checked, _, cx| {
                                                this.options.include_headers = *checked;
                                                cx.notify();
                                            })),
                                    )
                                },
                            )
                            .when(self.options.format == ExportFormat::Json, |col| {
                                col.child(
                                    Switch::new("export-pretty-json")
                                        .label("Pretty-print JSON")
                                        .checked(self.options.pretty_json)
                                        .on_change(cx.listener(|this, checked, _, cx| {
                                            this.options.pretty_json = *checked;
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(self.options.format == ExportFormat::Html, |col| {
                                col.child(
                                    Switch::new("export-html-standalone")
                                        .label("Standalone styled HTML document")
                                        .checked(self.options.html_standalone)
                                        .on_change(cx.listener(|this, checked, _, cx| {
                                            this.options.html_standalone = *checked;
                                            cx.notify();
                                        })),
                                )
                            })
                            .when(self.options.format == ExportFormat::Sql, |col| {
                                col.child(
                                    Field::new().label("Target table name").child(
                                        Input::new(&self.sql_table_input)
                                            .id("export-sql-table")
                                            .small(),
                                    ),
                                )
                            }),
                    )
                    .child(
                        v_flex()
                            .gap_2()
                            .child(
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .child(
                                        Button::new("export-advanced-toggle")
                                            .ghost()
                                            .xsmall()
                                            .icon(
                                                Icon::new(if self.advanced_open {
                                                    LucideIcon::ChevronDown
                                                } else {
                                                    LucideIcon::ChevronRight
                                                })
                                                .xsmall(),
                                            )
                                            .label("Advanced options")
                                            .on_click(cx.listener(|this, _, _, cx| {
                                                this.advanced_open = !this.advanced_open;
                                                cx.notify();
                                            })),
                                    )
                                    .when(has_advanced, |row| {
                                        row.child(
                                            div()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(cx.theme().radius)
                                                .bg(cx.theme().muted)
                                                .text_xs()
                                                .text_color(cx.theme().info)
                                                .child("Customized"),
                                        )
                                    }),
                            )
                            .when(self.advanced_open, |col| {
                                col.child(
                                    v_flex()
                                        .gap_3()
                                        .p_3()
                                        .rounded(cx.theme().radius_lg)
                                        .bg(cx.theme().group_box)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .when(!self.columns.is_empty(), |adv| {
                                            adv.child(
                                                v_flex()
                                                    .gap_1p5()
                                                    .child(
                                                        h_flex()
                                                            .justify_between()
                                                            .items_center()
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .child(format!(
                                                                        "Columns ({selected_count}/{total_cols})"
                                                                    )),
                                                            )
                                                            .child(
                                                                h_flex()
                                                                    .gap_1()
                                                                    .child(
                                                                        Button::new("export-cols-all")
                                                                            .ghost()
                                                                            .xsmall()
                                                                            .label("All")
                                                                            .on_click(cx.listener(
                                                                                |this, _, _, cx| {
                                                                                    this.selected_cols
                                                                                        .fill(true);
                                                                                    this.export_error =
                                                                                        None;
                                                                                    cx.notify();
                                                                                },
                                                                            )),
                                                                    )
                                                                    .child(
                                                                        Button::new("export-cols-none")
                                                                            .ghost()
                                                                            .xsmall()
                                                                            .label("None")
                                                                            .on_click(cx.listener(
                                                                                |this, _, _, cx| {
                                                                                    this.selected_cols
                                                                                        .fill(false);
                                                                                    cx.notify();
                                                                                },
                                                                            )),
                                                                    ),
                                                            ),
                                                    )
                                                    .child(
                                                        v_flex()
                                                            .max_h(px(130.0))
                                                            .overflow_y_scrollbar()
                                                            .gap_1()
                                                            .p_2()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().background)
                                                            .border_1()
                                                            .border_color(cx.theme().border)
                                                            .children(
                                                                self.columns.iter().enumerate().map(
                                                                    |(ix, col_name)| {
                                                                        let checked =
                                                                            self.selected_cols
                                                                                [ix];
                                                                        Checkbox::new(
                                                                            SharedString::from(
                                                                                format!(
                                                                                    "export-col-{ix}"
                                                                                ),
                                                                            ),
                                                                        )
                                                                        .label(col_name.clone())
                                                                        .checked(checked)
                                                                        .on_click(cx.listener(
                                                                            move |this, next, _, cx| {
                                                                                this.selected_cols
                                                                                    [ix] = *next;
                                                                                this.export_error =
                                                                                    None;
                                                                                cx.notify();
                                                                            },
                                                                        ))
                                                                    },
                                                                ),
                                                            ),
                                                    ),
                                            )
                                        })
                                        .when(self.options.format == ExportFormat::Csv, |adv| {
                                            adv.child(
                                                Field::new().label("Delimiter").child(
                                                    RadioGroup::horizontal("export-csv-delim")
                                                        .selected_index(delim_ix)
                                                        .child(
                                                            Radio::new("delim-comma")
                                                                .label("Comma (,)"),
                                                        )
                                                        .child(
                                                            Radio::new("delim-semi")
                                                                .label("Semicolon (;)"),
                                                        )
                                                        .child(
                                                            Radio::new("delim-pipe")
                                                                .label("Pipe (|)"),
                                                        )
                                                        .child(
                                                            Radio::new("delim-tab").label("Tab"),
                                                        )
                                                        .on_change(cx.listener(
                                                            |this, ix, _, cx| {
                                                                this.options.delimiter = match *ix {
                                                                    0 => CsvDelimiter::Comma,
                                                                    1 => CsvDelimiter::Semicolon,
                                                                    2 => CsvDelimiter::Pipe,
                                                                    _ => CsvDelimiter::Tab,
                                                                };
                                                                cx.notify();
                                                            },
                                                        )),
                                                ),
                                            )
                                            .child(
                                                Field::new().label("Quoting").child(
                                                    RadioGroup::horizontal("export-csv-quote")
                                                        .selected_index(quote_ix)
                                                        .child(
                                                            Radio::new("quote-necessary")
                                                                .label("Minimal"),
                                                        )
                                                        .child(
                                                            Radio::new("quote-always")
                                                                .label("Always quote"),
                                                        )
                                                        .on_change(cx.listener(
                                                            |this, ix, _, cx| {
                                                                this.options.quote_style =
                                                                    match *ix {
                                                                        0 => CsvQuoteStyle::Necessary,
                                                                        _ => CsvQuoteStyle::Always,
                                                                    };
                                                                cx.notify();
                                                            },
                                                        )),
                                                ),
                                            )
                                            .child(
                                                Switch::new("export-include-bom")
                                                    .label("Include UTF-8 BOM (Excel compatibility)")
                                                    .checked(self.options.include_bom)
                                                    .on_change(cx.listener(
                                                        |this, checked, _, cx| {
                                                            this.options.include_bom = *checked;
                                                            cx.notify();
                                                        },
                                                    )),
                                            )
                                        })
                                        .when(self.options.format == ExportFormat::Html, |adv| {
                                            adv.child(
                                                Field::new().label("Document title").child(
                                                    Input::new(&self.html_title_input)
                                                        .id("export-html-title")
                                                        .small(),
                                                ),
                                            )
                                        })
                                        .when(self.options.format == ExportFormat::Sql, |adv| {
                                            adv.child(
                                                Field::new().label("Rows per INSERT statement").child(
                                                    RadioGroup::horizontal("export-sql-batch")
                                                        .selected_index(sql_batch_ix)
                                                        .child(
                                                            Radio::new("sql-batch-1").label("1 row"),
                                                        )
                                                        .child(
                                                            Radio::new("sql-batch-50")
                                                                .label("50 rows"),
                                                        )
                                                        .child(
                                                            Radio::new("sql-batch-100")
                                                                .label("100 rows"),
                                                        )
                                                        .on_change(cx.listener(
                                                            |this, ix, _, cx| {
                                                                this.options.sql_batch_size =
                                                                    match *ix {
                                                                        0 => 1,
                                                                        1 => 50,
                                                                        _ => 100,
                                                                    };
                                                                cx.notify();
                                                            },
                                                        )),
                                                ),
                                            )
                                        })
                                        .when(
                                            matches!(
                                                self.options.format,
                                                ExportFormat::Csv
                                                    | ExportFormat::Tsv
                                                    | ExportFormat::Html
                                                    | ExportFormat::Markdown
                                            ),
                                            |adv| {
                                                adv.child(
                                                    Field::new().label("NULL values").child(
                                                        RadioGroup::horizontal("export-null-repr")
                                                            .selected_index(null_ix)
                                                            .child(
                                                                Radio::new("null-empty")
                                                                    .label("Empty"),
                                                            )
                                                            .child(
                                                                Radio::new("null-upper")
                                                                    .label("NULL"),
                                                            )
                                                            .child(
                                                                Radio::new("null-lower")
                                                                    .label("null"),
                                                            )
                                                            .child(
                                                                Radio::new("null-dash").label("-"),
                                                            )
                                                            .on_change(cx.listener(
                                                                |this, ix, _, cx| {
                                                                    this.options.null_repr =
                                                                        match *ix {
                                                                            0 => NullRepresentation::Empty,
                                                                            1 => NullRepresentation::UpperNull,
                                                                            2 => NullRepresentation::LowerNull,
                                                                            _ => NullRepresentation::Dash,
                                                                        };
                                                                    cx.notify();
                                                                },
                                                            )),
                                                    ),
                                                )
                                            },
                                        )
                                        .child(
                                            Field::new().label("Line endings").child(
                                                RadioGroup::horizontal("export-line-ending")
                                                    .selected_index(line_ending_ix)
                                                    .child(Radio::new("le-lf").label("LF (\\n)"))
                                                    .child(
                                                        Radio::new("le-crlf").label("CRLF (\\r\\n)"),
                                                    )
                                                    .on_change(cx.listener(|this, ix, _, cx| {
                                                        this.options.line_ending = match *ix {
                                                            0 => LineEnding::Lf,
                                                            _ => LineEnding::Crlf,
                                                        };
                                                        cx.notify();
                                                    })),
                                            ),
                                        )
                                        .child(
                                            Field::new()
                                                .label("Row limit")
                                                .description("Leave blank to export every loaded row.")
                                                .child(
                                                    Input::new(&self.max_rows_input)
                                                        .id("export-max-rows")
                                                        .small(),
                                                ),
                                        ),
                                )
                            }),
                    )
                    .child(
                        v_flex()
                            .gap_1p5()
                            .child(
                                h_flex().justify_between().items_center().child(
                                    Button::new("export-preview-toggle")
                                        .ghost()
                                        .xsmall()
                                        .icon(
                                            Icon::new(if self.preview_open {
                                                LucideIcon::ChevronDown
                                            } else {
                                                LucideIcon::ChevronRight
                                            })
                                            .xsmall(),
                                        )
                                        .label("Preview (first 5 rows)")
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.preview_open = !this.preview_open;
                                            cx.notify();
                                        })),
                                ),
                            )
                            .when(self.preview_open, |col| {
                                col.child(
                                    div()
                                        .w_full()
                                        .max_h(px(140.0))
                                        .overflow_y_scrollbar()
                                        .p_2p5()
                                        .rounded(cx.theme().radius)
                                        .bg(cx.theme().group_box)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .text_xs()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .child(preview_text),
                                )
                            }),
                    ),
            )
    }
}
