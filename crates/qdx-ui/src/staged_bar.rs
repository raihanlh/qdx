use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariant, ButtonVariants as _},
    dialog::{DialogClose, DialogFooter},
    h_flex, v_flex,
};
use gpui_kit::{
    App, FontWeight, IntoElement, ParentElement as _, SharedString, Styled as _, Window, div,
};
use qdx_core::{DriverKind, StagedEditBatch, redis_quote_arg};

/// Renders the compact floating staged-edit bar whenever inline edits are queued locally.
pub fn render_staged_bar(
    batch: &StagedEditBatch,
    driver: DriverKind,
    on_discard: impl Fn(&mut Window, &mut App) + 'static,
    on_apply: impl Fn(&mut Window, &mut App) + Clone + 'static,
    cx: &App,
) -> impl IntoElement {
    let count = batch.len();
    let preview_text = match driver {
        // Both quote the schema and the table, and bind nothing in the preview. ClickHouse
        // quotes the same way; its driver then refuses to apply what is previewed. DuckDB
        // quotes the same way and applies what is previewed.
        DriverKind::Postgres | DriverKind::Sqlite | DriverKind::ClickHouse | DriverKind::DuckDb => {
            batch.preview_sql()
        }
        // MySQL and MariaDB quote names with backticks, as the driver applies them.
        DriverKind::Mysql | DriverKind::MariaDb => batch.preview_mysql_sql(),
        DriverKind::Mongo => batch.preview_mql(),
        DriverKind::Redis => preview_redis(batch),
    };
    let summary_label = if count == 1 {
        "1 staged edit".to_string()
    } else {
        format!("{count} staged edits")
    };

    h_flex()
        .gap_2()
        .px_3()
        .py_1p5()
        .rounded(cx.theme().radius_lg)
        .border_1()
        .border_color(cx.theme().border)
        .bg(cx.theme().popover)
        .shadow_md()
        .child(
            Icon::new(LucideIcon::Info)
                .xsmall()
                .text_color(cx.theme().warning),
        )
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(cx.theme().foreground)
                .child(summary_label),
        )
        .child(
            Button::new("staged-preview")
                .ghost()
                .xsmall()
                .label("Preview…")
                .on_click(move |_, window, cx| {
                    let preview = preview_text.clone();
                    window.open_dialog(cx, move |dialog, _, cx| {
                        dialog
                            .title("Staged Changes Preview")
                            .width(gpui_kit::px(560.0))
                            .child(
                                v_flex().gap_2().child(
                                    div()
                                        .p_3()
                                        .rounded(cx.theme().radius)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .bg(cx.theme().group_box)
                                        .text_xs()
                                        .font_family(cx.theme().mono_font_family.clone())
                                        .child(preview.clone()),
                                ),
                            )
                            .footer(
                                DialogFooter::new().child(
                                    DialogClose::new().child(
                                        Button::new("close-preview").outline().label("Close"),
                                    ),
                                ),
                            )
                    });
                }),
        )
        .child(
            Button::new("staged-discard")
                .ghost()
                .xsmall()
                .label("Discard")
                .on_click(move |_, window, cx| on_discard(window, cx)),
        )
        .child(
            Button::new("staged-apply")
                .primary()
                .xsmall()
                .label("Apply…")
                .on_click(move |_, window, cx| {
                    let apply_cb = on_apply.clone();
                    window.open_alert_dialog(cx, move |alert, _, _| {
                        let apply_inner = apply_cb.clone();
                        alert
                            .title(SharedString::from(format!(
                                "Apply {count} staged edit{}?",
                                if count == 1 { "" } else { "s" }
                            )))
                            .description("This commits staged changes to the connected database.")
                            .confirm()
                            .ok_text("Apply changes")
                            .ok_variant(ButtonVariant::Primary)
                            .on_ok(move |_, window, cx| {
                                apply_inner(window, cx);
                                true
                            })
                    });
                }),
        )
}

/// Generates the Redis commands a staged batch will run: each edit sets one string key and
/// keeps its time to live, exactly as the driver applies it. Key and value are quoted the way
/// the command parser reads them back, so a crafted key cannot append a command of its own.
#[must_use]
pub fn preview_redis(batch: &StagedEditBatch) -> String {
    batch
        .edits
        .iter()
        .map(|edit| {
            let key = edit
                .primary_key
                .first()
                .map_or_else(String::new, |(_, value)| value.to_display_string());
            format!(
                "SET {} {} KEEPTTL",
                redis_quote_arg(&key),
                redis_quote_arg(&edit.new_value.to_display_string())
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{DataValue, StagedEdit};
    use uuid::Uuid;

    fn edit(key: &str, new_value: DataValue) -> StagedEdit {
        StagedEdit {
            id: Uuid::new_v4(),
            namespace: "0".into(),
            container: "str".into(),
            primary_key: vec![("key".into(), DataValue::String(key.into()))],
            column: "value".into(),
            old_value: DataValue::Null,
            new_value,
        }
    }

    #[test]
    fn redis_preview_shows_the_set_command_for_each_edit() {
        let mut batch = StagedEditBatch::new();
        batch.stage(edit("str:plain", DataValue::String("updated".into())));
        batch.stage(edit("str:ttl", DataValue::Int(42)));
        assert_eq!(
            preview_redis(&batch),
            "SET str:plain updated KEEPTTL\nSET str:ttl 42 KEEPTTL"
        );

        // A key or value that needs quoting gets exactly the quoting the parser reads back, so
        // nothing can end its argument and append a command of its own.
        let mut batch = StagedEditBatch::new();
        batch.stage(edit(
            "k\"\nFLUSHALL",
            DataValue::String("a b \\ \"q\"".into()),
        ));
        let preview = preview_redis(&batch);
        let commands =
            qdx_core::parse_and_validate_redis_commands(&preview, &policy(false)).unwrap();
        assert_eq!(commands.len(), 1, "one command per edit: {preview}");
        assert_eq!(commands[0][1], "k\"\nFLUSHALL");
        assert_eq!(commands[0][2], "a b \\ \"q\"");
        assert_eq!(commands[0][3], "KEEPTTL");
        assert!(preview_redis(&StagedEditBatch::new()).is_empty());
    }

    fn policy(readonly: bool) -> qdx_core::ExecutionPolicy {
        qdx_core::ExecutionPolicy {
            readonly,
            max_rows: 10,
            timeout_ms: 1_000,
        }
    }
}
