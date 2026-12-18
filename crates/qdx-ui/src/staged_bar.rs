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
use qdx_core::{DriverKind, StagedEditBatch};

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
        DriverKind::Postgres => batch.preview_sql(),
        DriverKind::Mongo => batch.preview_mql(),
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
