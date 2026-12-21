use std::rc::Rc;

use gpui_kit::component::{Theme, ThemeConfig, ThemeMode, ThemeSet};
use gpui_kit::App;

/// Postman-inspired layered dark and light theme definitions for `qdx`.
///
/// Dark mode mirrors Postman's warm neutral charcoal hierarchy instead of flat
/// `#0a0a0a`: deeper outer chrome (`#1c1c1c`), distinct sidebar (`#1f1f1f`),
/// lifted main canvas (`#262626`), recessed editor/card wells (`#1c1c1c` /
/// `#202020`), crisp hairline borders (`#363636`), Postman orange accent
/// (`#ef6c38`), vivid Postman blue primary action buttons (`#097bed`), clear
/// semantic status colors, and warm JSON/SQL syntax highlighting.
const QDX_THEME_SET_JSON: &str = r##"{
  "name": "QDX Postman",
  "themes": [
    {
      "is_default": true,
      "name": "QDX Dark",
      "mode": "dark",
      "radius": 6,
      "radius.lg": 8,
      "shadow": true,
      "colors": {
        "accent.background": "#343434",
        "accent.foreground": "#f5f5f5",
        "accordion.background": "#1f1f1f",
        "background": "#262626",
        "border": "#363636",
        "button.background": "#2f2f2f",
        "button.foreground": "#ebebeb",
        "button.hover.background": "#3a3a3a",
        "button.active.background": "#444444",
        "button.primary.background": "#097bed",
        "button.primary.foreground": "#ffffff",
        "button.primary.hover.background": "#1d8bf5",
        "button.primary.active.background": "#0667c9",
        "button.secondary.background": "#323232",
        "button.secondary.foreground": "#ebebeb",
        "button.secondary.hover.background": "#3e3e3e",
        "button.secondary.active.background": "#484848",
        "button.danger.background": "#d94f4f",
        "button.danger.foreground": "#ffffff",
        "button.danger.hover.background": "#e36060",
        "button.danger.active.background": "#c23d3d",
        "button.success.background": "#2d9f67",
        "button.success.foreground": "#ffffff",
        "button.success.hover.background": "#36b376",
        "button.success.active.background": "#238554",
        "button.warning.background": "#d8962c",
        "button.warning.foreground": "#1c1c1c",
        "button.warning.hover.background": "#e4a43b",
        "button.warning.active.background": "#bf821f",
        "button.info.background": "#097bed",
        "button.info.foreground": "#ffffff",
        "button.info.hover.background": "#1d8bf5",
        "button.info.active.background": "#0667c9",
        "group_box.background": "#202020",
        "group_box.foreground": "#ebebeb",
        "caret": "#f2f2f2",
        "chart.1": "#5aa6f8",
        "chart.2": "#097bed",
        "chart.3": "#ef6c38",
        "chart.4": "#49cc90",
        "chart.5": "#e5b04f",
        "chart.bullish": "#49cc90",
        "chart.bearish": "#e9635a",
        "chart.grid": "#363636",
        "danger.background": "#e9635a",
        "danger.foreground": "#f5857e",
        "description_list_label.background": "#212121",
        "description_list_label.foreground": "#e5e5e5",
        "drag_border": "#097bed",
        "drop_target.background": "#097bed26",
        "foreground": "#ebebeb",
        "info.background": "#3d9cf5",
        "info.foreground": "#6db8ff",
        "input.border": "#424242",
        "link.foreground": "#5aa6f8",
        "link.active.foreground": "#3d9cf5",
        "link.hover.foreground": "#84bdfa",
        "list.background": "#1f1f1f",
        "list.active.background": "#383838",
        "list.active.border": "#4c4c4c",
        "list.even.background": "#242424",
        "list.head.background": "#202020",
        "list.hover.background": "#2c2c2c",
        "list.highlight.foreground": "#ef6c38",
        "muted.background": "#303030",
        "muted.foreground": "#9e9e9e",
        "popover.background": "#2c2c2c",
        "popover.foreground": "#f0f0f0",
        "primary.background": "#ef6c38",
        "primary.active.background": "#d65929",
        "primary.foreground": "#ffffff",
        "primary.hover.background": "#f57d4d",
        "progress_bar.background": "#ef6c38",
        "ring": "#097bed",
        "scrollbar.background": "#1c1c1c00",
        "scrollbar.thumb.background": "#4d4d4de6",
        "scrollbar.thumb.hover.background": "#666666",
        "secondary.background": "#333333",
        "secondary.active.background": "#444444",
        "secondary.foreground": "#ebebeb",
        "secondary.hover.background": "#3e3e3e",
        "selection.background": "#3f6ea6",
        "sidebar.background": "#1f1f1f",
        "sidebar.accent.background": "#353535",
        "sidebar.accent.foreground": "#f5f5f5",
        "sidebar.border": "#333333",
        "sidebar.foreground": "#e2e2e2",
        "sidebar.primary.background": "#ef6c38",
        "sidebar.primary.foreground": "#ffffff",
        "skeleton.background": "#2f2f2f",
        "slider.bar.background": "#ef6c38",
        "slider.thumb.background": "#f5f5f5",
        "success.background": "#49cc90",
        "success.foreground": "#5ad69c",
        "switch.background": "#4a4a4a",
        "tab.background": "#00000000",
        "tab.active.background": "#262626",
        "tab.active.foreground": "#f5f5f5",
        "tab_bar.background": "#1c1c1c",
        "tab_bar.segmented.background": "#1a1a1a",
        "tab.foreground": "#9e9e9e",
        "table.background": "#242424",
        "table.active.background": "#097bed29",
        "table.active.border": "#2a85e4",
        "table.even.background": "#292929",
        "table.head.background": "#2b2b2b",
        "table.head.foreground": "#a8a8a8",
        "table.hover.background": "#313131",
        "table.row.border": "#333333",
        "title_bar.background": "#1c1c1c",
        "title_bar.border": "#333333",
        "status_bar.background": "#1c1c1c",
        "status_bar.border": "#333333",
        "warning.background": "#e5b04f",
        "warning.foreground": "#ebb95c",
        "overlay": "#00000066",
        "window.border": "#333333",
        "base.red": "#e9635a",
        "base.red.light": "#f28c85",
        "base.green": "#49cc90",
        "base.green.light": "#70d9a9",
        "base.blue": "#3d9cf5",
        "base.blue.light": "#6db8ff",
        "base.yellow": "#e5b04f",
        "base.yellow.light": "#efc575",
        "base.magenta": "#b78be6",
        "base.magenta.light": "#cdaaf0",
        "base.cyan": "#4cc4be",
        "base.cyan.light": "#77d4cf"
      },
      "highlight": {
        "editor.foreground": "#dcdcdc",
        "editor.background": "#1c1c1c",
        "editor.active_line.background": "#2b2e29",
        "editor.line_number": "#6e6e6e",
        "editor.active_line_number": "#d4d4d4",
        "editor.invisible": "#6e6e6e66",
        "conflict": "#e9635a",
        "created": "#49cc90",
        "created.background": "#1d3a2c",
        "deleted": "#e9635a",
        "deleted.background": "#422120",
        "error.background": "#422120",
        "error.border": "#e9635a",
        "hidden": "#8a8a8a",
        "hint": "#b78be6",
        "hint.background": "#2f243b",
        "hint.border": "#7a58a6",
        "info.background": "#1a3552",
        "info.border": "#097bed",
        "modified": "#e5b04f",
        "modified.background": "#3b3019",
        "predictive": "#6e6e6e",
        "success.background": "#1d3a2c",
        "warning": "#e5b04f",
        "warning.background": "#3b3019",
        "warning.border": "#c48d2b",
        "syntax": {
          "attribute": {
            "color": "#e0bc7a"
          },
          "boolean": {
            "color": "#e59866"
          },
          "comment": {
            "color": "#7d7d7d"
          },
          "comment.doc": {
            "color": "#7d7d7d"
          },
          "constant": {
            "color": "#e59866"
          },
          "constructor": {
            "color": "#5ec4c2"
          },
          "embedded": {
            "color": "#dcdcdc"
          },
          "emphasis": {
            "font_style": "italic"
          },
          "emphasis.strong": {
            "font_weight": 700
          },
          "function": {
            "color": "#e5c07b"
          },
          "keyword": {
            "color": "#5aa6f8"
          },
          "link_text": {
            "color": "#5aa6f8",
            "font_style": "normal"
          },
          "link_uri": {
            "color": "#7fb8f7",
            "font_style": "italic"
          },
          "number": {
            "color": "#b5cea8"
          },
          "string": {
            "color": "#cc8b76"
          },
          "string.escape": {
            "color": "#e5a673"
          },
          "string.regex": {
            "color": "#e5a673"
          },
          "string.special": {
            "color": "#d49a7c"
          },
          "string.special.symbol": {
            "color": "#d49a7c"
          },
          "tag": {
            "color": "#5aa6f8"
          },
          "text.literal": {
            "color": "#cc8b76"
          },
          "text.code.span": {
            "color": "#cc8b76"
          },
          "title": {
            "color": "#e0bc7a",
            "font_weight": 600
          },
          "type": {
            "color": "#5ec4c2"
          },
          "property": {
            "color": "#e0bc7a"
          },
          "variable": {
            "color": "#dcdcdc"
          },
          "variable.special": {
            "color": "#ef6c38"
          }
        }
      }
    },
    {
      "is_default": true,
      "name": "QDX Light",
      "mode": "light",
      "radius": 6,
      "radius.lg": 8,
      "shadow": true,
      "colors": {
        "accent.background": "#ededed",
        "accent.foreground": "#1f1f1f",
        "accordion.background": "#f5f5f5",
        "background": "#ffffff",
        "border": "#e0e0e0",
        "button.background": "#f3f3f3",
        "button.foreground": "#212121",
        "button.hover.background": "#e8e8e8",
        "button.active.background": "#dcdcdc",
        "button.primary.background": "#097bed",
        "button.primary.foreground": "#ffffff",
        "button.primary.hover.background": "#056bd1",
        "button.primary.active.background": "#0457aa",
        "button.secondary.background": "#efefef",
        "button.secondary.foreground": "#212121",
        "button.secondary.hover.background": "#e4e4e4",
        "button.secondary.active.background": "#d8d8d8",
        "button.danger.background": "#d93d3d",
        "button.danger.foreground": "#ffffff",
        "button.danger.hover.background": "#c23131",
        "button.danger.active.background": "#a82929",
        "button.success.background": "#1f8c56",
        "button.success.foreground": "#ffffff",
        "button.success.hover.background": "#197547",
        "button.success.active.background": "#145e39",
        "button.warning.background": "#c98512",
        "button.warning.foreground": "#ffffff",
        "button.warning.hover.background": "#b0730e",
        "button.warning.active.background": "#96610b",
        "button.info.background": "#097bed",
        "button.info.foreground": "#ffffff",
        "button.info.hover.background": "#056bd1",
        "button.info.active.background": "#0457aa",
        "group_box.background": "#f7f7f7",
        "group_box.foreground": "#212121",
        "caret": "#212121",
        "chart.1": "#5aa6f8",
        "chart.2": "#097bed",
        "chart.3": "#ef6c38",
        "chart.4": "#1f9d63",
        "chart.5": "#c98512",
        "chart.bullish": "#1f9d63",
        "chart.bearish": "#cf3a30",
        "chart.grid": "#e5e5e5",
        "danger.background": "#d93d3d",
        "danger.foreground": "#b82d2d",
        "description_list_label.background": "#f5f5f5",
        "description_list_label.foreground": "#212121",
        "drag_border": "#097bed",
        "drop_target.background": "#097bed26",
        "foreground": "#212121",
        "info.background": "#097bed",
        "info.foreground": "#0763bf",
        "input.border": "#d4d4d4",
        "link.foreground": "#097bed",
        "link.active.foreground": "#056bd1",
        "link.hover.foreground": "#1d8bf5",
        "list.background": "#f7f7f7",
        "list.active.background": "#e8e8e8",
        "list.active.border": "#cfcfcf",
        "list.even.background": "#fafafa",
        "list.head.background": "#f2f2f2",
        "list.hover.background": "#ededed",
        "list.highlight.foreground": "#d95724",
        "muted.background": "#efefef",
        "muted.foreground": "#6b6b6b",
        "popover.background": "#ffffff",
        "popover.foreground": "#212121",
        "primary.background": "#e35d28",
        "primary.active.background": "#c94d1c",
        "primary.foreground": "#ffffff",
        "primary.hover.background": "#f06a36",
        "progress_bar.background": "#e35d28",
        "ring": "#097bed",
        "scrollbar.background": "#fafafa00",
        "scrollbar.thumb.background": "#b0b0b0e6",
        "scrollbar.thumb.hover.background": "#909090",
        "secondary.background": "#efefef",
        "secondary.active.background": "#d9d9d9",
        "secondary.foreground": "#212121",
        "secondary.hover.background": "#e3e3e3",
        "selection.background": "#b7d8fb",
        "sidebar.background": "#f5f5f5",
        "sidebar.accent.background": "#e6e6e6",
        "sidebar.accent.foreground": "#1a1a1a",
        "sidebar.border": "#e0e0e0",
        "sidebar.foreground": "#2b2b2b",
        "sidebar.primary.background": "#e35d28",
        "sidebar.primary.foreground": "#ffffff",
        "skeleton.background": "#ececec",
        "slider.bar.background": "#e35d28",
        "slider.thumb.background": "#ffffff",
        "success.background": "#1f9d63",
        "success.foreground": "#167a4c",
        "switch.background": "#cccccc",
        "tab.background": "#00000000",
        "tab.active.background": "#ffffff",
        "tab.active.foreground": "#1f1f1f",
        "tab_bar.background": "#f2f2f2",
        "tab_bar.segmented.background": "#ebebeb",
        "tab.foreground": "#5c5c5c",
        "table.background": "#ffffff",
        "table.active.background": "#097bed1a",
        "table.active.border": "#097bed",
        "table.even.background": "#fafafa",
        "table.head.background": "#f5f5f5",
        "table.head.foreground": "#5c5c5c",
        "table.hover.background": "#f0f4f8",
        "table.row.border": "#e6e6e6",
        "title_bar.background": "#f0f0f0",
        "title_bar.border": "#dfdfdf",
        "status_bar.background": "#f0f0f0",
        "status_bar.border": "#dfdfdf",
        "warning.background": "#c98512",
        "warning.foreground": "#9a6408",
        "overlay": "#0000001a",
        "window.border": "#dfdfdf",
        "base.red": "#d93d3d",
        "base.red.light": "#eb6e6e",
        "base.green": "#1f9d63",
        "base.green.light": "#4cbf89",
        "base.blue": "#097bed",
        "base.blue.light": "#5aa6f8",
        "base.yellow": "#c98512",
        "base.yellow.light": "#e5b04f",
        "base.magenta": "#8247b8",
        "base.magenta.light": "#a874d6",
        "base.cyan": "#0d8a84",
        "base.cyan.light": "#3bb0aa"
      },
      "highlight": {
        "editor.foreground": "#242424",
        "editor.background": "#fafafa",
        "editor.active_line.background": "#f0f3f7",
        "editor.line_number": "#999999",
        "editor.active_line_number": "#242424",
        "editor.invisible": "#88888866",
        "conflict": "#cf3a30",
        "created": "#1f9d63",
        "deleted": "#cf3a30",
        "hidden": "#7a7a7a",
        "hint": "#8247b8",
        "modified": "#c98512",
        "predictive": "#a4abb6",
        "warning": "#c98512",
        "syntax": {
          "attribute": {
            "color": "#8f5f14"
          },
          "boolean": {
            "color": "#b84a1b"
          },
          "comment": {
            "color": "#7a7a7a"
          },
          "comment.doc": {
            "color": "#7a7a7a"
          },
          "constant": {
            "color": "#b84a1b"
          },
          "constructor": {
            "color": "#0d7370"
          },
          "embedded": {
            "color": "#242424"
          },
          "emphasis": {
            "font_style": "italic"
          },
          "emphasis.strong": {
            "font_weight": 700
          },
          "function": {
            "color": "#7f5414"
          },
          "keyword": {
            "color": "#0763bf"
          },
          "link_text": {
            "color": "#0763bf",
            "font_style": "normal"
          },
          "link_uri": {
            "color": "#4f6d9a",
            "font_style": "italic"
          },
          "number": {
            "color": "#1a744a"
          },
          "string": {
            "color": "#a64532"
          },
          "string.escape": {
            "color": "#c95b1e"
          },
          "string.regex": {
            "color": "#c95b1e"
          },
          "string.special": {
            "color": "#b0482b"
          },
          "string.special.symbol": {
            "color": "#b0482b"
          },
          "tag": {
            "color": "#0763bf"
          },
          "text.literal": {
            "color": "#a64532"
          },
          "text.code.span": {
            "color": "#a64532"
          },
          "title": {
            "color": "#8f5f14",
            "font_weight": 600
          },
          "type": {
            "color": "#0d7370"
          },
          "property": {
            "color": "#8f5f14"
          },
          "variable": {
            "color": "#242424"
          },
          "variable.special": {
            "color": "#d95724"
          }
        }
      }
    }
  ]
}"##;

fn load_configs() -> (Rc<ThemeConfig>, Rc<ThemeConfig>) {
    let set: ThemeSet =
        serde_json::from_str(QDX_THEME_SET_JSON).expect("valid embedded QDX theme set");
    let dark = set
        .themes
        .iter()
        .find(|t| t.mode.is_dark())
        .cloned()
        .expect("embedded QDX dark theme");
    let light = set
        .themes
        .iter()
        .find(|t| !t.mode.is_dark())
        .cloned()
        .expect("embedded QDX light theme");
    (Rc::new(dark), Rc::new(light))
}

/// Installs the QDX Postman-inspired dark and light theme configs onto the
/// global `Theme` and activates `mode`.
pub fn apply_qdx_theme(mode: ThemeMode, cx: &mut App) {
    let (dark, light) = load_configs();
    Theme::update(cx, |theme| {
        theme.dark_theme = dark;
        theme.light_theme = light;
    });
    Theme::change(mode, None, cx);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_theme_set_parses_with_layered_surfaces() {
        let (dark, light) = load_configs();
        assert_eq!(dark.name.as_ref(), "QDX Dark");
        assert!(dark.mode.is_dark());
        assert_eq!(light.name.as_ref(), "QDX Light");
        assert!(!light.mode.is_dark());

        // Layered surface separation in dark mode.
        assert_ne!(dark.colors.background, dark.colors.sidebar);
        assert_ne!(dark.colors.background, dark.colors.tab_bar);
        assert_ne!(dark.colors.background, dark.colors.group_box);
        assert_ne!(dark.colors.background, dark.colors.popover);
        // Primary accent and primary button action remain distinct.
        assert_ne!(dark.colors.primary, dark.colors.button_primary);
        assert!(dark.highlight.is_some());
        assert!(light.highlight.is_some());
    }
}
