pub mod actions;
pub mod api;
pub mod assets;
pub mod command_palette;
pub mod connection_sheet;
pub mod dbeaver_import;
pub mod export_sheet;
pub mod inspector;
pub mod model;
pub mod query_pane;
pub mod results_grid;
pub mod runtime;
pub mod settings_view;
pub mod sidebar;
pub mod staged_bar;
pub mod syntax;
pub mod theme;
pub mod workbench;
pub mod workspace_dialog;

use std::sync::Arc;

use gpui_kit::component::TitleBar;
use gpui_kit::{AppContext as _, Bounds, WindowBounds, WindowOptions, px, size};
use qdx_core::{ConnectionManager, ProfileStore};

use crate::actions::register_keybindings_and_menus;
use crate::assets::QdxAssets;
use crate::runtime::TokioBridge;
use crate::workbench::WorkbenchView;

/// Launches the native GPUI desktop workbench window.
pub fn run_desktop(
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
) -> anyhow::Result<()> {
    let tokio = TokioBridge::new()?;

    gpui_kit::application()
        .with_assets(QdxAssets)
        .run(move |cx| {
            gpui_kit::init(cx);
            register_keybindings_and_menus(cx);

            let options = WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
                    None,
                    size(px(1360.0), px(860.0)),
                    cx,
                ))),
                window_min_size: Some(size(px(920.0), px(600.0))),
                focus: true,
                ..TitleBar::window_options()
            };

            let store = store.clone();
            let manager = manager.clone();
            let tokio = tokio.clone();

            match gpui_kit::open_window(options, cx, move |window, cx| {
                cx.new(|cx| WorkbenchView::new(store, manager, tokio, window, cx))
            }) {
                Ok((window_handle, _)) => {
                    let _ = window_handle.update(cx, |_, window, _| window.activate_window());
                    cx.activate(true);
                }
                Err(err) => {
                    tracing::error!("failed opening qdx window: {err}");
                }
            }
        });

    Ok(())
}
