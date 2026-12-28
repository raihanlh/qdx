use gpui_kit::{App, KeyBinding, Menu, MenuItem, OsAction, actions};

actions!(
    qdx,
    [
        OpenCommandPalette,
        OpenSettings,
        CheckForUpdates,
        SwitchToDatabases,
        SwitchToApi,
        NewWorkspace,
        NewScratchWorkspace,
        ManageWorkspaces,
        NewConnection,
        ImportDbeaver,
        ImportPostman,
        NewApiRequest,
        SendApiRequest,
        StartLoadTest,
        NewQueryTab,
        CloseActiveTab,
        RunQuery,
        RunSelection,
        ExplainQuery,
        SaveQuery,
        ToggleSidebar,
        ToggleInspector,
        ToggleReadOnly,
        ToggleTheme,
        CopyMcpConfig,
        RefreshSchema,
        Quit,
    ]
);

pub const KEY_CONTEXT: &str = "QdxWorkbench";

/// Registers keyboard shortcuts BEFORE building native menus so every menu item
/// displays its bound shortcut accurately.
pub fn register_keybindings_and_menus(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("cmd-k", OpenCommandPalette, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-k", OpenCommandPalette, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-,", OpenSettings, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-,", OpenSettings, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-1", SwitchToDatabases, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-1", SwitchToDatabases, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-2", SwitchToApi, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-2", SwitchToApi, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-shift-n", NewConnection, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-t", NewQueryTab, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-w", CloseActiveTab, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-enter", RunQuery, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-enter", RunQuery, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-shift-enter", RunSelection, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-shift-enter", RunSelection, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-shift-e", ExplainQuery, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-s", SaveQuery, Some(KEY_CONTEXT)),
        KeyBinding::new("ctrl-s", SaveQuery, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-b", ToggleSidebar, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-i", ToggleInspector, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-shift-l", ToggleReadOnly, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-r", RefreshSchema, Some(KEY_CONTEXT)),
        KeyBinding::new("cmd-q", Quit, None),
    ]);

    cx.set_menus(vec![
        Menu {
            name: "qdx".into(),
            items: vec![
                MenuItem::action("Command Palette…", OpenCommandPalette),
                MenuItem::action("Settings…", OpenSettings),
                MenuItem::action("Check for Updates…", CheckForUpdates),
                MenuItem::separator(),
                MenuItem::action("New Connection…", NewConnection),
                MenuItem::action("New Workspace…", NewWorkspace),
                MenuItem::action("New Scratch Workspace", NewScratchWorkspace),
                MenuItem::action("Manage Workspaces…", ManageWorkspaces),
                MenuItem::action("Import from DBeaver…", ImportDbeaver),
                MenuItem::action("Import from Postman…", ImportPostman),
                MenuItem::action("Refresh Schema", RefreshSchema),
                MenuItem::separator(),
                MenuItem::action("Quit", Quit),
            ],
            disabled: false,
        },
        Menu {
            name: "Edit".into(),
            items: vec![
                MenuItem::os_action("Undo", gpui_kit::component::input::Undo, OsAction::Undo),
                MenuItem::os_action("Redo", gpui_kit::component::input::Redo, OsAction::Redo),
                MenuItem::separator(),
                MenuItem::os_action("Cut", gpui_kit::component::input::Cut, OsAction::Cut),
                MenuItem::os_action("Copy", gpui_kit::component::input::Copy, OsAction::Copy),
                MenuItem::os_action("Paste", gpui_kit::component::input::Paste, OsAction::Paste),
            ],
            disabled: false,
        },
        Menu {
            name: "Query".into(),
            items: vec![
                MenuItem::action("New Query Tab", NewQueryTab),
                MenuItem::action("Close Tab", CloseActiveTab),
                MenuItem::separator(),
                MenuItem::action("Run Query", RunQuery),
                MenuItem::action("Run Selection", RunSelection),
                MenuItem::action("Explain Query", ExplainQuery),
                MenuItem::action("Save Query", SaveQuery),
                MenuItem::separator(),
                MenuItem::action("Toggle Readonly Lock", ToggleReadOnly),
                MenuItem::action("Copy MCP Server Config", CopyMcpConfig),
            ],
            disabled: false,
        },
        Menu {
            name: "View".into(),
            items: vec![
                MenuItem::action("Toggle Sidebar", ToggleSidebar),
                MenuItem::action("Toggle Inspector", ToggleInspector),
                MenuItem::separator(),
                MenuItem::action("Databases", SwitchToDatabases),
                MenuItem::action("API", SwitchToApi),
                MenuItem::separator(),
                MenuItem::action("Toggle Light/Dark Theme", ToggleTheme),
            ],
            disabled: false,
        },
    ]);
}
