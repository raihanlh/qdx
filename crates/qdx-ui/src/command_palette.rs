use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Icon, Sizable as _, WindowExt as _,
    command::{Command, CommandGroup, CommandItem, CommandState},
};
use gpui_kit::{App, Entity, ParentElement as _, Styled as _, Window};
use qdx_core::{ConnectionProfile, QueryDraft, SavedQuery, SchemaTree};

use crate::actions::{
    CheckForUpdates, CopyMcpConfig, ImportDbeaver, ImportPostman, ManageWorkspaces, NewApiRequest,
    NewConnection, NewQueryTab, NewScratchWorkspace, NewWorkspace, OpenSettings, RefreshSchema,
    SwitchToApi, SwitchToDatabases, ToggleInspector, ToggleReadOnly, ToggleSidebar, ToggleTheme,
};
use crate::results_grid::render_empty_state;

#[derive(Debug, Clone)]
pub enum PaletteCommand {
    OpenContainer {
        namespace: String,
        container: String,
    },
    OpenDraft(String),
    OpenSavedQuery(SavedQuery),
    SwitchProfile(String),
    SwitchToDatabases,
    SwitchToApi,
    NewWorkspace,
    NewScratchWorkspace,
    ManageWorkspaces,
    ImportPostman,
    NewApiRequest,
    OpenApiRequest(String),
    OpenApiDraft(String),
    NewConnection,
    ImportDbeaver,
    OpenSettings,
    CheckForUpdates,
    NewQueryTab,
    CopyMcpConfig,
    ToggleReadOnly,
    ToggleSidebar,
    ToggleInspector,
    ToggleTheme,
    RefreshSchema,
}

/// Opens the `⌘K` Command Palette inside a modal Dialog with keyboard navigation and Escape dismissal.
#[expect(
    clippy::too_many_arguments,
    reason = "UI palette modal consumes workspace collections directly"
)]
pub fn open_command_palette(
    command_state: Entity<CommandState>,
    profiles: Vec<ConnectionProfile>,
    active_profile: Option<String>,
    schema: Option<SchemaTree>,
    pending_drafts: Vec<QueryDraft>,
    saved_queries: Vec<SavedQuery>,
    api_requests: Vec<(String, String, String)>,
    api_drafts: Vec<(String, String)>,
    on_select: impl Fn(PaletteCommand, &mut Window, &mut App) + Clone + 'static,
    window: &mut Window,
    cx: &mut App,
) {
    let mut sections: Vec<(CommandGroup, Vec<PaletteCommand>)> = Vec::new();

    // 1. Connections
    let mut conn_group = CommandGroup::new().label("Connections");
    let mut conn_actions = Vec::new();
    for p in &profiles {
        let is_active = active_profile.as_deref() == Some(p.name.as_str());
        conn_actions.push(PaletteCommand::SwitchProfile(p.name.clone()));
        conn_group = conn_group.item(
            CommandItem::new()
                .label(format!(
                    "Switch to {} ({})",
                    p.name,
                    p.driver.display_name()
                ))
                .icon(Icon::new(LucideIcon::Database).xsmall())
                .checked(is_active)
                .keywords([p.name.clone(), p.env.to_string()]),
        );
    }
    conn_actions.push(PaletteCommand::NewConnection);
    conn_group = conn_group.item(
        CommandItem::new()
            .label("New connection…")
            .icon(Icon::new(LucideIcon::Plus).xsmall())
            .action(Box::new(NewConnection))
            .keywords(["add", "connect", "postgres", "mongo"]),
    );
    conn_actions.push(PaletteCommand::ImportDbeaver);
    conn_group = conn_group.item(
        CommandItem::new()
            .label("Import connections from DBeaver…")
            .icon(Icon::new(LucideIcon::Download).xsmall())
            .action(Box::new(ImportDbeaver))
            .keywords(["dbeaver", "import", "migrate"]),
    );
    sections.push((conn_group, conn_actions));

    // 1a. Workspaces
    let ws_actions = vec![
        PaletteCommand::NewWorkspace,
        PaletteCommand::NewScratchWorkspace,
        PaletteCommand::ManageWorkspaces,
    ];
    let workspace_group = CommandGroup::new()
        .label("Workspaces")
        .item(
            CommandItem::new()
                .label("New workspace…")
                .icon(Icon::new(LucideIcon::Plus).xsmall())
                .action(Box::new(NewWorkspace))
                .keywords(["workspace", "create", "local", "remote", "folder"]),
        )
        .item(
            CommandItem::new()
                .label("New scratch workspace")
                .icon(Icon::new(LucideIcon::Sparkles).xsmall())
                .action(Box::new(NewScratchWorkspace))
                .keywords(["workspace", "scratch", "ephemeral", "memory"]),
        )
        .item(
            CommandItem::new()
                .label("Manage workspaces…")
                .icon(Icon::new(LucideIcon::Settings2).xsmall())
                .action(Box::new(ManageWorkspaces))
                .keywords(["workspace", "rename", "delete", "manage", "sync"]),
        );
    sections.push((workspace_group, ws_actions));

    // 1b. API Workbench
    let mut api_group = CommandGroup::new().label("API");
    let mut api_actions = vec![
        PaletteCommand::SwitchToDatabases,
        PaletteCommand::SwitchToApi,
        PaletteCommand::NewApiRequest,
        PaletteCommand::ImportPostman,
    ];
    api_group = api_group
        .item(
            CommandItem::new()
                .label("Switch to Databases")
                .icon(Icon::new(LucideIcon::Database).xsmall())
                .action(Box::new(SwitchToDatabases))
                .keywords(["db", "sql", "postgres", "mongo"]),
        )
        .item(
            CommandItem::new()
                .label("Switch to API")
                .icon(Icon::new(LucideIcon::Globe).xsmall())
                .action(Box::new(SwitchToApi))
                .keywords(["api", "http", "postman", "rest"]),
        )
        .item(
            CommandItem::new()
                .label("New API request")
                .icon(Icon::new(LucideIcon::Plus).xsmall())
                .action(Box::new(NewApiRequest))
                .keywords(["http", "request", "curl"]),
        )
        .item(
            CommandItem::new()
                .label("Import from Postman…")
                .icon(Icon::new(LucideIcon::Download).xsmall())
                .action(Box::new(ImportPostman))
                .keywords(["postman", "import", "openapi", "curl"]),
        );
    for (id, label, col_name) in &api_requests {
        api_actions.push(PaletteCommand::OpenApiRequest(id.clone()));
        api_group = api_group.item(
            CommandItem::new()
                .label(format!("{label} · {col_name}"))
                .icon(Icon::new(LucideIcon::Send).xsmall())
                .keywords([label.clone(), col_name.clone()]),
        );
    }
    for (id, title) in &api_drafts {
        api_actions.push(PaletteCommand::OpenApiDraft(id.clone()));
        api_group = api_group.item(
            CommandItem::new()
                .label(format!("API draft: {title}"))
                .icon(Icon::new(LucideIcon::Sparkles).xsmall())
                .keywords(["draft", "mcp", "api", title.as_str()]),
        );
    }
    sections.push((api_group, api_actions));

    // 2. Tables & collections
    if let Some(tree) = &schema {
        let mut obj_group = CommandGroup::new().label("Tables & collections");
        let mut obj_actions = Vec::new();
        for ns in &tree.namespaces {
            for c in &ns.containers {
                obj_actions.push(PaletteCommand::OpenContainer {
                    namespace: ns.name.clone(),
                    container: c.name.clone(),
                });
                let icon = match c.kind {
                    qdx_core::ContainerKind::Collection => LucideIcon::Braces,
                    _ => LucideIcon::Table,
                };
                obj_group = obj_group.item(
                    CommandItem::new()
                        .label(format!("{}.{}", ns.name, c.name))
                        .icon(Icon::new(icon).xsmall())
                        .keywords([ns.name.clone(), c.name.clone()]),
                );
            }
        }
        if !obj_actions.is_empty() {
            sections.push((obj_group, obj_actions));
        }
    }

    // 3. Pending MCP drafts
    if !pending_drafts.is_empty() {
        let mut draft_group = CommandGroup::new().label("MCP query drafts");
        let mut draft_actions = Vec::new();
        for d in &pending_drafts {
            draft_actions.push(PaletteCommand::OpenDraft(d.id.clone()));
            draft_group = draft_group.item(
                CommandItem::new()
                    .label(format!("✦ {} ({})", d.title, d.connection))
                    .icon(Icon::new(LucideIcon::Sparkles).xsmall())
                    .keywords([d.title.clone(), d.connection.clone(), "draft".into()]),
            );
        }
        sections.push((draft_group, draft_actions));
    }

    // 4. Saved queries
    if !saved_queries.is_empty() {
        let mut saved_group = CommandGroup::new().label("Saved queries");
        let mut saved_actions = Vec::new();
        for sq in saved_queries {
            let label = sq.title.clone();
            saved_actions.push(PaletteCommand::OpenSavedQuery(sq));
            saved_group = saved_group.item(
                CommandItem::new()
                    .label(label.clone())
                    .icon(Icon::new(LucideIcon::Bookmark).xsmall())
                    .keywords([label, "saved".into()]),
            );
        }
        sections.push((saved_group, saved_actions));
    }

    // 5. Built-in Commands
    let mut cmd_group = CommandGroup::new().label("Commands");
    let mut cmd_actions = Vec::new();
    let builtins: &[(&str, LucideIcon, Box<dyn gpui_kit::Action>, PaletteCommand)] = &[
        (
            "New query tab",
            LucideIcon::Terminal,
            Box::new(NewQueryTab),
            PaletteCommand::NewQueryTab,
        ),
        (
            "Settings…",
            LucideIcon::Settings2,
            Box::new(OpenSettings),
            PaletteCommand::OpenSettings,
        ),
        (
            "Check for Updates…",
            LucideIcon::Download,
            Box::new(CheckForUpdates),
            PaletteCommand::CheckForUpdates,
        ),
        (
            "Copy MCP server config",
            LucideIcon::Copy,
            Box::new(CopyMcpConfig),
            PaletteCommand::CopyMcpConfig,
        ),
        (
            "Toggle readonly lock",
            LucideIcon::Lock,
            Box::new(ToggleReadOnly),
            PaletteCommand::ToggleReadOnly,
        ),
        (
            "Toggle sidebar",
            LucideIcon::PanelLeft,
            Box::new(ToggleSidebar),
            PaletteCommand::ToggleSidebar,
        ),
        (
            "Toggle inspector",
            LucideIcon::PanelRight,
            Box::new(ToggleInspector),
            PaletteCommand::ToggleInspector,
        ),
        (
            "Toggle light/dark theme",
            LucideIcon::Sun,
            Box::new(ToggleTheme),
            PaletteCommand::ToggleTheme,
        ),
        (
            "Refresh schema",
            LucideIcon::RefreshCw,
            Box::new(RefreshSchema),
            PaletteCommand::RefreshSchema,
        ),
    ];
    for (label, icon, action, kind) in builtins {
        cmd_actions.push(kind.clone());
        cmd_group = cmd_group.item(
            CommandItem::new()
                .label(*label)
                .icon(Icon::new(*icon).xsmall())
                .action(action.boxed_clone()),
        );
    }
    sections.push((cmd_group, cmd_actions));

    let groups: Vec<CommandGroup> = sections.iter().map(|(g, _)| g.clone()).collect();
    let grouped_actions: Vec<Vec<PaletteCommand>> = sections.into_iter().map(|(_, a)| a).collect();

    command_state.update(cx, |s, cx| {
        s.set_query("", window, cx);
        s.focus(window, cx);
    });

    window.open_dialog(cx, move |dialog, _, cx| {
        let mapped = grouped_actions.clone();
        let cb = on_select.clone();

        let mut cmd = Command::new(&command_state)
            .placeholder("Jump to table, draft, connection, or command…")
            .bordered(false)
            .max_h(gpui_kit::px(360.0));
        for g in groups.clone() {
            cmd = cmd.group(g);
        }
        cmd = cmd
            .empty(|_, _, _| {
                render_empty_state(
                    "No matching commands",
                    Some("Try a table name, connection, draft, or action."),
                )
            })
            .on_confirm(move |ix, window, cx| {
                if let Some(choice) = mapped.get(ix.section).and_then(|g| g.get(ix.row)).cloned() {
                    window.close_dialog(cx);
                    cb(choice, window, cx);
                }
            })
            .on_cancel(|window, cx| {
                window.close_dialog(cx);
            });

        dialog
            .close_button(false)
            .width(gpui_kit::px(560.0))
            .margin_top(gpui_kit::px(64.0))
            .child(
                gpui_kit::div()
                    .w_full()
                    .rounded(cx.theme().radius)
                    .overflow_hidden()
                    .child(cmd),
            )
    });
}
