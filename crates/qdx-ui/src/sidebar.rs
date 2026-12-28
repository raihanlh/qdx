use std::collections::{BTreeMap, HashMap};

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    list::ListItem,
    menu::{ContextMenuExt as _, PopupMenuItem},
    popover::Popover,
    scroll::ScrollableElement as _,
    spinner::Spinner,
    tree::{TreeEntry, TreeItem, TreeState, tree},
    v_flex,
};
use gpui_kit::{
    Anchor, AppContext as _, Context, Entity, EventEmitter, FontWeight, InteractiveElement as _,
    IntoElement, MouseButton, ParentElement as _, Render, SharedString, StyleRefinement,
    Styled as _, Subscription, Window, div, prelude::FluentBuilder as _, px, relative, rems, svg,
};
use qdx_core::{
    ConnectionProfile, ContainerKind, DriverKind, EnvironmentTag, QueryDraft, SchemaTree,
    driver_catalog,
};

use crate::model::{AsyncState, ConnectionStatus};
use crate::results_grid::render_empty_state;
use crate::runtime::{ConnectionGroupBy, ConnectionSortBy};

#[derive(Debug, Clone)]
pub enum SidebarEvent {
    SelectProfile(String),
    SelectDatabase(String),
    ToggleShowAllDatabases(String),
    EditProfile(String),
    TestProfile(String),
    DuplicateProfile(String),
    MoveProfileToWorkspace(String),
    DuplicateProfileToWorkspace(String),
    CopyProfileInfo(String),
    RemoveProfile(String),
    OpenNewConnection,
    ToggleReadOnly(String),
    OpenContainerBrowse {
        namespace: String,
        container: String,
    },
    OpenContainerQuery {
        namespace: String,
        container: String,
    },
    OpenDraft(String),
    OpenImportDbeaver,
    RefreshSchema,
    SyncRemotes,
    ListPrefsChanged {
        group_by: ConnectionGroupBy,
        sort_by: ConnectionSortBy,
        sort_desc: bool,
    },
}

/// Infers a logical project name by stripping common environment or driver suffixes.
#[must_use]
pub fn infer_connection_project(name: &str) -> String {
    const SUFFIXES: &[&str] = &[
        "-development",
        "_development",
        "-production",
        "_production",
        "-staging",
        "_staging",
        "-postgres",
        "_postgres",
        "-mongodb",
        "_mongodb",
        "-mongo",
        "_mongo",
        "-local",
        "_local",
        "-prod",
        "_prod",
        "-stg",
        "_stg",
        "-dev",
        "_dev",
        "-uat",
        "_uat",
        "-pg",
        "_pg",
        "-qa",
        "_qa",
    ];
    let mut cur = name.trim();
    loop {
        let lower = cur.to_ascii_lowercase();
        let mut matched = false;
        for suf in SUFFIXES {
            if lower.ends_with(suf) && cur.len() > suf.len() {
                cur = cur[..cur.len() - suf.len()].trim_end_matches(['-', '_', ' ']);
                matched = true;
                break;
            }
        }
        if !matched {
            break;
        }
    }
    let lower_final = cur.to_ascii_lowercase();
    if cur.is_empty()
        || matches!(
            lower_final.as_str(),
            "local"
                | "dev"
                | "development"
                | "staging"
                | "stg"
                | "prod"
                | "production"
                | "postgres"
                | "mongo"
        )
    {
        "General".to_string()
    } else {
        cur.to_string()
    }
}

/// Filters, sorts, and groups connection profiles for the searchable connection switcher.
#[must_use]
pub fn organize_connections(
    profiles: &[ConnectionProfile],
    search: &str,
    group_by: ConnectionGroupBy,
    sort_by: ConnectionSortBy,
    sort_desc: bool,
) -> Vec<(Option<String>, Vec<ConnectionProfile>)> {
    let q = search.trim().to_ascii_lowercase();
    let mut filtered: Vec<ConnectionProfile> = profiles
        .iter()
        .filter(|p| {
            if q.is_empty() {
                return true;
            }
            let project = infer_connection_project(&p.name).to_ascii_lowercase();
            let driver = p.driver.display_name().to_ascii_lowercase();
            let env = p.env.to_string().to_ascii_lowercase();
            let env_display = p.env.display_name().to_ascii_lowercase();
            let host = p.host.to_ascii_lowercase();
            let db = p.database.as_deref().unwrap_or("").to_ascii_lowercase();
            p.name.to_ascii_lowercase().contains(&q)
                || project.contains(&q)
                || driver.contains(&q)
                || env.contains(&q)
                || env_display.contains(&q)
                || host.contains(&q)
                || db.contains(&q)
        })
        .cloned()
        .collect();

    filtered.sort_by(|a, b| {
        let ord = match sort_by {
            ConnectionSortBy::Name => a
                .name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase()),
            ConnectionSortBy::Environment => env_rank(a.env).cmp(&env_rank(b.env)),
            ConnectionSortBy::DatabaseType => a.driver.display_name().cmp(b.driver.display_name()),
            ConnectionSortBy::Host => a
                .host
                .to_ascii_lowercase()
                .cmp(&b.host.to_ascii_lowercase())
                .then_with(|| a.port.cmp(&b.port)),
            ConnectionSortBy::Recent => a.updated_at.cmp(&b.updated_at),
        };
        let ord = if sort_desc { ord.reverse() } else { ord };
        ord.then_with(|| {
            a.name
                .to_ascii_lowercase()
                .cmp(&b.name.to_ascii_lowercase())
        })
    });

    if matches!(group_by, ConnectionGroupBy::None) {
        return vec![(None, filtered)];
    }

    let mut buckets: BTreeMap<(u8, String), Vec<ConnectionProfile>> = BTreeMap::new();
    for p in filtered {
        let key = match group_by {
            ConnectionGroupBy::None => (0, String::new()),
            ConnectionGroupBy::Project => {
                let proj = infer_connection_project(&p.name);
                let rank = if proj == "General" { 1 } else { 0 };
                (rank, proj)
            }
            ConnectionGroupBy::DatabaseType => (0, p.driver.display_name().to_string()),
            ConnectionGroupBy::Environment => (env_rank(p.env), p.env.display_name().to_string()),
            ConnectionGroupBy::Access => {
                if p.readonly {
                    (1, "Read-only".to_string())
                } else {
                    (0, "Read/Write".to_string())
                }
            }
            ConnectionGroupBy::Remote => match &p.remote {
                Some(origin) => (1, format!("Remote · {}", origin.remote_name)),
                None => (0, "Local".to_string()),
            },
        };
        buckets.entry(key).or_default().push(p);
    }

    buckets
        .into_iter()
        .map(|((_, label), items)| (Some(label), items))
        .collect()
}

fn env_rank(env: EnvironmentTag) -> u8 {
    match env {
        EnvironmentTag::Local => 0,
        EnvironmentTag::Development => 1,
        EnvironmentTag::Staging => 2,
        EnvironmentTag::Prod => 3,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionErrorSummary {
    pub title: String,
    pub guidance: String,
    pub raw_details: String,
}

/// Converts verbose driver/topology errors into a concise user-facing summary plus guidance.
#[must_use]
pub fn summarize_connection_error(
    raw: &str,
    profile: Option<&ConnectionProfile>,
) -> ConnectionErrorSummary {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let driver_name = profile.map_or("Database", |p| p.driver.display_name());
    let endpoint = profile.map_or_else(String::new, |p| match p.port {
        Some(port) => format!("{}:{port}", p.host),
        None => p.host.clone(),
    });
    let is_local = profile.is_some_and(|p| {
        matches!(p.env, EnvironmentTag::Local)
            || matches!(p.host.as_str(), "127.0.0.1" | "localhost" | "::1")
    });

    let (title, guidance) = if lower.contains("connection refused")
        || lower.contains("os error 61")
        || lower.contains("econnrefused")
    {
        let title = if endpoint.is_empty() {
            format!("Cannot reach {driver_name}")
        } else {
            format!("Cannot reach {driver_name} at {endpoint}")
        };
        let guidance = if is_local {
            format!(
                "The server refused the connection. Start the local {driver_name} service or Docker container, then click Retry."
            )
        } else {
            format!(
                "The host refused the connection. Check that {driver_name} is running and reachable from this network, then click Retry."
            )
        };
        (title, guidance)
    } else if lower.contains("server selection timeout")
        || lower.contains("timed out")
        || lower.contains("timeout")
    {
        let title = format!("Timed out connecting to {driver_name}");
        let guidance = if endpoint.is_empty() {
            "The server did not respond in time. Verify host/port and network reachability, then click Retry.".to_string()
        } else {
            format!(
                "No response from {endpoint}. Verify the server is running and accessible, then click Retry."
            )
        };
        (title, guidance)
    } else if lower.contains("authentication failed")
        || lower.contains("password authentication")
        || lower.contains("auth failed")
        || lower.contains("unauthorized")
    {
        (
            format!("{driver_name} authentication failed"),
            "Verify your username and password in the connection settings, then click Retry."
                .to_string(),
        )
    } else if lower.contains("tls") || lower.contains("ssl") || lower.contains("certificate") {
        (
            format!("{driver_name} TLS handshake failed"),
            "Try adjusting the TLS mode (e.g. Prefer or Disable for local development) in the connection profile.".to_string(),
        )
    } else if lower.contains("does not exist") && lower.contains("database") {
        (
            "Target database does not exist".to_string(),
            "Verify the database name configured on this connection profile.".to_string(),
        )
    } else {
        let first_line = trimmed
            .lines()
            .next()
            .unwrap_or("Unable to connect")
            .chars()
            .take(120)
            .collect::<String>();
        (
            format!("{driver_name} connection error"),
            if first_line.is_empty() {
                "Unable to inspect schema. Click Retry to try again.".to_string()
            } else {
                first_line
            },
        )
    };

    ConnectionErrorSummary {
        title,
        guidance,
        raw_details: trimmed.to_string(),
    }
}

pub(crate) fn env_badge_colors(
    env: EnvironmentTag,
    cx: &gpui_kit::App,
) -> (gpui_kit::Hsla, gpui_kit::Hsla, gpui_kit::Hsla) {
    match env {
        EnvironmentTag::Local => (
            cx.theme().success.opacity(0.12),
            cx.theme().success.opacity(0.28),
            cx.theme().success_foreground,
        ),
        EnvironmentTag::Development => (
            cx.theme().info.opacity(0.14),
            cx.theme().info.opacity(0.30),
            cx.theme().info_foreground,
        ),
        EnvironmentTag::Staging => (
            cx.theme().warning.opacity(0.14),
            cx.theme().warning.opacity(0.30),
            cx.theme().warning_foreground,
        ),
        EnvironmentTag::Prod => (
            cx.theme().danger.opacity(0.14),
            cx.theme().danger.opacity(0.30),
            cx.theme().danger_foreground,
        ),
    }
}

pub(crate) fn render_env_badge(env: EnvironmentTag, cx: &gpui_kit::App) -> gpui_kit::AnyElement {
    let (bg, border, fg) = env_badge_colors(env, cx);
    div()
        .px_1p5()
        .py_0p5()
        .rounded(cx.theme().radius)
        .border_1()
        .border_color(border)
        .bg(bg)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .flex_shrink_0()
        .child(env.display_name())
        .into_any_element()
}

pub(crate) fn render_connection_status_dot(
    status: &ConnectionStatus,
    cx: &gpui_kit::App,
) -> gpui_kit::AnyElement {
    match status {
        ConnectionStatus::Connected => div()
            .size_2()
            .rounded_full()
            .flex_shrink_0()
            .bg(cx.theme().success)
            .into_any_element(),
        ConnectionStatus::Connecting => div()
            .size_2()
            .rounded_full()
            .flex_shrink_0()
            .bg(cx.theme().warning)
            .into_any_element(),
        ConnectionStatus::Error(_) => div()
            .size_2()
            .rounded_full()
            .flex_shrink_0()
            .bg(cx.theme().danger)
            .into_any_element(),
        ConnectionStatus::Disconnected => div()
            .size_2()
            .rounded_full()
            .flex_shrink_0()
            .border_1()
            .border_color(cx.theme().muted_foreground.opacity(0.55))
            .bg(cx.theme().muted_foreground.opacity(0.22))
            .into_any_element(),
    }
}

fn resolve_connection_status(
    statuses: &HashMap<String, ConnectionStatus>,
    active_profile: Option<&str>,
    schema_state: &AsyncState<SchemaTree>,
    profile: &ConnectionProfile,
) -> ConnectionStatus {
    if let Some(status) = statuses.get(&profile.name) {
        return status.clone();
    }
    if active_profile == Some(profile.name.as_str()) {
        return match schema_state {
            AsyncState::Loading => ConnectionStatus::Connecting,
            AsyncState::Loaded(_) => ConnectionStatus::Connected,
            AsyncState::Failed(err) => {
                ConnectionStatus::Error(summarize_connection_error(err, Some(profile)).title)
            }
            AsyncState::Idle => ConnectionStatus::Disconnected,
        };
    }
    ConnectionStatus::Disconnected
}

/// Left Sidebar (`240px` default, `180px–420px`) holding connection switcher,
/// quick schema filter, unified schema tree, and pending MCP drafts.
pub struct SidebarView {
    profiles: Vec<ConnectionProfile>,
    active_profile: Option<String>,
    connection_statuses: HashMap<String, ConnectionStatus>,
    active_database: Option<String>,
    available_databases: Vec<String>,
    driver_version: Option<String>,
    schema_state: AsyncState<SchemaTree>,
    pending_drafts: Vec<QueryDraft>,
    error_details_expanded: bool,
    last_placeholder_driver: Option<DriverKind>,
    switcher_open: bool,
    context_menu_profile: Option<String>,
    db_switcher_open: bool,
    group_by: ConnectionGroupBy,
    sort_by: ConnectionSortBy,
    sort_desc: bool,
    switcher_search_input: Entity<InputState>,
    db_search_input: Entity<InputState>,
    filter_input: Entity<InputState>,
    tree_state: Entity<TreeState>,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<SidebarEvent> for SidebarView {}

impl SidebarView {
    pub fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let switcher_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Search connections…"));
        let db_search_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter databases…"));
        let filter_input = cx.new(|cx| InputState::new(window, cx).placeholder("Filter tables…"));
        let tree_state = cx.new(|cx| TreeState::new(cx));

        let search_sub = cx.subscribe_in(&switcher_search_input, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        let db_search_sub = cx.subscribe_in(&db_search_input, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        let filter_sub = cx.subscribe_in(&filter_input, window, |this, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                this.rebuild_tree(cx);
                cx.notify();
            }
        });

        Self {
            profiles: Vec::new(),
            active_profile: None,
            connection_statuses: HashMap::new(),
            active_database: None,
            available_databases: Vec::new(),
            driver_version: None,
            schema_state: AsyncState::Idle,
            pending_drafts: Vec::new(),
            error_details_expanded: false,
            last_placeholder_driver: None,
            switcher_open: false,
            context_menu_profile: None,
            db_switcher_open: false,
            group_by: ConnectionGroupBy::None,
            sort_by: ConnectionSortBy::Name,
            sort_desc: false,
            switcher_search_input,
            db_search_input,
            filter_input,
            tree_state,
            _subscriptions: vec![search_sub, db_search_sub, filter_sub],
        }
    }

    pub fn set_list_prefs(
        &mut self,
        group_by: ConnectionGroupBy,
        sort_by: ConnectionSortBy,
        sort_desc: bool,
        cx: &mut Context<Self>,
    ) {
        self.group_by = group_by;
        self.sort_by = sort_by;
        self.sort_desc = sort_desc;
        cx.notify();
    }

    pub fn set_profiles(
        &mut self,
        profiles: Vec<ConnectionProfile>,
        active: Option<String>,
        cx: &mut Context<Self>,
    ) {
        if self.active_profile != active {
            self.error_details_expanded = false;
            self.db_switcher_open = false;
            self.context_menu_profile = None;
        }
        self.profiles = profiles;
        self.active_profile = active;
        cx.notify();
    }

    pub fn set_database_state(
        &mut self,
        active_database: Option<String>,
        available_databases: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        self.active_database = active_database;
        self.available_databases = available_databases;
        cx.notify();
    }

    pub fn set_driver_version(&mut self, version: Option<String>, cx: &mut Context<Self>) {
        self.driver_version = version;
        cx.notify();
    }

    pub fn set_schema_state(&mut self, state: AsyncState<SchemaTree>, cx: &mut Context<Self>) {
        if !matches!(state, AsyncState::Failed(_)) {
            self.error_details_expanded = false;
        }
        self.schema_state = state;
        self.rebuild_tree(cx);
        cx.notify();
    }

    pub fn set_connection_statuses(
        &mut self,
        statuses: HashMap<String, ConnectionStatus>,
        cx: &mut Context<Self>,
    ) {
        self.connection_statuses = statuses;
        cx.notify();
    }

    fn connection_status_for(&self, profile: &ConnectionProfile) -> ConnectionStatus {
        resolve_connection_status(
            &self.connection_statuses,
            self.active_profile.as_deref(),
            &self.schema_state,
            profile,
        )
    }

    pub fn set_pending_drafts(&mut self, drafts: Vec<QueryDraft>, cx: &mut Context<Self>) {
        self.pending_drafts = drafts;
        cx.notify();
    }

    fn rebuild_tree(&mut self, cx: &mut Context<Self>) {
        let query = self
            .filter_input
            .read(cx)
            .value()
            .trim()
            .to_ascii_lowercase();
        let items = match &self.schema_state {
            AsyncState::Loaded(schema) => schema
                .namespaces
                .iter()
                .filter_map(|ns| {
                    let children: Vec<TreeItem> = ns
                        .containers
                        .iter()
                        .filter(|c| {
                            query.is_empty()
                                || c.name.to_ascii_lowercase().contains(&query)
                                || ns.name.to_ascii_lowercase().contains(&query)
                        })
                        .map(|c| {
                            let badge = c
                                .estimated_rows
                                .map_or_else(String::new, |r| format!(" ({r})"));
                            let id = format!("container:{}:{}:{}", ns.name, c.name, c.kind.label());
                            TreeItem::new(id, format!("{}{badge}", c.name))
                        })
                        .collect();

                    if children.is_empty() && !query.is_empty() {
                        None
                    } else {
                        Some(
                            TreeItem::new(format!("ns:{}", ns.name), ns.name.clone())
                                .expanded(true)
                                .children(children),
                        )
                    }
                })
                .collect(),
            _ => Vec::new(),
        };

        self.tree_state.update(cx, |state, cx| {
            state.set_items(items, cx);
        });
    }

    fn render_connection_row_context_menu(
        profile: &ConnectionProfile,
        is_current: bool,
        view: Entity<Self>,
        outer_popover: Entity<gpui_kit::component::popover::PopoverState>,
        ctx_popover: Entity<gpui_kit::component::popover::PopoverState>,
        cx: &gpui_kit::App,
    ) -> gpui_kit::AnyElement {
        let name = profile.name.clone();
        let name_ref = &profile.name;
        let is_remote = profile.is_remote();
        let readonly = profile.readonly;
        let show_all = profile.show_all_databases;
        let danger_fg = cx.theme().danger;
        let primary_fg = cx.theme().primary;
        let muted_fg = cx.theme().muted_foreground;
        let warning_fg = cx.theme().warning;

        let make_row_btn = |id_prefix: &str,
                            icon: LucideIcon,
                            icon_color: gpui_kit::Hsla,
                            label: &str,
                            label_color: gpui_kit::Hsla,
                            trailing_check: bool| {
            Button::new(SharedString::from(format!("{id_prefix}-{name_ref}")))
                .ghost()
                .small()
                .w_full()
                .child(
                    h_flex()
                        .flex_1()
                        .w_full()
                        .min_w_0()
                        .items_center()
                        .justify_between()
                        .gap_2()
                        .child(
                            h_flex()
                                .flex_1()
                                .min_w_0()
                                .items_center()
                                .gap_2()
                                .child(Icon::new(icon).xsmall().text_color(icon_color))
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(label_color)
                                        .truncate()
                                        .child(label.to_string()),
                                ),
                        )
                        .when(trailing_check, |r| {
                            r.child(Icon::new(LucideIcon::Check).xsmall().text_color(primary_fg))
                        }),
                )
        };

        let fg = cx.theme().foreground;
        let divider = |cx: &gpui_kit::App| div().my_1().h(px(1.0)).w_full().bg(cx.theme().border);

        v_flex()
            .w(px(216.0))
            .gap_0p5()
            .child(
                div()
                    .px_2()
                    .py_1()
                    .text_xs()
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(muted_fg)
                    .truncate()
                    .child(name.clone()),
            )
            .child({
                let n = name.clone();
                let v = view.clone();
                let op = outer_popover.clone();
                let cp = ctx_popover.clone();
                make_row_btn(
                    "conn-ctx-connect",
                    if is_current {
                        LucideIcon::RefreshCw
                    } else {
                        LucideIcon::Plug
                    },
                    fg,
                    if is_current { "Reconnect" } else { "Connect" },
                    fg,
                    false,
                )
                .on_click(move |_, window, cx| {
                    cp.update(cx, |st, cx| st.dismiss(window, cx));
                    op.update(cx, |st, cx| st.dismiss(window, cx));
                    v.update(cx, |this, cx| {
                        this.context_menu_profile = None;
                        this.switcher_open = false;
                        if is_current {
                            cx.emit(SidebarEvent::RefreshSchema);
                        } else {
                            cx.emit(SidebarEvent::SelectProfile(n.clone()));
                        }
                    });
                })
            })
            .when(!is_remote, |col| {
                let n = name.clone();
                let v = view.clone();
                let op = outer_popover.clone();
                let cp = ctx_popover.clone();
                col.child(
                    make_row_btn(
                        "conn-ctx-edit",
                        LucideIcon::Pencil,
                        fg,
                        "Edit connection…",
                        fg,
                        false,
                    )
                    .on_click(move |_, window, cx| {
                        cp.update(cx, |st, cx| st.dismiss(window, cx));
                        op.update(cx, |st, cx| st.dismiss(window, cx));
                        v.update(cx, |this, cx| {
                            this.context_menu_profile = None;
                            this.switcher_open = false;
                            cx.emit(SidebarEvent::EditProfile(n.clone()));
                        });
                    }),
                )
            })
            .child({
                let n = name.clone();
                let v = view.clone();
                let op = outer_popover.clone();
                let cp = ctx_popover.clone();
                make_row_btn(
                    "conn-ctx-test",
                    LucideIcon::Activity,
                    fg,
                    "Test connection",
                    fg,
                    false,
                )
                .on_click(move |_, window, cx| {
                    cp.update(cx, |st, cx| st.dismiss(window, cx));
                    op.update(cx, |st, cx| st.dismiss(window, cx));
                    v.update(cx, |this, cx| {
                        this.context_menu_profile = None;
                        this.switcher_open = false;
                        cx.emit(SidebarEvent::TestProfile(n.clone()));
                    });
                })
            })
            .when(is_remote, |col| {
                let v = view.clone();
                let op = outer_popover.clone();
                let cp = ctx_popover.clone();
                col.child(
                    make_row_btn(
                        "conn-ctx-sync-remotes",
                        LucideIcon::RefreshCw,
                        primary_fg,
                        "Refresh remote connections",
                        fg,
                        false,
                    )
                    .on_click(move |_, window, cx| {
                        cp.update(cx, |st, cx| st.dismiss(window, cx));
                        op.update(cx, |st, cx| st.dismiss(window, cx));
                        v.update(cx, |this, cx| {
                            this.context_menu_profile = None;
                            this.switcher_open = false;
                            cx.emit(SidebarEvent::SyncRemotes);
                        });
                    }),
                )
            })
            .when(!is_remote, |col| {
                let n_ro = name.clone();
                let v_ro = view.clone();
                let op_ro = outer_popover.clone();
                let cp_ro = ctx_popover.clone();
                let n_db = name.clone();
                let v_db = view.clone();
                let op_db = outer_popover.clone();
                let cp_db = ctx_popover.clone();
                let n_dup = name.clone();
                let v_dup = view.clone();
                let op_dup = outer_popover.clone();
                let cp_dup = ctx_popover.clone();
                let n_mv_ws = name.clone();
                let v_mv_ws = view.clone();
                let op_mv_ws = outer_popover.clone();
                let cp_mv_ws = ctx_popover.clone();
                let n_dup_ws = name.clone();
                let v_dup_ws = view.clone();
                let op_dup_ws = outer_popover.clone();
                let cp_dup_ws = ctx_popover.clone();
                col.child(divider(cx))
                    .child(
                        make_row_btn(
                            "conn-ctx-readonly",
                            if readonly {
                                LucideIcon::LockOpen
                            } else {
                                LucideIcon::Lock
                            },
                            if readonly { warning_fg } else { fg },
                            if readonly {
                                "Unlock writes"
                            } else {
                                "Lock readonly"
                            },
                            fg,
                            false,
                        )
                        .on_click(move |_, window, cx| {
                            cp_ro.update(cx, |st, cx| st.dismiss(window, cx));
                            op_ro.update(cx, |st, cx| st.dismiss(window, cx));
                            v_ro.update(cx, |this, cx| {
                                this.context_menu_profile = None;
                                this.switcher_open = false;
                                cx.emit(SidebarEvent::ToggleReadOnly(n_ro.clone()));
                            });
                        }),
                    )
                    .child(
                        make_row_btn(
                            "conn-ctx-all-dbs",
                            LucideIcon::Database,
                            if show_all { primary_fg } else { fg },
                            "Show all databases",
                            fg,
                            show_all,
                        )
                        .on_click(move |_, window, cx| {
                            cp_db.update(cx, |st, cx| st.dismiss(window, cx));
                            op_db.update(cx, |st, cx| st.dismiss(window, cx));
                            v_db.update(cx, |this, cx| {
                                this.context_menu_profile = None;
                                this.switcher_open = false;
                                cx.emit(SidebarEvent::ToggleShowAllDatabases(n_db.clone()));
                            });
                        }),
                    )
                    .child(divider(cx))
                    .child(
                        make_row_btn(
                            "conn-ctx-duplicate",
                            LucideIcon::Files,
                            fg,
                            "Duplicate",
                            fg,
                            false,
                        )
                        .on_click(move |_, window, cx| {
                            cp_dup.update(cx, |st, cx| st.dismiss(window, cx));
                            op_dup.update(cx, |st, cx| st.dismiss(window, cx));
                            v_dup.update(cx, |this, cx| {
                                this.context_menu_profile = None;
                                this.switcher_open = false;
                                cx.emit(SidebarEvent::DuplicateProfile(n_dup.clone()));
                            });
                        }),
                    )
                    .child(
                        make_row_btn(
                            "conn-ctx-move-workspace",
                            LucideIcon::ArrowUpRight,
                            fg,
                            "Move to workspace…",
                            fg,
                            false,
                        )
                        .on_click(move |_, window, cx| {
                            cp_mv_ws.update(cx, |st, cx| st.dismiss(window, cx));
                            op_mv_ws.update(cx, |st, cx| st.dismiss(window, cx));
                            v_mv_ws.update(cx, |this, cx| {
                                this.context_menu_profile = None;
                                this.switcher_open = false;
                                cx.emit(SidebarEvent::MoveProfileToWorkspace(n_mv_ws.clone()));
                            });
                        }),
                    )
                    .child(
                        make_row_btn(
                            "conn-ctx-dup-workspace",
                            LucideIcon::Files,
                            fg,
                            "Duplicate to workspace…",
                            fg,
                            false,
                        )
                        .on_click(move |_, window, cx| {
                            cp_dup_ws.update(cx, |st, cx| st.dismiss(window, cx));
                            op_dup_ws.update(cx, |st, cx| st.dismiss(window, cx));
                            v_dup_ws.update(cx, |this, cx| {
                                this.context_menu_profile = None;
                                this.switcher_open = false;
                                cx.emit(SidebarEvent::DuplicateProfileToWorkspace(
                                    n_dup_ws.clone(),
                                ));
                            });
                        }),
                    )
            })
            .child({
                let n = name.clone();
                let v = view.clone();
                let op = outer_popover.clone();
                let cp = ctx_popover.clone();
                make_row_btn(
                    "conn-ctx-copy",
                    LucideIcon::Copy,
                    fg,
                    "Copy connection info",
                    fg,
                    false,
                )
                .on_click(move |_, window, cx| {
                    cp.update(cx, |st, cx| st.dismiss(window, cx));
                    op.update(cx, |st, cx| st.dismiss(window, cx));
                    v.update(cx, |this, cx| {
                        this.context_menu_profile = None;
                        this.switcher_open = false;
                        cx.emit(SidebarEvent::CopyProfileInfo(n.clone()));
                    });
                })
            })
            .when(!is_remote, |col| {
                let n = name;
                let v = view;
                let op = outer_popover;
                let cp = ctx_popover;
                col.child(divider(cx)).child(
                    make_row_btn(
                        "conn-ctx-remove",
                        LucideIcon::Trash,
                        danger_fg,
                        "Remove connection…",
                        danger_fg,
                        false,
                    )
                    .on_click(move |_, window, cx| {
                        cp.update(cx, |st, cx| st.dismiss(window, cx));
                        op.update(cx, |st, cx| st.dismiss(window, cx));
                        v.update(cx, |this, cx| {
                            this.context_menu_profile = None;
                            this.switcher_open = false;
                            cx.emit(SidebarEvent::RemoveProfile(n.clone()));
                        });
                    }),
                )
            })
            .into_any_element()
    }

    fn active_profile_obj(&self) -> Option<&ConnectionProfile> {
        let name = self.active_profile.as_deref()?;
        self.profiles.iter().find(|p| p.name == name)
    }

    fn driver_svg_for(kind: DriverKind) -> &'static str {
        driver_catalog()
            .iter()
            .find(|d| d.driver_kind == Some(kind))
            .map_or("drivers/postgres.svg", |d| d.svg_asset_path)
    }

    fn render_tree_item(
        view: Entity<Self>,
        _ix: usize,
        entry: &TreeEntry,
        selected: bool,
        _window: &mut Window,
        cx: &mut gpui_kit::App,
    ) -> ListItem {
        let id_str = entry.item().id.to_string();
        let label = entry.item().label.clone();

        if let Some(rest) = id_str.strip_prefix("container:") {
            let parts: Vec<&str> = rest.splitn(3, ':').collect();
            let ns = parts.first().copied().unwrap_or("").to_string();
            let container = parts.get(1).copied().unwrap_or("").to_string();
            let kind = parts.get(2).copied().unwrap_or("table");

            let icon_name = match kind {
                "collection" => LucideIcon::Braces,
                "view" | "matview" => LucideIcon::Eye,
                "prefix" => LucideIcon::Tag,
                _ => LucideIcon::Table,
            };

            let row_count = label
                .strip_prefix(&container)
                .and_then(|tail| tail.trim().strip_prefix('('))
                .and_then(|tail| tail.strip_suffix(')'))
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .map(str::to_string);

            let display_name = if row_count.is_some() {
                SharedString::from(container.clone())
            } else {
                label
            };

            let view_click = view.clone();
            let ns_click = ns.clone();
            let cont_click = container.clone();

            let view_query = view.clone();
            let ns_query = ns.clone();
            let cont_query = container.clone();

            let muted_fg = cx.theme().muted_foreground;

            ListItem::new(SharedString::from(id_str.clone()))
                .px_2()
                .selected(selected)
                .child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .overflow_hidden()
                        .items_center()
                        .gap_1p5()
                        .pl_4()
                        .child(
                            Icon::new(icon_name)
                                .xsmall()
                                .flex_shrink_0()
                                .text_color(muted_fg),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .text_xs()
                                .truncate()
                                .child(display_name),
                        )
                        .when_some(row_count, |row, count| {
                            row.child(
                                div()
                                    .flex_shrink_0()
                                    .text_xs()
                                    .text_color(muted_fg)
                                    .child(count),
                            )
                        })
                        .child(
                            Button::new(SharedString::from(format!(
                                "open-query-{ns_query}-{cont_query}"
                            )))
                            .ghost()
                            .xsmall()
                            .flex_shrink_0()
                            .icon(
                                Icon::new(LucideIcon::ArrowUpRight)
                                    .xsmall()
                                    .text_color(muted_fg),
                            )
                            .tooltip("Open in query")
                            .on_click(move |_, _, cx| {
                                view_query.update(cx, |_, cx| {
                                    cx.emit(SidebarEvent::OpenContainerQuery {
                                        namespace: ns_query.clone(),
                                        container: cont_query.clone(),
                                    });
                                });
                            }),
                        ),
                )
                .on_click(move |_, _, cx| {
                    view_click.update(cx, |_, cx| {
                        cx.emit(SidebarEvent::OpenContainerBrowse {
                            namespace: ns_click.clone(),
                            container: cont_click.clone(),
                        });
                    });
                })
        } else {
            let chevron = if entry.is_expanded() {
                LucideIcon::ChevronDown
            } else {
                LucideIcon::ChevronRight
            };
            ListItem::new(SharedString::from(id_str))
                .px_2()
                .selected(selected)
                .child(
                    h_flex()
                        .w_full()
                        .min_w_0()
                        .overflow_hidden()
                        .gap_1()
                        .items_center()
                        .child(
                            Icon::new(chevron)
                                .xsmall()
                                .flex_shrink_0()
                                .text_color(cx.theme().muted_foreground),
                        )
                        .child(
                            Icon::new(LucideIcon::Folder)
                                .xsmall()
                                .flex_shrink_0()
                                .text_color(cx.theme().muted_foreground),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .overflow_hidden()
                                .truncate()
                                .text_xs()
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(cx.theme().sidebar_foreground)
                                .child(label),
                        ),
                )
        }
    }
}

impl Render for SidebarView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let active = self.active_profile_obj().cloned();
        if let Some(prof) = active.as_ref()
            && self.last_placeholder_driver != Some(prof.driver)
        {
            self.last_placeholder_driver = Some(prof.driver);
            let placeholder = match prof.driver {
                DriverKind::Postgres
                | DriverKind::Sqlite
                | DriverKind::ClickHouse
                | DriverKind::Mysql
                | DriverKind::MariaDb
                | DriverKind::DuckDb => "Filter tables…",
                DriverKind::Mongo => "Filter collections…",
                DriverKind::Redis => "Filter key prefixes…",
            };
            self.filter_input.update(cx, |input, cx| {
                input.set_placeholder(placeholder, window, cx);
            });
        }
        let view_entity = cx.entity();

        v_flex()
            .size_full()
            .bg(cx.theme().sidebar)
            .text_color(cx.theme().sidebar_foreground)
            .border_r_1()
            .border_color(cx.theme().sidebar_border)
            .child(
                // Connection header + `+` button
                h_flex()
                    .justify_between()
                    .items_center()
                    .px_3()
                    .py_2()
                    .border_b_1()
                    .border_color(cx.theme().sidebar_border)
                    .bg(cx.theme().tab_bar)
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(cx.theme().muted_foreground)
                            .child("Connections"),
                    )
                    .child(
                        h_flex()
                            .gap_1()
                            .child(
                                Button::new("sidebar-refresh-schema")
                                    .ghost()
                                    .xsmall()
                                    .icon(Icon::new(LucideIcon::RefreshCw).xsmall())
                                    .tooltip("Refresh schema")
                                    .disabled(active.is_none())
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.emit(SidebarEvent::RefreshSchema);
                                    })),
                            )
                            .child(
                                Button::new("sidebar-new-connection")
                                    .ghost()
                                    .xsmall()
                                    .icon(Icon::new(LucideIcon::Plus).xsmall())
                                    .tooltip("New connection…")
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.emit(SidebarEvent::OpenNewConnection);
                                    })),
                            ),
                    ),
            )
            .when_some(active.as_ref(), |col, profile| {
                let active_status = self.connection_status_for(profile);
                let lock_icon = if profile.readonly {
                    LucideIcon::Lock
                } else {
                    LucideIcon::LockOpen
                };
                let profile_name = profile.name.clone();
                let view_for_menu = view_entity.clone();
                let search_input = self.switcher_search_input.clone();
                let version_text = self
                    .driver_version
                    .clone()
                    .unwrap_or_else(|| profile.driver.display_name().to_string());
                let endpoint_text = match profile.port {
                    Some(port) => format!("{}:{port}", profile.host),
                    None => profile.host.clone(),
                };
                let mut trigger_style = StyleRefinement::default();
                trigger_style.size.width = Some(relative(1.0).into());

                let active_ctx_view = view_entity.clone();
                let active_ctx_name = profile.name.clone();
                let active_ctx_readonly = profile.readonly;
                let active_ctx_show_all = profile.show_all_databases;
                let active_ctx_is_remote = profile.is_remote();

                col.child(
                    // Connection switcher popover + readonly lock + host/status metadata
                    v_flex()
                        .gap_1p5()
                        .px_2p5()
                        .py_2()
                        .border_b_1()
                        .border_color(cx.theme().sidebar_border)
                        .child(
                            h_flex()
                                .gap_1p5()
                                .items_center()
                                .child(
                                    div()
                                        .id("active-connection-ctx")
                                        .flex_1()
                                        .min_w_0()
                                        .context_menu(move |menu, _, _| {
                                            let n = active_ctx_name.clone();
                                            let v = active_ctx_view.clone();
                                            let v_rec = v.clone();
                                            let n_edit = n.clone();
                                            let v_edit = v.clone();
                                            let n_test = n.clone();
                                            let v_test = v.clone();
                                            let n_ro = n.clone();
                                            let v_ro = v.clone();
                                            let n_all = n.clone();
                                            let v_all = v.clone();
                                            let n_dup = n.clone();
                                            let v_dup = v.clone();
                                            let n_mv_ws = n.clone();
                                            let v_mv_ws = v.clone();
                                            let n_dup_ws = n.clone();
                                            let v_dup_ws = v.clone();
                                            let n_copy = n.clone();
                                            let v_copy = v.clone();
                                            let n_rem = n;
                                            let v_rem = v;
                                            menu.item(
                                                PopupMenuItem::new("Reconnect")
                                                    .icon(Icon::new(LucideIcon::RefreshCw).xsmall())
                                                    .on_click(move |_, _, cx| {
                                                        v_rec.update(cx, |_, cx| {
                                                            cx.emit(SidebarEvent::RefreshSchema);
                                                        });
                                                    }),
                                            )
                                            .item(
                                                PopupMenuItem::new("Edit connection…")
                                                    .icon(Icon::new(LucideIcon::Pencil).xsmall())
                                                    .on_click(move |_, _, cx| {
                                                        v_edit.update(cx, |_, cx| {
                                                            cx.emit(SidebarEvent::EditProfile(
                                                                n_edit.clone(),
                                                            ));
                                                        });
                                                    }),
                                            )
                                            .item(
                                                PopupMenuItem::new("Test connection")
                                                    .icon(Icon::new(LucideIcon::Activity).xsmall())
                                                    .on_click(move |_, _, cx| {
                                                        v_test.update(cx, |_, cx| {
                                                            cx.emit(SidebarEvent::TestProfile(
                                                                n_test.clone(),
                                                            ));
                                                        });
                                                    }),
                                            )
                                            .separator()
                                            .item(
                                                PopupMenuItem::new(if active_ctx_readonly {
                                                    "Unlock writes"
                                                } else {
                                                    "Lock readonly"
                                                })
                                                .icon(
                                                    Icon::new(if active_ctx_readonly {
                                                        LucideIcon::LockOpen
                                                    } else {
                                                        LucideIcon::Lock
                                                    })
                                                    .xsmall(),
                                                )
                                                .on_click(move |_, _, cx| {
                                                    v_ro.update(cx, |_, cx| {
                                                        cx.emit(SidebarEvent::ToggleReadOnly(
                                                            n_ro.clone(),
                                                        ));
                                                    });
                                                }),
                                            )
                                            .item(
                                                PopupMenuItem::new("Show all databases")
                                                    .icon(Icon::new(LucideIcon::Database).xsmall())
                                                    .checked(active_ctx_show_all)
                                                    .on_click(move |_, _, cx| {
                                                        v_all.update(cx, |_, cx| {
                                                            cx.emit(
                                                                SidebarEvent::ToggleShowAllDatabases(
                                                                    n_all.clone(),
                                                                ),
                                                            );
                                                        });
                                                    }),
                                            )
                                            .separator()
                                            .item(
                                                PopupMenuItem::new("Duplicate")
                                                    .icon(Icon::new(LucideIcon::Files).xsmall())
                                                    .on_click(move |_, _, cx| {
                                                        v_dup.update(cx, |_, cx| {
                                                            cx.emit(SidebarEvent::DuplicateProfile(
                                                                n_dup.clone(),
                                                            ));
                                                        });
                                                    }),
                                            )
                                            .when(!active_ctx_is_remote, |menu| {
                                                menu.item(
                                                    PopupMenuItem::new("Move to workspace…")
                                                        .icon(
                                                            Icon::new(LucideIcon::ArrowUpRight)
                                                                .xsmall(),
                                                        )
                                                        .on_click(move |_, _, cx| {
                                                            v_mv_ws.update(cx, |_, cx| {
                                                                cx.emit(
                                                                    SidebarEvent::MoveProfileToWorkspace(
                                                                        n_mv_ws.clone(),
                                                                    ),
                                                                );
                                                            });
                                                        }),
                                                )
                                                .item(
                                                    PopupMenuItem::new("Duplicate to workspace…")
                                                        .icon(Icon::new(LucideIcon::Files).xsmall())
                                                        .on_click(move |_, _, cx| {
                                                            v_dup_ws.update(cx, |_, cx| {
                                                                cx.emit(
                                                                    SidebarEvent::DuplicateProfileToWorkspace(
                                                                        n_dup_ws.clone(),
                                                                    ),
                                                                );
                                                            });
                                                        }),
                                                )
                                            })
                                            .item(
                                                PopupMenuItem::new("Copy connection info")
                                                    .icon(Icon::new(LucideIcon::Copy).xsmall())
                                                    .on_click(move |_, _, cx| {
                                                        v_copy.update(cx, |_, cx| {
                                                            cx.emit(SidebarEvent::CopyProfileInfo(
                                                                n_copy.clone(),
                                                            ));
                                                        });
                                                    }),
                                            )
                                            .separator()
                                            .item(
                                                PopupMenuItem::new("Remove connection…")
                                                    .icon(Icon::new(LucideIcon::Trash).xsmall())
                                                    .on_click(move |_, _, cx| {
                                                        v_rem.update(cx, |_, cx| {
                                                            cx.emit(SidebarEvent::RemoveProfile(
                                                                n_rem.clone(),
                                                            ));
                                                        });
                                                    }),
                                            )
                                        })
                                        .child(
                                            Popover::new("connection-switcher-popover")
                                                .anchor(Anchor::TopLeft)
                                                .trigger_style(trigger_style)
                                                .open(self.switcher_open)
                                                .on_open_change(cx.listener(|this, open, window, cx| {
                                                    this.switcher_open = *open;
                                                    if !*open {
                                                        this.context_menu_profile = None;
                                                    } else {
                                                        this.switcher_search_input.update(
                                                            cx,
                                                            |input, cx| {
                                                                input.set_value("", window, cx);
                                                                input.focus(window, cx);
                                                            },
                                                        );
                                                    }
                                                    cx.notify();
                                                }))
                                            .trigger(
                                                Button::new("connection-switcher-pill")
                                                    .outline()
                                                    .w_full()
                                                    .child(
                                                        h_flex()
                                                            .flex_1()
                                                            .w_full()
                                                            .min_w_0()
                                                            .items_center()
                                                            .justify_between()
                                                            .gap_2()
                                                            .child(
                                                                h_flex()
                                                                    .flex_1()
                                                                    .min_w_0()
                                                                    .items_center()
                                                                    .gap_2()
                                                                    .child(
                                                                        svg()
                                                                            .path(
                                                                                Self::driver_svg_for(
                                                                                    profile.driver,
                                                                                ),
                                                                            )
                                                                            .size_3p5()
                                                                            .flex_shrink_0()
                                                                            .text_color(
                                                                                cx.theme()
                                                                                    .foreground,
                                                                            ),
                                                                    )
                                                                    .child(render_connection_status_dot(
                                                                        &active_status,
                                                                        cx,
                                                                    ))
                                                                    .child(
                                                                        div()
                                                                            .flex_1()
                                                                            .min_w_0()
                                                                            .text_xs()
                                                                            .font_weight(
                                                                                FontWeight::MEDIUM,
                                                                            )
                                                                            .truncate()
                                                                            .child(
                                                                                profile.name.clone(),
                                                                            ),
                                                                    ),
                                                            )
                                                            .child(
                                                                Icon::new(
                                                                    LucideIcon::ChevronsUpDown,
                                                                )
                                                                .xsmall()
                                                                .flex_shrink_0()
                                                                .text_color(
                                                                    cx.theme().muted_foreground,
                                                                ),
                                                            ),
                                                    ),
                                            )
                                            .content(move |_, _, cx| {
                                                let popover_entity = cx.entity();
                                                let search_input_inner = search_input.clone();
                                                let (
                                                    group_by,
                                                    sort_by,
                                                    sort_desc,
                                                    grouped_profiles,
                                                    row_statuses,
                                                ) = {
                                                    let sb = view_for_menu.read(cx);
                                                    let search_query =
                                                        search_input_inner.read(cx).value();
                                                    let grouped = organize_connections(
                                                        &sb.profiles,
                                                        search_query.as_ref(),
                                                        sb.group_by,
                                                        sb.sort_by,
                                                        sb.sort_desc,
                                                    );
                                                    let mut statuses = HashMap::new();
                                                    for (_, items) in &grouped {
                                                        for p in items {
                                                            statuses.insert(
                                                                p.name.clone(),
                                                                sb.connection_status_for(p),
                                                            );
                                                        }
                                                    }
                                                    (
                                                        sb.group_by,
                                                        sb.sort_by,
                                                        sb.sort_desc,
                                                        grouped,
                                                        statuses,
                                                    )
                                                };
                                                let any_readonly = grouped_profiles.iter().any(
                                                    |(_, items)| items.iter().any(|p| p.readonly),
                                                );
                                                let view_group = view_for_menu.clone();
                                                let view_sort = view_for_menu.clone();
                                                let view_dir = view_for_menu.clone();
                                                let view_clear = view_for_menu.clone();
                                                let view_new = view_for_menu.clone();
                                                let view_imp = view_for_menu.clone();
                                                let pop_new = popover_entity.clone();
                                                let pop_imp = popover_entity.clone();
                                                let has_results = grouped_profiles
                                                    .iter()
                                                    .any(|(_, items)| !items.is_empty());

                                                let group_options: [(&str, ConnectionGroupBy); 6] = [
                                                    ("conn-group-none", ConnectionGroupBy::None),
                                                    (
                                                        "conn-group-project",
                                                        ConnectionGroupBy::Project,
                                                    ),
                                                    (
                                                        "conn-group-db",
                                                        ConnectionGroupBy::DatabaseType,
                                                    ),
                                                    (
                                                        "conn-group-env",
                                                        ConnectionGroupBy::Environment,
                                                    ),
                                                    ("conn-group-access", ConnectionGroupBy::Access),
                                                    ("conn-group-remote", ConnectionGroupBy::Remote),
                                                ];
                                                let sort_options: [(&str, ConnectionSortBy); 5] = [
                                                    ("conn-sort-name", ConnectionSortBy::Name),
                                                    ("conn-sort-env", ConnectionSortBy::Environment),
                                                    ("conn-sort-db", ConnectionSortBy::DatabaseType),
                                                    ("conn-sort-host", ConnectionSortBy::Host),
                                                    ("conn-sort-recent", ConnectionSortBy::Recent),
                                                ];

                                                v_flex()
                                                    .w(rems(22.5))
                                                    .gap_2()
                                                    .child(
                                                        Input::new(&search_input_inner)
                                                            .id("connection-switcher-search")
                                                            .small()
                                                            .prefix(
                                                                Icon::new(LucideIcon::Search)
                                                                    .xsmall(),
                                                            )
                                                            .cleanable(true),
                                                    )
                                                    .child(
                                                        v_flex()
                                                            .gap_1()
                                                            .pb_1p5()
                                                            .border_b_1()
                                                            .border_color(cx.theme().border)
                                                            .child(
                                                                h_flex()
                                                                    .gap_1()
                                                                    .items_center()
                                                                    .flex_wrap()
                                                                    .child(
                                                                        div()
                                                                            .w_10()
                                                                            .text_xs()
                                                                            .text_color(
                                                                                cx.theme()
                                                                                    .muted_foreground,
                                                                            )
                                                                            .child("Group"),
                                                                    )
                                                                    .children(group_options.into_iter().map(|(id, mode)| {
                                                                        let v = view_group.clone();
                                                                        let active_chip = group_by == mode;
                                                                        let b = Button::new(id)
                                                                            .xsmall()
                                                                            .label(mode.label())
                                                                            .on_click(move |_, _, cx| {
                                                                                v.update(cx, |this, cx| {
                                                                                    this.group_by = mode;
                                                                                    cx.emit(SidebarEvent::ListPrefsChanged {
                                                                                        group_by: this.group_by,
                                                                                        sort_by: this.sort_by,
                                                                                        sort_desc: this.sort_desc,
                                                                                    });
                                                                                    cx.notify();
                                                                                });
                                                                            });
                                                                        if active_chip {
                                                                            b.outline()
                                                                        } else {
                                                                            b.ghost()
                                                                        }
                                                                    })),
                                                            )
                                                            .child(
                                                                h_flex()
                                                                    .gap_1()
                                                                    .items_center()
                                                                    .flex_wrap()
                                                                    .child(
                                                                        div()
                                                                            .w_10()
                                                                            .text_xs()
                                                                            .text_color(
                                                                                cx.theme()
                                                                                    .muted_foreground,
                                                                            )
                                                                            .child("Sort"),
                                                                    )
                                                                    .children(sort_options.into_iter().map(|(id, mode)| {
                                                                        let v = view_sort.clone();
                                                                        let active_chip = sort_by == mode;
                                                                        let b = Button::new(id)
                                                                            .xsmall()
                                                                            .label(mode.label())
                                                                            .on_click(move |_, _, cx| {
                                                                                v.update(cx, |this, cx| {
                                                                                    this.sort_by = mode;
                                                                                    cx.emit(SidebarEvent::ListPrefsChanged {
                                                                                        group_by: this.group_by,
                                                                                        sort_by: this.sort_by,
                                                                                        sort_desc: this.sort_desc,
                                                                                    });
                                                                                    cx.notify();
                                                                                });
                                                                            });
                                                                        if active_chip {
                                                                            b.outline()
                                                                        } else {
                                                                            b.ghost()
                                                                        }
                                                                    }))
                                                                    .child(
                                                                        Button::new("conn-sort-dir-btn")
                                                                            .ghost()
                                                                            .xsmall()
                                                                            .icon(
                                                                                Icon::new(if sort_desc {
                                                                                    LucideIcon::ArrowDown
                                                                                } else {
                                                                                    LucideIcon::ArrowUp
                                                                                })
                                                                                .xsmall(),
                                                                            )
                                                                            .tooltip(if sort_desc {
                                                                                "Descending (click for ascending)"
                                                                            } else {
                                                                                "Ascending (click for descending)"
                                                                            })
                                                                            .on_click(move |_, _, cx| {
                                                                                view_dir.update(cx, |this, cx| {
                                                                                    this.sort_desc = !this.sort_desc;
                                                                                    cx.emit(SidebarEvent::ListPrefsChanged {
                                                                                        group_by: this.group_by,
                                                                                        sort_by: this.sort_by,
                                                                                        sort_desc: this.sort_desc,
                                                                                    });
                                                                                    cx.notify();
                                                                                });
                                                                            }),
                                                                    ),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .w_full()
                                                            .max_h(rems(20.0))
                                                            .overflow_y_scrollbar()
                                                            .child(if !has_results {
                                                                v_flex()
                                                                    .py_4()
                                                                    .items_center()
                                                                    .gap_2()
                                                                    .child(render_empty_state(
                                                                        "No matching connections",
                                                                        Some("Try another name, project, host, or database."),
                                                                    ))
                                                                    .child(
                                                                        Button::new("conn-clear-search-btn")
                                                                            .outline()
                                                                            .xsmall()
                                                                            .label("Clear search")
                                                                            .on_click(move |_, window, cx| {
                                                                                view_clear.update(cx, |this, cx| {
                                                                                    this.switcher_search_input.update(cx, |i, cx| {
                                                                                        i.set_value("", window, cx);
                                                                                    });
                                                                                    cx.notify();
                                                                                });
                                                                            }),
                                                                    )
                                                                    .into_any_element()
                                                            } else {
                                                                v_flex()
                                                                    .gap_1()
                                                                    .children(grouped_profiles.iter().map(|(heading, items)| {
                                                                        v_flex()
                                                                            .gap_0p5()
                                                                            .when_some(heading.as_ref(), |sec, title| {
                                                                                sec.child(
                                                                                    h_flex()
                                                                                        .justify_between()
                                                                                        .items_center()
                                                                                        .px_1p5()
                                                                                        .pt_1()
                                                                                        .pb_0p5()
                                                                                        .child(
                                                                                            div()
                                                                                                .text_xs()
                                                                                                .font_weight(FontWeight::SEMIBOLD)
                                                                                                .text_color(cx.theme().muted_foreground)
                                                                                                .child(title.clone()),
                                                                                        )
                                                                                        .child(
                                                                                            div()
                                                                                                .text_xs()
                                                                                                .text_color(cx.theme().muted_foreground)
                                                                                                .child(format!("{}", items.len())),
                                                                                        ),
                                                                                )
                                                                            })
                                                                            .children(items.iter().map(|p| {
                                                                                let is_current = p.name == profile_name;
                                                                                let name_sel = p.name.clone();
                                                                                let view_sel = view_for_menu.clone();
                                                                                let pop_sel = popover_entity.clone();
                                                                                let row_status = row_statuses
                                                                                    .get(&p.name)
                                                                                    .cloned()
                                                                                    .unwrap_or(ConnectionStatus::Disconnected);
                                                                                let endpoint = match p.port {
                                                                                    Some(port) => format!("{}:{port}", p.host),
                                                                                    None => p.host.clone(),
                                                                                };
                                                                                let sub = p
                                                                                    .database
                                                                                    .as_deref()
                                                                                    .filter(|d| !d.is_empty())
                                                                                    .map_or_else(
                                                                                        || endpoint.clone(),
                                                                                        |db| format!("{endpoint}/{db}"),
                                                                                    );
                                                                                let btn = Button::new(SharedString::from(format!(
                                                                                    "conn-item-{}",
                                                                                    p.name
                                                                                )))
                                                                                .w_full()
                                                                                .child(
                                                                                    h_flex()
                                                                                        .flex_1()
                                                                                        .w_full()
                                                                                        .min_w_0()
                                                                                        .items_center()
                                                                                        .justify_between()
                                                                                        .gap_2()
                                                                                        .child(
                                                                                            h_flex()
                                                                                                .flex_1()
                                                                                                .min_w_0()
                                                                                                .items_center()
                                                                                                .gap_2()
                                                                                                .child(
                                                                                                    svg()
                                                                                                        .path(Self::driver_svg_for(p.driver))
                                                                                                        .size_3p5()
                                                                                                        .flex_shrink_0()
                                                                                                        .text_color(cx.theme().foreground),
                                                                                                )
                                                                                                .child(render_connection_status_dot(&row_status, cx))
                                                                                                .child(
                                                                                                    div()
                                                                                                        .flex_1()
                                                                                                        .min_w_0()
                                                                                                        .text_xs()
                                                                                                        .font_weight(if is_current {
                                                                                                            FontWeight::SEMIBOLD
                                                                                                        } else {
                                                                                                            FontWeight::NORMAL
                                                                                                        })
                                                                                                        .truncate()
                                                                                                        .child(p.name.clone()),
                                                                                                ),
                                                                                        )
                                                                                        .child(
                                                                                            h_flex()
                                                                                                .gap_1p5()
                                                                                                .items_center()
                                                                                                .flex_shrink_0()
                                                                                                .when(p.is_remote(), |r| {
                                                                                                    r.child(
                                                                                                        div()
                                                                                                            .px_1p5()
                                                                                                            .py_0p5()
                                                                                                            .rounded(cx.theme().radius)
                                                                                                            .border_1()
                                                                                                            .border_color(cx.theme().border)
                                                                                                            .bg(cx.theme().muted)
                                                                                                            .text_xs()
                                                                                                            .text_color(cx.theme().muted_foreground)
                                                                                                            .child("Remote"),
                                                                                                    )
                                                                                                })
                                                                                                .child(render_env_badge(p.env, cx))
                                                                                                .when(any_readonly, |r| {
                                                                                                    r.child(
                                                                                                        div()
                                                                                                            .w_3p5()
                                                                                                            .flex()
                                                                                                            .items_center()
                                                                                                            .justify_center()
                                                                                                            .flex_shrink_0()
                                                                                                            .when(p.readonly, |slot| {
                                                                                                                slot.child(
                                                                                                                    Icon::new(LucideIcon::Lock)
                                                                                                                        .xsmall()
                                                                                                                        .text_color(cx.theme().warning),
                                                                                                                )
                                                                                                            }),
                                                                                                    )
                                                                                                })
                                                                                                .child(
                                                                                                    div()
                                                                                                        .w_3p5()
                                                                                                        .flex()
                                                                                                        .items_center()
                                                                                                        .justify_center()
                                                                                                        .flex_shrink_0()
                                                                                                        .when(is_current, |slot| {
                                                                                                            slot.child(
                                                                                                                Icon::new(LucideIcon::Check)
                                                                                                                    .xsmall()
                                                                                                                    .text_color(cx.theme().primary),
                                                                                                            )
                                                                                                        }),
                                                                                                ),
                                                                                        ),
                                                                                )
                                                                                .tooltip(SharedString::from(format!(
                                                                                    "{} · {} · {} (right-click for options)",
                                                                                    row_status.tooltip_prefix(),
                                                                                    p.driver.display_name(),
                                                                                    sub
                                                                                )))
                                                                                .on_click(move |_, window, cx| {
                                                                                    pop_sel.update(cx, |st, cx| {
                                                                                        st.dismiss(window, cx);
                                                                                    });
                                                                                    view_sel.update(cx, |this, cx| {
                                                                                        this.context_menu_profile = None;
                                                                                        this.switcher_open = false;
                                                                                        cx.emit(SidebarEvent::SelectProfile(
                                                                                            name_sel.clone(),
                                                                                        ));
                                                                                    });
                                                                                });
                                                                                let row_btn = if is_current {
                                                                                    btn.outline()
                                                                                } else {
                                                                                    btn.ghost()
                                                                                };
                                                                                let ctx_open = view_for_menu.read(cx).context_menu_profile.as_deref() == Some(p.name.as_str());
                                                                                let mut row_trigger_style = StyleRefinement::default();
                                                                                row_trigger_style.size.width = Some(relative(1.0).into());
                                                                                let profile_for_ctx = p.clone();
                                                                                let name_for_open = p.name.clone();
                                                                                let view_for_open = view_for_menu.clone();
                                                                                let view_for_ctx = view_for_menu.clone();
                                                                                let outer_for_ctx = popover_entity.clone();
                                                                                Popover::new(SharedString::from(format!(
                                                                                    "conn-ctx-popover-{}",
                                                                                    p.name
                                                                                )))
                                                                                .mouse_button(MouseButton::Right)
                                                                                .anchor(Anchor::LeftCenter)
                                                                                .offset(px(4.0))
                                                                                .trigger_style(row_trigger_style)
                                                                                .open(ctx_open)
                                                                                .on_open_change(move |open, _, cx| {
                                                                                    let n = name_for_open.clone();
                                                                                    view_for_open.update(cx, |this, cx| {
                                                                                        if *open {
                                                                                            this.context_menu_profile = Some(n);
                                                                                        } else if this.context_menu_profile.as_deref() == Some(n.as_str()) {
                                                                                            this.context_menu_profile = None;
                                                                                        }
                                                                                        cx.notify();
                                                                                    });
                                                                                })
                                                                                .trigger(row_btn)
                                                                                .content(move |_, _, cx| {
                                                                                    let ctx_pop = cx.entity();
                                                                                    Self::render_connection_row_context_menu(
                                                                                        &profile_for_ctx,
                                                                                        is_current,
                                                                                        view_for_ctx.clone(),
                                                                                        outer_for_ctx.clone(),
                                                                                        ctx_pop,
                                                                                        cx,
                                                                                    )
                                                                                })
                                                                            }))
                                                                    }))
                                                                    .into_any_element()
                                                            }),
                                                    )
                                                    .child(
                                                        h_flex()
                                                            .pt_1p5()
                                                            .border_t_1()
                                                            .border_color(cx.theme().border)
                                                            .justify_between()
                                                            .gap_2()
                                                            .child(
                                                                Button::new("switcher-new-connection")
                                                                    .outline()
                                                                    .xsmall()
                                                                    .icon(
                                                                        Icon::new(LucideIcon::Plus)
                                                                            .xsmall(),
                                                                    )
                                                                    .label("New connection…")
                                                                    .on_click(move |_, window, cx| {
                                                                        pop_new.update(cx, |st, cx| {
                                                                            st.dismiss(window, cx);
                                                                        });
                                                                        view_new.update(cx, |this, cx| {
                                                                            this.switcher_open = false;
                                                                            cx.emit(SidebarEvent::OpenNewConnection);
                                                                        });
                                                                    }),
                                                            )
                                                            .child(
                                                                Button::new("switcher-import-dbeaver")
                                                                    .ghost()
                                                                    .xsmall()
                                                                    .icon(
                                                                        Icon::new(LucideIcon::Download)
                                                                            .xsmall(),
                                                                    )
                                                                    .label("Import DBeaver…")
                                                                    .on_click(move |_, window, cx| {
                                                                        pop_imp.update(cx, |st, cx| {
                                                                            st.dismiss(window, cx);
                                                                        });
                                                                        view_imp.update(cx, |this, cx| {
                                                                            this.switcher_open = false;
                                                                            cx.emit(SidebarEvent::OpenImportDbeaver);
                                                                        });
                                                                    }),
                                                            ),
                                                    )
                                            }),
                                    ),
                                )
                                .child({
                                    let name_for_lock = profile.name.clone();
                                    let btn = Button::new("sidebar-readonly-toggle")
                                        .icon(
                                            Icon::new(lock_icon).xsmall().text_color(
                                                if profile.readonly {
                                                    cx.theme().warning
                                                } else {
                                                    cx.theme().muted_foreground
                                                },
                                            ),
                                        )
                                        .tooltip(if profile.readonly {
                                            "Readonly locked (click to unlock)"
                                        } else {
                                            "Read/write unlocked (click to lock)"
                                        })
                                        .on_click(cx.listener(move |_, _, _, cx| {
                                            cx.emit(SidebarEvent::ToggleReadOnly(
                                                name_for_lock.clone(),
                                            ));
                                        }));
                                    if profile.readonly {
                                        btn.outline()
                                    } else {
                                        btn.ghost()
                                    }
                                }),
                        )
                        .child(
                            h_flex()
                                .w_full()
                                .min_w_0()
                                .flex_wrap()
                                .items_center()
                                .justify_between()
                                .gap_x_1p5()
                                .gap_y_1()
                                .px_0p5()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .truncate()
                                        .child(format!("{version_text} · {endpoint_text}")),
                                )
                                .child(
                                    h_flex()
                                        .gap_1()
                                        .items_center()
                                        .flex_shrink_0()
                                        .when(!profile.is_remote(), |actions| {
                                            actions.child({
                                                let name_for_dbs = profile.name.clone();
                                                let enabled = profile.show_all_databases;
                                                let btn = Button::new("sidebar-show-all-dbs-toggle")
                                                    .xsmall()
                                                    .icon(
                                                        Icon::new(LucideIcon::Database)
                                                            .xsmall()
                                                            .text_color(if enabled {
                                                                cx.theme().primary
                                                            } else {
                                                                cx.theme().muted_foreground
                                                            }),
                                                    )
                                                    .label("All DBs")
                                                    .tooltip(if enabled {
                                                        "Showing all accessible databases (click to show default only)"
                                                    } else {
                                                        "Show all databases on this server"
                                                    })
                                                    .on_click(cx.listener(move |_, _, _, cx| {
                                                        cx.emit(SidebarEvent::ToggleShowAllDatabases(
                                                            name_for_dbs.clone(),
                                                        ));
                                                    }));
                                                if enabled {
                                                    btn.outline()
                                                } else {
                                                    btn.ghost()
                                                }
                                            })
                                        })
                                        .child(render_env_badge(profile.env, cx)),
                                ),
                        )
                        .when(profile.show_all_databases, |hdr| {
                            let active_db_name = self
                                .active_database
                                .clone()
                                .or_else(|| profile.database.clone())
                                .unwrap_or_else(|| "default".to_string());
                            let default_db_name = profile.database.clone();
                            let db_count = self.available_databases.len();
                            let mut db_trigger_style = StyleRefinement::default();
                            db_trigger_style.size.width = Some(relative(1.0).into());
                            let view_for_db = view_entity.clone();
                            let db_search = self.db_search_input.clone();

                            hdr.child(
                                Popover::new("database-switcher-popover")
                                    .anchor(Anchor::TopLeft)
                                    .trigger_style(db_trigger_style)
                                    .open(self.db_switcher_open)
                                    .on_open_change(cx.listener(|this, open, window, cx| {
                                        this.db_switcher_open = *open;
                                        if *open {
                                            this.db_search_input.update(cx, |input, cx| {
                                                input.set_value("", window, cx);
                                                input.focus(window, cx);
                                            });
                                        }
                                        cx.notify();
                                    }))
                                    .trigger(
                                        Button::new("database-switcher-pill")
                                            .small()
                                            .outline()
                                            .w_full()
                                            .child(
                                                h_flex()
                                                    .flex_1()
                                                    .w_full()
                                                    .min_w_0()
                                                    .items_center()
                                                    .justify_between()
                                                    .gap_1p5()
                                                    .child(
                                                        h_flex()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .items_center()
                                                            .gap_1p5()
                                                            .child(
                                                                Icon::new(LucideIcon::Database)
                                                                    .xsmall()
                                                                    .flex_shrink_0()
                                                                    .text_color(cx.theme().primary),
                                                            )
                                                            .child(
                                                                div()
                                                                    .flex_1()
                                                                    .min_w_0()
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .truncate()
                                                                    .child(active_db_name.clone()),
                                                            ),
                                                    )
                                                    .child(
                                                        h_flex()
                                                            .gap_1()
                                                            .items_center()
                                                            .flex_shrink_0()
                                                            .when(db_count > 1, |row| {
                                                                row.child(
                                                                    div()
                                                                        .text_xs()
                                                                        .text_color(
                                                                            cx.theme()
                                                                                .muted_foreground,
                                                                        )
                                                                        .child(format!(
                                                                            "{db_count} DBs"
                                                                        )),
                                                                )
                                                            })
                                                            .child(
                                                                Icon::new(
                                                                    LucideIcon::ChevronsUpDown,
                                                                )
                                                                .xsmall()
                                                                .text_color(
                                                                    cx.theme().muted_foreground,
                                                                ),
                                                            ),
                                                    ),
                                            ),
                                    )
                                    .content(move |_, _, cx| {
                                        let popover_entity = cx.entity();
                                        let db_search_inner = db_search.clone();
                                        let (dbs, current_db, default_db) = {
                                            let sb = view_for_db.read(cx);
                                            let q = db_search_inner
                                                .read(cx)
                                                .value()
                                                .trim()
                                                .to_ascii_lowercase();
                                            let mut list: Vec<String> = sb
                                                .available_databases
                                                .iter()
                                                .filter(|d| {
                                                    q.is_empty()
                                                        || d.to_ascii_lowercase().contains(&q)
                                                })
                                                .cloned()
                                                .collect();
                                            if list.is_empty()
                                                && q.is_empty()
                                                && let Some(ref cur) = sb.active_database
                                            {
                                                list.push(cur.clone());
                                            }
                                            (list, sb.active_database.clone(), default_db_name.clone())
                                        };

                                        v_flex()
                                            .w(px(250.0))
                                            .gap_2()
                                            .child(
                                                Input::new(&db_search_inner)
                                                    .id("database-switcher-search")
                                                    .small()
                                                    .prefix(
                                                        Icon::new(LucideIcon::Search).xsmall(),
                                                    )
                                                    .cleanable(true),
                                            )
                                            .child(
                                                div()
                                                    .w_full()
                                                    .max_h(px(260.0))
                                                    .overflow_y_scrollbar()
                                                    .child(if dbs.is_empty() {
                                                        div()
                                                            .py_3()
                                                            .px_2()
                                                            .text_xs()
                                                            .text_color(
                                                                cx.theme().muted_foreground,
                                                            )
                                                            .child("No matching databases")
                                                            .into_any_element()
                                                    } else {
                                                        v_flex()
                                                            .gap_0p5()
                                                            .children(dbs.into_iter().map(|db| {
                                                                let is_current = current_db
                                                                    .as_deref()
                                                                    == Some(db.as_str());
                                                                let is_default = default_db
                                                                    .as_deref()
                                                                    == Some(db.as_str());
                                                                let db_sel = db.clone();
                                                                let view_sel = view_for_db.clone();
                                                                let pop_sel =
                                                                    popover_entity.clone();
                                                                let btn = Button::new(
                                                                    SharedString::from(format!(
                                                                        "db-item-{db}"
                                                                    )),
                                                                )
                                                                .w_full()
                                                                .child(
                                                                    h_flex()
                                                                        .flex_1()
                                                                        .w_full()
                                                                        .min_w_0()
                                                                        .items_center()
                                                                        .justify_between()
                                                                        .gap_2()
                                                                        .child(
                                                                            h_flex()
                                                                                .flex_1()
                                                                                .min_w_0()
                                                                                .items_center()
                                                                                .gap_1p5()
                                                                                .child(
                                                                                    Icon::new(LucideIcon::Database)
                                                                                        .xsmall()
                                                                                        .flex_shrink_0()
                                                                                        .text_color(if is_current {
                                                                                            cx.theme().primary
                                                                                        } else {
                                                                                            cx.theme().muted_foreground
                                                                                        }),
                                                                                )
                                                                                .child(
                                                                                    div()
                                                                                        .flex_1()
                                                                                        .min_w_0()
                                                                                        .text_xs()
                                                                                        .font_weight(if is_current {
                                                                                            FontWeight::SEMIBOLD
                                                                                        } else {
                                                                                            FontWeight::NORMAL
                                                                                        })
                                                                                        .truncate()
                                                                                        .child(db.clone()),
                                                                                ),
                                                                        )
                                                                        .child(
                                                                            h_flex()
                                                                                .gap_1()
                                                                                .items_center()
                                                                                .flex_shrink_0()
                                                                                .when(is_default, |r| {
                                                                                    r.child(
                                                                                        div()
                                                                                            .text_xs()
                                                                                            .text_color(cx.theme().muted_foreground)
                                                                                            .child("default"),
                                                                                    )
                                                                                })
                                                                                .when(is_current, |r| {
                                                                                    r.child(
                                                                                        Icon::new(LucideIcon::Check)
                                                                                            .xsmall()
                                                                                            .text_color(cx.theme().primary),
                                                                                    )
                                                                                }),
                                                                        ),
                                                                )
                                                                .on_click(move |_, window, cx| {
                                                                    pop_sel.update(cx, |st, cx| {
                                                                        st.dismiss(window, cx);
                                                                    });
                                                                    view_sel.update(cx, |this, cx| {
                                                                        this.db_switcher_open = false;
                                                                        cx.emit(SidebarEvent::SelectDatabase(
                                                                            db_sel.clone(),
                                                                        ));
                                                                    });
                                                                });
                                                                if is_current {
                                                                    btn.outline()
                                                                } else {
                                                                    btn.ghost()
                                                                }
                                                            }))
                                                            .into_any_element()
                                                    }),
                                            )
                                    }),
                            )
                        }),
                )
            })
            .when(active.is_some(), |col| {
                col.child(
                    div().px_2().py_1p5().child(
                        Input::new(&self.filter_input)
                            .id("sidebar-schema-filter")
                            .small()
                            .prefix(Icon::new(LucideIcon::Search).xsmall())
                            .cleanable(true),
                    ),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .child(if active.is_none() {
                        div()
                            .size_full()
                            .p_4()
                            .flex()
                            .flex_col()
                            .items_center()
                            .justify_center()
                            .gap_3()
                            .child(render_empty_state(
                                "No connections",
                                Some("Add a PostgreSQL or MongoDB connection to inspect schemas."),
                            ))
                            .child(
                                Button::new("empty-new-connection")
                                    .outline()
                                    .small()
                                    .icon(Icon::new(LucideIcon::Plus).xsmall())
                                    .label("New connection…")
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.emit(SidebarEvent::OpenNewConnection);
                                    })),
                            )
                            .into_any_element()
                    } else {
                        match &self.schema_state {
                            AsyncState::Loading => h_flex()
                                .items_center()
                                .gap_2()
                                .p_3()
                                .child(Spinner::new().xsmall())
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child(format!(
                                            "Connecting to {}…",
                                            active
                                                .as_ref()
                                                .map_or("database", |p| p.name.as_str())
                                        )),
                                )
                                .into_any_element(),
                            AsyncState::Failed(err) => {
                                let summary = summarize_connection_error(err, active.as_ref());
                                v_flex()
                                    .min_w_0()
                                    .m_2p5()
                                    .p_3()
                                    .gap_2()
                                    .rounded(cx.theme().radius_lg)
                                    .border_1()
                                    .border_color(cx.theme().border)
                                    .bg(cx.theme().group_box)
                                    .child(
                                        h_flex()
                                            .gap_1p5()
                                            .items_center()
                                            .child(
                                                Icon::new(LucideIcon::TriangleAlert)
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .text_color(cx.theme().danger),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(cx.theme().foreground)
                                                    .child(summary.title),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(summary.guidance),
                                    )
                                    .child(
                                        h_flex()
                                            .flex_wrap()
                                            .gap_1p5()
                                            .pt_0p5()
                                            .child(
                                                Button::new("sidebar-error-retry")
                                                    .outline()
                                                    .xsmall()
                                                    .icon(Icon::new(LucideIcon::RefreshCw).xsmall())
                                                    .label("Retry")
                                                    .on_click(cx.listener(|_, _, _, cx| {
                                                        cx.emit(SidebarEvent::RefreshSchema);
                                                    })),
                                            )
                                            .child(
                                                Button::new("sidebar-error-details-toggle")
                                                    .ghost()
                                                    .xsmall()
                                                    .label(if self.error_details_expanded {
                                                        "Hide details"
                                                    } else {
                                                        "Details"
                                                    })
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        this.error_details_expanded =
                                                            !this.error_details_expanded;
                                                        cx.notify();
                                                    })),
                                            ),
                                    )
                                    .when(self.error_details_expanded, |card| {
                                        card.child(
                                            div()
                                                .w_full()
                                                .max_h(px(140.0))
                                                .overflow_y_scrollbar()
                                                .p_2()
                                                .rounded(cx.theme().radius)
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().muted)
                                                .text_xs()
                                                .font_family(cx.theme().mono_font_family.clone())
                                                .text_color(cx.theme().muted_foreground)
                                                .child(summary.raw_details),
                                        )
                                    })
                                    .into_any_element()
                            }
                            AsyncState::Idle | AsyncState::Loaded(_) => {
                                let view_for_tree = view_entity.clone();
                                tree(&self.tree_state, move |ix, entry, selected, window, cx| {
                                    Self::render_tree_item(
                                        view_for_tree.clone(),
                                        ix,
                                        entry,
                                        selected,
                                        window,
                                        cx,
                                    )
                                })
                                .size_full()
                                .into_any_element()
                            }
                        }
                    }),
            )
            .when(!self.pending_drafts.is_empty(), |col| {
                col.child(
                    v_flex()
                        .border_t_1()
                        .border_color(cx.theme().sidebar_border)
                        .p_2()
                        .gap_1()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(cx.theme().muted_foreground)
                                .child(format!("MCP Drafts ({})", self.pending_drafts.len())),
                        )
                        .children(self.pending_drafts.iter().take(5).map(|draft| {
                            let id = draft.id.clone();
                            Button::new(SharedString::from(format!("sidebar-draft-{}", draft.id)))
                                .ghost()
                                .xsmall()
                                .w_full()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .truncate()
                                        .child(format!("✦ {}", draft.title)),
                                )
                                .on_click(cx.listener(move |_, _, _, cx| {
                                    cx.emit(SidebarEvent::OpenDraft(id.clone()));
                                }))
                        })),
                )
            })
    }
}

#[allow(dead_code)]
fn _container_kind_unused_check(_: ContainerKind) {}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use qdx_core::TlsMode;

    fn sample_profile(driver: DriverKind, host: &str, port: Option<u16>) -> ConnectionProfile {
        ConnectionProfile {
            name: "docker-mongo".into(),
            driver,
            env: EnvironmentTag::Local,
            readonly: true,
            show_all_databases: false,
            host: host.into(),
            port,
            database: Some("qdx_demo".into()),
            username: None,
            tls_mode: TlsMode::Disable,
            secret_key: "k".into(),
            remote: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }
    }

    #[test]
    fn summarizes_connection_refused_and_timeout_cleanly() {
        let prof = sample_profile(DriverKind::Mongo, "127.0.0.1", Some(27017));
        let raw = "query error: Kind: Server selection timeout: No available servers. Topology: { Error: Kind: I/O error: Connection refused (os error 61) }";
        let sum = summarize_connection_error(raw, Some(&prof));
        assert_eq!(sum.title, "Cannot reach MongoDB at 127.0.0.1:27017");
        assert!(sum.guidance.contains("Docker container"));
        assert!(sum.guidance.contains("Retry"));
        assert_eq!(sum.raw_details, raw);

        let pg = sample_profile(DriverKind::Postgres, "db.internal", Some(5432));
        let sum_timeout = summarize_connection_error("connection timed out", Some(&pg));
        assert_eq!(sum_timeout.title, "Timed out connecting to PostgreSQL");
        assert!(sum_timeout.guidance.contains("db.internal:5432"));

        let sum_auth =
            summarize_connection_error("password authentication failed for user qdx", Some(&pg));
        assert_eq!(sum_auth.title, "PostgreSQL authentication failed");

        let sum_fallback = summarize_connection_error("unexpected protocol error", Some(&pg));
        assert_eq!(sum_fallback.title, "PostgreSQL connection error");
        assert_eq!(sum_fallback.guidance, "unexpected protocol error");
    }

    #[test]
    fn redis_profiles_get_their_icon_and_clear_connection_errors() {
        assert_eq!(
            SidebarView::driver_svg_for(DriverKind::Redis),
            "drivers/redis.svg"
        );

        let cache = sample_profile(DriverKind::Redis, "127.0.0.1", Some(6379));
        let refused = summarize_connection_error(
            "Redis connection error: Connection refused (os error 61)",
            Some(&cache),
        );
        assert_eq!(refused.title, "Cannot reach Redis at 127.0.0.1:6379");
        assert!(refused.guidance.contains("Redis"));
        let auth = summarize_connection_error(
            "Redis authentication failed: WRONGPASS invalid username-password pair",
            Some(&cache),
        );
        assert_eq!(auth.title, "Redis authentication failed");
        let timeout =
            summarize_connection_error("Redis connection error: operation timed out", Some(&cache));
        assert_eq!(timeout.title, "Timed out connecting to Redis");
    }

    #[test]
    fn infers_projects_and_organizes_connections_by_search_group_and_sort() {
        assert_eq!(infer_connection_project("acme-app-dev"), "acme-app");
        assert_eq!(infer_connection_project("acme-app-stg"), "acme-app");
        assert_eq!(infer_connection_project("acme-app-prod"), "acme-app");
        assert_eq!(infer_connection_project("docker-mongo"), "docker");
        assert_eq!(infer_connection_project("docker-postgres"), "docker");
        assert_eq!(infer_connection_project("core_staging"), "core");
        assert_eq!(infer_connection_project("billing_pg"), "billing");
        assert_eq!(infer_connection_project("local"), "General");

        let mut p1 = sample_profile(DriverKind::Postgres, "rds.example.com", Some(5432));
        p1.name = "acme-app-prod".into();
        p1.env = EnvironmentTag::Prod;
        p1.readonly = true;

        let mut p2 = sample_profile(DriverKind::Postgres, "rds.example.com", Some(5432));
        p2.name = "acme-app-dev".into();
        p2.env = EnvironmentTag::Development;
        p2.readonly = false;

        let mut p3 = sample_profile(DriverKind::Mongo, "127.0.0.1", Some(27017));
        p3.name = "docker-mongo".into();
        p3.env = EnvironmentTag::Local;
        p3.readonly = false;

        let mut p4 = sample_profile(DriverKind::Postgres, "stg.example.com", Some(5432));
        p4.name = "acme-app-stg".into();
        p4.env = EnvironmentTag::Staging;
        p4.readonly = false;

        let list = [p1, p2, p3, p4];

        let searched = organize_connections(
            &list,
            "mongo",
            ConnectionGroupBy::None,
            ConnectionSortBy::Name,
            false,
        );
        assert_eq!(searched.len(), 1);
        assert_eq!(searched[0].1.len(), 1);
        assert_eq!(searched[0].1[0].name, "docker-mongo");

        let dev_searched = organize_connections(
            &list,
            "development",
            ConnectionGroupBy::None,
            ConnectionSortBy::Name,
            false,
        );
        assert_eq!(dev_searched.len(), 1);
        assert_eq!(dev_searched[0].1.len(), 1);
        assert_eq!(dev_searched[0].1[0].name, "acme-app-dev");

        let by_project = organize_connections(
            &list,
            "",
            ConnectionGroupBy::Project,
            ConnectionSortBy::Environment,
            false,
        );
        assert_eq!(by_project.len(), 2);
        assert_eq!(by_project[0].0.as_deref(), Some("acme-app"));
        assert_eq!(by_project[0].1[0].name, "acme-app-dev");
        assert_eq!(by_project[0].1[1].name, "acme-app-stg");
        assert_eq!(by_project[0].1[2].name, "acme-app-prod");
        assert_eq!(by_project[1].0.as_deref(), Some("docker"));

        let by_env = organize_connections(
            &list,
            "",
            ConnectionGroupBy::Environment,
            ConnectionSortBy::Name,
            false,
        );
        assert_eq!(
            by_env
                .iter()
                .map(|(label, _)| label.as_deref().unwrap())
                .collect::<Vec<_>>(),
            vec!["Local", "Development", "Staging", "Production"]
        );

        let by_db_desc = organize_connections(
            &list,
            "",
            ConnectionGroupBy::DatabaseType,
            ConnectionSortBy::Name,
            true,
        );
        assert_eq!(by_db_desc.len(), 2);
        assert_eq!(by_db_desc[0].0.as_deref(), Some("MongoDB"));
        assert_eq!(by_db_desc[1].0.as_deref(), Some("PostgreSQL"));
        assert_eq!(by_db_desc[1].1[0].name, "acme-app-stg");
    }
}
