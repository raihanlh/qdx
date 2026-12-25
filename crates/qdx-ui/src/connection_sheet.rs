use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Selectable as _, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    form::{Field, Form},
    h_flex,
    input::{Input, InputContentType, InputEvent, InputState},
    radio::{Radio, RadioGroup},
    switch::Switch,
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, EventEmitter, IntoElement, ParentElement as _, Render, SharedString,
    Styled as _, Subscription, Window, div, prelude::FluentBuilder as _, svg,
};
use qdx_core::{
    AddProfileRequest, ConnectionHealth, ConnectionManager, ConnectionProfile, EnvironmentTag,
    ParsedUriMetadata, ProfileStore, SecretString, TlsMode, build_uri_from_fields,
    driver_catalog, parse_connection_uri, update_uri_preserving_password,
};

use crate::model::AsyncState;
use crate::runtime::TokioBridge;

#[derive(Debug, Clone)]
pub enum ConnectionFormEvent {
    Saved(ConnectionProfile),
    Updated {
        original_name: String,
        profile: ConnectionProfile,
    },
    OpenImportDbeaver,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputMode {
    Uri,
    Fields,
}

/// Stateful form rendered inside the New Connection sheet.
pub struct ConnectionFormView {
    store: Arc<ProfileStore>,
    manager: Arc<ConnectionManager>,
    tokio: TokioBridge,

    editing_profile_name: Option<String>,
    driver_filter: gpui_kit::Entity<InputState>,
    driver_dropdown_open: bool,
    selected_driver_id: &'static str,

    name_input: gpui_kit::Entity<InputState>,
    input_mode: InputMode,
    uri_input: gpui_kit::Entity<InputState>,
    host_input: gpui_kit::Entity<InputState>,
    port_input: gpui_kit::Entity<InputState>,
    database_input: gpui_kit::Entity<InputState>,
    username_input: gpui_kit::Entity<InputState>,
    password_input: gpui_kit::Entity<InputState>,

    env: EnvironmentTag,
    readonly: bool,
    show_all_databases: bool,
    tls_mode: TlsMode,

    test_state: AsyncState<ConnectionHealth>,
    save_error: Option<String>,
    is_saving: bool,
    _subscriptions: Vec<Subscription>,
}

impl EventEmitter<ConnectionFormEvent> for ConnectionFormView {}

/// TLS mode sent with the save request.
///
/// In URI mode the pasted URI's `sslmode`/`tls` parameter decides (`None` lets the store apply
/// its fail-closed environment default); the TLS radio is not rendered in that mode, so its
/// value must never override what the operator wrote. In Fields mode the visible radio is
/// authoritative and is written into the built URI. A blank URI in edit mode keeps the stored
/// secret, whose parameter already mirrors the profile's saved mode (held in `radio_tls_mode`),
/// so it is re-sent explicitly instead of being re-derived from the URI.
fn request_tls_mode(
    input_mode: InputMode,
    radio_tls_mode: TlsMode,
    parsed: &ParsedUriMetadata,
    kept_saved_uri: bool,
) -> Option<TlsMode> {
    match input_mode {
        InputMode::Uri if kept_saved_uri => Some(radio_tls_mode),
        InputMode::Uri => parsed.tls_mode,
        InputMode::Fields => Some(radio_tls_mode),
    }
}

/// The database a file-based driver opens, from the path typed into the form
/// (`/path/to/app.db`, or `:memory:` for one that lives only in this session).
///
/// A blank path keeps the saved URI of the profile being edited, as a blank password does for
/// the other drivers, and is refused for a new profile: the fields it would otherwise fall
/// back on (a host, a port) name no file.
fn file_database_uri(
    driver: qdx_core::DriverKind,
    path: &str,
    saved: Option<&SecretString>,
) -> qdx_core::Result<SecretString> {
    const NO_TRANSPORT: TlsMode = TlsMode::Disable;
    let path = path.trim();
    if path.is_empty() {
        let Some(saved) = saved else {
            return Err(qdx_core::QdxError::InvalidUri(
                "Database path is required: give a file such as /path/to/app.db, or :memory:"
                    .into(),
            ));
        };
        return update_uri_preserving_password(
            driver,
            saved.expose(),
            "",
            None,
            None,
            None,
            None,
            NO_TRANSPORT,
        );
    }
    build_uri_from_fields(driver, "", None, Some(path), None, None, NO_TRANSPORT)
}

/// Effective TLS mode the store persists for a request (`ProfileStore::add_profile` /
/// `update_profile`): explicit request flag > URI parameter > fail-closed environment default.
/// The "Test connection" preview uses the same value, so it always exercises the mode that is
/// saved.
fn effective_tls_mode(
    env: EnvironmentTag,
    requested: Option<TlsMode>,
    parsed: &ParsedUriMetadata,
) -> TlsMode {
    requested
        .or(parsed.tls_mode)
        .unwrap_or_else(|| TlsMode::default_for_env(env))
}

impl ConnectionFormView {
    pub fn new(
        store: Arc<ProfileStore>,
        manager: Arc<ConnectionManager>,
        tokio: TokioBridge,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let driver_filter = cx.new(|cx| InputState::new(window, cx).placeholder("Filter drivers…"));
        let name_input = cx.new(|cx| InputState::new(window, cx).placeholder("local-pg"));
        let uri_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("postgres://user:password@localhost:5432/app")
                .masked(true)
        });
        let host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("localhost")
                .default_value("localhost")
        });
        let port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("5432")
                .default_value("5432")
        });
        let database_input = cx.new(|cx| InputState::new(window, cx).placeholder("app"));
        let username_input = cx.new(|cx| InputState::new(window, cx).placeholder("postgres"));
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Stored in OS keychain")
                .masked(true)
        });

        let filter_sub = cx.subscribe_in(&driver_filter, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });

        Self {
            store,
            manager,
            tokio,
            editing_profile_name: None,
            driver_filter,
            driver_dropdown_open: false,
            selected_driver_id: "postgres",
            name_input,
            input_mode: InputMode::Uri,
            uri_input,
            host_input,
            port_input,
            database_input,
            username_input,
            password_input,
            env: EnvironmentTag::Local,
            readonly: false,
            show_all_databases: false,
            // Fail-closed default for the Fields-mode radio, matching `TlsMode::default()`.
            tls_mode: TlsMode::default(),
            test_state: AsyncState::Idle,
            save_error: None,
            is_saving: false,
            _subscriptions: vec![filter_sub],
        }
    }

    pub fn new_edit(
        profile: &ConnectionProfile,
        store: Arc<ProfileStore>,
        manager: Arc<ConnectionManager>,
        tokio: TokioBridge,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let driver_filter = cx.new(|cx| InputState::new(window, cx).placeholder("Filter drivers…"));
        let name_val = profile.name.clone();
        let host_val = profile.host.clone();
        let port_val = profile.port.map(|p| p.to_string()).unwrap_or_default();
        let db_val = profile.database.clone().unwrap_or_default();
        let user_val = profile.username.clone().unwrap_or_default();

        let name_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("local-pg")
                .default_value(name_val)
        });
        let uri_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Leave blank to keep saved URI, or paste new URI")
                .masked(true)
        });
        let host_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("localhost")
                .default_value(host_val)
        });
        let port_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder(profile.driver.default_port().to_string())
                .default_value(port_val)
        });
        let database_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("app")
                .default_value(db_val)
        });
        let username_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("postgres")
                .default_value(user_val)
        });
        let password_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Leave blank to keep saved password")
                .masked(true)
        });

        let filter_sub = cx.subscribe_in(&driver_filter, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });

        Self {
            store,
            manager,
            tokio,
            editing_profile_name: Some(profile.name.clone()),
            driver_filter,
            driver_dropdown_open: false,
            selected_driver_id: profile.driver.as_str(),
            name_input,
            input_mode: InputMode::Fields,
            uri_input,
            host_input,
            port_input,
            database_input,
            username_input,
            password_input,
            env: profile.env,
            readonly: profile.readonly,
            show_all_databases: profile.show_all_databases,
            tls_mode: profile.tls_mode,
            test_state: AsyncState::Idle,
            save_error: None,
            is_saving: false,
            _subscriptions: vec![filter_sub],
        }
    }

    fn selected_catalog_entry(&self) -> &'static qdx_core::DriverCatalogEntry {
        driver_catalog()
            .iter()
            .find(|d| d.id == self.selected_driver_id)
            .unwrap_or(&driver_catalog()[0])
    }

    fn build_candidate(
        &self,
        cx: &gpui_kit::App,
    ) -> qdx_core::Result<(AddProfileRequest, ConnectionProfile)> {
        let entry = self.selected_catalog_entry();
        let driver = entry.driver_kind.ok_or_else(|| {
            qdx_core::QdxError::UnsupportedDriver(format!(
                "{} is planned for a future release",
                entry.label
            ))
        })?;

        let name = self.name_input.read(cx).value().trim().to_string();
        qdx_core::validate_profile_name(&name)?;

        let (secret_uri, kept_saved_uri) = match self.input_mode {
            InputMode::Uri => {
                let raw = self.uri_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    if let Some(ref orig_name) = self.editing_profile_name {
                        (self.store.resolve_secret(orig_name)?, true)
                    } else {
                        return Err(qdx_core::QdxError::InvalidUri(
                            "Connection URI is required".into(),
                        ));
                    }
                } else {
                    (SecretString::new(raw), false)
                }
            }
            // A file-based driver has one thing to configure: where the database is.
            InputMode::Fields if driver.is_file_based() => {
                let saved = self
                    .editing_profile_name
                    .as_ref()
                    .map(|orig_name| self.store.resolve_secret(orig_name))
                    .transpose()?;
                (
                    file_database_uri(
                        driver,
                        &self.database_input.read(cx).value(),
                        saved.as_ref(),
                    )?,
                    false,
                )
            }
            InputMode::Fields => {
                let host = self.host_input.read(cx).value().to_string();
                let port_str = self.port_input.read(cx).value().trim().to_string();
                let port = if port_str.is_empty() {
                    None
                } else {
                    Some(port_str.parse::<u16>().map_err(|_| {
                        qdx_core::QdxError::InvalidUri(format!("invalid port '{port_str}'"))
                    })?)
                };
                let database = self.database_input.read(cx).value().to_string();
                let username = self.username_input.read(cx).value().to_string();
                let password = self.password_input.read(cx).value().to_string();
                let uri = if let Some(ref orig_name) = self.editing_profile_name {
                    let existing = self.store.resolve_secret(orig_name)?;
                    update_uri_preserving_password(
                        driver,
                        existing.expose(),
                        &host,
                        port,
                        Some(&database),
                        Some(&username),
                        Some(&password),
                        self.tls_mode,
                    )?
                } else {
                    build_uri_from_fields(
                        driver,
                        &host,
                        port,
                        Some(&database),
                        Some(&username),
                        Some(&password),
                        self.tls_mode,
                    )?
                };
                (uri, false)
            }
        };

        let parsed = parse_connection_uri(driver, secret_uri.expose())?;
        let requested_tls_mode = if driver.is_file_based() {
            // Nothing travels over a network, so there is no TLS mode to choose or to keep.
            Some(TlsMode::Disable)
        } else {
            request_tls_mode(self.input_mode, self.tls_mode, &parsed, kept_saved_uri)
        };
        // Computed before the struct literal moves the `parsed` fields out of it.
        let tls_mode = effective_tls_mode(self.env, requested_tls_mode, &parsed);
        let now = chrono::Utc::now();
        let preview_profile = ConnectionProfile {
            name: name.clone(),
            driver,
            env: self.env,
            readonly: self.readonly,
            show_all_databases: self.show_all_databases,
            host: parsed.host,
            port: parsed.port,
            database: parsed.database,
            username: parsed.username,
            tls_mode,
            secret_key: String::new(),
            remote: None,
            created_at: now,
            updated_at: now,
        };

        let req = AddProfileRequest {
            name,
            driver,
            uri: secret_uri,
            env: self.env,
            readonly: Some(self.readonly),
            show_all_databases: self.show_all_databases,
            tls_mode: requested_tls_mode,
            replace: false,
        };

        Ok((req, preview_profile))
    }

    fn select_driver(&mut self, id: &'static str, window: &mut Window, cx: &mut Context<Self>) {
        self.selected_driver_id = id;
        self.driver_dropdown_open = false;
        if let Some(entry) = driver_catalog().iter().find(|d| d.id == id) {
            let port_str = entry
                .default_port
                .map_or_else(String::new, |p| p.to_string());
            self.port_input.update(cx, |state, cx| {
                state.set_value(port_str, window, cx);
            });
            let (uri_hint, database_hint, username_hint) = field_hints(entry);
            self.uri_input.update(cx, |state, cx| {
                state.set_placeholder(uri_hint, window, cx);
            });
            self.database_input.update(cx, |state, cx| {
                state.set_placeholder(database_hint, window, cx);
            });
            self.username_input.update(cx, |state, cx| {
                state.set_placeholder(username_hint, window, cx);
            });
        }
        cx.notify();
    }

    fn test_connection(&mut self, cx: &mut Context<Self>) {
        if self.test_state.is_loading() {
            return;
        }
        self.save_error = None;
        let candidate = match self.build_candidate(cx) {
            Ok(c) => c,
            Err(err) => {
                self.test_state = AsyncState::Failed(err.to_string());
                cx.notify();
                return;
            }
        };

        self.test_state = AsyncState::Loading;
        cx.notify();

        let manager = self.manager.clone();
        let uri = candidate.0.uri;
        let profile = candidate.1;

        let task = self.tokio.spawn(
            cx,
            async move { manager.test_profile(&profile, &uri).await },
        );

        cx.spawn(async move |this, cx| {
            let res = task.await;
            let _ = this.update(cx, |view, cx| {
                view.test_state = match res {
                    Ok(health) => AsyncState::Loaded(health),
                    Err(err) => AsyncState::Failed(err.to_string()),
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn save_connection(&mut self, cx: &mut Context<Self>) {
        if self.is_saving {
            return;
        }
        self.save_error = None;
        let (req, _) = match self.build_candidate(cx) {
            Ok(v) => v,
            Err(err) => {
                self.save_error = Some(err.to_string());
                cx.notify();
                return;
            }
        };

        self.is_saving = true;
        if let Some(original_name) = self.editing_profile_name.clone() {
            match self.store.update_profile(&original_name, req) {
                Ok(profile) => {
                    self.is_saving = false;
                    cx.emit(ConnectionFormEvent::Updated {
                        original_name,
                        profile,
                    });
                }
                Err(err) => {
                    self.is_saving = false;
                    self.save_error = Some(err.to_string());
                    cx.notify();
                }
            }
        } else {
            match self.store.add_profile(req) {
                Ok(profile) => {
                    self.is_saving = false;
                    cx.emit(ConnectionFormEvent::Saved(profile));
                }
                Err(err) => {
                    self.is_saving = false;
                    self.save_error = Some(err.to_string());
                    cx.notify();
                }
            }
        }
    }

    fn render_driver_selector(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let selected = self.selected_catalog_entry();
        let filter_query = self.driver_filter.read(cx).value().to_ascii_lowercase();

        v_flex()
            .gap_1()
            .child(
                Button::new("driver-selector-trigger")
                    .outline()
                    .w_full()
                    .justify_between()
                    .selected(self.driver_dropdown_open)
                    .child(
                        h_flex()
                            .gap_2()
                            .items_center()
                            .child(
                                svg()
                                    .path(selected.svg_asset_path)
                                    .size_4()
                                    .text_color(cx.theme().foreground),
                            )
                            .child(div().text_sm().child(selected.label))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .child(selected.category),
                            ),
                    )
                    .child(Icon::new(LucideIcon::ChevronDown).xsmall())
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.driver_dropdown_open = !this.driver_dropdown_open;
                        cx.notify();
                    })),
            )
            .when(self.driver_dropdown_open, |container| {
                let matching: Vec<_> = driver_catalog()
                    .iter()
                    .filter(|entry| {
                        filter_query.is_empty()
                            || entry.label.to_ascii_lowercase().contains(&filter_query)
                            || entry.category.to_ascii_lowercase().contains(&filter_query)
                    })
                    .collect();

                container.child(
                    v_flex()
                        .gap_1()
                        .p_2()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().popover)
                        .child(
                            Input::new(&self.driver_filter)
                                .small()
                                .prefix(Icon::new(LucideIcon::Search).xsmall())
                                .cleanable(true),
                        )
                        .children(matching.into_iter().map(|entry| {
                            let id = entry.id;
                            let is_active = entry.is_active();
                            let is_selected = entry.id == self.selected_driver_id;
                            Button::new(SharedString::from(format!("driver-option-{}", entry.id)))
                                .ghost()
                                .small()
                                .w_full()
                                .justify_between()
                                .selected(is_selected)
                                .disabled(!is_active)
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            svg()
                                                .path(entry.svg_asset_path)
                                                .size_4()
                                                .text_color(cx.theme().foreground),
                                        )
                                        .child(div().text_sm().child(entry.label)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .child(if is_active { entry.category } else { "Planned" }),
                                )
                                .on_click(cx.listener(move |this, _, window, cx| {
                                    this.select_driver(id, window, cx);
                                }))
                        })),
                )
            })
    }
}

/// The URI example and the database and username hints the form shows for a driver.
#[must_use]
fn field_hints(entry: &qdx_core::DriverCatalogEntry) -> (String, &'static str, &'static str) {
    if entry.driver_kind.is_some_and(|kind| kind.is_file_based()) {
        // The database is a file on this computer; there is no user to name.
        let example = match entry.driver_kind {
            Some(qdx_core::DriverKind::DuckDb) => "app.duckdb",
            _ => "app.db",
        };
        (
            format!("{}/path/to/{example}", entry.uri_scheme),
            match entry.driver_kind {
                Some(qdx_core::DriverKind::DuckDb) => "/path/to/app.duckdb or :memory:",
                _ => "/path/to/app.db or :memory:",
            },
            "",
        )
    } else if entry.driver_kind == Some(qdx_core::DriverKind::Redis) {
        // Redis logs in with a password alone, and its database is a numbered index.
        let port = entry
            .default_port
            .map_or_else(String::new, |port| format!(":{port}"));
        (
            format!("{}:password@localhost{port}/0", entry.uri_scheme),
            "0",
            "default user (leave empty for the default user)",
        )
    } else if entry.driver_kind == Some(qdx_core::DriverKind::ClickHouse) {
        // ClickHouse speaks HTTP and signs in as `default` on a database of that name.
        let port = entry
            .default_port
            .map_or_else(String::new, |port| format!(":{port}"));
        (
            format!(
                "{}default:password@localhost{port}/analytics",
                entry.uri_scheme
            ),
            "default",
            "default",
        )
    } else if matches!(
        entry.driver_kind,
        Some(qdx_core::DriverKind::Mysql) | Some(qdx_core::DriverKind::MariaDb)
    ) {
        // MySQL and MariaDB name a database in the path, and most servers sign in as `root`.
        let port = entry
            .default_port
            .map_or_else(String::new, |port| format!(":{port}"));
        (
            format!("{}root:password@localhost{port}/app", entry.uri_scheme),
            "app",
            "root",
        )
    } else {
        (
            format!("{}user:password@localhost/db", entry.uri_scheme),
            "app",
            "postgres",
        )
    }
}

impl Render for ConnectionFormView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let env_index = match self.env {
            EnvironmentTag::Local => Some(0),
            EnvironmentTag::Development => Some(1),
            EnvironmentTag::Staging => Some(2),
            EnvironmentTag::Prod => Some(3),
        };
        let mode_index = match self.input_mode {
            InputMode::Uri => Some(0),
            InputMode::Fields => Some(1),
        };
        let tls_index = match self.tls_mode {
            TlsMode::Prefer => Some(0),
            TlsMode::Require => Some(1),
            TlsMode::Disable => Some(2),
            TlsMode::VerifyFull => Some(3),
        };

        let is_editing = self.editing_profile_name.is_some();
        // A file-based driver is configured by its path alone: no host, port, credentials or
        // TLS, and no other databases on "the server" to show.
        let file_based = self
            .selected_catalog_entry()
            .driver_kind
            .is_some_and(|kind| kind.is_file_based());
        v_flex()
            .gap_3()
            .w_full()
            .when(!is_editing, |col| {
                col.child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .pb_1()
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .child(
                            Button::new("conn-import-dbeaver")
                                .outline()
                                .xsmall()
                                .icon(Icon::new(LucideIcon::Download).xsmall())
                                .label("Import from DBeaver…")
                                .on_click(cx.listener(|_, _, _, cx| {
                                    cx.emit(ConnectionFormEvent::OpenImportDbeaver);
                                })),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child("Or configure manually"),
                        ),
                )
            })
            .child(
                Form::new()
                    .child(
                        Field::new()
                            .label("Driver")
                            .child(self.render_driver_selector(cx)),
                    )
                    .child(
                        Field::new()
                            .label("Profile name")
                            .description("Lowercase letters, digits, '-' or '_'")
                            .child(Input::new(&self.name_input).id("conn-name")),
                    )
                    .child(
                        Field::new().label("Connection method").child(
                            RadioGroup::horizontal("conn-method")
                                .selected_index(mode_index)
                                .child(Radio::new("mode-uri").label("Connection URI"))
                                .child(Radio::new("mode-fields").label("Individual fields"))
                                .on_change(cx.listener(|this, ix, _, cx| {
                                    this.input_mode = if *ix == 0 {
                                        InputMode::Uri
                                    } else {
                                        InputMode::Fields
                                    };
                                    cx.notify();
                                })),
                        ),
                    )
                    .when(self.input_mode == InputMode::Uri, |form| {
                        form.child(
                            Field::new()
                                .label("Connection URI")
                                .description("Credentials are stored strictly in your OS keychain.")
                                .child(
                                    Input::new(&self.uri_input)
                                        .id("conn-uri")
                                        .content_type(InputContentType::Password)
                                        .mask_toggle(),
                                ),
                        )
                    })
                    .when(self.input_mode == InputMode::Fields && file_based, |form| {
                        form.child(
                            Field::new()
                                .label("Database path")
                                .description(
                                    "A file on this computer (/path/to/app.db), or :memory: for a \
                                     database that lives only in this session.",
                                )
                                .child(Input::new(&self.database_input).id("conn-db")),
                        )
                    })
                    .when(self.input_mode == InputMode::Fields && !file_based, |form| {
                        form.child(
                            Field::new().label("Host & port").child(
                                h_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        div()
                                            .flex_1()
                                            .child(Input::new(&self.host_input).id("conn-host")),
                                    )
                                    .child(
                                        div()
                                            .w_24()
                                            .child(Input::new(&self.port_input).id("conn-port")),
                                    ),
                            ),
                        )
                        .child(
                            Field::new()
                                .label("Database")
                                .child(Input::new(&self.database_input).id("conn-db")),
                        )
                        .child(
                            Field::new().label("Credentials").child(
                                h_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        div().flex_1().child(
                                            Input::new(&self.username_input).id("conn-user"),
                                        ),
                                    )
                                    .child(
                                        div().flex_1().child(
                                            Input::new(&self.password_input)
                                                .id("conn-pass")
                                                .content_type(InputContentType::Password)
                                                .mask_toggle(),
                                        ),
                                    ),
                            ),
                        )
                        .child(
                            Field::new().label("TLS").child(
                                RadioGroup::horizontal("conn-tls")
                                    .selected_index(tls_index)
                                    .child(Radio::new("tls-prefer").label("Prefer"))
                                    .child(Radio::new("tls-require").label("Require"))
                                    .child(Radio::new("tls-disable").label("Disable"))
                                    .child(Radio::new("tls-verify").label("Verify full"))
                                    .on_change(cx.listener(|this, ix, _, cx| {
                                        this.tls_mode = match *ix {
                                            0 => TlsMode::Prefer,
                                            1 => TlsMode::Require,
                                            2 => TlsMode::Disable,
                                            _ => TlsMode::VerifyFull,
                                        };
                                        cx.notify();
                                    })),
                            ),
                        )
                    })
                    .child(
                        Field::new().label("Environment").child(
                            RadioGroup::horizontal("conn-env")
                                .selected_index(env_index)
                                .child(Radio::new("env-local").label("Local"))
                                .child(Radio::new("env-dev").label("Development"))
                                .child(Radio::new("env-staging").label("Staging"))
                                .child(Radio::new("env-prod").label("Production"))
                                .on_change(cx.listener(|this, ix, _, cx| {
                                    this.env = match *ix {
                                        0 => EnvironmentTag::Local,
                                        1 => EnvironmentTag::Development,
                                        2 => EnvironmentTag::Staging,
                                        _ => {
                                            this.readonly = true;
                                            EnvironmentTag::Prod
                                        }
                                    };
                                    cx.notify();
                                })),
                        ),
                    )
                    .child(
                        Field::new().label_indent(false).child(
                            Switch::new("conn-readonly")
                                .label("Readonly mode (blocks write queries until unlocked)")
                                .checked(self.readonly)
                                .on_change(cx.listener(|this, checked, _, cx| {
                                    this.readonly = *checked;
                                    cx.notify();
                                })),
                        ),
                    )
                    .when(!file_based, |form| {
                        form.child(
                            Field::new().label_indent(false).child(
                                Switch::new("conn-show-all-dbs")
                                    .label("Show all databases (discover and switch between databases on this server)")
                                    .checked(self.show_all_databases)
                                    .on_change(cx.listener(|this, checked, _, cx| {
                                        this.show_all_databases = *checked;
                                        cx.notify();
                                    })),
                            ),
                        )
                    }),
            )
            .when_some(
                match &self.test_state {
                    AsyncState::Idle => None,
                    AsyncState::Loading => {
                        Some(Alert::info("conn-test-loading", "Testing connection…").small())
                    }
                    AsyncState::Loaded(h) => Some(
                        Alert::success(
                            "conn-test-ok",
                            SharedString::from(format!(
                                "Connected to {} ({} ms)",
                                h.driver_version, h.latency_ms
                            )),
                        )
                        .small(),
                    ),
                    AsyncState::Failed(msg) => {
                        Some(Alert::error("conn-test-err", SharedString::from(msg.clone())).small())
                    }
                },
                |el, alert| el.child(alert),
            )
            .when_some(self.save_error.as_ref(), |el, err| {
                el.child(Alert::error("conn-save-err", SharedString::from(err.clone())).small())
            })
            .child(
                h_flex()
                    .justify_between()
                    .pt_2()
                    .child(
                        Button::new("test-connection")
                            .outline()
                            .label("Test connection")
                            .loading(self.test_state.is_loading())
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.test_connection(cx);
                            })),
                    )
                    .child(
                        h_flex()
                            .gap_2()
                            .child(
                                Button::new("cancel-connection")
                                    .ghost()
                                    .label("Cancel")
                                    .on_click(cx.listener(|_, _, _, cx| {
                                        cx.emit(ConnectionFormEvent::Cancelled);
                                    })),
                            )
                            .child(
                                Button::new("save-connection")
                                    .primary()
                                    .label(if is_editing {
                                        "Save changes"
                                    } else {
                                        "Save connection"
                                    })
                                    .loading(self.is_saving)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.save_connection(cx);
                                    })),
                            ),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(tls_mode: Option<TlsMode>) -> ParsedUriMetadata {
        ParsedUriMetadata {
            host: "db.internal".into(),
            port: Some(5432),
            database: Some("app".into()),
            username: Some("dev".into()),
            tls_mode,
        }
    }

    #[test]
    fn uri_mode_lets_the_pasted_uri_decide_tls_never_the_hidden_radio() {
        // The form defaults to URI mode with the radio parked on its own value: an explicit
        // `sslmode` in the pasted URI must reach the store untouched.
        let explicit = parsed(Some(TlsMode::VerifyFull));
        let requested = request_tls_mode(InputMode::Uri, TlsMode::Prefer, &explicit, false);
        assert_eq!(requested, Some(TlsMode::VerifyFull));
        assert_eq!(
            effective_tls_mode(EnvironmentTag::Local, requested, &explicit),
            TlsMode::VerifyFull
        );

        // A weaker explicit choice is the operator's, not something the hidden radio upgrades.
        let disabled = parsed(Some(TlsMode::Disable));
        assert_eq!(
            request_tls_mode(InputMode::Uri, TlsMode::Require, &disabled, false),
            Some(TlsMode::Disable)
        );

        // No TLS parameter: nothing is sent and the store applies the fail-closed default
        // (`Require`, or `VerifyFull` for production) instead of the unshown radio value.
        let omitted = parsed(None);
        assert_eq!(
            request_tls_mode(InputMode::Uri, TlsMode::Prefer, &omitted, false),
            None
        );
        assert_eq!(
            effective_tls_mode(EnvironmentTag::Local, None, &omitted),
            TlsMode::Require
        );
        assert_eq!(
            effective_tls_mode(EnvironmentTag::Prod, None, &omitted),
            TlsMode::VerifyFull
        );
    }

    #[test]
    fn parsed_uri_tls_modes_flow_through_to_the_effective_mode() {
        for (uri, expected) in [
            (
                "postgres://dev:pw@db.internal:5432/app?sslmode=verify-full",
                TlsMode::VerifyFull,
            ),
            (
                "postgres://dev:pw@db.internal:5432/app?sslmode=require",
                TlsMode::Require,
            ),
            ("mongodb://db.internal:27017/app?tls=true", TlsMode::Require),
        ] {
            let driver = if uri.starts_with("mongodb") {
                qdx_core::DriverKind::Mongo
            } else {
                qdx_core::DriverKind::Postgres
            };
            let parsed = parse_connection_uri(driver, uri).unwrap();
            let requested = request_tls_mode(InputMode::Uri, TlsMode::Prefer, &parsed, false);
            assert_eq!(requested, Some(expected), "{uri}");
            assert_eq!(
                effective_tls_mode(EnvironmentTag::Local, requested, &parsed),
                expected,
                "{uri}"
            );
        }
    }

    #[test]
    fn redis_uri_tls_mode_flows_through_to_the_effective_mode() {
        // A `rediss://` URI is `Require`, exactly like `mongodb+srv://`, and a TLS hint in the
        // query still decides when it names a stricter mode.
        for (uri, expected) in [
            (
                "rediss://:pw@cache.internal:6380/2#insecure",
                TlsMode::Require,
            ),
            ("valkeys://cache.internal/0", TlsMode::Require),
            (
                "redis://:pw@cache.internal:6379/0?sslmode=verify-full",
                TlsMode::VerifyFull,
            ),
        ] {
            let parsed = parse_connection_uri(qdx_core::DriverKind::Redis, uri).unwrap();
            let requested = request_tls_mode(InputMode::Uri, TlsMode::Prefer, &parsed, false);
            assert_eq!(requested, Some(expected), "{uri}");
            assert_eq!(
                effective_tls_mode(EnvironmentTag::Local, requested, &parsed),
                expected,
                "{uri}"
            );
        }
        // A plaintext URI carries no mode of its own: pasted as-is it asks for none, and the
        // fail-closed default applies; chosen in the fields view, the radio decides.
        let parsed =
            parse_connection_uri(qdx_core::DriverKind::Redis, "redis://cache.internal/0").unwrap();
        assert_eq!(parsed.tls_mode, None);
        assert_eq!(
            request_tls_mode(InputMode::Uri, TlsMode::Prefer, &parsed, false),
            None
        );
        assert_eq!(
            effective_tls_mode(EnvironmentTag::Local, None, &parsed),
            TlsMode::Require
        );
        assert_eq!(
            request_tls_mode(InputMode::Fields, TlsMode::Disable, &parsed, false),
            Some(TlsMode::Disable)
        );

        // The driver selector's example follows the Redis URI rules.
        let redis = driver_catalog()
            .iter()
            .find(|entry| entry.id == "redis")
            .unwrap();
        assert_eq!(redis.driver_kind, Some(qdx_core::DriverKind::Redis));
        assert_eq!(
            field_hints(redis),
            (
                "redis://:password@localhost:6379/0".to_string(),
                "0",
                "default user (leave empty for the default user)"
            )
        );
        let postgres = driver_catalog()
            .iter()
            .find(|entry| entry.id == "postgres")
            .unwrap();
        assert_eq!(
            field_hints(postgres),
            (
                "postgres://user:password@localhost/db".to_string(),
                "app",
                "postgres"
            )
        );
        // ClickHouse is an active server driver whose own user and database are `default`.
        let clickhouse = driver_catalog()
            .iter()
            .find(|entry| entry.id == "clickhouse")
            .unwrap();
        assert_eq!(
            clickhouse.driver_kind,
            Some(qdx_core::DriverKind::ClickHouse)
        );
        assert!(
            !clickhouse
                .driver_kind
                .is_some_and(|kind| kind.is_file_based())
        );
        assert_eq!(
            field_hints(clickhouse),
            (
                "clickhouse://default:password@localhost:8123/analytics".to_string(),
                "default",
                "default"
            )
        );
    }

    #[test]
    fn mysql_and_mariadb_are_active_server_drivers_with_their_own_hints() {
        for (id, kind, scheme) in [
            ("mysql", qdx_core::DriverKind::Mysql, "mysql://"),
            ("mariadb", qdx_core::DriverKind::MariaDb, "mariadb://"),
        ] {
            let entry = driver_catalog().iter().find(|d| d.id == id).unwrap();
            assert_eq!(entry.driver_kind, Some(kind), "{id}");
            assert!(entry.is_active(), "{id}");
            assert_eq!(entry.uri_scheme, scheme, "{id}");
            assert!(!entry.driver_kind.is_some_and(|kind| kind.is_file_based()));
            assert_eq!(
                field_hints(entry),
                (
                    format!("{scheme}root:password@localhost:3306/app"),
                    "app",
                    "root"
                ),
                "{id}"
            );
        }
    }

    #[test]
    fn a_file_based_driver_is_configured_by_its_path_alone() {
        // The driver selector's example is a path, never a URI that smuggles credentials or a
        // port into what is only a file name.
        let sqlite = driver_catalog()
            .iter()
            .find(|entry| entry.id == "sqlite")
            .unwrap();
        assert!(sqlite.driver_kind.is_some_and(|kind| kind.is_file_based()));
        assert_eq!(
            field_hints(sqlite),
            (
                "sqlite:///path/to/app.db".to_string(),
                "/path/to/app.db or :memory:",
                ""
            )
        );

        for (typed, uri) in [
            ("/path/to/app.db", "sqlite:///path/to/app.db"),
            (" app.db ", "sqlite://app.db"),
            (":memory:", "sqlite://:memory:"),
        ] {
            assert_eq!(
                file_database_uri(qdx_core::DriverKind::Sqlite, typed, None)
                    .unwrap()
                    .expose(),
                uri,
                "{typed}"
            );
        }
        // A new profile with no path is refused rather than pointed at a host or a port.
        let err = file_database_uri(qdx_core::DriverKind::Sqlite, "   ", None).unwrap_err();
        assert!(
            err.to_string().contains("Database path is required"),
            "{err}"
        );
        // Editing one with the path left alone keeps what was saved, and nothing else of the
        // form can reach the URI.
        let saved = SecretString::new("sqlite:///data/app.db");
        assert_eq!(
            file_database_uri(qdx_core::DriverKind::Sqlite, "", Some(&saved))
                .unwrap()
                .expose(),
            "sqlite:///data/app.db"
        );
        assert_eq!(
            file_database_uri(qdx_core::DriverKind::Sqlite, "/elsewhere.db", Some(&saved))
                .unwrap()
                .expose(),
            "sqlite:///elsewhere.db"
        );
        // A path out to carry SQLite's own URI parameters is refused whole.
        assert!(file_database_uri(qdx_core::DriverKind::Sqlite, "/app.db?mode=rw", None).is_err());
        assert!(file_database_uri(qdx_core::DriverKind::Sqlite, "file:/app.db", None).is_err());
    }

    #[test]
    fn duckdb_is_a_file_based_driver_configured_by_its_path_alone() {
        let duckdb = driver_catalog()
            .iter()
            .find(|entry| entry.id == "duckdb")
            .unwrap();
        assert_eq!(duckdb.driver_kind, Some(qdx_core::DriverKind::DuckDb));
        assert!(duckdb.is_active());
        assert!(duckdb.driver_kind.is_some_and(|kind| kind.is_file_based()));
        assert_eq!(
            field_hints(duckdb),
            (
                "duckdb:///path/to/app.duckdb".to_string(),
                "/path/to/app.duckdb or :memory:",
                ""
            )
        );
        for (typed, uri) in [
            ("/path/to/app.duckdb", "duckdb:///path/to/app.duckdb"),
            (" app.duckdb ", "duckdb://app.duckdb"),
            (":memory:", "duckdb://:memory:"),
        ] {
            assert_eq!(
                file_database_uri(qdx_core::DriverKind::DuckDb, typed, None)
                    .unwrap()
                    .expose(),
                uri,
                "{typed}"
            );
        }
        // Nothing else of the form can reach the URI, and no engine setting rides on the path.
        let saved = SecretString::new("duckdb:///data/app.duckdb");
        assert_eq!(
            file_database_uri(qdx_core::DriverKind::DuckDb, "", Some(&saved))
                .unwrap()
                .expose(),
            "duckdb:///data/app.duckdb"
        );
        assert!(
            file_database_uri(
                qdx_core::DriverKind::DuckDb,
                "/app.duckdb?access_mode=rw",
                None
            )
            .is_err()
        );
        let err = file_database_uri(qdx_core::DriverKind::DuckDb, "   ", None).unwrap_err();
        assert!(
            err.to_string().contains("Database path is required"),
            "{err}"
        );
    }

    #[test]
    fn fields_mode_and_kept_saved_uri_preserve_the_profile_mode() {
        // Fields mode: the visible radio is authoritative.
        let parsed_uri = parsed(None);
        assert_eq!(
            request_tls_mode(InputMode::Fields, TlsMode::Prefer, &parsed_uri, false),
            Some(TlsMode::Prefer)
        );
        assert_eq!(
            effective_tls_mode(EnvironmentTag::Prod, Some(TlsMode::Prefer), &parsed_uri),
            TlsMode::Prefer
        );
        assert_eq!(
            effective_tls_mode(
                EnvironmentTag::Local,
                Some(TlsMode::VerifyFull),
                &parsed_uri
            ),
            TlsMode::VerifyFull
        );

        // Edit mode with a blank URI keeps the stored secret. Its parameter mirrors the saved
        // profile mode, which is re-sent as-is so an unrelated edit (e.g. a rename) never
        // changes it — notably for MongoDB `Prefer`, which has no canonical URI parameter.
        let saved = parsed(None);
        assert_eq!(
            request_tls_mode(InputMode::Uri, TlsMode::Prefer, &saved, true),
            Some(TlsMode::Prefer)
        );
        assert_eq!(
            effective_tls_mode(EnvironmentTag::Prod, Some(TlsMode::Prefer), &saved),
            TlsMode::Prefer
        );
    }
}
