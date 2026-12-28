use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, WindowExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputEvent, InputState},
    scroll::ScrollableElement as _,
    setting::{
        NumberFieldOptions, SelectIndex, SettingField, SettingGroup, SettingItem, SettingPage,
        Settings,
    },
    v_flex,
};
use gpui_kit::{
    App, AppContext as _, ClipboardItem, Context, Entity, EventEmitter, FontWeight, IntoElement,
    ParentElement as _, Render, SharedString, Styled as _, Subscription, WeakEntity, Window, div,
    prelude::FluentBuilder as _, px,
};
use qdx_core::{
    ActivityLogStore, AddRemoteHostRequest, ApiKeyRecord, ApiKeyStore, AppSettings, BuildInfo,
    ConnectionProfile, CreateApiKeyRequest, CreatedApiKey, DEFAULT_MCP_PORT,
    DEFAULT_REMOTE_API_PORT, McpActivityEntry, ProfileStore, RemoteHostConfig, RemoteHostStore,
    RemoteSyncResult, SecretString, SettingsStore, UpdateApiKeyRequest, UpdateOffer,
};
use qdx_mcp::current_mcp_bearer_token;
use qdx_mcp::installer::{
    McpClientEndpoint, McpClientTarget, McpConfigFormat, install_client, is_client_detected,
    is_client_installed, manual_setup_snippet_for, remove_client, resolve_qdx_command,
};
use qdx_mcp::tls::export_public_cert;
use qdx_remote::{export_current_server_yaml, export_remote_public_cert};

use crate::model::{format_tls_sans, parse_tls_sans, remote_tls_start_refusal};
use crate::workbench::WorkbenchView;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UiUpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate {
        checked_at: Option<String>,
    },
    Available(UpdateOffer),
    Downloading {
        version: String,
        percent: Option<u8>,
    },
    ReadyToRestart {
        version: String,
    },
    ExternallyManaged {
        version: String,
        manager: &'static str,
        command: &'static str,
    },
    Error(String),
}

#[derive(Debug, Clone)]
pub enum SettingsControllerEvent {
    SettingsChanged(AppSettings),
    ToggleMcpDaemon(bool),
    ToggleRemoteApiDaemon(bool),
    SyncRemotes,
    RemotesChanged,
    OpenImportDbeaver,
    CheckForUpdates,
    InstallUpdate,
    RestartForUpdate,
}

/// Shared state entity driving `gpui_kit::component::setting::Settings` pages.
pub struct SettingsController {
    pub settings: AppSettings,
    pub store: Arc<SettingsStore>,
    pub profile_store: Arc<ProfileStore>,
    pub profiles: Vec<ConnectionProfile>,
    pub mcp_running_addr: Option<String>,
    pub mcp_active_clients: usize,
    pub mcp_status_note: Option<String>,
    /// Why the MCP daemon the workbench last reported running is no longer on record as
    /// such (see [`SettingsController::reconcile_mcp_daemon`]); shown in the status row
    /// while nothing is running.
    pub mcp_daemon_lost: Option<String>,
    /// The workbench that starts and stops the MCP daemon, set while the settings dialog is
    /// open. It holds the daemon's handle, which says whether qdx itself still serves the
    /// recorded address; the dialog has it drop a daemon that exited (see
    /// [`reap_dead_mcp_daemon`]) before it shows the server as running or hands out that
    /// address. Weak, because the workbench owns this controller.
    pub mcp_daemon_owner: Option<WeakEntity<WorkbenchView>>,
    pub remote_api_running_addr: Option<String>,
    pub remote_api_active_clients: usize,
    pub remote_api_status_note: Option<String>,
    /// Outcome of the last "Save" of the Remote API TLS SANs entry, shown under the entry.
    pub remote_tls_sans_note: Option<String>,
    /// Why the Remote API TLS SANs entry as typed was not saved; shown under the entry in
    /// place of `remote_tls_sans_note`.
    pub remote_tls_sans_error: Option<String>,
    pub api_key_store: Arc<ApiKeyStore>,
    pub api_keys: Vec<ApiKeyRecord>,
    pub newly_created_api_key: Option<CreatedApiKey>,
    pub new_key_all_connections: bool,
    pub new_key_selected_connections: BTreeSet<String>,
    pub new_key_allow_write: bool,
    pub remote_store: Option<Arc<RemoteHostStore>>,
    pub remotes: Vec<RemoteHostConfig>,
    pub remote_sync_results: Vec<RemoteSyncResult>,
    pub new_remote_insecure_tls: bool,
    pub remote_client_status_note: Option<String>,
    pub activity_drawer_open: bool,
    pub manual_snippet_open: bool,
    pub more_agents_open: bool,
    pub manual_format: McpConfigFormat,
    pub recent_activity: Vec<McpActivityEntry>,
    pub default_page_ix: usize,
    /// Last failed settings write; shown at the top of the dialog so a switch never implies a
    /// protection that was not persisted.
    pub settings_save_error: Option<String>,
    pub update_status: UiUpdateStatus,
}

impl EventEmitter<SettingsControllerEvent> for SettingsController {}

impl SettingsController {
    pub fn new(
        settings: AppSettings,
        store: Arc<SettingsStore>,
        profile_store: Arc<ProfileStore>,
        remote_store: Option<Arc<RemoteHostStore>>,
        profiles: Vec<ConnectionProfile>,
    ) -> Self {
        let config_dir = profile_store.config_dir().to_path_buf();
        let recent_activity = ActivityLogStore::with_dir(&config_dir)
            .list_recent(30)
            .unwrap_or_default();
        let api_key_store = Arc::new(ApiKeyStore::with_dir(&config_dir));
        let api_keys = api_key_store.list().unwrap_or_default();
        let remotes = remote_store
            .as_ref()
            .and_then(|rs| rs.list_remotes().ok())
            .unwrap_or_default();
        Self {
            settings,
            store,
            profile_store,
            profiles,
            mcp_running_addr: None,
            mcp_active_clients: 0,
            mcp_status_note: None,
            mcp_daemon_lost: None,
            mcp_daemon_owner: None,
            remote_api_running_addr: None,
            remote_api_active_clients: 0,
            remote_api_status_note: None,
            remote_tls_sans_note: None,
            remote_tls_sans_error: None,
            api_key_store,
            api_keys,
            newly_created_api_key: None,
            new_key_all_connections: true,
            new_key_selected_connections: BTreeSet::new(),
            new_key_allow_write: false,
            remote_store,
            remotes,
            remote_sync_results: Vec::new(),
            new_remote_insecure_tls: false,
            remote_client_status_note: None,
            activity_drawer_open: false,
            manual_snippet_open: false,
            more_agents_open: false,
            manual_format: McpConfigFormat::JsonMcpServers,
            recent_activity,
            default_page_ix: 0,
            settings_save_error: None,
            update_status: UiUpdateStatus::Idle,
        }
    }

    /// Reloads the key list. A failed read keeps the list as last read — an empty one would
    /// read as "every key was revoked" while the keys still authenticate — and returns the
    /// error for the caller to show.
    pub fn refresh_api_keys(&mut self) -> Result<(), String> {
        match self.api_key_store.list() {
            Ok(keys) => {
                self.api_keys = keys;
                Ok(())
            }
            Err(err) => Err(format!("Could not read API keys: {err}")),
        }
    }

    /// Forgets the raw secret of the last created API key.
    ///
    /// "Shown once" only holds if the secret does not outlive the dialog that revealed it, and
    /// the controller does: the dialog calls this whenever it opens or closes.
    pub fn clear_newly_created_api_key(&mut self, cx: &mut Context<Self>) {
        if self.newly_created_api_key.take().is_some() {
            cx.notify();
        }
    }

    /// Enables or disables an API key, then reloads the list.
    ///
    /// A failed write is never dropped: the manifest is unchanged, so the key keeps its access.
    /// The error reaches `remote_api_status_note` and the list stays as last read.
    pub fn set_api_key_enabled(&mut self, id: &str, enabled: bool, cx: &mut Context<Self>) {
        let written = self
            .api_key_store
            .update(
                id,
                UpdateApiKeyRequest {
                    enabled: Some(enabled),
                    ..Default::default()
                },
            )
            .map_err(|err| {
                format!(
                    "Could not {} API key '{id}': {err}",
                    if enabled { "enable" } else { "disable" }
                )
            });
        self.finish_api_key_change(cx, written, |record| {
            format!(
                "{} API key '{}'",
                if enabled { "Enabled" } else { "Disabled" },
                record.label
            )
        });
    }

    /// Revokes an API key, then reloads the list (see [`Self::set_api_key_enabled`]).
    pub fn revoke_api_key(&mut self, id: &str, cx: &mut Context<Self>) {
        let revoked = self
            .api_key_store
            .revoke(id)
            .map_err(|err| format!("Could not revoke API key '{id}': {err}"));
        self.finish_api_key_change(cx, revoked, |record| {
            format!("Revoked API key '{}'", record.label)
        });
    }

    /// Reports the API key `write` and reloads the list. The note is the confirmation
    /// `describe` builds from the written record — qualified when the list could not be
    /// re-read, so it never passes for a failed write — or the error that stopped the write.
    /// The list itself is only ever replaced by a successful read.
    fn finish_api_key_change(
        &mut self,
        cx: &mut Context<Self>,
        write: Result<ApiKeyRecord, String>,
        describe: impl FnOnce(&ApiKeyRecord) -> String,
    ) {
        let outcome = write.and_then(|record| {
            let note = describe(&record);
            self.refresh_api_keys()
                .map_err(|err| format!("{note}, but the key list was not reloaded: {err}"))
                .map(|()| note)
        });
        self.remote_api_status_note = Some(match outcome {
            Ok(note) => note,
            Err(err) => err,
        });
        cx.notify();
    }

    /// Removes a remote host. Only a removal that was written reloads the list and tells the
    /// workbench the remotes changed; a failed write keeps the host listed and shows the error.
    pub fn remove_remote_host(&mut self, name: &str, cx: &mut Context<Self>) {
        let removed = self
            .remote_store
            .clone()
            .ok_or_else(|| "Remote host store unavailable".to_string())
            .and_then(|rs| {
                rs.remove_remote(name)
                    .map_err(|err| format!("Could not remove remote host '{name}': {err}"))
            });
        match removed {
            Ok(remote) => {
                let note = format!("Removed remote host '{}'", remote.name);
                self.remote_client_status_note = Some(match self.reload_remotes() {
                    Ok(()) => note,
                    // The host is gone from disk; only the list is stale now.
                    Err(err) => format!("{note}, but the host list was not reloaded: {err}"),
                });
                cx.emit(SettingsControllerEvent::RemotesChanged);
            }
            Err(err) => self.remote_client_status_note = Some(err),
        }
        cx.notify();
    }

    /// Reloads the remote host list for callers with nowhere to show a read error. The list is
    /// still never blanked by one (see [`Self::reload_remotes`]).
    pub fn refresh_remotes(&mut self) {
        let _ = self.reload_remotes();
    }

    /// Reloads the remote host list the way [`Self::refresh_api_keys`] reloads the key list: a
    /// failed read keeps the list as last read — an empty one would read as "every host was
    /// removed" while the hosts are still configured — and returns the error for the caller.
    fn reload_remotes(&mut self) -> Result<(), String> {
        let Some(rs) = self.remote_store.as_ref() else {
            // Without a store there is nothing to list.
            self.remotes.clear();
            return Ok(());
        };
        match rs.list_remotes() {
            Ok(remotes) => {
                self.remotes = remotes;
                Ok(())
            }
            Err(err) => Err(format!("could not read remote hosts: {err}")),
        }
    }

    #[must_use]
    pub fn remote_api_endpoint(&self) -> String {
        let scheme = if self.settings.remote_api.allow_remote_tls {
            "https"
        } else {
            "http"
        };
        self.remote_api_running_addr
            .as_ref()
            .map(|a| format!("{scheme}://{a}"))
            .unwrap_or_else(|| {
                format!(
                    "{scheme}://127.0.0.1:{}",
                    self.settings.remote_api.preferred_port
                )
            })
    }

    /// Persists the in-memory settings and forwards them to the workbench.
    ///
    /// A failed write is reported to the caller *without* emitting, so the caller can revert to
    /// the last value that was actually stored instead of advertising a change that did not stick.
    pub fn persist_and_emit(&mut self, cx: &mut Context<Self>) -> Result<(), String> {
        self.store
            .save(&self.settings)
            .map_err(|err| err.to_string())?;
        cx.emit(SettingsControllerEvent::SettingsChanged(
            self.settings.clone(),
        ));
        cx.notify();
        Ok(())
    }

    /// Applies `apply` to the settings and persists them.
    ///
    /// When the write fails the previous settings are restored, nothing is emitted, and the
    /// error is surfaced in [`Self::settings_save_error`]; returns `true` only when the change
    /// was persisted and emitted.
    pub fn persist_setting(
        &mut self,
        cx: &mut Context<Self>,
        apply: impl FnOnce(&mut AppSettings),
    ) -> bool {
        let previous = self.settings.clone();
        apply(&mut self.settings);
        match self.persist_and_emit(cx) {
            Ok(()) => {
                self.settings_save_error = None;
                true
            }
            Err(err) => {
                self.settings = previous;
                self.settings_save_error = Some(format!("Could not save settings: {err}"));
                cx.notify();
                false
            }
        }
    }

    /// Restarts the running MCP daemon so a change to a setting that is only read when the
    /// daemon starts (bind address, TLS, bearer token, port) takes effect immediately instead
    /// of at the next launch.
    pub fn restart_mcp_daemon_if_running(&mut self, cx: &mut Context<Self>) {
        if self.mcp_running_addr.is_some() {
            cx.emit(SettingsControllerEvent::ToggleMcpDaemon(false));
            cx.emit(SettingsControllerEvent::ToggleMcpDaemon(true));
        }
    }

    /// Remote API counterpart of [`Self::restart_mcp_daemon_if_running`].
    pub fn restart_remote_api_daemon_if_running(&mut self, cx: &mut Context<Self>) {
        if self.remote_api_running_addr.is_some() {
            cx.emit(SettingsControllerEvent::ToggleRemoteApiDaemon(false));
            cx.emit(SettingsControllerEvent::ToggleRemoteApiDaemon(true));
        }
    }

    /// Why the Remote API server will not start as configured, or `None` when it may.
    ///
    /// This is the check the workbench runs before binding, shown ahead of time: the server
    /// binds `0.0.0.0` as soon as "Allow remote access (TLS)" is on, and a self-signed
    /// certificate without a usable SAN is one no remote client can verify. Having the reason
    /// on the page means an enabled switch never reads as a server that can come up.
    #[must_use]
    pub fn remote_api_start_refusal(&self) -> Option<String> {
        let api = &self.settings.remote_api;
        let bind = if api.allow_remote_tls {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        remote_tls_start_refusal(bind, api.allow_remote_tls, &api.tls_sans)
    }

    /// Stores the Remote API TLS SANs as typed into the settings entry.
    ///
    /// Every entry has to be a name a client can connect to; one that is not keeps the whole
    /// list from being saved — the stored list, the one the running server's certificate was
    /// issued for, is left as it was — and the reason goes to `remote_tls_sans_error`.
    /// Returns `true` only when the stored list is what was typed.
    ///
    /// A running server is restarted so its certificate names the new entries; one that is
    /// enabled but was refused for lacking a usable name (see
    /// [`Self::remote_api_start_refusal`]) is started again.
    pub fn save_remote_tls_sans(&mut self, raw: &str, cx: &mut Context<Self>) -> bool {
        let sans = match parse_tls_sans(raw) {
            Ok(sans) => sans,
            Err(reason) => {
                self.remote_tls_sans_error = Some(format!("Not saved: {reason}."));
                self.remote_tls_sans_note = None;
                cx.notify();
                return false;
            }
        };
        self.remote_tls_sans_error = None;
        if sans == self.settings.remote_api.tls_sans {
            self.remote_tls_sans_note = Some("Already saved as entered.".into());
            cx.notify();
            return true;
        }
        let was_refused = self.remote_api_start_refusal().is_some();
        if !self.persist_setting(cx, |settings| settings.remote_api.tls_sans = sans) {
            // The failed write is reported at the top of the dialog; repeat it by the entry.
            self.remote_tls_sans_error = self.settings_save_error.clone();
            self.remote_tls_sans_note = None;
            cx.notify();
            return false;
        }
        let running = self.remote_api_running_addr.is_some();
        // Only a list that no longer refuses the server may start it; saving an empty list
        // over a blank one changes nothing the server would come up for.
        let starts_again = was_refused
            && self.remote_api_start_refusal().is_none()
            && self.settings.remote_api.enabled;
        self.remote_tls_sans_note = Some(
            if running {
                "Saved — the running Remote API server restarts with a certificate for these names."
            } else if starts_again {
                "Saved — starting the Remote API server, which was refused for lacking a usable name."
            } else {
                "Saved — used for the certificate the next time the Remote API server starts."
            }
            .to_string(),
        );
        if running {
            self.restart_remote_api_daemon_if_running(cx);
        } else if starts_again {
            cx.emit(SettingsControllerEvent::ToggleRemoteApiDaemon(true));
        }
        cx.notify();
        true
    }

    /// Drops the "running" MCP status once nothing accepts connections at the recorded
    /// address any more; returns whether it did.
    ///
    /// The workbench records `mcp_running_addr` when it starts the daemon, but a daemon that
    /// later exits — crash, port lost, killed from outside — leaves the address on record,
    /// and with it a status row that says "Running" and an [`Self::endpoint_for_install`]
    /// that would write the vault bearer token into a client config for a port qdx no longer
    /// holds. The address is only dropped on a refused connection: while something still
    /// listens there, the workbench's report stands. The probe cannot say *who* listens
    /// there, so the dialog first has the workbench drop a daemon that exited
    /// ([`reap_dead_mcp_daemon`]), which does not need the address to have gone silent.
    pub fn reconcile_mcp_daemon(&mut self, cx: &mut Context<Self>) -> bool {
        let Some(addr) = self.mcp_running_addr.clone() else {
            return false;
        };
        if is_listening(&addr) {
            return false;
        }
        self.forget_mcp_daemon(&addr);
        cx.notify();
        true
    }

    /// Records that the MCP daemon on record as running exited on its own. The workbench
    /// reports this from the handle it holds ([`WorkbenchView::mcp_daemon_is_alive`]) once it
    /// dropped it, which is the one witness that cannot be mistaken: a listener that took over
    /// the address in the meantime (a possibility for [`Self::reconcile_mcp_daemon`], which
    /// only probes) is not qdx, so neither the "Running" status nor
    /// [`Self::endpoint_for_install`] may keep the address.
    pub fn mcp_daemon_exited(&mut self, cx: &mut Context<Self>) {
        let Some(addr) = self.mcp_running_addr.take() else {
            return;
        };
        self.forget_mcp_daemon(&addr);
        cx.notify();
    }

    /// Takes the daemon that served `addr` off the record as running, and says why.
    fn forget_mcp_daemon(&mut self, addr: &str) {
        self.mcp_running_addr = None;
        self.mcp_active_clients = 0;
        self.mcp_daemon_lost = Some(format!(
            "The MCP server is no longer running: nothing answers at {addr} any more. \
             Toggle \"Enable MCP Server\" off and on to start it again."
        ));
    }

    pub fn refresh_activity(&mut self, cx: &mut Context<Self>) {
        self.recent_activity = ActivityLogStore::with_dir(self.profile_store.config_dir())
            .list_recent(30)
            .unwrap_or_default();
        cx.notify();
    }

    pub fn current_endpoint(&self) -> McpClientEndpoint {
        if self.settings.mcp.enabled {
            let scheme = if self.settings.mcp.allow_remote_tls {
                "https"
            } else {
                "http"
            };
            let url = self
                .mcp_running_addr
                .clone()
                .map(|a| format!("{scheme}://{a}/mcp"))
                .unwrap_or_else(|| {
                    format!(
                        "{scheme}://127.0.0.1:{}/mcp",
                        self.settings.mcp.preferred_port
                    )
                });
            McpClientEndpoint::Http {
                url,
                bearer_token: None,
            }
        } else {
            Self::stdio_endpoint()
        }
    }

    /// Endpoint written into a coding-agent config, the only place the vault bearer token is
    /// handed out. The token is attached only while qdx itself serves `mcp_running_addr`: the
    /// enabled setting just says a daemon *should* be running, so falling back to the preferred
    /// port would give the token to whatever process squats it. The recorded address is probed
    /// for the same reason: a daemon that has exited since leaves the address on record for
    /// whatever takes the port next (see [`Self::reconcile_mcp_daemon`], which also corrects
    /// the status).
    pub fn endpoint_for_install(&self) -> McpClientEndpoint {
        match self.current_endpoint() {
            McpClientEndpoint::Http { url, .. }
                if self
                    .mcp_running_addr
                    .as_deref()
                    .is_some_and(|addr| is_listening(addr)) =>
            {
                let token = current_mcp_bearer_token(
                    &self.profile_store,
                    self.settings.mcp.auto_generate_token,
                )
                .map(|s| s.expose().to_string());
                McpClientEndpoint::Http {
                    url,
                    bearer_token: token,
                }
            }
            _ => Self::stdio_endpoint(),
        }
    }

    fn stdio_endpoint() -> McpClientEndpoint {
        McpClientEndpoint::Stdio {
            command: resolve_qdx_command(),
            args: vec!["mcp".into()],
        }
    }
}

/// How long a liveness probe may take. A daemon that has exited refuses the connection at
/// once; this only bounds the wait when the address is unreachable rather than closed.
const DAEMON_PROBE_TIMEOUT: Duration = Duration::from_millis(250);

/// How often the settings dialog re-checks the MCP daemon it shows as running, at most.
const MCP_DAEMON_PROBE_INTERVAL: Duration = Duration::from_secs(2);

/// Whether something still accepts TCP connections at `addr` (`host:port`, the form the
/// workbench records daemon addresses in).
///
/// This says a listener is there, not who runs it; it is enough to tell a daemon that has
/// exited from one that is still serving. An address that cannot be parsed is not probed:
/// the workbench's report is left to stand.
fn is_listening(addr: &str) -> bool {
    let Ok(recorded) = addr.parse::<SocketAddr>() else {
        return true;
    };
    // A daemon bound to the unspecified address (0.0.0.0 / ::) is reached over loopback.
    let probe = if recorded.ip().is_unspecified() {
        let loopback = if recorded.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        };
        SocketAddr::new(loopback, recorded.port())
    } else {
        recorded
    };
    TcpStream::connect_timeout(&probe, DAEMON_PROBE_TIMEOUT).is_ok()
}

/// Has the workbench that owns the MCP daemon, when the dialog knows it, drop a daemon handle
/// that outlived its daemon (`WorkbenchView::reap_dead_mcp_daemon`). The workbench then
/// reports the exit through [`SettingsController::mcp_daemon_exited`], whatever listens at
/// the address by now.
///
/// Only call this where the workbench is not being updated itself: it is updated here.
fn reap_dead_mcp_daemon(owner: &Option<WeakEntity<WorkbenchView>>, cx: &mut App) {
    if let Some(workbench) = owner.as_ref().and_then(WeakEntity::upgrade) {
        workbench.update(cx, |view, cx| {
            view.reap_dead_mcp_daemon(cx);
        });
    }
}

fn render_harness_rows(
    targets: &[McpClientTarget],
    ctrl: &Entity<SettingsController>,
    cx: &App,
) -> gpui_kit::AnyElement {
    let border_color = cx.theme().border;
    let bg_color = cx.theme().background;
    let muted_bg = cx.theme().muted;
    let muted_fg = cx.theme().muted_foreground;
    let success_fg = cx.theme().success;
    let mono_font = cx.theme().mono_font_family.clone();

    v_flex()
        .w_full()
        .rounded(cx.theme().radius_lg)
        .border_1()
        .border_color(border_color)
        .bg(bg_color)
        .overflow_hidden()
        .children(targets.iter().enumerate().map(|(ix, target)| {
            let target = *target;
            let installed = is_client_installed(target);
            let detected = !installed && is_client_detected(target);
            let cfg_display = target.config_display_path();
            let c_btn = ctrl.clone();
            let daemon_owner = ctrl.read(cx).mcp_daemon_owner.clone();

            v_flex()
                .w_full()
                .when(ix > 0, |row| row.border_t_1().border_color(border_color))
                .child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .gap_3()
                        .px_3()
                        .py_1()
                        .child(
                            v_flex()
                                .gap_0()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    h_flex()
                                        .gap_2()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(target.display_name()),
                                        )
                                        .when(installed, |row| {
                                            row.child(
                                                h_flex()
                                                    .gap_1()
                                                    .items_center()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(cx.theme().radius)
                                                    .bg(muted_bg)
                                                    .child(
                                                        Icon::new(LucideIcon::Check)
                                                            .xsmall()
                                                            .text_color(success_fg),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(success_fg)
                                                            .child("Enabled"),
                                                    ),
                                            )
                                        })
                                        .when(detected, |row| {
                                            row.child(
                                                div()
                                                    .px_1p5()
                                                    .py_0p5()
                                                    .rounded(cx.theme().radius)
                                                    .bg(muted_bg)
                                                    .text_xs()
                                                    .text_color(muted_fg)
                                                    .child("Detected"),
                                            )
                                        }),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .font_family(mono_font.clone())
                                        .text_color(muted_fg)
                                        .truncate()
                                        .child(cfg_display),
                                ),
                        )
                        .child({
                            let btn = Button::new(SharedString::from(format!(
                                "mcp-client-btn-{}",
                                target.id()
                            )))
                            .xsmall()
                            .tooltip(if installed {
                                SharedString::from(format!(
                                    "Remove qdx from {}",
                                    target.display_name()
                                ))
                            } else {
                                SharedString::from(format!("Add qdx to {}", target.display_name()))
                            })
                            .label(if installed { "Disable" } else { "Enable" })
                            .on_click(move |_, _, cx| {
                                // The vault token goes to whatever listens at the recorded
                                // address, so the daemon is confirmed to still be qdx's own
                                // before that address is written into a config: the workbench
                                // drops a daemon that exited, then the address is probed.
                                reap_dead_mcp_daemon(&daemon_owner, cx);
                                let (daemon_lost, install_ep) = c_btn.update(cx, |s, cx| {
                                    let lost = s.reconcile_mcp_daemon(cx);
                                    (lost, s.endpoint_for_install())
                                });
                                let res = if installed {
                                    remove_client(target).map(|_| {
                                        format!(
                                            "Disabled qdx in {} — restart it to reload tools.",
                                            target.display_name()
                                        )
                                    })
                                } else {
                                    install_client(target, &install_ep).map(|outcome| {
                                        let mut note = format!(
                                            "Enabled qdx for {} ({}) — restart it to load tools.",
                                            target.display_name(),
                                            outcome.path.display()
                                        );
                                        // Never drop install warnings (plaintext bearer
                                        // token copy in the client config) on the floor.
                                        for notice in &outcome.notices {
                                            note.push_str(" Warning: ");
                                            note.push_str(notice);
                                        }
                                        if daemon_lost {
                                            note.push_str(
                                                " The MCP HTTP server is no longer running, so the stdio command was configured instead.",
                                            );
                                        }
                                        note
                                    })
                                };
                                c_btn.update(cx, |s, cx| {
                                    s.mcp_status_note = Some(match res {
                                        Ok(msg) => msg,
                                        Err(err) => err.to_string(),
                                    });
                                    cx.notify();
                                });
                            });
                            if installed {
                                btn.ghost()
                            } else {
                                btn.outline()
                            }
                        }),
                )
        }))
        .into_any_element()
}

/// Dialog view wrapping `gpui_kit::component::setting::Settings` with all 10 categories.
pub struct SettingsDialogView {
    controller: Entity<SettingsController>,
    open_nonce: u64,
    harness_search: Entity<InputState>,
    api_key_label_input: Entity<InputState>,
    remote_name_input: Entity<InputState>,
    remote_url_input: Entity<InputState>,
    remote_key_input: Entity<InputState>,
    remote_ca_input: Entity<InputState>,
    remote_tls_sans_input: Entity<InputState>,
    /// When the MCP daemon was last probed from `render`; the dialog only renders on a
    /// change, so this bounds the probes to one per interval at most.
    mcp_probe_at: Option<Instant>,
    _subscriptions: Vec<Subscription>,
}

impl SettingsDialogView {
    #[must_use]
    pub fn new(
        controller: Entity<SettingsController>,
        open_nonce: u64,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        // The controller outlives the dialog, so the raw secret of a key created in an earlier
        // session is still in memory: forget it before this session renders anything.
        controller.update(cx, |s, cx| {
            s.clear_newly_created_api_key(cx);
            // The daemon may have exited since the workbench last reported it running.
            s.reconcile_mcp_daemon(cx);
        });
        let harness_search =
            cx.new(|cx| InputState::new(window, cx).placeholder("Filter coding agents…"));
        let api_key_label_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("e.g. laptop or ci-runner"));
        let remote_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("e.g. bastion"));
        let remote_url_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("https://db.internal:28431"));
        let remote_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("qdx_ak_...")
                .masked(true)
        });
        let remote_ca_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Optional CA cert PEM path"));
        let stored_sans = format_tls_sans(&controller.read(cx).settings.remote_api.tls_sans);
        let remote_tls_sans_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("db.internal, 10.0.0.5, *.example.com")
        });
        // Seeded with the stored list before anything subscribes to it, so loading that list
        // never reads as the user having typed it.
        remote_tls_sans_input.update(cx, |input, cx| input.set_value(stored_sans, window, cx));
        let search_sub = cx.subscribe_in(&harness_search, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        let sans_sub = cx.subscribe_in(&remote_tls_sans_input, window, |_, _, event, _, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        });
        Self {
            controller,
            open_nonce,
            harness_search,
            api_key_label_input,
            remote_name_input,
            remote_url_input,
            remote_key_input,
            remote_ca_input,
            remote_tls_sans_input,
            // `new` has just probed the daemon.
            mcp_probe_at: Some(Instant::now()),
            _subscriptions: vec![search_sub, sans_sub],
        }
    }

    /// Re-checks the MCP daemon (see [`SettingsController::reconcile_mcp_daemon`]) at most
    /// once per [`MCP_DAEMON_PROBE_INTERVAL`], so a daemon that exits while the dialog is open
    /// loses its "Running" status without waiting for a click. Only a daemon on record as
    /// running is probed.
    ///
    /// The workbench is asked first: its handle says whether qdx's own daemon still runs, which
    /// the probe cannot tell from another process that took the address over.
    fn probe_mcp_daemon(&mut self, cx: &mut Context<Self>) {
        if self.controller.read(cx).mcp_running_addr.is_none() {
            return;
        }
        if self
            .mcp_probe_at
            .is_some_and(|at| at.elapsed() < MCP_DAEMON_PROBE_INTERVAL)
        {
            return;
        }
        self.mcp_probe_at = Some(Instant::now());
        let daemon_owner = self.controller.read(cx).mcp_daemon_owner.clone();
        reap_dead_mcp_daemon(&daemon_owner, cx);
        self.controller.update(cx, |s, cx| {
            s.reconcile_mcp_daemon(cx);
        });
    }

    fn build_pages(&self, cx: &App) -> Vec<SettingPage> {
        let ctrl = self.controller.clone();
        let state = ctrl.read(cx).clone_snapshot();

        // 1. General
        let general = SettingPage::new("General")
            .icon(Icon::new(LucideIcon::Settings2))
            .default_open(state.default_page_ix == 0)
            .group(
                SettingGroup::new()
                    .title("Workspace & Execution")
                    .item(
                        SettingItem::new(
                            "Restore tabs on launch",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.general.restore_tabs_on_launch
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.general.restore_tabs_on_launch = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Reopen previously active tabs when launching qdx."),
                    )
                    .item(
                        SettingItem::new(
                            "Default row cap",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 10.0,
                                    max: 100_000.0,
                                    step: 100.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.general.default_row_limit as f64
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.general.default_row_limit =
                                                    val.round().clamp(10.0, 100_000.0) as usize;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(1000.0),
                        )
                        .description("Maximum rows loaded per query result set."),
                    )
                    .item(
                        SettingItem::new(
                            "Default query timeout (ms)",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 500.0,
                                    max: 120_000.0,
                                    step: 1000.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.general.default_timeout_ms as f64
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.general.default_timeout_ms =
                                                    val.round().clamp(500.0, 120_000.0) as u64;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(10_000.0),
                        )
                        .description("Statement timeout applied to PostgreSQL and MongoDB runs."),
                    ),
            );

        // 2. Table
        let table = SettingPage::new("Table")
            .icon(Icon::new(LucideIcon::Table))
            .group(
                SettingGroup::new()
                    .title("Data Grid")
                    .item(
                        SettingItem::new(
                            "Compact row density",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.table.compact_density
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.table.compact_density = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Keep tabular rows compact for scanning large result sets."),
                    )
                    .item(
                        SettingItem::new(
                            "Zebra-striped rows",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.table.striped_rows
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.table.striped_rows = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Alternating subtle row background dividers."),
                    )
                    .item(
                        SettingItem::new(
                            "Muted NULL indicators",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.table.show_null_badges
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.table.show_null_badges = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Visually distinguish NULL values from empty strings."),
                    ),
            );

        // 3. Editor
        let editor = SettingPage::new("Editor")
            .icon(Icon::new(LucideIcon::Code))
            .group(
                SettingGroup::new()
                    .title("Query Editor")
                    .item(
                        SettingItem::new(
                            "Show line numbers",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.editor.show_line_numbers
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.editor.show_line_numbers = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Display a synced line-number gutter in SQL/MQL editors."),
                    )
                    .item(
                        SettingItem::new(
                            "Indent size (spaces)",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 2.0,
                                    max: 8.0,
                                    step: 2.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| f64::from(c.read(cx).settings.editor.tab_size)
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.editor.tab_size =
                                                    val.round().clamp(2.0, 8.0) as u8;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(2.0),
                        )
                        .description("Indentation width used when formatting queries."),
                    ),
            );

        // 4. Fonts & Themes
        let appearance = SettingPage::new("Fonts & Themes")
            .icon(Icon::new(LucideIcon::Palette))
            .group(
                SettingGroup::new()
                    .title("Theme & Typography")
                    .item(
                        SettingItem::new(
                            "Dark mode",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.appearance.dark_mode
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        let mode = if val {
                                            gpui_kit::component::ThemeMode::Dark
                                        } else {
                                            gpui_kit::component::ThemeMode::Light
                                        };
                                        gpui_kit::component::Theme::change(mode, None, cx);
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.appearance.dark_mode = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Switch between dark and light workbench theme tokens."),
                    )
                    .item(
                        SettingItem::new(
                            "Monospace editor font size",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 10.0,
                                    max: 24.0,
                                    step: 1.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| {
                                        f64::from(c.read(cx).settings.appearance.mono_font_size)
                                    }
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.appearance.mono_font_size =
                                                    val.round().clamp(10.0, 24.0) as u16;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(12.0),
                        )
                        .description("Base monospace size for SQL/MQL and JSON viewers."),
                    ),
            );

        // 5. Security
        let security = SettingPage::new("Security")
            .icon(Icon::new(LucideIcon::ShieldCheck))
            .group(
                SettingGroup::new()
                    .title("Execution Guardrails & Secret Hygiene")
                    .item(
                        SettingItem::new(
                            "Approval needed for unsafe query",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| {
                                        c.read(cx)
                                            .settings
                                            .security
                                            .approval_needed_for_unsafe_query
                                    }
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.security.approval_needed_for_unsafe_query =
                                                    val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Require AlertDialog confirmation for Mutating or Destructive queries and all prod writes.")
                        .keywords(["danger", "confirm", "alert"]),
                    )
                    .item(
                        SettingItem::new(
                            "Default prod profiles to readonly",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.security.default_prod_readonly
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.security.default_prod_readonly = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Automatically lock new production profiles to read-only."),
                    )
                    .item(
                        SettingItem::new(
                            "Redact URIs in UI & logs",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.security.redact_uris_in_ui
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.security.redact_uris_in_ui = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Passwords remain exclusively in the OS Keychain (com.qdx.credentials)."),
                    ),
            );

        // 6. Connections
        let connections = SettingPage::new("Connections")
            .icon(Icon::new(LucideIcon::Database))
            .group(
                SettingGroup::new()
                    .title("Configured Profiles & Import")
                    .item(SettingItem::render({
                        let c = ctrl.clone();
                        let profiles = state.profiles.clone();
                        move |_, window, cx| {
                            let c_imp = c.clone();
                            v_flex()
                                .gap_2()
                                .w_full()
                                .child(
                                    h_flex()
                                        .justify_between()
                                        .items_center()
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(format!(
                                                    "{} saved profile(s) in connections.toml",
                                                    profiles.len()
                                                )),
                                        )
                                        .child(
                                            Button::new("settings-import-dbeaver")
                                                .outline()
                                                .small()
                                                .icon(Icon::new(LucideIcon::Download).xsmall())
                                                .label("Import from DBeaver…")
                                                .on_click({
                                                    let c_evt = c_imp.clone();
                                                    move |_, window, cx| {
                                                        window.close_dialog(cx);
                                                        c_evt.update(cx, |s, cx| {
                                                            // Settings is closing: the raw secret
                                                            // must not wait in the controller for
                                                            // the next session.
                                                            s.clear_newly_created_api_key(cx);
                                                            cx.emit(
                                                                SettingsControllerEvent::OpenImportDbeaver,
                                                            );
                                                        });
                                                    }
                                                }),
                                        ),
                                )
                                .children(profiles.iter().map(|p| {
                                    h_flex()
                                        .justify_between()
                                        .px_2p5()
                                        .py_1p5()
                                        .rounded(cx.theme().radius)
                                        .border_1()
                                        .border_color(cx.theme().border)
                                        .bg(cx.theme().background)
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .child(format!(
                                                    "{} ({} · {})",
                                                    p.name,
                                                    p.driver.display_name(),
                                                    p.env
                                                )),
                                        )
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(if p.readonly { "readonly" } else { "read/write" }),
                                        )
                                }))
                                .when(false, |x| {
                                    let _ = window;
                                    x
                                })
                        }
                    })),
            );

        // 7. Keymap
        let keymap = SettingPage::new("Keymap")
            .icon(Icon::new(LucideIcon::Keyboard))
            .group(
                SettingGroup::new()
                    .title("Keyboard Shortcuts")
                    .item(SettingItem::render(|_, _, cx| {
                        let pairs = [
                            ("Command Palette", "⌘K"),
                            ("Settings", "⌘,"),
                            ("New Query Tab", "⌘T"),
                            ("Close Tab", "⌘W"),
                            ("Run Query", "⌘↵"),
                            ("Run Selection", "⌘⇧↵"),
                            ("Explain Plan", "⌘⇧E"),
                            ("Save Query", "⌘S"),
                            ("Toggle Sidebar", "⌘B"),
                            ("Toggle Inspector", "⌘I"),
                            ("Toggle Readonly Lock", "⌘⇧L"),
                        ];
                        v_flex()
                            .gap_1()
                            .w_full()
                            .children(pairs.into_iter().map(|(label, key)| {
                                h_flex()
                                    .justify_between()
                                    .py_1()
                                    .border_b_1()
                                    .border_color(cx.theme().border)
                                    .child(div().text_xs().child(label))
                                    .child(
                                        div()
                                            .px_1p5()
                                            .py_0p5()
                                            .rounded(cx.theme().radius)
                                            .bg(cx.theme().muted)
                                            .text_xs()
                                            .font_family(cx.theme().mono_font_family.clone())
                                            .child(key),
                                    )
                            }))
                    })),
            );

        // 8. MCP (Compact MCP Server bar + Coding Agent Integrations above the fold, then Port & Security)
        let mcp = SettingPage::new("MCP")
            .icon(Icon::new(LucideIcon::Plug))
            .default_open(state.default_page_ix == 7)
            .group(
                SettingGroup::new()
                    .title("MCP Server")
                    .item(
                        SettingItem::new(
                            "Enable MCP Server",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.mcp.enabled
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            // Only start/stop the daemon once the new state is
                                            // actually on disk, so it never disagrees with the
                                            // persisted setting.
                                            let persisted =
                                                s.persist_setting(cx, |settings| settings.mcp.enabled = val);
                                            if persisted {
                                                cx.emit(SettingsControllerEvent::ToggleMcpDaemon(val));
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("Run a local Streamable HTTP MCP daemon alongside stdio (`qdx mcp`).")
                        .keywords(["mcp", "server", "daemon", "http"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let c_act = c.clone();
                                let status_text = match &snap.mcp_running_addr {
                                    Some(addr) => format!(
                                        "MCP Server is Running on {addr} ({} active client(s))",
                                        snap.mcp_active_clients
                                    ),
                                    None => "MCP HTTP Server is stopped (stdio CLI ready via `qdx mcp`)".into(),
                                };
                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                h_flex()
                                                    .gap_2()
                                                    .items_center()
                                                    .child(div().size_2().rounded_full().bg(
                                                        if snap.mcp_running_addr.is_some() {
                                                            cx.theme().success
                                                        } else {
                                                            cx.theme().danger
                                                        },
                                                    ))
                                                    .child(div().text_xs().child(status_text)),
                                            )
                                            .child(
                                                Button::new("mcp-activity-toggle")
                                                    .outline()
                                                    .xsmall()
                                                    .icon(Icon::new(LucideIcon::Activity).xsmall())
                                                    .label(format!(
                                                        "Activity ({})",
                                                        snap.recent_activity.len()
                                                    ))
                                                    .on_click(move |_, _, cx| {
                                                        c_act.update(cx, |s, cx| {
                                                            s.activity_drawer_open =
                                                                !s.activity_drawer_open;
                                                            s.refresh_activity(cx);
                                                        });
                                                    }),
                                            ),
                                    )
                                    .when_some(
                                        // Only while nothing runs: a restarted daemon
                                        // supersedes the loss.
                                        snap.mcp_daemon_lost
                                            .clone()
                                            .filter(|_| snap.mcp_running_addr.is_none()),
                                        |col, note| {
                                            col.child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .child(
                                                        Icon::new(LucideIcon::TriangleAlert)
                                                            .xsmall()
                                                            .flex_shrink_0()
                                                            .text_color(cx.theme().warning),
                                                    )
                                                    .child(
                                                        div()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .text_xs()
                                                            .text_color(cx.theme().warning)
                                                            .child(note),
                                                    ),
                                            )
                                        },
                                    )
                                    .when(snap.activity_drawer_open, |box_col| {
                                        box_col.child(
                                            div()
                                                .w_full()
                                                .max_h(px(140.0))
                                                .overflow_y_scrollbar()
                                                .p_2()
                                                .rounded(cx.theme().radius)
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().background)
                                                .child(if snap.recent_activity.is_empty() {
                                                    div()
                                                        .text_xs()
                                                        .text_color(cx.theme().muted_foreground)
                                                        .child("No recorded MCP tool invocations yet.")
                                                        .into_any_element()
                                                } else {
                                                    v_flex()
                                                        .gap_1()
                                                        .children(snap.recent_activity.iter().map(|e| {
                                                            h_flex()
                                                                .justify_between()
                                                                .text_xs()
                                                                .child(
                                                                    div()
                                                                        .font_family(
                                                                            cx.theme()
                                                                                .mono_font_family
                                                                                .clone(),
                                                                        )
                                                                        .child(format!(
                                                                            "{} {}",
                                                                            e.tool,
                                                                            e.target
                                                                                .as_deref()
                                                                                .unwrap_or("")
                                                                        )),
                                                                )
                                                                .child(
                                                                    div()
                                                                        .text_color(if e.ok {
                                                                            cx.theme().success
                                                                        } else {
                                                                            cx.theme().danger
                                                                        })
                                                                        .child(format!(
                                                                            "{} · {} ms",
                                                                            if e.ok { "ok" } else { "err" },
                                                                            e.latency_ms
                                                                        )),
                                                                )
                                                        }))
                                                        .into_any_element()
                                                }),
                                        )
                                    })
                            }
                        })
                        .keywords(["activity", "status", "clients", "running"]),
                    ),
            )
            .group(
                SettingGroup::new()
                    .title("Coding Agent Integrations")
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            let search_input = self.harness_search.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let endpoint = c.read(cx).current_endpoint();
                                let transport_label = match &endpoint {
                                    McpClientEndpoint::Http { url, .. } => {
                                        format!("HTTP · {url}")
                                    }
                                    McpClientEndpoint::Stdio { .. } => "Stdio · qdx mcp".to_string(),
                                };
                                let search_query =
                                    search_input.read(cx).value().trim().to_ascii_lowercase();
                                let enabled_count = McpClientTarget::all()
                                    .iter()
                                    .filter(|t| is_client_installed(**t))
                                    .count();

                                let primary_matches: Vec<McpClientTarget> = McpClientTarget::primary()
                                    .iter()
                                    .copied()
                                    .filter(|t| {
                                        search_query.is_empty()
                                            || t.display_name()
                                                .to_ascii_lowercase()
                                                .contains(&search_query)
                                            || t.id().contains(&search_query)
                                    })
                                    .collect();
                                let secondary_matches: Vec<McpClientTarget> =
                                    McpClientTarget::secondary()
                                        .iter()
                                        .copied()
                                        .filter(|t| {
                                            search_query.is_empty()
                                                || t.display_name()
                                                    .to_ascii_lowercase()
                                                    .contains(&search_query)
                                                || t.id().contains(&search_query)
                                        })
                                        .collect();
                                let show_secondary = snap.more_agents_open
                                    || (!search_query.is_empty() && !secondary_matches.is_empty());

                                let snippet =
                                    manual_setup_snippet_for(snap.manual_format, &endpoint);
                                let c_more = c.clone();
                                let c_man = c.clone();
                                let c_copy = c.clone();

                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .items_center()
                                                    .child(
                                                        div()
                                                            .px_2()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().muted)
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(if enabled_count > 0 {
                                                                cx.theme().success
                                                            } else {
                                                                cx.theme().muted_foreground
                                                            })
                                                            .child(format!(
                                                                "{enabled_count} enabled"
                                                            )),
                                                    )
                                                    .child(
                                                        div()
                                                            .px_2()
                                                            .py_0p5()
                                                            .rounded(cx.theme().radius)
                                                            .bg(cx.theme().muted)
                                                            .text_xs()
                                                            .font_family(
                                                                cx.theme()
                                                                    .mono_font_family
                                                                    .clone(),
                                                            )
                                                            .text_color(cx.theme().muted_foreground)
                                                            .child(transport_label),
                                                    )
                                                    .child(
                                                        Button::new("mcp-manual-setup-btn")
                                                            .outline()
                                                            .xsmall()
                                                            .icon(
                                                                Icon::new(
                                                                    if snap.manual_snippet_open {
                                                                        LucideIcon::ChevronDown
                                                                    } else {
                                                                        LucideIcon::ChevronRight
                                                                    },
                                                                )
                                                                .xsmall(),
                                                            )
                                                            .label("Manual Setup")
                                                            .on_click(move |_, _, cx| {
                                                                c_man.update(cx, |s, cx| {
                                                                    s.manual_snippet_open =
                                                                        !s.manual_snippet_open;
                                                                    cx.notify();
                                                                });
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                div().w(px(180.0)).child(
                                                    Input::new(&search_input)
                                                        .id("mcp-harness-search")
                                                        .small()
                                                        .prefix(
                                                            Icon::new(LucideIcon::Search).xsmall(),
                                                        )
                                                        .cleanable(true),
                                                ),
                                            ),
                                    )
                                    .when(snap.manual_snippet_open, |col| {
                                        let copy_text = snippet.clone();
                                        let formats = [
                                            ("mcp-manual-fmt-json", McpConfigFormat::JsonMcpServers),
                                            ("mcp-manual-fmt-codex", McpConfigFormat::CodexToml),
                                            (
                                                "mcp-manual-fmt-opencode",
                                                McpConfigFormat::OpenCodeJson,
                                            ),
                                            ("mcp-manual-fmt-vscode", McpConfigFormat::VsCodeJson),
                                        ];
                                        col.child(
                                            v_flex()
                                                .gap_2()
                                                .p_2p5()
                                                .rounded(cx.theme().radius_lg)
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().background)
                                                .child(
                                                    h_flex()
                                                        .justify_between()
                                                        .items_center()
                                                        .gap_2()
                                                        .child(h_flex().gap_1().children(
                                                            formats.into_iter().map(|(id, fmt)| {
                                                                let c_fmt = c.clone();
                                                                let active =
                                                                    snap.manual_format == fmt;
                                                                let b = Button::new(id)
                                                                    .xsmall()
                                                                    .label(fmt.label())
                                                                    .on_click(move |_, _, cx| {
                                                                        c_fmt.update(
                                                                            cx,
                                                                            |s, cx| {
                                                                                s.manual_format =
                                                                                    fmt;
                                                                                cx.notify();
                                                                            },
                                                                        );
                                                                    });
                                                                if active {
                                                                    b.outline()
                                                                } else {
                                                                    b.ghost()
                                                                }
                                                            }),
                                                        ))
                                                        .child(
                                                            Button::new("mcp-copy-manual-snippet")
                                                                .ghost()
                                                                .xsmall()
                                                                .icon(
                                                                    Icon::new(LucideIcon::Copy)
                                                                        .xsmall(),
                                                                )
                                                                .label("Copy snippet")
                                                                .on_click(move |_, _, cx| {
                                                                    cx.write_to_clipboard(
                                                                        ClipboardItem::new_string(
                                                                            copy_text.clone(),
                                                                        ),
                                                                    );
                                                                    c_copy.update(cx, |s, cx| {
                                                                        s.mcp_status_note = Some(
                                                                            "Copied MCP snippet to clipboard"
                                                                                .into(),
                                                                        );
                                                                        cx.notify();
                                                                    });
                                                                }),
                                                        ),
                                                )
                                                .child(
                                                    div()
                                                        .p_2()
                                                        .rounded(cx.theme().radius)
                                                        .bg(cx.theme().group_box)
                                                        .text_xs()
                                                        .font_family(
                                                            cx.theme().mono_font_family.clone(),
                                                        )
                                                        .child(snippet),
                                                ),
                                        )
                                    })
                                    .when(!primary_matches.is_empty(), |col| {
                                        col.child(render_harness_rows(&primary_matches, &c, cx))
                                    })
                                    .when(!secondary_matches.is_empty(), |col| {
                                        let sec_enabled = McpClientTarget::secondary()
                                            .iter()
                                            .filter(|t| is_client_installed(**t))
                                            .count();
                                        let more_label = if sec_enabled > 0 {
                                            format!(
                                                "More coding agents ({}) · {sec_enabled} enabled",
                                                secondary_matches.len()
                                            )
                                        } else {
                                            format!(
                                                "More coding agents ({})",
                                                secondary_matches.len()
                                            )
                                        };
                                        col.child(
                                            h_flex()
                                                .justify_between()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    Button::new("mcp-more-agents-toggle")
                                                        .ghost()
                                                        .xsmall()
                                                        .icon(
                                                            Icon::new(if show_secondary {
                                                                LucideIcon::ChevronDown
                                                            } else {
                                                                LucideIcon::ChevronRight
                                                            })
                                                            .xsmall(),
                                                        )
                                                        .label(more_label)
                                                        .on_click(move |_, _, cx| {
                                                            c_more.update(cx, |s, cx| {
                                                                s.more_agents_open =
                                                                    !s.more_agents_open;
                                                                cx.notify();
                                                            });
                                                        }),
                                                ),
                                        )
                                        .when(show_secondary, |inner| {
                                            inner.child(render_harness_rows(
                                                &secondary_matches,
                                                &c,
                                                cx,
                                            ))
                                        })
                                    })
                                    .when(
                                        primary_matches.is_empty() && secondary_matches.is_empty(),
                                        |col| {
                                            col.child(
                                                div()
                                                    .p_3()
                                                    .rounded(cx.theme().radius)
                                                    .border_1()
                                                    .border_color(cx.theme().border)
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child("No coding agents match that filter."),
                                            )
                                        },
                                    )
                                    .when_some(snap.mcp_status_note.clone(), |col, note| {
                                        col.child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(note),
                                        )
                                    })
                                    .when(snap.mcp_status_note.is_none(), |col| {
                                        col.child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child("Adds qdx to each agent's MCP config while preserving existing servers. Restart an agent after changing its setup."),
                                        )
                                    })
                            }
                        })
                        .keywords([
                            "claude",
                            "codex",
                            "cursor",
                            "antigravity",
                            "opencode",
                            "vscode",
                            "windsurf",
                            "cline",
                            "kiro",
                            "manual setup",
                        ]),
                    ),
            )
            .group(
                SettingGroup::new()
                    .title("Port & Security")
                    .item(
                        SettingItem::new(
                            "Preferred Port",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 1024.0,
                                    max: 65535.0,
                                    step: 1.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| f64::from(c.read(cx).settings.mcp.preferred_port)
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            let port =
                                                val.round().clamp(1024.0, 65535.0) as u16;
                                            if s.settings.mcp.preferred_port != port
                                                && s.persist_setting(cx, |settings| {
                                                    settings.mcp.preferred_port = port
                                                })
                                            {
                                                s.restart_mcp_daemon_if_running(cx);
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(f64::from(DEFAULT_MCP_PORT)),
                        )
                        .description("Default 28430 (unassigned by IANA). The server fails to start if this port is taken; it never silently falls back to another port.")
                        .keywords(["port", "28430"]),
                    )
                    .item(
                        SettingItem::new(
                            "Auto-generate Access Token for qdx-mcp",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.mcp.auto_generate_token
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            if s.persist_setting(cx, |settings| {
                                                settings.mcp.auto_generate_token = val
                                            }) {
                                                s.restart_mcp_daemon_if_running(cx);
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Stores a local bearer token in your vault for HTTP mode; disable to read QDX_MCP_ACCESS_TOKEN. The server refuses to start without a token.")
                        .keywords(["token", "bearer", "keychain"]),
                    )
                    .item(
                        SettingItem::new(
                            "Allow remote access (TLS)",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.mcp.allow_remote_tls
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            if s.persist_setting(cx, |settings| {
                                                settings.mcp.allow_remote_tls = val
                                            }) {
                                                s.restart_mcp_daemon_if_running(cx);
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("OFF by default (binds strictly to 127.0.0.1). Enable to bind 0.0.0.0 with a self-signed TLS cert; the running server restarts immediately and requires an access token.")
                        .keywords(["tls", "remote", "certificate"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                if !snap.settings.mcp.allow_remote_tls {
                                    return div().into_any_element();
                                }
                                let c_exp = c.clone();
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .w_full()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child(
                                                snap.mcp_status_note
                                                    .clone()
                                                    .unwrap_or_else(|| {
                                                        "Export public TLS cert PEM for remote MCP clients".into()
                                                    }),
                                            ),
                                    )
                                    .child(
                                        Button::new("mcp-export-cert-btn")
                                            .outline()
                                            .xsmall()
                                            .label("Export Certificate…")
                                            .on_click(move |_, _, cx| {
                                                c_exp.update(cx, |s, cx| {
                                                    let dir = s.profile_store.config_dir();
                                                    let dest = dirs::download_dir()
                                                        .unwrap_or_else(|| dir.to_path_buf())
                                                        .join("qdx-mcp-cert.pem");
                                                    match export_public_cert(dir, &dest) {
                                                        Ok(p) => {
                                                            s.mcp_status_note = Some(format!(
                                                                "Exported public cert to {}",
                                                                p.display()
                                                            ));
                                                        }
                                                        Err(err) => {
                                                            s.mcp_status_note =
                                                                Some(err.to_string());
                                                        }
                                                    }
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .into_any_element()
                            }
                        })
                        .keywords(["export certificate", "pem", "tls"]),
                    )
                    .item(
                        SettingItem::new(
                            "Approval needed for unsafe query",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| {
                                        c.read(cx)
                                            .settings
                                            .security
                                            .approval_needed_for_unsafe_query
                                    }
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.security.approval_needed_for_unsafe_query =
                                                    val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Enforces AlertDialog review before executing any unsafe or agent-drafted query."),
                    ),
            );

        // 9. Remote Access (Host API server, scoped API keys, Remote qdx Hosts client federation)
        let remote_access = SettingPage::new("Remote Access")
            .icon(Icon::new(LucideIcon::Globe))
            .default_open(state.default_page_ix == 8)
            .group(
                SettingGroup::new()
                    .title("Remote API Server (Host)")
                    .item(
                        SettingItem::new(
                            "Enable Remote API Server",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.remote_api.enabled
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            // Only start/stop the daemon once the new state
                                            // is actually on disk (see the MCP switch above).
                                            let persisted = s.persist_setting(cx, |settings| {
                                                settings.remote_api.enabled = val
                                            });
                                            if persisted {
                                                cx.emit(
                                                    SettingsControllerEvent::ToggleRemoteApiDaemon(
                                                        val,
                                                    ),
                                                );
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("Expose local connections via `/api/v1` for other qdx instances using scoped API keys.")
                        .keywords(["remote", "api", "serve", "host"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let endpoint = c.read(cx).remote_api_endpoint();
                                let status_text = match &snap.remote_api_running_addr {
                                    Some(addr) => format!(
                                        "Remote API listening on {addr} ({} active request(s))",
                                        snap.remote_api_active_clients
                                    ),
                                    None => "Remote API server is stopped (CLI ready via `qdx serve`)".into(),
                                };
                                let c_copy = c.clone();
                                let c_yaml = c.clone();
                                let ep_copy = endpoint.clone();

                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                h_flex()
                                                    .gap_2()
                                                    .items_center()
                                                    .child(div().size_2().rounded_full().bg(
                                                        if snap.remote_api_running_addr.is_some() {
                                                            cx.theme().success
                                                        } else {
                                                            cx.theme().danger
                                                        },
                                                    ))
                                                    .child(div().text_xs().child(status_text)),
                                            )
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .child(
                                                        Button::new("remote-api-copy-url")
                                                            .outline()
                                                            .xsmall()
                                                            .icon(
                                                                Icon::new(LucideIcon::Copy).xsmall(),
                                                            )
                                                            .label("Copy URL")
                                                            .on_click(move |_, _, cx| {
                                                                cx.write_to_clipboard(
                                                                    ClipboardItem::new_string(
                                                                        ep_copy.clone(),
                                                                    ),
                                                                );
                                                                c_copy.update(cx, |s, cx| {
                                                                    s.remote_api_status_note = Some(format!(
                                                                        "Copied {endpoint} to clipboard"
                                                                    ));
                                                                    cx.notify();
                                                                });
                                                            }),
                                                    )
                                                    .child(
                                                        Button::new("remote-api-export-yaml")
                                                            .outline()
                                                            .xsmall()
                                                            .icon(
                                                                Icon::new(LucideIcon::Download)
                                                                    .xsmall(),
                                                            )
                                                            .label("Export qdx-server.yaml")
                                                            .on_click(move |_, _, cx| {
                                                                c_yaml.update(cx, |s, cx| {
                                                                    match export_current_server_yaml(
                                                                        &s.settings.remote_api,
                                                                        &s.profiles,
                                                                        &s.api_keys,
                                                                    ) {
                                                                        Ok(yaml) => {
                                                                            let dest = dirs::download_dir()
                                                                                .unwrap_or_else(|| {
                                                                                    s.profile_store
                                                                                        .config_dir()
                                                                                        .to_path_buf()
                                                                                })
                                                                                .join("qdx-server.yaml");
                                                                            let _ = std::fs::write(&dest, yaml.as_bytes());
                                                                            cx.write_to_clipboard(
                                                                                ClipboardItem::new_string(yaml),
                                                                            );
                                                                            s.remote_api_status_note = Some(format!(
                                                                                "Exported qdx-server.yaml to {} (copied to clipboard)",
                                                                                dest.display()
                                                                            ));
                                                                        }
                                                                        Err(err) => {
                                                                            s.remote_api_status_note =
                                                                                Some(err.to_string());
                                                                        }
                                                                    }
                                                                    cx.notify();
                                                                });
                                                            }),
                                                    ),
                                            ),
                                    )
                                    .when_some(snap.remote_api_status_note.clone(), |col, note| {
                                        col.child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(note),
                                        )
                                    })
                            }
                        })
                        .keywords(["status", "yaml", "export", "url"]),
                    )
                    .item(
                        SettingItem::new(
                            "Preferred Port",
                            SettingField::number_input(
                                NumberFieldOptions {
                                    min: 1024.0,
                                    max: 65535.0,
                                    step: 1.0,
                                },
                                {
                                    let c = ctrl.clone();
                                    move |cx| f64::from(c.read(cx).settings.remote_api.preferred_port)
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            let port =
                                                val.round().clamp(1024.0, 65535.0) as u16;
                                            if s.settings.remote_api.preferred_port != port
                                                && s.persist_setting(cx, |settings| {
                                                    settings.remote_api.preferred_port = port
                                                })
                                            {
                                                s.restart_remote_api_daemon_if_running(cx);
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(f64::from(DEFAULT_REMOTE_API_PORT)),
                        )
                        .description("Default 28431. The server fails to start if this port is taken; it never silently falls back to another port."),
                    )
                    .item(
                        SettingItem::new(
                            "Allow remote access (TLS)",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.remote_api.allow_remote_tls
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            if s.persist_setting(cx, |settings| {
                                                settings.remote_api.allow_remote_tls = val
                                            }) {
                                                s.restart_remote_api_daemon_if_running(cx);
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("OFF binds strictly to 127.0.0.1. Enable to bind 0.0.0.0 with a self-signed TLS cert; the running server restarts immediately."),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            let sans_input = self.remote_tls_sans_input.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let c_save = c.clone();
                                let sans_in = sans_input.clone();
                                let typed = sans_input.read(cx).value().trim().to_string();
                                // Typed but not saved yet — including text that would be
                                // refused, which is why nothing is called an error before
                                // "Save" is clicked.
                                let unsaved = match parse_tls_sans(&typed) {
                                    Ok(sans) => sans != snap.settings.remote_api.tls_sans,
                                    Err(_) => true,
                                };
                                let muted_fg = cx.theme().muted_foreground;
                                let saved = format_tls_sans(&snap.settings.remote_api.tls_sans);
                                let error = snap.remote_tls_sans_error.clone();
                                let (status, color) = if let Some(err) = error.as_deref() {
                                    (err.to_string(), cx.theme().danger)
                                } else if unsaved {
                                    (
                                        "Not saved yet — click Save to apply. A running Remote API server restarts."
                                            .to_string(),
                                        muted_fg,
                                    )
                                } else {
                                    (
                                        snap.remote_tls_sans_note.clone().unwrap_or_else(|| {
                                            if saved.is_empty() {
                                                "No TLS SANs are saved.".to_string()
                                            } else {
                                                format!("Saved: {saved}")
                                            }
                                        }),
                                        cx.theme().success,
                                    )
                                };

                                v_flex()
                                    .gap_1p5()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .items_center()
                                            .child(
                                                div().flex_1().min_w_0().child(
                                                    Input::new(&sans_input)
                                                        .id("remote-api-tls-sans")
                                                        .small(),
                                                ),
                                            )
                                            .child(
                                                Button::new("remote-api-tls-sans-save")
                                                    .outline()
                                                    .xsmall()
                                                    .label("Save")
                                                    .on_click(move |_, _, cx| {
                                                        let raw =
                                                            sans_in.read(cx).value().to_string();
                                                        c_save.update(cx, |s, cx| {
                                                            s.save_remote_tls_sans(&raw, cx);
                                                        });
                                                    }),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(muted_fg)
                                            .child("Remote API TLS SANs — DNS names or IP addresses, comma-separated, that remote clients connect through (e.g. db.internal, 10.0.0.5). Leave empty for a loopback-only certificate."),
                                    )
                                    .child(div().text_xs().text_color(color).child(status))
                                    .into_any_element()
                            }
                        })
                        .keywords(["tls", "san", "certificate", "dns", "ip", "hostname"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                // The check the workbench makes before binding (see
                                // `SettingsController::remote_api_start_refusal`), on the page
                                // before — not only after — a start is refused.
                                let Some(reason) = c.read(cx).remote_api_start_refusal() else {
                                    return div().into_any_element();
                                };
                                let warning = cx.theme().warning;
                                v_flex()
                                    .gap_1p5()
                                    .w_full()
                                    .p_3()
                                    .rounded(cx.theme().radius_lg)
                                    .border_1()
                                    .border_color(warning)
                                    .bg(warning.opacity(0.14))
                                    .child(
                                        h_flex()
                                            .gap_1p5()
                                            .items_center()
                                            .child(
                                                Icon::new(LucideIcon::TriangleAlert)
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .text_color(warning),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .font_weight(FontWeight::SEMIBOLD)
                                                    .text_color(warning)
                                                    .child("Remote API server will not start as configured"),
                                            ),
                                    )
                                    .child(div().text_xs().text_color(warning).child(reason))
                                    .into_any_element()
                            }
                        })
                        .keywords(["warning", "refused", "0.0.0.0", "certificate", "san"]),
                    )
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            move |_, _, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                if !snap.settings.remote_api.allow_remote_tls {
                                    return div().into_any_element();
                                }
                                let c_cert = c.clone();
                                h_flex()
                                    .justify_between()
                                    .items_center()
                                    .w_full()
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("Export public TLS cert PEM for remote qdx clients"),
                                    )
                                    .child(
                                        Button::new("remote-api-export-cert")
                                            .outline()
                                            .xsmall()
                                            .label("Export Certificate…")
                                            .on_click(move |_, _, cx| {
                                                c_cert.update(cx, |s, cx| {
                                                    let dir = s.profile_store.config_dir();
                                                    let dest = dirs::download_dir()
                                                        .unwrap_or_else(|| dir.to_path_buf())
                                                        .join("qdx-remote-cert.pem");
                                                    match export_remote_public_cert(
                                                        dir,
                                                        &s.settings.remote_api.tls_sans,
                                                        &dest,
                                                    ) {
                                                        Ok(p) => {
                                                            s.remote_api_status_note = Some(format!(
                                                                "Exported remote public cert to {}",
                                                                p.display()
                                                            ));
                                                        }
                                                        Err(err) => {
                                                            s.remote_api_status_note =
                                                                Some(err.to_string());
                                                        }
                                                    }
                                                    cx.notify();
                                                });
                                            }),
                                    )
                                    .into_any_element()
                            }
                        })
                        .keywords(["certificate", "tls", "pem"]),
                    )
                    .item(
                        SettingItem::new(
                            "Allow insecure HTTP (reverse proxy)",
                            SettingField::switch(
                                {
                                    let c = ctrl.clone();
                                    move |cx| c.read(cx).settings.remote_api.allow_insecure_http
                                },
                                {
                                    let c = ctrl.clone();
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            if s.persist_setting(cx, |settings| {
                                                settings.remote_api.allow_insecure_http = val
                                            }) {
                                                s.restart_remote_api_daemon_if_running(cx);
                                            }
                                        });
                                    }
                                },
                            )
                            .default_value(false),
                        )
                        .description("Allow non-loopback plain HTTP when terminating TLS at nginx, Caddy, or Tailscale. The running server restarts immediately."),
                    ),
            )
            .group(
                SettingGroup::new()
                    .title("API Keys")
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            let label_input = self.api_key_label_input.clone();
                            move |_, _window, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let local_profiles: Vec<ConnectionProfile> = snap
                                    .profiles
                                    .iter()
                                    .filter(|p| !p.is_remote())
                                    .cloned()
                                    .collect();
                                let c_all = c.clone();
                                let c_wr = c.clone();
                                let c_create = c.clone();
                                let lbl_in = label_input.clone();

                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .items_center()
                                            .child(
                                                div().flex_1().child(
                                                    Input::new(&label_input)
                                                        .id("remote-api-key-label")
                                                        .small(),
                                                ),
                                            )
                                            .child({
                                                let btn = Button::new("remote-api-key-all-toggle")
                                                    .xsmall()
                                                    .label(if snap.new_key_all_connections {
                                                        "Scope: All connections"
                                                    } else {
                                                        "Scope: Selected"
                                                    })
                                                    .on_click(move |_, _, cx| {
                                                        c_all.update(cx, |s, cx| {
                                                            s.new_key_all_connections =
                                                                !s.new_key_all_connections;
                                                            cx.notify();
                                                        });
                                                    });
                                                if snap.new_key_all_connections {
                                                    btn.outline()
                                                } else {
                                                    btn.ghost()
                                                }
                                            })
                                            .child({
                                                let btn = Button::new("remote-api-key-write-toggle")
                                                    .xsmall()
                                                    .label(if snap.new_key_allow_write {
                                                        "Read / Write"
                                                    } else {
                                                        "Read-only"
                                                    })
                                                    .on_click(move |_, _, cx| {
                                                        c_wr.update(cx, |s, cx| {
                                                            s.new_key_allow_write =
                                                                !s.new_key_allow_write;
                                                            cx.notify();
                                                        });
                                                    });
                                                if snap.new_key_allow_write {
                                                    btn.outline()
                                                } else {
                                                    btn.ghost()
                                                }
                                            })
                                            .child(
                                                Button::new("remote-api-key-create")
                                                    .primary()
                                                    .xsmall()
                                                    .icon(Icon::new(LucideIcon::Plus).xsmall())
                                                    .label("Create Key")
                                                    .on_click(move |_, window, cx| {
                                                        let raw_label = lbl_in.read(cx).value().to_string();
                                                        let label = if raw_label.trim().is_empty() {
                                                            "remote-client".to_string()
                                                        } else {
                                                            raw_label.trim().to_string()
                                                        };
                                                        let mut created_ok = false;
                                                        c_create.update(cx, |s, cx| {
                                                            let conns = if s.new_key_all_connections {
                                                                vec!["*".to_string()]
                                                            } else {
                                                                s.new_key_selected_connections
                                                                    .iter()
                                                                    .cloned()
                                                                    .collect()
                                                            };
                                                            if !s.new_key_all_connections && conns.is_empty() {
                                                                s.remote_api_status_note = Some(
                                                                    "Select at least one connection or switch to All connections.".into(),
                                                                );
                                                                cx.notify();
                                                                return;
                                                            }
                                                            match s.api_key_store.create(CreateApiKeyRequest {
                                                                id: None,
                                                                label,
                                                                connections: conns,
                                                                allow_write: s.new_key_allow_write,
                                                                max_rows: None,
                                                                timeout_ms: None,
                                                                expires_at: None,
                                                            }) {
                                                                Ok(created) => {
                                                                    s.newly_created_api_key = Some(created);
                                                                    if let Err(err) = s.refresh_api_keys() {
                                                                        s.remote_api_status_note =
                                                                            Some(err);
                                                                    }
                                                                    // Write access and the
                                                                    // connection scope are
                                                                    // per-key choices: never
                                                                    // carry them into the
                                                                    // next created key.
                                                                    s.new_key_allow_write = false;
                                                                    s.new_key_selected_connections.clear();
                                                                    created_ok = true;
                                                                }
                                                                Err(err) => {
                                                                    s.remote_api_status_note =
                                                                        Some(err.to_string());
                                                                }
                                                            }
                                                            cx.notify();
                                                        });
                                                        if created_ok {
                                                            lbl_in.update(cx, |i, cx| {
                                                                i.set_value("", window, cx);
                                                            });
                                                        }
                                                    }),
                                            ),
                                    )
                                    .when(!snap.new_key_all_connections, |col| {
                                        col.child(
                                            h_flex()
                                                .gap_1()
                                                .flex_wrap()
                                                .items_center()
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .text_color(cx.theme().muted_foreground)
                                                        .child("Allowed connections:"),
                                                )
                                                .children(local_profiles.iter().map(|p| {
                                                    let name = p.name.clone();
                                                    let selected = snap
                                                        .new_key_selected_connections
                                                        .contains(&name);
                                                    let c_chip = c.clone();
                                                    let btn = Button::new(SharedString::from(format!(
                                                        "key-scope-chip-{name}"
                                                    )))
                                                    .xsmall()
                                                    .label(name.clone())
                                                    .on_click(move |_, _, cx| {
                                                        c_chip.update(cx, |s, cx| {
                                                            if !s
                                                                .new_key_selected_connections
                                                                .remove(&name)
                                                            {
                                                                s.new_key_selected_connections
                                                                    .insert(name.clone());
                                                            }
                                                            cx.notify();
                                                        });
                                                    });
                                                    if selected {
                                                        btn.outline()
                                                    } else {
                                                        btn.ghost()
                                                    }
                                                })),
                                        )
                                    })
                                    .when_some(snap.newly_created_api_key.clone(), |col, created| {
                                        let raw = created.raw_key.expose().to_string();
                                        let raw_copy = raw.clone();
                                        let c_dis = c.clone();
                                        let c_cp = c.clone();
                                        col.child(
                                            v_flex()
                                                .gap_1p5()
                                                .p_2p5()
                                                .rounded(cx.theme().radius_lg)
                                                .border_1()
                                                .border_color(cx.theme().primary)
                                                .bg(cx.theme().background)
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::SEMIBOLD)
                                                        .child(format!(
                                                            "New API Key '{}' created — copy now (shown once):",
                                                            created.record.label
                                                        )),
                                                )
                                                .child(
                                                    div()
                                                        .p_1p5()
                                                        .rounded(cx.theme().radius)
                                                        .bg(cx.theme().group_box)
                                                        .text_xs()
                                                        .font_family(
                                                            cx.theme().mono_font_family.clone(),
                                                        )
                                                        .child(raw),
                                                )
                                                .child(
                                                    h_flex()
                                                        .gap_1p5()
                                                        .child(
                                                            Button::new("copy-new-api-key-btn")
                                                                .outline()
                                                                .xsmall()
                                                                .icon(
                                                                    Icon::new(LucideIcon::Copy)
                                                                        .xsmall(),
                                                                )
                                                                .label("Copy Key")
                                                                .on_click(move |_, _, cx| {
                                                                    cx.write_to_clipboard(
                                                                        ClipboardItem::new_string(
                                                                            raw_copy.clone(),
                                                                        ),
                                                                    );
                                                                    c_cp.update(cx, |s, cx| {
                                                                        s.remote_api_status_note = Some(
                                                                            "Copied API key to clipboard".into(),
                                                                        );
                                                                        cx.notify();
                                                                    });
                                                                }),
                                                        )
                                                        .child(
                                                            Button::new("dismiss-new-api-key-btn")
                                                                .ghost()
                                                                .xsmall()
                                                                .label("Dismiss")
                                                                .on_click(move |_, _, cx| {
                                                                    c_dis.update(cx, |s, cx| {
                                                                        s.newly_created_api_key = None;
                                                                        cx.notify();
                                                                    });
                                                                }),
                                                        ),
                                                ),
                                        )
                                    })
                                    .child(if snap.api_keys.is_empty() {
                                        div()
                                            .p_2()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("No API keys yet. Create one above to let another qdx instance connect.")
                                            .into_any_element()
                                    } else {
                                        v_flex()
                                            .w_full()
                                            .rounded(cx.theme().radius_lg)
                                            .border_1()
                                            .border_color(cx.theme().border)
                                            .bg(cx.theme().background)
                                            .overflow_hidden()
                                            .children(snap.api_keys.iter().enumerate().map(|(ix, key)| {
                                                let id_toggle = key.id.clone();
                                                let id_revoke = key.id.clone();
                                                let enabled = key.enabled;
                                                let c_tog = c.clone();
                                                let c_rev = c.clone();
                                                let scope_text = if key.is_all_connections() {
                                                    "All connections".to_string()
                                                } else {
                                                    key.connections.join(", ")
                                                };
                                                h_flex()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .px_3()
                                                    .py_1p5()
                                                    .when(ix > 0, |row| {
                                                        row.border_t_1().border_color(cx.theme().border)
                                                    })
                                                    .child(
                                                        v_flex()
                                                            .gap_0()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .child(
                                                                h_flex()
                                                                    .gap_2()
                                                                    .items_center()
                                                                    .child(
                                                                        div()
                                                                            .text_xs()
                                                                            .font_weight(FontWeight::MEDIUM)
                                                                            .child(key.label.clone()),
                                                                    )
                                                                    .child(
                                                                        div()
                                                                            .px_1p5()
                                                                            .py_0p5()
                                                                            .rounded(cx.theme().radius)
                                                                            .bg(cx.theme().muted)
                                                                            .text_xs()
                                                                            .font_family(
                                                                                cx.theme().mono_font_family.clone(),
                                                                            )
                                                                            .child(key.key_prefix.clone()),
                                                                    )
                                                                    .child(
                                                                        div()
                                                                            .px_1p5()
                                                                            .py_0p5()
                                                                            .rounded(cx.theme().radius)
                                                                            .bg(cx.theme().muted)
                                                                            .text_xs()
                                                                            .text_color(if key.allow_write {
                                                                                cx.theme().warning
                                                                            } else {
                                                                                cx.theme().muted_foreground
                                                                            })
                                                                            .child(if key.allow_write {
                                                                                "Read/Write"
                                                                            } else {
                                                                                "Read-only"
                                                                            }),
                                                                    ),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(cx.theme().muted_foreground)
                                                                    .truncate()
                                                                    .child(format!(
                                                                        "Scope: {scope_text} · {}",
                                                                        if enabled { "Active" } else { "Disabled" }
                                                                    )),
                                                            ),
                                                    )
                                                    .child(
                                                        h_flex()
                                                            .gap_1()
                                                            .child(
                                                                Button::new(SharedString::from(format!(
                                                                    "api-key-toggle-{}",
                                                                    key.id
                                                                )))
                                                                .outline()
                                                                .xsmall()
                                                                .label(if enabled { "Disable" } else { "Enable" })
                                                                .on_click(move |_, _, cx| {
                                                                    c_tog.update(cx, |s, cx| {
                                                                        s.set_api_key_enabled(
                                                                            &id_toggle,
                                                                            !enabled,
                                                                            cx,
                                                                        );
                                                                    });
                                                                }),
                                                            )
                                                            .child(
                                                                Button::new(SharedString::from(format!(
                                                                    "api-key-revoke-{}",
                                                                    key.id
                                                                )))
                                                                .ghost()
                                                                .xsmall()
                                                                .icon(Icon::new(LucideIcon::Trash).xsmall())
                                                                .tooltip("Revoke API key")
                                                                .on_click(move |_, _, cx| {
                                                                    c_rev.update(cx, |s, cx| {
                                                                        s.revoke_api_key(&id_revoke, cx);
                                                                    });
                                                                }),
                                                            ),
                                                    )
                                            }))
                                            .into_any_element()
                                    })
                            }
                        })
                        .keywords(["api key", "token", "scope", "write", "revoke"]),
                    ),
            )
            .group(
                SettingGroup::new()
                    .title("Remote qdx Hosts (Client)")
                    .item(
                        SettingItem::render({
                            let c = ctrl.clone();
                            let r_name = self.remote_name_input.clone();
                            let r_url = self.remote_url_input.clone();
                            let r_key = self.remote_key_input.clone();
                            let r_ca = self.remote_ca_input.clone();
                            move |_, _window, cx| {
                                let snap = c.read(cx).clone_snapshot();
                                let c_insec = c.clone();
                                let c_add = c.clone();
                                let c_sync = c.clone();
                                let c_exp = c.clone();
                                let in_name = r_name.clone();
                                let in_url = r_url.clone();
                                let in_key = r_key.clone();
                                let in_ca = r_ca.clone();

                                v_flex()
                                    .gap_2()
                                    .w_full()
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .w(px(140.0))
                                                    .child(Input::new(&r_name).id("remote-host-name").small()),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .child(Input::new(&r_url).id("remote-host-url").small()),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .child(Input::new(&r_key).id("remote-host-key").small()),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .child(Input::new(&r_ca).id("remote-host-ca").small()),
                                            ),
                                    )
                                    .child(
                                        h_flex()
                                            .justify_between()
                                            .items_center()
                                            .child(
                                                h_flex()
                                                    .gap_1p5()
                                                    .child({
                                                        let btn = Button::new("remote-host-insecure-toggle")
                                                            .xsmall()
                                                            .label(if snap.new_remote_insecure_tls {
                                                                "TLS Verify: Skipped (dev)"
                                                            } else {
                                                                "TLS Verify: Strict"
                                                            })
                                                            .on_click(move |_, _, cx| {
                                                                c_insec.update(cx, |s, cx| {
                                                                    s.new_remote_insecure_tls =
                                                                        !s.new_remote_insecure_tls;
                                                                    cx.notify();
                                                                });
                                                            });
                                                        if snap.new_remote_insecure_tls {
                                                            btn.outline()
                                                        } else {
                                                            btn.ghost()
                                                        }
                                                    })
                                                    .child(
                                                        Button::new("remote-hosts-sync-all")
                                                            .outline()
                                                            .xsmall()
                                                            .icon(
                                                                Icon::new(LucideIcon::RefreshCw)
                                                                    .xsmall(),
                                                            )
                                                            .label("Sync All")
                                                            .on_click(move |_, _, cx| {
                                                                c_sync.update(cx, |_, cx| {
                                                                    cx.emit(SettingsControllerEvent::SyncRemotes);
                                                                });
                                                            }),
                                                    )
                                                    .child(
                                                        Button::new("remote-hosts-export-yaml")
                                                            .outline()
                                                            .xsmall()
                                                            .icon(
                                                                Icon::new(LucideIcon::Download)
                                                                    .xsmall(),
                                                            )
                                                            .label("Export remotes.yaml")
                                                            .on_click(move |_, _, cx| {
                                                                c_exp.update(cx, |s, cx| {
                                                                    let Some(rs) = &s.remote_store else {
                                                                        return;
                                                                    };
                                                                    match rs.export_yaml() {
                                                                        Ok(yaml) => {
                                                                            let dest = dirs::download_dir()
                                                                                .unwrap_or_else(|| {
                                                                                    s.profile_store
                                                                                        .config_dir()
                                                                                        .to_path_buf()
                                                                                })
                                                                                .join("remotes.yaml");
                                                                            let _ = std::fs::write(&dest, yaml.as_bytes());
                                                                            cx.write_to_clipboard(
                                                                                ClipboardItem::new_string(yaml),
                                                                            );
                                                                            s.remote_client_status_note = Some(format!(
                                                                                "Exported remotes.yaml to {} (copied to clipboard)",
                                                                                dest.display()
                                                                            ));
                                                                        }
                                                                        Err(err) => {
                                                                            s.remote_client_status_note =
                                                                                Some(err.to_string());
                                                                        }
                                                                    }
                                                                    cx.notify();
                                                                });
                                                            }),
                                                    ),
                                            )
                                            .child(
                                                Button::new("remote-host-add-btn")
                                                    .primary()
                                                    .xsmall()
                                                    .icon(Icon::new(LucideIcon::Plus).xsmall())
                                                    .label("Add Remote")
                                                    .on_click(move |_, window, cx| {
                                                        let name = in_name.read(cx).value().trim().to_string();
                                                        let url = in_url.read(cx).value().trim().to_string();
                                                        let key = in_key.read(cx).value().trim().to_string();
                                                        let ca = in_ca.read(cx).value().trim().to_string();
                                                        let mut added_ok = false;
                                                        c_add.update(cx, |s, cx| {
                                                            let Some(rs) = &s.remote_store else {
                                                                s.remote_client_status_note = Some(
                                                                    "Remote host store unavailable".into(),
                                                                );
                                                                cx.notify();
                                                                return;
                                                            };
                                                            match rs.add_remote(AddRemoteHostRequest {
                                                                name: name.clone(),
                                                                url,
                                                                api_key: (!key.is_empty())
                                                                    .then(|| SecretString::new(key)),
                                                                api_key_env: None,
                                                                ca_cert_path: (!ca.is_empty()).then_some(ca),
                                                                insecure_skip_verify: s.new_remote_insecure_tls,
                                                                replace: true,
                                                            }) {
                                                                Ok(_) => {
                                                                    s.refresh_remotes();
                                                                    // Skipping certificate
                                                                    // verification is an
                                                                    // explicit per-host
                                                                    // choice: reset it so
                                                                    // the next host is
                                                                    // verified by default.
                                                                    s.new_remote_insecure_tls = false;
                                                                    s.remote_client_status_note = Some(format!(
                                                                        "Saved remote '{name}' — syncing connections…"
                                                                    ));
                                                                    added_ok = true;
                                                                    cx.emit(SettingsControllerEvent::RemotesChanged);
                                                                    cx.emit(SettingsControllerEvent::SyncRemotes);
                                                                }
                                                                Err(err) => {
                                                                    s.remote_client_status_note =
                                                                        Some(err.to_string());
                                                                }
                                                            }
                                                            cx.notify();
                                                        });
                                                        if added_ok {
                                                            in_name.update(cx, |i, cx| i.set_value("", window, cx));
                                                            in_url.update(cx, |i, cx| i.set_value("", window, cx));
                                                            in_key.update(cx, |i, cx| i.set_value("", window, cx));
                                                            in_ca.update(cx, |i, cx| i.set_value("", window, cx));
                                                        }
                                                    }),
                                            ),
                                    )
                                    .when_some(snap.remote_client_status_note.clone(), |col, note| {
                                        col.child(
                                            div()
                                                .text_xs()
                                                .text_color(cx.theme().muted_foreground)
                                                .child(note),
                                        )
                                    })
                                    .child(if snap.remotes.is_empty() {
                                        div()
                                            .p_2()
                                            .text_xs()
                                            .text_color(cx.theme().muted_foreground)
                                            .child("No remote qdx hosts configured yet.")
                                            .into_any_element()
                                    } else {
                                        v_flex()
                                            .w_full()
                                            .rounded(cx.theme().radius_lg)
                                            .border_1()
                                            .border_color(cx.theme().border)
                                            .bg(cx.theme().background)
                                            .overflow_hidden()
                                            .children(snap.remotes.iter().enumerate().map(|(ix, rem)| {
                                                let sync_info = snap
                                                    .remote_sync_results
                                                    .iter()
                                                    .find(|r| r.remote_name == rem.name);
                                                let subtitle = match sync_info {
                                                    Some(r) if r.ok => format!(
                                                        "{} · {} connection(s) ({} ms)",
                                                        rem.url,
                                                        r.connections.len(),
                                                        r.latency_ms
                                                    ),
                                                    Some(r) => format!(
                                                        "{} · Sync failed: {}",
                                                        rem.url,
                                                        r.error.as_deref().unwrap_or("error")
                                                    ),
                                                    None => format!("{} · Not synced yet", rem.url),
                                                };
                                                let rem_remove = rem.name.clone();
                                                let c_rm = c.clone();
                                                h_flex()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .px_3()
                                                    .py_1p5()
                                                    .when(ix > 0, |row| {
                                                        row.border_t_1().border_color(cx.theme().border)
                                                    })
                                                    .child(
                                                        v_flex()
                                                            .gap_0()
                                                            .flex_1()
                                                            .min_w_0()
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .font_weight(FontWeight::MEDIUM)
                                                                    .child(rem.name.clone()),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(cx.theme().muted_foreground)
                                                                    .truncate()
                                                                    .child(subtitle),
                                                            ),
                                                    )
                                                    .child(
                                                        Button::new(SharedString::from(format!(
                                                            "remote-host-remove-{}",
                                                            rem.name
                                                        )))
                                                        .ghost()
                                                        .xsmall()
                                                        .icon(Icon::new(LucideIcon::Trash).xsmall())
                                                        .tooltip("Remove remote host")
                                                        .on_click(move |_, _, cx| {
                                                            c_rm.update(cx, |s, cx| {
                                                                s.remove_remote_host(&rem_remove, cx);
                                                            });
                                                        }),
                                                    )
                                            }))
                                            .into_any_element()
                                    })
                            }
                        })
                        .keywords(["remotes.yaml", "federation", "sync", "client"]),
                    ),
            );

        // 10. About
        let build = BuildInfo::current("desktop");
        let update_status = state.update_status.clone();
        let ctrl_updates = ctrl.clone();
        let auto_check_ctrl = ctrl.clone();
        let about = SettingPage::new("About")
            .icon(Icon::new(LucideIcon::Info))
            .default_open(state.default_page_ix == 9)
            .group(
                SettingGroup::new()
                    .title("qdx — Universal Database Workbench")
                    .item(SettingItem::render(move |_, _, cx| {
                        v_flex()
                            .gap_1()
                            .text_xs()
                            .child(format!("Version {}", build.long_version()))
                            .child("Offline-first · Zero telemetry · OS Keychain credential storage")
                            .child(
                                div()
                                    .text_color(cx.theme().muted_foreground)
                                    .child("Drivers: PostgreSQL, MongoDB, SQLite, MySQL, MariaDB, Redis, ClickHouse, DuckDB"),
                            )
                    })),
            )
            .group(
                SettingGroup::new()
                    .title("Software Updates")
                    .item(
                        SettingItem::new(
                            "Automatically check for updates",
                            SettingField::switch(
                                {
                                    let c = auto_check_ctrl.clone();
                                    move |cx| c.read(cx).settings.updates.auto_check
                                },
                                {
                                    let c = auto_check_ctrl;
                                    move |val, cx| {
                                        c.update(cx, |s, cx| {
                                            s.persist_setting(cx, |settings| {
                                                settings.updates.auto_check = val;
                                            });
                                        });
                                    }
                                },
                            )
                            .default_value(true),
                        )
                        .description("Check GitHub Releases once per day for signed updates."),
                    )
                    .item(SettingItem::render(move |_, _, cx| {
                        let status = update_status.clone();
                        let ctrl_btn = ctrl_updates.clone();
                        let (status_text, status_color) = match &status {
                            UiUpdateStatus::Idle => (
                                "Ready to check for signed updates from GitHub Releases.".to_string(),
                                cx.theme().muted_foreground,
                            ),
                            UiUpdateStatus::Checking => (
                                "Checking for updates…".to_string(),
                                cx.theme().muted_foreground,
                            ),
                            UiUpdateStatus::UpToDate { checked_at } => match checked_at {
                                Some(ts) => (
                                    format!("You're up to date (last checked {ts})."),
                                    cx.theme().success,
                                ),
                                None => ("You're up to date.".to_string(), cx.theme().success),
                            },
                            UiUpdateStatus::Available(offer) => (
                                format!(
                                    "Version {} is available (current: {}).",
                                    offer.latest_version, offer.current_version
                                ),
                                cx.theme().info,
                            ),
                            UiUpdateStatus::Downloading { version, percent } => match percent {
                                Some(p) => (
                                    format!("Downloading v{version} ({p}%)…"),
                                    cx.theme().info,
                                ),
                                None => (format!("Downloading v{version}…"), cx.theme().info),
                            },
                            UiUpdateStatus::ReadyToRestart { version } => (
                                format!("Version {version} is installed. Restart qdx to apply."),
                                cx.theme().success,
                            ),
                            UiUpdateStatus::ExternallyManaged {
                                version,
                                manager,
                                command,
                            } => (
                                format!(
                                    "Version {version} is available. Managed by {manager}: run `{command}`."
                                ),
                                cx.theme().info,
                            ),
                            UiUpdateStatus::Error(err) => (err.clone(), cx.theme().danger),
                        };
                        let check_disabled = matches!(
                            status,
                            UiUpdateStatus::Checking | UiUpdateStatus::Downloading { .. }
                        );
                        let mut buttons = h_flex().gap_2().items_center().child(
                            Button::new("settings-check-updates")
                                .outline()
                                .xsmall()
                                .disabled(check_disabled)
                                .label(if matches!(status, UiUpdateStatus::Checking) {
                                    "Checking…"
                                } else {
                                    "Check for Updates"
                                })
                                .on_click({
                                    let c = ctrl_btn.clone();
                                    move |_, _, cx| {
                                        c.update(cx, |_, cx| {
                                            cx.emit(SettingsControllerEvent::CheckForUpdates);
                                        });
                                    }
                                }),
                        );
                        match status {
                            UiUpdateStatus::Available(offer) => {
                                buttons = buttons.child(
                                    Button::new("settings-install-update")
                                        .primary()
                                        .xsmall()
                                        .label(format!("Download & Install v{}", offer.latest_version))
                                        .on_click({
                                            let c = ctrl_btn;
                                            move |_, _, cx| {
                                                c.update(cx, |_, cx| {
                                                    cx.emit(SettingsControllerEvent::InstallUpdate);
                                                });
                                            }
                                        }),
                                );
                            }
                            UiUpdateStatus::ReadyToRestart { .. } => {
                                buttons = buttons.child(
                                    Button::new("settings-restart-update")
                                        .primary()
                                        .xsmall()
                                        .label("Restart qdx")
                                        .on_click({
                                            let c = ctrl_btn;
                                            move |_, _, cx| {
                                                c.update(cx, |_, cx| {
                                                    cx.emit(
                                                        SettingsControllerEvent::RestartForUpdate,
                                                    );
                                                });
                                            }
                                        }),
                                );
                            }
                            UiUpdateStatus::ExternallyManaged { command, .. } => {
                                buttons = buttons.child(
                                    Button::new("settings-copy-upgrade-cmd")
                                        .ghost()
                                        .xsmall()
                                        .icon(Icon::new(LucideIcon::Copy).xsmall())
                                        .label("Copy Command")
                                        .on_click(move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                command.to_string(),
                                            ));
                                        }),
                                );
                            }
                            _ => {}
                        }
                        v_flex()
                            .gap_2()
                            .text_xs()
                            .child(div().text_color(status_color).child(status_text))
                            .child(buttons)
                    })),
            );

        vec![
            general,
            table,
            editor,
            appearance,
            security,
            connections,
            keymap,
            mcp,
            remote_access,
            about,
        ]
    }
}

impl SettingsController {
    fn clone_snapshot(&self) -> ControllerSnapshot {
        ControllerSnapshot {
            settings: self.settings.clone(),
            profiles: self.profiles.clone(),
            mcp_running_addr: self.mcp_running_addr.clone(),
            mcp_active_clients: self.mcp_active_clients,
            mcp_status_note: self.mcp_status_note.clone(),
            mcp_daemon_lost: self.mcp_daemon_lost.clone(),
            remote_api_running_addr: self.remote_api_running_addr.clone(),
            remote_api_active_clients: self.remote_api_active_clients,
            remote_api_status_note: self.remote_api_status_note.clone(),
            remote_tls_sans_note: self.remote_tls_sans_note.clone(),
            remote_tls_sans_error: self.remote_tls_sans_error.clone(),
            api_keys: self.api_keys.clone(),
            newly_created_api_key: self.newly_created_api_key.clone(),
            new_key_all_connections: self.new_key_all_connections,
            new_key_selected_connections: self.new_key_selected_connections.clone(),
            new_key_allow_write: self.new_key_allow_write,
            remotes: self.remotes.clone(),
            remote_sync_results: self.remote_sync_results.clone(),
            new_remote_insecure_tls: self.new_remote_insecure_tls,
            remote_client_status_note: self.remote_client_status_note.clone(),
            activity_drawer_open: self.activity_drawer_open,
            manual_snippet_open: self.manual_snippet_open,
            more_agents_open: self.more_agents_open,
            manual_format: self.manual_format,
            recent_activity: self.recent_activity.clone(),
            default_page_ix: self.default_page_ix,
            update_status: self.update_status.clone(),
        }
    }
}

#[derive(Clone)]
struct ControllerSnapshot {
    settings: AppSettings,
    profiles: Vec<ConnectionProfile>,
    mcp_running_addr: Option<String>,
    mcp_active_clients: usize,
    mcp_status_note: Option<String>,
    mcp_daemon_lost: Option<String>,
    remote_api_running_addr: Option<String>,
    remote_api_active_clients: usize,
    remote_api_status_note: Option<String>,
    remote_tls_sans_note: Option<String>,
    remote_tls_sans_error: Option<String>,
    api_keys: Vec<ApiKeyRecord>,
    newly_created_api_key: Option<CreatedApiKey>,
    new_key_all_connections: bool,
    new_key_selected_connections: BTreeSet<String>,
    new_key_allow_write: bool,
    remotes: Vec<RemoteHostConfig>,
    remote_sync_results: Vec<RemoteSyncResult>,
    new_remote_insecure_tls: bool,
    remote_client_status_note: Option<String>,
    activity_drawer_open: bool,
    manual_snippet_open: bool,
    more_agents_open: bool,
    manual_format: McpConfigFormat,
    recent_activity: Vec<McpActivityEntry>,
    default_page_ix: usize,
    update_status: UiUpdateStatus,
}

impl Render for SettingsDialogView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.probe_mcp_daemon(cx);
        let default_ix = self.controller.read(cx).default_page_ix;
        let save_error = self.controller.read(cx).settings_save_error.clone();
        let pages = self.build_pages(cx);
        let ctrl = self.controller.clone();
        v_flex()
            .w_full()
            .when_some(save_error, |col, err| {
                col.child(
                    h_flex()
                        .justify_between()
                        .items_center()
                        .gap_2()
                        .px_3()
                        .py_1p5()
                        .border_b_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().danger.opacity(0.14))
                        .text_xs()
                        .text_color(cx.theme().danger)
                        .child(SharedString::from(err))
                        .child(
                            Button::new("settings-save-error-dismiss")
                                .ghost()
                                .xsmall()
                                .label("Dismiss")
                                .on_click(move |_, _, cx| {
                                    ctrl.update(cx, |s, cx| {
                                        s.settings_save_error = None;
                                        cx.notify();
                                    });
                                }),
                        ),
                )
            })
            .child(
                div().w_full().h(px(650.0)).child(
                    Settings::new(SharedString::from(format!(
                        "qdx-settings-panel-{}",
                        self.open_nonce
                    )))
                    .sidebar_width(px(210.0))
                    .default_selected_index(SelectIndex {
                        page_ix: default_ix,
                        group_ix: None,
                    })
                    .pages(pages),
                ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gpui_kit::TestAppContext;
    use qdx_core::MemorySecretStore;

    #[derive(Default)]
    struct EventLog {
        changes: usize,
        mcp_toggles: Vec<bool>,
        remote_toggles: Vec<bool>,
        remotes_changed: usize,
        _sub: Option<Subscription>,
    }

    /// Controller wired to a recorder so emitted `SettingsControllerEvent`s can be asserted.
    fn controller(
        cx: &mut TestAppContext,
        settings: AppSettings,
        store: Arc<SettingsStore>,
        remote_store: Option<Arc<RemoteHostStore>>,
        dir: &std::path::Path,
    ) -> (Entity<SettingsController>, Entity<EventLog>) {
        let profile_store = Arc::new(ProfileStore::with_path_and_secrets(
            dir.join("connections.toml"),
            Arc::new(MemorySecretStore::new()),
        ));
        cx.update(|cx| {
            let ctrl = cx.new(|_| {
                SettingsController::new(settings, store, profile_store, remote_store, Vec::new())
            });
            let log = cx.new(|_| EventLog::default());
            log.update(cx, |log, cx| {
                log._sub = Some(cx.subscribe(
                    &ctrl,
                    |log, _, event: &SettingsControllerEvent, _| match event {
                        SettingsControllerEvent::SettingsChanged(_) => log.changes += 1,
                        SettingsControllerEvent::ToggleMcpDaemon(v) => {
                            log.mcp_toggles.push(*v)
                        }
                        SettingsControllerEvent::ToggleRemoteApiDaemon(v) => {
                            log.remote_toggles.push(*v)
                        }
                        SettingsControllerEvent::RemotesChanged => log.remotes_changed += 1,
                        _ => {}
                    },
                ));
            });
            (ctrl, log)
        })
    }

    /// A key created straight in the controller's store, the way "Create Key" does it.
    fn create_key(s: &SettingsController, label: &str) -> CreatedApiKey {
        s.api_key_store
            .create(CreateApiKeyRequest {
                id: None,
                label: label.to_string(),
                connections: vec!["*".to_string()],
                allow_write: false,
                max_rows: None,
                timeout_ms: None,
                expires_at: None,
            })
            .unwrap()
    }

    /// Writes `file` into `dir` as a YAML sequence: it parses, but is never a manifest, so every
    /// store read of it fails.
    fn corrupt_manifest(dir: &std::path::Path, file: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(file), b"- not\n- a\n- mapping\n").unwrap();
    }

    #[gpui_kit::test]
    async fn failed_settings_save_reverts_the_setting_and_surfaces_the_error(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        // A *file* where the settings directory should be makes every settings.toml write fail.
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"").unwrap();
        let failing_store = Arc::new(SettingsStore::with_dir(&blocker));

        let mut settings = AppSettings::default();
        settings.mcp.allow_remote_tls = true;
        settings.remote_api.allow_insecure_http = true;
        let (ctrl, log) = controller(cx, settings, failing_store, None, dir.path());

        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                assert!(
                    !s.persist_setting(cx, |settings| settings.mcp.allow_remote_tls = false),
                    "a failed write must be reported to the caller"
                );
                assert!(!s.persist_setting(cx, |settings| {
                    settings.remote_api.allow_insecure_http = false
                }));
                assert!(s.persist_and_emit(cx).is_err());
            });
        });

        cx.update(|cx| {
            let s = ctrl.read(cx);
            // The switches were flipped off, but the file still says ON: revert the in-memory
            // settings to what is persisted and show the failure instead of hiding it.
            assert!(s.settings.mcp.allow_remote_tls);
            assert!(s.settings.remote_api.allow_insecure_http);
            assert!(
                s.settings_save_error
                    .as_deref()
                    .is_some_and(|e| e.starts_with("Could not save settings:")),
                "{:?}",
                s.settings_save_error
            );
        });
        cx.run_until_parked();
        cx.update(|cx| {
            // Nothing was emitted for the failed writes, so the workbench keeps the settings
            // that are actually on disk.
            assert_eq!(log.read(cx).changes, 0);
        });

        // With a writable store the change sticks, is persisted, and clears a previous error.
        let ok_store = Arc::new(SettingsStore::with_dir(dir.path()));
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.store = ok_store.clone();
                assert!(s.persist_setting(cx, |settings| settings.mcp.allow_remote_tls = false));
            });
        });
        cx.run_until_parked();
        cx.update(|cx| {
            let s = ctrl.read(cx);
            assert!(!s.settings.mcp.allow_remote_tls);
            assert!(s.settings_save_error.is_none());
            assert_eq!(log.read(cx).changes, 1);
        });
        assert!(!ok_store.load().unwrap().mcp.allow_remote_tls);
    }

    #[gpui_kit::test]
    async fn daemon_lifetime_changes_restart_only_a_running_daemon(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let (ctrl, log) = controller(cx, AppSettings::default(), store, None, dir.path());

        // Daemon stopped: the setting is persisted but no start/stop is emitted, so changing a
        // switch never starts a daemon the user has not enabled.
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                if s.persist_setting(cx, |settings| settings.mcp.allow_remote_tls = true) {
                    s.restart_mcp_daemon_if_running(cx);
                }
                if s.persist_setting(cx, |settings| {
                    settings.remote_api.allow_insecure_http = true
                }) {
                    s.restart_remote_api_daemon_if_running(cx);
                }
            });
        });
        cx.run_until_parked();
        cx.update(|cx| {
            let log = log.read(cx);
            assert_eq!(log.changes, 2);
            assert!(log.mcp_toggles.is_empty());
            assert!(log.remote_toggles.is_empty());
        });

        // Daemon running: a lifetime change stops and restarts it so the new bind address,
        // TLS mode, token source or port applies immediately instead of at the next launch.
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.mcp_running_addr = Some("127.0.0.1:28430".into());
                s.remote_api_running_addr = Some("127.0.0.1:28431".into());
                if s.persist_setting(cx, |settings| settings.mcp.preferred_port = 28440) {
                    s.restart_mcp_daemon_if_running(cx);
                }
                if s.persist_setting(cx, |settings| settings.remote_api.allow_remote_tls = true) {
                    s.restart_remote_api_daemon_if_running(cx);
                }
            });
        });
        cx.run_until_parked();
        cx.update(|cx| {
            let log = log.read(cx);
            assert_eq!(log.mcp_toggles, vec![false, true]);
            assert_eq!(log.remote_toggles, vec![false, true]);
            assert_eq!(log.changes, 4);
        });
    }

    #[gpui_kit::test]
    async fn install_endpoint_carries_the_bearer_token_only_while_qdx_is_listening(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let mut settings = AppSettings::default();
        settings.mcp.enabled = true;
        // Read the token from the (in-memory) vault rather than the environment.
        settings.mcp.auto_generate_token = true;
        let (ctrl, _log) = controller(cx, settings, store, None, dir.path());

        cx.update(|cx| {
            ctrl.update(cx, |s, _| {
                s.profile_store
                    .secret_store()
                    .set_secret(
                        qdx_mcp::MCP_TOKEN_KEYCHAIN_KEY,
                        &SecretString::new("vault-token"),
                    )
                    .unwrap();
            });

            // Enabled but not listening (daemon still starting, or failed to start): no install
            // may write the vault token for a port qdx does not hold.
            assert_eq!(
                ctrl.read(cx).endpoint_for_install(),
                SettingsController::stdio_endpoint()
            );

            // Listening: the bound address is the one that gets the token. A listener on an
            // ephemeral port stands in for the daemon, so nothing else can answer for it.
            let daemon = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = daemon.local_addr().unwrap();
            ctrl.update(cx, |s, _| s.mcp_running_addr = Some(addr.to_string()));
            assert_eq!(
                ctrl.read(cx).endpoint_for_install(),
                McpClientEndpoint::Http {
                    url: format!("http://{addr}/mcp"),
                    bearer_token: Some("vault-token".into()),
                }
            );

            // Stopped again: straight back to stdio without the token.
            ctrl.update(cx, |s, _| s.mcp_running_addr = None);
            assert_eq!(
                ctrl.read(cx).endpoint_for_install(),
                SettingsController::stdio_endpoint()
            );
        });
    }

    #[gpui_kit::test]
    async fn failed_api_key_disable_and_revoke_keep_the_list_and_show_the_error(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let (ctrl, _log) = controller(cx, AppSettings::default(), store, None, dir.path());

        // Two keys exist and are listed…
        let laptop_id = cx.update(|cx| {
            ctrl.update(cx, |s, _| {
                let laptop = create_key(s, "laptop");
                create_key(s, "ci-runner");
                s.refresh_api_keys().unwrap();
                laptop.record.id
            })
        });

        cx.update(|cx| {
            let working = ctrl.read(cx).api_key_store.clone();
            assert_eq!(ctrl.read(cx).api_keys.len(), 2);

            // …but from now on the manifest cannot be read, so no write goes through either.
            let broken = dir.path().join("broken-keys");
            corrupt_manifest(&broken, "api_keys.yaml");
            ctrl.update(cx, |s, cx| {
                s.api_key_store = Arc::new(ApiKeyStore::with_dir(&broken));

                s.set_api_key_enabled(&laptop_id, false, cx);
                assert_eq!(s.api_keys.len(), 2, "a failed write must leave the list alone");
                assert!(
                    s.api_keys.iter().any(|k| k.id == laptop_id && k.enabled),
                    "the key is still enabled on disk, so it must still read as active"
                );
                assert!(
                    s.remote_api_status_note.as_deref().is_some_and(|note| {
                        note.starts_with(
                            format!("Could not disable API key '{laptop_id}':").as_str(),
                        )
                    }),
                    "{:?}",
                    s.remote_api_status_note
                );

                s.revoke_api_key(&laptop_id, cx);
                assert_eq!(s.api_keys.len(), 2);
                assert!(s.api_keys.iter().any(|k| k.id == laptop_id));
                assert!(
                    s.remote_api_status_note.as_deref().is_some_and(|note| {
                        note.starts_with(
                            format!("Could not revoke API key '{laptop_id}':").as_str(),
                        )
                    }),
                    "{:?}",
                    s.remote_api_status_note
                );

                // A failed read is not "no keys" either.
                assert!(
                    s.refresh_api_keys()
                        .unwrap_err()
                        .starts_with("Could not read API keys:")
                );
                assert_eq!(s.api_keys.len(), 2);

                // On the real manifest the same actions go through and the list follows.
                s.api_key_store = working.clone();
                s.set_api_key_enabled(&laptop_id, false, cx);
                assert_eq!(s.remote_api_status_note.as_deref(), Some("Disabled API key 'laptop'"));
                assert!(s.api_keys.iter().any(|k| k.id == laptop_id && !k.enabled));

                s.revoke_api_key(&laptop_id, cx);
                assert_eq!(s.remote_api_status_note.as_deref(), Some("Revoked API key 'laptop'"));
                assert_eq!(s.api_keys.len(), working.list().unwrap().len());
            });
        });
    }

    #[gpui_kit::test]
    async fn failed_remote_host_removal_keeps_the_host_listed_and_shows_the_error(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let secrets = Arc::new(MemorySecretStore::new());
        let remote_store = Arc::new(RemoteHostStore::with_path_and_secrets(
            dir.path().join("remotes.yaml"),
            secrets.clone(),
        ));
        // Two hosts are configured…
        for name in ["bastion", "backup"] {
            remote_store
                .add_remote(AddRemoteHostRequest {
                    name: name.to_string(),
                    url: "https://db.internal:28431".to_string(),
                    api_key: None,
                    api_key_env: Some("QDX_REMOTE_KEY".to_string()),
                    ca_cert_path: None,
                    insecure_skip_verify: false,
                    replace: true,
                })
                .unwrap();
        }
        let (ctrl, log) = controller(
            cx,
            AppSettings::default(),
            store,
            Some(remote_store),
            dir.path(),
        );
        // …and listed.
        let (listed, working) = cx.update(|cx| {
            let s = ctrl.read(cx);
            (s.remotes.clone(), s.remote_store.clone().unwrap())
        });
        assert_eq!(listed.len(), 2);

        // The manifest can no longer be read: the removal is not written…
        let broken = dir.path().join("broken-remotes");
        corrupt_manifest(&broken, "remotes.yaml");
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.remote_store = Some(Arc::new(RemoteHostStore::with_path_and_secrets(
                    broken.join("remotes.yaml"),
                    secrets.clone(),
                )));

                // …nor does a failed reload blank the list, which would read as "no hosts".
                s.refresh_remotes();
                assert_eq!(s.remotes, listed);

                s.remove_remote_host("bastion", cx);
                assert_eq!(
                    s.remotes, listed,
                    "a failed removal must keep the host listed"
                );
                assert!(
                    s.remote_client_status_note.as_deref().is_some_and(|note| {
                        note.starts_with("Could not remove remote host 'bastion':")
                    }),
                    "{:?}",
                    s.remote_client_status_note
                );

                // Without a store the removal is refused the same way.
                s.remote_store = None;
                s.remove_remote_host("bastion", cx);
                assert_eq!(s.remotes, listed);
                assert_eq!(
                    s.remote_client_status_note.as_deref(),
                    Some("Remote host store unavailable")
                );
            });
        });
        cx.run_until_parked();
        cx.update(|cx| {
            assert_eq!(
                log.read(cx).remotes_changed,
                0,
                "the workbench must not be told the remotes changed"
            );
        });

        // On the real manifest the host is removed, the list follows and the workbench hears
        // about it.
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.remote_store = Some(working.clone());
                s.remove_remote_host("bastion", cx);
                let names: Vec<&str> = s.remotes.iter().map(|r| r.name.as_str()).collect();
                assert_eq!(names, vec!["backup"]);
                assert_eq!(
                    s.remote_client_status_note.as_deref(),
                    Some("Removed remote host 'bastion'")
                );
            });
        });
        cx.run_until_parked();
        cx.update(|cx| assert_eq!(log.read(cx).remotes_changed, 1));
        assert_eq!(working.list_remotes().unwrap().len(), 1);
    }

    #[gpui_kit::test]
    async fn clearing_the_new_api_key_forgets_the_raw_secret(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let (ctrl, _log) = controller(cx, AppSettings::default(), store, None, dir.path());

        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.newly_created_api_key = Some(create_key(s, "laptop"));
                s.clear_newly_created_api_key(cx);
                assert!(s.newly_created_api_key.is_none());

                // Nothing left to forget: clearing again stays a no-op.
                s.clear_newly_created_api_key(cx);
                assert!(s.newly_created_api_key.is_none());
            });
        });
    }

    #[gpui_kit::test]
    async fn a_dead_mcp_daemon_loses_its_running_status_and_withholds_the_token(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let mut settings = AppSettings::default();
        settings.mcp.enabled = true;
        settings.mcp.auto_generate_token = true;
        let (ctrl, _log) = controller(cx, settings, store, None, dir.path());
        cx.update(|cx| {
            ctrl.update(cx, |s, _| {
                s.profile_store
                    .secret_store()
                    .set_secret(
                        qdx_mcp::MCP_TOKEN_KEYCHAIN_KEY,
                        &SecretString::new("vault-token"),
                    )
                    .unwrap();
            });
        });

        // The daemon the workbench reported running — a listener stands in for it.
        let daemon = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = daemon.local_addr().unwrap().to_string();
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.mcp_running_addr = Some(addr.clone());
                s.mcp_active_clients = 2;
                assert!(
                    !s.reconcile_mcp_daemon(cx),
                    "a daemon that still answers keeps its running status"
                );
                assert!(s.mcp_running_addr.is_some());
                assert_eq!(s.mcp_active_clients, 2);
                assert!(s.mcp_daemon_lost.is_none());
            });
        });

        // It exits without the workbench hearing of it. The address stays on record…
        drop(daemon);
        cx.update(|cx| assert!(ctrl.read(cx).mcp_running_addr.is_some()));
        // …but is no longer served, so the token is withheld from any config written for it…
        cx.update(|cx| {
            assert_eq!(
                ctrl.read(cx).endpoint_for_install(),
                SettingsController::stdio_endpoint()
            );
        });
        // …and the status stops claiming it runs.
        let expected = format!(
            "The MCP server is no longer running: nothing answers at {addr} any more. \
             Toggle \"Enable MCP Server\" off and on to start it again."
        );
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| assert!(s.reconcile_mcp_daemon(cx)));
            {
                let s = ctrl.read(cx);
                assert!(s.mcp_running_addr.is_none());
                assert_eq!(s.mcp_active_clients, 0);
                assert_eq!(s.mcp_daemon_lost.as_deref(), Some(expected.as_str()));
            }
            // Nothing on record any more: nothing to reconcile.
            ctrl.update(cx, |s, cx| assert!(!s.reconcile_mcp_daemon(cx)));
        });

        // An address that cannot be probed is left as the workbench reported it.
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                s.mcp_running_addr = Some("qdx-mcp".into());
                assert!(!s.reconcile_mcp_daemon(cx));
                assert!(s.mcp_running_addr.is_some());
            });
        });
    }

    #[test]
    fn liveness_probe_reaches_an_unspecified_bind_over_loopback_and_spares_junk() {
        let daemon = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = daemon.local_addr().unwrap().port();
        assert!(is_listening(&format!("127.0.0.1:{port}")));
        // 0.0.0.0 is how a daemon with remote access on is recorded; it is reached locally.
        assert!(is_listening(&format!("0.0.0.0:{port}")));
        drop(daemon);
        assert!(!is_listening(&format!("127.0.0.1:{port}")));
        // Not an address: not probed, so the workbench's report stands.
        assert!(is_listening("not an address"));
    }

    #[gpui_kit::test]
    async fn tls_sans_are_saved_only_when_every_entry_can_be_signed(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let (ctrl, log) = controller(cx, AppSettings::default(), store.clone(), None, dir.path());

        cx.update(|cx| {
            // Loopback-bound and without a certificate to offer: never refused.
            assert!(ctrl.read(cx).remote_api_start_refusal().is_none());
            ctrl.update(cx, |s, cx| {
                assert!(s.save_remote_tls_sans(" db.internal, 10.0.0.5, DB.internal ", cx));
                assert_eq!(s.settings.remote_api.tls_sans, ["db.internal", "10.0.0.5"]);
                assert!(s.remote_tls_sans_error.is_none());
                assert!(s.remote_tls_sans_note.is_some());

                // Saving what is already stored writes nothing.
                assert!(s.save_remote_tls_sans("db.internal, 10.0.0.5", cx));

                // A pasted host:port would be signed as a name no client can reach: the
                // whole list is refused and the stored one — the one the certificate was
                // issued for — stays.
                assert!(!s.save_remote_tls_sans("db.internal, db.internal:28431", cx));
                assert_eq!(s.settings.remote_api.tls_sans, ["db.internal", "10.0.0.5"]);
                assert!(
                    s.remote_tls_sans_error
                        .as_deref()
                        .is_some_and(|err| err.contains("db.internal:28431")),
                    "{:?}",
                    s.remote_tls_sans_error
                );
                assert!(s.remote_tls_sans_note.is_none());
            });
        });
        cx.run_until_parked();
        cx.update(|cx| assert_eq!(log.read(cx).changes, 1));
        assert_eq!(
            store.load().unwrap().remote_api.tls_sans,
            ["db.internal", "10.0.0.5"]
        );
    }

    #[gpui_kit::test]
    async fn a_failed_tls_sans_save_is_reported_by_the_entry(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        // A *file* where the settings directory should be makes every settings.toml write fail.
        let blocker = dir.path().join("not-a-dir");
        std::fs::write(&blocker, b"").unwrap();
        let failing_store = Arc::new(SettingsStore::with_dir(&blocker));
        let (ctrl, log) = controller(cx, AppSettings::default(), failing_store, None, dir.path());

        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                assert!(!s.save_remote_tls_sans("db.internal", cx));
                assert!(s.settings.remote_api.tls_sans.is_empty());
                assert!(s.remote_tls_sans_note.is_none());
                assert_eq!(s.remote_tls_sans_error, s.settings_save_error);
            });
        });
        cx.run_until_parked();
        cx.update(|cx| assert_eq!(log.read(cx).changes, 0));
    }

    #[gpui_kit::test]
    async fn saving_tls_sans_restarts_only_a_running_remote_api_server(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let mut settings = AppSettings::default();
        settings.remote_api.enabled = true;
        settings.remote_api.allow_remote_tls = true;
        let (ctrl, log) = controller(cx, settings, store, None, dir.path());

        // Enabled and binding 0.0.0.0, but without a name the certificate could offer a
        // remote client: the server is refused, and the controller says so before any start.
        cx.update(|cx| assert!(ctrl.read(cx).remote_api_start_refusal().is_some()));

        // Saving a name starts the server that was refused for lacking one.
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| assert!(s.save_remote_tls_sans("db.internal", cx)));
        });
        cx.run_until_parked();
        cx.update(|cx| {
            assert!(ctrl.read(cx).remote_api_start_refusal().is_none());
            assert_eq!(log.read(cx).remote_toggles, vec![true]);
        });

        // Running: a change restarts it so the certificate names the new entry…
        cx.update(|cx| {
            ctrl.update(cx, |s, _| s.remote_api_running_addr = Some("0.0.0.0:28431".into()));
        });
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| {
                assert!(s.save_remote_tls_sans("db.internal, 10.0.0.5", cx));
            });
        });
        cx.run_until_parked();
        cx.update(|cx| assert_eq!(log.read(cx).remote_toggles, vec![true, false, true]));

        // Stopped and not refused: the entry is saved, nothing is started.
        cx.update(|cx| ctrl.update(cx, |s, _| s.remote_api_running_addr = None));
        cx.update(|cx| {
            ctrl.update(cx, |s, cx| assert!(s.save_remote_tls_sans("10.0.0.5", cx)));
        });
        cx.run_until_parked();
        cx.update(|cx| {
            assert_eq!(log.read(cx).remote_toggles.len(), 3);
            assert_eq!(ctrl.read(cx).settings.remote_api.tls_sans, ["10.0.0.5"]);
        });
    }

    #[gpui_kit::test]
    async fn update_auto_check_persists_and_status_snapshots(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(SettingsStore::with_dir(dir.path()));
        let (ctrl, log) = controller(cx, AppSettings::default(), store.clone(), None, dir.path());

        cx.update(|cx| {
            assert!(ctrl.read(cx).settings.updates.auto_check);
            assert_eq!(ctrl.read(cx).update_status, UiUpdateStatus::Idle);
            ctrl.update(cx, |s, cx| {
                s.persist_setting(cx, |settings| settings.updates.auto_check = false);
                s.update_status = UiUpdateStatus::ReadyToRestart {
                    version: "0.2.0".into(),
                };
            });
        });
        cx.run_until_parked();
        cx.update(|cx| {
            assert_eq!(log.read(cx).changes, 1);
            assert!(!store.load().unwrap().updates.auto_check);
            assert_eq!(
                ctrl.read(cx).clone_snapshot().update_status,
                UiUpdateStatus::ReadyToRestart {
                    version: "0.2.0".into()
                }
            );
        });
    }
}
