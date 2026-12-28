//! Workspace dialogs: creation (`CreateWorkspaceDialog`), management
//! (`ManageWorkspacesDialog`), and the cross-workspace Move/Duplicate chooser
//! (`TransferWorkspaceDialog`).
//!
//! Dialogs own no persistent state of their own: they read the registry (and,
//! for transfers, the workspace list handed in by [`crate::workbench`]) and
//! report intent back through their event enums. Every dialog names the object
//! and the verb in its title and closes with Escape (the platform dialog
//! dismisses on Escape) as well as its own Cancel button.

use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _, Selectable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    v_flex,
};
use gpui_kit::{
    AnyElement, App, AppContext as _, Context, Entity, EventEmitter, FontWeight, Hsla,
    IntoElement, ParentElement as _, Render, SharedString, Styled as _, Window, div,
    prelude::FluentBuilder as _, px,
};
use qdx_api::transfer::{TransferConflict, TransferMode};
use qdx_core::{
    CreateWorkspaceRequest, RemoteHostStore, WorkspaceConfig, WorkspaceKind, WorkspaceRegistry,
    DEFAULT_WORKSPACE_ID, MAX_WORKSPACE_NAME_BYTES,
};

use crate::api::TransferItemKind;
use crate::results_grid::render_empty_state;

/// Lucide icon for a workspace kind, shared by the switcher, dialogs and badges.
#[must_use]
pub fn workspace_kind_icon(kind: WorkspaceKind) -> LucideIcon {
    match kind {
        WorkspaceKind::Default => LucideIcon::Layers,
        WorkspaceKind::Local => LucideIcon::Database,
        WorkspaceKind::Remote => LucideIcon::Globe,
        WorkspaceKind::Folder => LucideIcon::Folder,
        WorkspaceKind::Scratch => LucideIcon::Sparkles,
    }
}

/// Semantic `(background, border, foreground)` colors for a workspace kind badge,
/// matching the tinted-pill token convention used by [`crate::sidebar::env_badge_colors`].
#[must_use]
pub fn workspace_kind_badge_colors(kind: WorkspaceKind, cx: &App) -> (Hsla, Hsla, Hsla) {
    match kind {
        WorkspaceKind::Default => (
            cx.theme().muted,
            cx.theme().border,
            cx.theme().muted_foreground,
        ),
        WorkspaceKind::Local => (
            cx.theme().secondary,
            cx.theme().border,
            cx.theme().secondary_foreground,
        ),
        WorkspaceKind::Remote => (
            cx.theme().info.opacity(0.14),
            cx.theme().info.opacity(0.30),
            cx.theme().info_foreground,
        ),
        WorkspaceKind::Folder => (
            cx.theme().accent,
            cx.theme().border,
            cx.theme().foreground,
        ),
        WorkspaceKind::Scratch => (
            cx.theme().warning.opacity(0.14),
            cx.theme().warning.opacity(0.30),
            cx.theme().warning_foreground,
        ),
    }
}

/// Compact, theme-aware kind badge shared by the switcher, Manage dialog, and
/// Transfer dialog.
#[must_use]
pub fn render_workspace_kind_badge(kind: WorkspaceKind, cx: &App) -> AnyElement {
    let (bg, border, fg) = workspace_kind_badge_colors(kind, cx);
    div()
        .flex_shrink_0()
        .px_1p5()
        .py_0p5()
        .rounded(cx.theme().radius)
        .border_1()
        .border_color(border)
        .bg(bg)
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(fg)
        .child(kind.label())
        .into_any_element()
}

fn render_field_label(label: &'static str, cx: &App) -> impl IntoElement {
    div()
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(cx.theme().muted_foreground)
        .child(label)
}

// ---------------------------------------------------------------------------
// CreateWorkspaceDialog
// ---------------------------------------------------------------------------

/// Emitted by [`CreateWorkspaceDialog`].
#[derive(Debug, Clone)]
pub enum CreateWorkspaceEvent {
    /// A workspace was registered (or a scratch config was minted).
    Created(WorkspaceConfig),
    /// The dialog was dismissed without creating anything.
    Cancelled,
}

/// Modal dialog for creating Local, Remote, Folder and Scratch workspaces.
pub struct CreateWorkspaceDialog {
    registry: Arc<WorkspaceRegistry>,
    kind: WorkspaceKind,
    name_input: Entity<InputState>,
    folder_input: Entity<InputState>,
    remotes: Vec<String>,
    selected_remote: Option<String>,
    error: Option<String>,
}

impl EventEmitter<CreateWorkspaceEvent> for CreateWorkspaceDialog {}

impl CreateWorkspaceDialog {
    pub fn new(
        registry: Arc<WorkspaceRegistry>,
        remote_store: Option<Arc<RemoteHostStore>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let remotes = remote_store
            .as_ref()
            .and_then(|store| store.list_remotes().ok())
            .map(|list| {
                list.into_iter()
                    .filter(|remote| remote.enabled)
                    .map(|remote| remote.name)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let selected_remote = remotes.first().cloned();
        let name_input = cx.new(|cx| InputState::new(window, cx).placeholder("Workspace name"));
        let folder_input = cx.new(|cx| {
            InputState::new(window, cx).placeholder("/absolute/path/to/project-folder")
        });
        Self {
            registry,
            kind: WorkspaceKind::Local,
            name_input,
            folder_input,
            remotes,
            selected_remote,
            error: None,
        }
    }

    fn set_kind(&mut self, kind: WorkspaceKind, cx: &mut Context<Self>) {
        self.kind = kind;
        self.error = None;
        cx.notify();
    }

    fn create(&mut self, cx: &mut Context<Self>) {
        let name = self.name_input.read(cx).value().trim().to_string();
        if name.is_empty() {
            self.error = Some("Enter a workspace name.".into());
            cx.notify();
            return;
        }
        if name.len() > MAX_WORKSPACE_NAME_BYTES {
            self.error = Some(format!(
                "Workspace names are limited to {MAX_WORKSPACE_NAME_BYTES} bytes."
            ));
            cx.notify();
            return;
        }
        if self.kind == WorkspaceKind::Remote {
            match self.selected_remote.clone() {
                Some(host) => {
                    self.finish_create(
                        CreateWorkspaceRequest {
                            name,
                            kind: WorkspaceKind::Remote,
                            folder_path: None,
                            remote_host: Some(host),
                        },
                        cx,
                    );
                }
                None => {
                    self.error =
                        Some("Select a remote host, or add one in Settings → Remote Access.".into());
                    cx.notify();
                }
            }
            return;
        }
        if self.kind == WorkspaceKind::Folder {
            let raw = self.folder_input.read(cx).value().trim().to_string();
            if raw.is_empty() {
                self.error = Some("Enter the absolute path of the project folder.".into());
                cx.notify();
                return;
            }
            self.finish_create(
                CreateWorkspaceRequest {
                    name,
                    kind: WorkspaceKind::Folder,
                    folder_path: Some(PathBuf::from(raw)),
                    remote_host: None,
                },
                cx,
            );
            return;
        }
        if self.kind == WorkspaceKind::Scratch {
            match WorkspaceRegistry::new_scratch_config(name) {
                Ok(config) => cx.emit(CreateWorkspaceEvent::Created(config)),
                Err(err) => {
                    self.error = Some(err.to_string());
                    cx.notify();
                }
            }
            return;
        }
        self.finish_create(
            CreateWorkspaceRequest {
                name,
                kind: WorkspaceKind::Local,
                folder_path: None,
                remote_host: None,
            },
            cx,
        );
    }

    fn finish_create(&mut self, request: CreateWorkspaceRequest, cx: &mut Context<Self>) {
        match self.registry.create(request) {
            Ok(config) => cx.emit(CreateWorkspaceEvent::Created(config)),
            Err(err) => {
                self.error = Some(err.to_string());
                cx.notify();
            }
        }
    }
}

impl Render for CreateWorkspaceDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let kind_button = |this: &mut Self,
                           kind: WorkspaceKind,
                           id: &'static str,
                           label: &'static str,
                           cx: &mut Context<Self>| {
            let selected = this.kind == kind;
            Button::new(id)
                .when(selected, |b| b.secondary())
                .when(!selected, |b| b.ghost())
                .xsmall()
                .selected(selected)
                .icon(Icon::new(workspace_kind_icon(kind)).xsmall())
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.set_kind(kind, cx);
                }))
        };

        v_flex()
            .gap_3()
            .w_full()
            .child(
                v_flex()
                    .gap_1()
                    .child(render_field_label("Name", cx))
                    .child(
                        Input::new(&self.name_input)
                            .id("workspace-create-name-input")
                            .small(),
                    ),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(render_field_label("Kind", cx))
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_1p5()
                            .child(kind_button(
                                self,
                                WorkspaceKind::Local,
                                "workspace-create-kind-local",
                                "Local",
                                cx,
                            ))
                            .child(kind_button(
                                self,
                                WorkspaceKind::Remote,
                                "workspace-create-kind-remote",
                                "Remote",
                                cx,
                            ))
                            .child(kind_button(
                                self,
                                WorkspaceKind::Folder,
                                "workspace-create-kind-folder",
                                "Folder (Git)",
                                cx,
                            ))
                            .child(kind_button(
                                self,
                                WorkspaceKind::Scratch,
                                "workspace-create-kind-scratch",
                                "Scratch",
                                cx,
                            )),
                    ),
            )
            .when(self.kind == WorkspaceKind::Remote, |col| {
                let mut inner = v_flex()
                    .w_full()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .p_1()
                    .gap_0p5();
                if self.remotes.is_empty() {
                    inner = inner.child(
                        div()
                            .py_3()
                            .child(render_empty_state(
                                "No remote hosts configured",
                                Some(
                                    "Add one in Settings → Remote Access, or create a Local workspace instead.",
                                ),
                            )),
                    );
                } else {
                    let remotes = self.remotes.clone();
                    let selected = self.selected_remote.clone();
                    for remote in remotes {
                        let is_selected = selected.as_deref() == Some(remote.as_str());
                        inner = inner.child(
                            Button::new(SharedString::from(format!(
                                "workspace-create-remote-{remote}"
                            )))
                            .when(is_selected, |b| b.secondary())
                            .when(!is_selected, |b| b.ghost())
                            .xsmall()
                            .w_full()
                            .selected(is_selected)
                            .child(
                                h_flex()
                                    .w_full()
                                    .justify_between()
                                    .items_center()
                                    .gap_2()
                                    .min_w_0()
                                    .child(
                                        h_flex()
                                            .flex_1()
                                            .gap_1p5()
                                            .items_center()
                                            .min_w_0()
                                            .child(
                                                Icon::new(LucideIcon::Globe)
                                                    .xsmall()
                                                    .flex_shrink_0()
                                                    .text_color(if is_selected {
                                                        cx.theme().foreground
                                                    } else {
                                                        cx.theme().muted_foreground
                                                    }),
                                            )
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .min_w_0()
                                                    .text_xs()
                                                    .when(is_selected, |d| {
                                                        d.font_weight(FontWeight::MEDIUM)
                                                    })
                                                    .truncate()
                                                    .child(SharedString::from(remote.clone())),
                                            ),
                                    )
                                    .child(
                                        div()
                                            .w_4()
                                            .flex()
                                            .items_center()
                                            .justify_center()
                                            .flex_shrink_0()
                                            .when(is_selected, |slot| {
                                                slot.child(
                                                    Icon::new(LucideIcon::Check)
                                                        .xsmall()
                                                        .text_color(cx.theme().foreground),
                                                )
                                            }),
                                    ),
                            )
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.selected_remote = Some(remote.clone());
                                this.error = None;
                                cx.notify();
                            })),
                        );
                    }
                }
                col.child(
                    v_flex()
                        .gap_1()
                        .child(render_field_label("Remote host", cx))
                        .child(inner),
                )
            })
            .when(self.kind == WorkspaceKind::Folder, |col| {
                col.child(
                    v_flex()
                        .rounded(cx.theme().radius)
                        .border_1()
                        .border_color(cx.theme().border)
                        .bg(cx.theme().group_box)
                        .p_2p5()
                        .gap_1p5()
                        .child(render_field_label("Folder path", cx))
                        .child(
                            Input::new(&self.folder_input)
                                .id("workspace-create-folder-input")
                                .small(),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(cx.theme().muted_foreground)
                                .child(
                                    "Connection definitions are stored in <dir>/.qdx/. History, cookies, and drafts stay local.",
                                ),
                        ),
                )
            })
            .when(self.kind == WorkspaceKind::Scratch, |col| {
                col.child(
                    Alert::warning(
                        "workspace-create-scratch-note",
                        "Scratch workspaces live in memory only. Nothing is written to disk or the Keychain, and all data is discarded when qdx exits.",
                    )
                    .small(),
                )
            })
            .when_some(self.error.as_ref(), |col, err| {
                col.child(
                    Alert::error("workspace-create-error", SharedString::from(err.clone())).small(),
                )
            })
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .pt_3()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(
                        Button::new("workspace-create-cancel-btn")
                            .ghost()
                            .label("Cancel")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(CreateWorkspaceEvent::Cancelled);
                            })),
                    )
                    .child(
                        Button::new("workspace-create-confirm-btn")
                            .primary()
                            .label("Create workspace")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.create(cx);
                            })),
                    ),
            )
    }
}

// ---------------------------------------------------------------------------
// ManageWorkspacesDialog
// ---------------------------------------------------------------------------

/// Emitted by [`ManageWorkspacesDialog`].
#[derive(Debug, Clone)]
pub enum ManageWorkspacesEvent {
    /// A workspace was renamed to a registry-validated new name.
    Renamed(WorkspaceConfig),
    /// A registered workspace (and its on-disk state) was deleted.
    Deleted(WorkspaceConfig),
    /// Requested exporting a Folder workspace's API data into its `.qdx` dir.
    SyncFolder(String),
    /// The dialog was dismissed.
    Closed,
}

/// Modal dialog listing every workspace with inline rename, Folder sync and
/// guarded delete actions.
pub struct ManageWorkspacesDialog {
    registry: Arc<WorkspaceRegistry>,
    root_secrets: Arc<dyn qdx_core::SecretStore>,
    workspaces: Vec<WorkspaceConfig>,
    scratch: Vec<WorkspaceConfig>,
    active_id: String,
    rename_id: Option<String>,
    rename_input: Entity<InputState>,
    confirm_delete_id: Option<String>,
    error: Option<String>,
}

impl EventEmitter<ManageWorkspacesEvent> for ManageWorkspacesDialog {}

impl ManageWorkspacesDialog {
    pub fn new(
        registry: Arc<WorkspaceRegistry>,
        root_secrets: Arc<dyn qdx_core::SecretStore>,
        active_id: String,
        scratch: Vec<WorkspaceConfig>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let mut view = Self {
            registry,
            root_secrets,
            workspaces: Vec::new(),
            scratch,
            active_id,
            rename_id: None,
            rename_input: cx.new(|cx| InputState::new(window, cx).placeholder("New name")),
            confirm_delete_id: None,
            error: None,
        };
        view.reload(cx);
        view
    }

    /// Re-reads the registry list (keeps the dialog fresh after create/delete).
    pub fn reload(&mut self, cx: &mut Context<Self>) {
        self.workspaces = self.registry.list().unwrap_or_default();
        cx.notify();
    }

    pub fn set_scratch(&mut self, scratch: Vec<WorkspaceConfig>, cx: &mut Context<Self>) {
        self.scratch = scratch;
        cx.notify();
    }

    fn begin_rename(&mut self, ws: &WorkspaceConfig, window: &mut Window, cx: &mut Context<Self>) {
        self.rename_id = Some(ws.id.clone());
        self.confirm_delete_id = None;
        self.error = None;
        self.rename_input.update(cx, |input, cx| {
            input.set_value(ws.name.clone(), window, cx);
        });
        cx.notify();
    }

    fn commit_rename(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        let Some(id) = self.rename_id.clone() else {
            return;
        };
        let name = self.rename_input.read(cx).value().trim().to_string();
        match self.registry.rename(&id, &name) {
            Ok(updated) => {
                self.rename_id = None;
                self.error = None;
                cx.emit(ManageWorkspacesEvent::Renamed(updated));
                self.reload(cx);
            }
            Err(err) => {
                self.error = Some(err.to_string());
                cx.notify();
            }
        }
    }

    fn request_delete(&mut self, ws: &WorkspaceConfig, cx: &mut Context<Self>) {
        self.rename_id = None;
        self.confirm_delete_id = Some(ws.id.clone());
        self.error = None;
        cx.notify();
    }

    fn commit_delete(&mut self, cx: &mut Context<Self>) {
        let Some(id) = self.confirm_delete_id.clone() else {
            return;
        };
        // Best-effort purge of scoped profile and API vault secrets before the
        // workspace directory is removed so entries do not linger orphaned.
        if let Ok(target) = self.registry.get(&id) {
            self.registry
                .purge_profile_secrets(&target, self.root_secrets.clone());
            if let Ok(paths) = self.registry.paths_for(&target)
                && let Ok(api) =
                    qdx_api::store::ApiStore::open_for_workspace(&paths, self.root_secrets.clone())
            {
                api.purge_all_secrets();
            }
        }
        match self.registry.delete(&id) {
            Ok(deleted) => {
                self.confirm_delete_id = None;
                self.error = None;
                cx.emit(ManageWorkspacesEvent::Deleted(deleted));
                self.reload(cx);
            }
            Err(err) => {
                self.error = Some(err.to_string());
                cx.notify();
            }
        }
    }
}

impl Render for ManageWorkspacesDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let mut rows = Vec::new();
        let all = self
            .workspaces
            .iter()
            .chain(self.scratch.iter())
            .cloned()
            .collect::<Vec<_>>();
        for ws in &all {
            let ws = ws.clone();
            let is_active = ws.id == self.active_id;
            let is_default = ws.id == DEFAULT_WORKSPACE_ID;
            let is_renaming = self.rename_id.as_deref() == Some(ws.id.as_str());
            let is_confirming_delete = self.confirm_delete_id.as_deref() == Some(ws.id.as_str());
            let is_scratch = ws.kind == WorkspaceKind::Scratch;
            let kind_icon = workspace_kind_icon(ws.kind);

            let mut row = h_flex()
                .w_full()
                .min_w_0()
                .px_2p5()
                .py_2()
                .gap_2()
                .items_center()
                .rounded(cx.theme().radius)
                .border_1()
                .border_color(cx.theme().border)
                .bg(if is_active {
                    cx.theme().sidebar_accent
                } else {
                    cx.theme().group_box
                })
                .child(
                    Icon::new(kind_icon)
                        .small()
                        .flex_shrink_0()
                        .text_color(if is_active {
                            cx.theme().foreground
                        } else {
                            cx.theme().muted_foreground
                        }),
                );

            if is_renaming {
                let commit_view = cx.entity();
                row = row
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                Input::new(&self.rename_input)
                                    .id("workspace-rename-input")
                                    .small(),
                            ),
                    )
                    .child(
                        Button::new("workspace-rename-cancel-btn")
                            .ghost()
                            .xsmall()
                            .label("Cancel")
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.rename_id = None;
                                this.error = None;
                                cx.notify();
                            })),
                    )
                    .child(
                        Button::new("workspace-rename-save-btn")
                            .primary()
                            .xsmall()
                            .label("Rename")
                            .on_click(move |_, window, cx| {
                                commit_view.update(cx, |this, cx| {
                                    this.commit_rename(window, cx);
                                });
                            }),
                    );
            } else {
                let rename_view = cx.entity();
                let delete_view = cx.entity();
                let sync_view = cx.entity();
                let sync_id = ws.id.clone();
                let rename_target = ws.clone();
                let delete_target = ws.clone();
                let delete_disabled = is_default || is_scratch;
                row = row
                    .child(
                        v_flex()
                            .flex_1()
                            .min_w_0()
                            .gap_0p5()
                            .child(
                                h_flex()
                                    .gap_1p5()
                                    .items_center()
                                    .min_w_0()
                                    .child(
                                        div()
                                            .min_w_0()
                                            .text_sm()
                                            .font_weight(FontWeight::MEDIUM)
                                            .truncate()
                                            .child(SharedString::from(ws.name.clone())),
                                    )
                                    .child(render_workspace_kind_badge(ws.kind, cx))
                                    .when(is_active, |r| {
                                        r.child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .gap_1()
                                                .items_center()
                                                .px_1p5()
                                                .py_0p5()
                                                .rounded(cx.theme().radius)
                                                .border_1()
                                                .border_color(cx.theme().border)
                                                .bg(cx.theme().background)
                                                .child(
                                                    Icon::new(LucideIcon::Check)
                                                        .xsmall()
                                                        .text_color(cx.theme().foreground),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .font_weight(FontWeight::MEDIUM)
                                                        .text_color(cx.theme().foreground)
                                                        .child("Active"),
                                                ),
                                        )
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(cx.theme().muted_foreground)
                                    .truncate()
                                    .child(SharedString::from(kind_summary(&ws))),
                            ),
                    )
                    .child(
                        h_flex()
                            .flex_shrink_0()
                            .gap_1()
                            .items_center()
                            .when(ws.kind == WorkspaceKind::Folder, |r| {
                                r.child(
                                    Button::new(SharedString::from(format!(
                                        "workspace-sync-{}",
                                        ws.id
                                    )))
                                    .outline()
                                    .xsmall()
                                    .icon(Icon::new(LucideIcon::Upload).xsmall())
                                    .tooltip("Sync to folder (.qdx)")
                                    .accessibility_label(format!(
                                        "Sync workspace {} to folder",
                                        ws.name
                                    ))
                                    .on_click(move |_, _, cx| {
                                        sync_view.update(cx, |_, cx| {
                                            cx.emit(ManageWorkspacesEvent::SyncFolder(
                                                sync_id.clone(),
                                            ));
                                        });
                                    }),
                                )
                            })
                            .when(!is_scratch, |r| {
                                r.child(
                                    Button::new(SharedString::from(format!(
                                        "workspace-rename-{}",
                                        ws.id
                                    )))
                                    .ghost()
                                    .xsmall()
                                    .icon(Icon::new(LucideIcon::Pencil).xsmall())
                                    .tooltip("Rename workspace")
                                    .accessibility_label(format!("Rename workspace {}", ws.name))
                                    .on_click(move |_, window, cx| {
                                        rename_view.update(cx, |this, cx| {
                                            this.begin_rename(&rename_target.clone(), window, cx);
                                        });
                                    }),
                                )
                            })
                            .child(
                                Button::new(SharedString::from(format!(
                                    "workspace-delete-{}",
                                    ws.id
                                )))
                                .ghost()
                                .xsmall()
                                .icon(Icon::new(LucideIcon::Trash).xsmall().text_color(
                                    if delete_disabled {
                                        cx.theme().muted_foreground.opacity(0.5)
                                    } else {
                                        cx.theme().danger
                                    },
                                ))
                                .disabled(delete_disabled)
                                .tooltip(if is_default {
                                    "The Default workspace cannot be deleted"
                                } else if is_scratch {
                                    "Scratch workspaces are discarded when qdx exits"
                                } else {
                                    "Delete workspace…"
                                })
                                .accessibility_label(format!("Delete workspace {}", ws.name))
                                .on_click(move |_, _, cx| {
                                    delete_view.update(cx, |this, cx| {
                                        this.request_delete(&delete_target.clone(), cx);
                                    });
                                }),
                            ),
                    );
            }

            if is_confirming_delete {
                let confirm_view = cx.entity();
                let cancel_view = cx.entity();
                rows.push(
                    v_flex()
                        .w_full()
                        .gap_1p5()
                        .child(row)
                        .child(
                            h_flex()
                                .w_full()
                                .gap_2()
                                .items_start()
                                .rounded(cx.theme().radius)
                                .border_1()
                                .border_color(cx.theme().danger.opacity(0.35))
                                .bg(cx.theme().danger.opacity(0.10))
                                .px_2p5()
                                .py_2()
                                .child(
                                    Icon::new(LucideIcon::TriangleAlert)
                                        .xsmall()
                                        .flex_shrink_0()
                                        .mt_0p5()
                                        .text_color(cx.theme().danger),
                                )
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(cx.theme().foreground)
                                        .child(format!(
                                            "Delete workspace '{}'? Its connections, API collections, environments, and vault secrets will be removed. This cannot be undone.",
                                            ws.name
                                        )),
                                ),
                        )
                        .child(
                            h_flex()
                                .justify_end()
                                .gap_2()
                                .child(
                                    Button::new("workspace-delete-cancel-btn")
                                        .ghost()
                                        .xsmall()
                                        .label("Cancel")
                                        .on_click(move |_, _, cx| {
                                            cancel_view.update(cx, |this, cx| {
                                                this.confirm_delete_id = None;
                                                cx.notify();
                                            });
                                        }),
                                )
                                .child(
                                    Button::new("workspace-delete-confirm-btn")
                                        .danger()
                                        .xsmall()
                                        .label(format!("Delete '{}'", ws.name))
                                        .on_click(move |_, _, cx| {
                                            confirm_view.update(cx, |this, cx| {
                                                this.commit_delete(cx);
                                            });
                                        }),
                                ),
                        )
                        .into_any_element(),
                );
                continue;
            }

            rows.push(row.into_any_element());
        }

        v_flex()
            .gap_3()
            .w_full()
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "Workspaces isolate connections, API collections, environments, vault secrets, and session state.",
                    ),
            )
            .child(if rows.is_empty() {
                div()
                    .w_full()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .py_6()
                    .child(render_empty_state(
                        "No workspaces found",
                        Some("Create a workspace to get started."),
                    ))
                    .into_any_element()
            } else {
                v_flex()
                    .w_full()
                    .max_h(px(320.0))
                    .min_h_0()
                    .gap_1p5()
                    .overflow_y_scrollbar()
                    .children(rows)
                    .into_any_element()
            })
            .when_some(self.error.as_ref(), |col, err| {
                col.child(
                    Alert::error("workspace-manage-error", SharedString::from(err.clone())).small(),
                )
            })
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .pt_3()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(
                        Button::new("workspace-manage-close-btn")
                            .outline()
                            .label("Close")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(ManageWorkspacesEvent::Closed);
                            })),
                    ),
            )
    }
}

/// One-line summary of where a workspace keeps its state.
fn kind_summary(ws: &WorkspaceConfig) -> String {
    match ws.kind {
        WorkspaceKind::Default => "Root config directory".into(),
        WorkspaceKind::Local => "Private state directory".into(),
        WorkspaceKind::Remote => format!("Host '{}'", ws.remote_host.as_deref().unwrap_or("?")),
        WorkspaceKind::Folder => ws
            .folder_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "Folder path not set".into()),
        WorkspaceKind::Scratch => "In-memory only · discarded when qdx exits".into(),
    }
}

// ---------------------------------------------------------------------------
// TransferWorkspaceDialog
// ---------------------------------------------------------------------------

/// Emitted by [`TransferWorkspaceDialog`].
#[derive(Debug, Clone)]
pub enum TransferWorkspaceEvent {
    /// The user picked a target workspace and a conflict strategy.
    Confirmed {
        target: WorkspaceConfig,
        conflict: TransferConflict,
    },
    /// The dialog was dismissed.
    Cancelled,
}

/// Reusable Move/Duplicate chooser for collections, environments, and connections.
pub struct TransferWorkspaceDialog {
    item: TransferItemKind,
    mode: TransferMode,
    source: WorkspaceConfig,
    targets: Vec<WorkspaceConfig>,
    selected_target: Option<String>,
    conflict: TransferConflict,
}

impl EventEmitter<TransferWorkspaceEvent> for TransferWorkspaceDialog {}

impl TransferWorkspaceDialog {
    pub fn new(
        item: TransferItemKind,
        mode: TransferMode,
        source: WorkspaceConfig,
        targets: Vec<WorkspaceConfig>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Self {
        let selected_target = targets.first().map(|ws| ws.id.clone());
        Self {
            item,
            mode,
            source,
            targets,
            selected_target,
            conflict: TransferConflict::Rename,
        }
    }

    /// Dialog title naming the object and the verb, e.g.
    /// `Move collection 'Payments' to workspace`.
    #[must_use]
    pub fn title(&self) -> String {
        let verb = match self.mode {
            TransferMode::Move => "Move",
            TransferMode::Duplicate => "Duplicate",
        };
        format!("{verb} {} to workspace", self.item.summary_label())
    }

    fn confirm(&mut self, cx: &mut Context<Self>) {
        let Some(target) = self
            .targets
            .iter()
            .find(|ws| Some(ws.id.as_str()) == self.selected_target.as_deref())
            .cloned()
        else {
            return;
        };
        cx.emit(TransferWorkspaceEvent::Confirmed {
            target,
            conflict: self.conflict,
        });
    }
}

impl Render for TransferWorkspaceDialog {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let globals_move_blocked = matches!(
            &self.item,
            TransferItemKind::Environment {
                is_globals: true,
                ..
            }
        ) && self.mode == TransferMode::Move;
        let primary_label = match self.mode {
            TransferMode::Move => "Move",
            TransferMode::Duplicate => "Duplicate",
        };
        let conflict_hint = match self.conflict {
            TransferConflict::Rename => "Adds a suffix so both items are kept.",
            TransferConflict::Skip => "Leaves the existing item untouched.",
            TransferConflict::Replace => "Overwrites the existing item in the target workspace.",
        };
        let conflict_button = |this: &mut Self,
                               conflict: TransferConflict,
                               id: &'static str,
                               label: &'static str,
                               cx: &mut Context<Self>| {
            let selected = this.conflict == conflict;
            Button::new(id)
                .when(selected, |b| b.secondary())
                .when(!selected, |b| b.ghost())
                .xsmall()
                .selected(selected)
                .label(label)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.conflict = conflict;
                    cx.notify();
                }))
        };

        v_flex()
            .gap_3()
            .w_full()
            .child(
                h_flex()
                    .gap_1p5()
                    .items_center()
                    .min_w_0()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child("From")
                    .child(
                        Icon::new(workspace_kind_icon(self.source.kind))
                            .xsmall()
                            .flex_shrink_0(),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(cx.theme().foreground)
                            .truncate()
                            .child(SharedString::from(self.source.name.clone())),
                    )
                    .child(render_workspace_kind_badge(self.source.kind, cx)),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(render_field_label("Target workspace", cx))
                    .child(if self.targets.is_empty() {
                        div()
                            .w_full()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .py_4()
                            .child(render_empty_state(
                                "No other workspaces",
                                Some("Create another workspace before moving this item."),
                            ))
                            .into_any_element()
                    } else {
                        v_flex()
                            .w_full()
                            .max_h(px(220.0))
                            .min_h_0()
                            .rounded(cx.theme().radius)
                            .border_1()
                            .border_color(cx.theme().border)
                            .bg(cx.theme().group_box)
                            .p_1()
                            .gap_0p5()
                            .overflow_y_scrollbar()
                            .children(self.targets.iter().map(|ws| {
                                let ws = ws.clone();
                                let is_selected =
                                    Some(ws.id.as_str()) == self.selected_target.as_deref();
                                let is_current = ws.id == self.source.id;
                                Button::new(SharedString::from(format!(
                                    "workspace-transfer-target-{}",
                                    ws.id
                                )))
                                .when(is_selected, |b| b.secondary())
                                .when(!is_selected, |b| b.ghost())
                                .xsmall()
                                .w_full()
                                .selected(is_selected)
                                .child(
                                    h_flex()
                                        .w_full()
                                        .justify_between()
                                        .items_center()
                                        .gap_2()
                                        .min_w_0()
                                        .child(
                                            h_flex()
                                                .flex_1()
                                                .gap_1p5()
                                                .items_center()
                                                .min_w_0()
                                                .child(
                                                    Icon::new(workspace_kind_icon(ws.kind))
                                                        .xsmall()
                                                        .flex_shrink_0()
                                                        .text_color(if is_selected {
                                                            cx.theme().foreground
                                                        } else {
                                                            cx.theme().muted_foreground
                                                        }),
                                                )
                                                .child(
                                                    div()
                                                        .flex_1()
                                                        .min_w_0()
                                                        .text_xs()
                                                        .when(is_selected, |d| {
                                                            d.font_weight(FontWeight::MEDIUM)
                                                        })
                                                        .truncate()
                                                        .child(SharedString::from(
                                                            if is_current {
                                                                format!("{} (current)", ws.name)
                                                            } else {
                                                                ws.name.clone()
                                                            },
                                                        )),
                                                ),
                                        )
                                        .child(
                                            h_flex()
                                                .flex_shrink_0()
                                                .gap_1p5()
                                                .items_center()
                                                .child(render_workspace_kind_badge(ws.kind, cx))
                                                .child(
                                                    div()
                                                        .w_4()
                                                        .flex()
                                                        .items_center()
                                                        .justify_center()
                                                        .flex_shrink_0()
                                                        .when(is_selected, |slot| {
                                                            slot.child(
                                                                Icon::new(LucideIcon::Check)
                                                                    .xsmall()
                                                                    .text_color(
                                                                        cx.theme().foreground,
                                                                    ),
                                                            )
                                                        }),
                                                ),
                                        ),
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    this.selected_target = Some(ws.id.clone());
                                    cx.notify();
                                }))
                            }))
                            .into_any_element()
                    }),
            )
            .child(
                v_flex()
                    .gap_1()
                    .child(render_field_label("If an item with the same name exists", cx))
                    .child(
                        h_flex()
                            .flex_wrap()
                            .gap_1p5()
                            .child(conflict_button(
                                self,
                                TransferConflict::Rename,
                                "workspace-transfer-conflict-rename",
                                "Rename",
                                cx,
                            ))
                            .child(conflict_button(
                                self,
                                TransferConflict::Skip,
                                "workspace-transfer-conflict-skip",
                                "Skip",
                                cx,
                            ))
                            .child(conflict_button(
                                self,
                                TransferConflict::Replace,
                                "workspace-transfer-conflict-replace",
                                "Replace",
                                cx,
                            )),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(conflict_hint),
                    ),
            )
            .when(globals_move_blocked, |col| {
                col.child(
                    Alert::error(
                        "workspace-transfer-globals-blocked",
                        "The Globals environment cannot be moved. Duplicate it instead.",
                    )
                    .small(),
                )
            })
            .child(
                h_flex()
                    .gap_2()
                    .items_center()
                    .rounded(cx.theme().radius)
                    .border_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().muted)
                    .px_2p5()
                    .py_2()
                    .child(
                        Icon::new(LucideIcon::ShieldCheck)
                            .xsmall()
                            .flex_shrink_0()
                            .text_color(cx.theme().success_foreground),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child(
                                "Vault secrets are re-encrypted into the target workspace's vault.",
                            ),
                    ),
            )
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .pt_3()
                    .border_t_1()
                    .border_color(cx.theme().border)
                    .child(
                        Button::new("workspace-transfer-cancel-btn")
                            .ghost()
                            .label("Cancel")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(TransferWorkspaceEvent::Cancelled);
                            })),
                    )
                    .child(
                        Button::new("workspace-transfer-primary-btn")
                            .primary()
                            .label(primary_label)
                            .disabled(self.selected_target.is_none() || globals_move_blocked)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.confirm(cx);
                            })),
                    ),
            )
    }
}
