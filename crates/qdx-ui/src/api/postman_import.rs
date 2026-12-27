use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::{Input, InputState},
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, Entity, EventEmitter, FontWeight, IntoElement, ParentElement as _,
    Render, SharedString, Styled as _, Window, div, prelude::FluentBuilder as _,
};
use qdx_api::import::{
    ImportBundle, build_preview, fetch_postman_workspace_via_api, parse_curl, parse_openapi_str,
    parse_postman_path,
};
use qdx_api::model::{
    Collection, CollectionTree, ConflictStrategy, ImportReport,
};
use qdx_api::store::ApiStore;
use qdx_core::SecretString;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::runtime::TokioBridge;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportSourceKind {
    #[default]
    PostmanFile,
    PostmanApi,
    Curl,
    OpenApi,
}

#[derive(Debug, Clone)]
pub enum PostmanImportEvent {
    Imported(ImportReport),
    Cancelled,
}

/// Modal dialog body for importing Postman collections/environments/globals
/// (JSON, bulk `.zip`, or Postman API), cURL commands, or OpenAPI 3.x specs.
pub struct PostmanImportView {
    api_store: Arc<ApiStore>,
    tokio: TokioBridge,
    source_kind: ImportSourceKind,
    conflict: ConflictStrategy,
    path_input: Entity<InputState>,
    api_key_input: Entity<InputState>,
    workspace_input: Entity<InputState>,
    text_input: Entity<InputState>,
    bundle: Option<ImportBundle>,
    status_error: Option<String>,
    busy: bool,
}

impl EventEmitter<PostmanImportEvent> for PostmanImportView {}

impl PostmanImportView {
    pub fn new(
        api_store: Arc<ApiStore>,
        tokio: TokioBridge,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let path_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("~/Downloads/collection.postman_collection.json or export.zip")
        });
        let api_key_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("PMAK-… (used once, never stored)")
                .masked(true)
        });
        let workspace_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Optional workspace ID"));
        let text_input = cx.new(|cx| {
            InputState::new(window, cx)
                .placeholder("Paste a curl command or OpenAPI 3.0/3.1 file path")
        });

        Self {
            api_store,
            tokio,
            source_kind: ImportSourceKind::PostmanFile,
            conflict: ConflictStrategy::KeepBoth,
            path_input,
            api_key_input,
            workspace_input,
            text_input,
            bundle: None,
            status_error: None,
            busy: false,
        }
    }

    fn existing_names(&self) -> (Vec<String>, Vec<String>) {
        let cols = self
            .api_store
            .list_collections()
            .unwrap_or_default()
            .into_iter()
            .map(|c| c.name)
            .collect();
        let envs = self
            .api_store
            .list_environments()
            .unwrap_or_default()
            .into_iter()
            .map(|e| e.name)
            .collect();
        (cols, envs)
    }

    fn scan_preview(&mut self, cx: &mut Context<Self>) {
        self.status_error = None;
        self.bundle = None;
        let (existing_cols, existing_envs) = self.existing_names();

        match self.source_kind {
            ImportSourceKind::PostmanFile => {
                let raw = self.path_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    self.status_error = Some("Enter a Postman JSON, .zip, or folder path.".into());
                    cx.notify();
                    return;
                }
                let path = expand_tilde(&raw);
                match parse_postman_path(&path) {
                    Ok(mut bundle) => {
                        bundle.preview = build_preview(
                            &path.display().to_string(),
                            &bundle,
                            &existing_cols,
                            &existing_envs,
                        );
                        self.bundle = Some(bundle);
                    }
                    Err(err) => self.status_error = Some(err.to_string()),
                }
            }
            ImportSourceKind::PostmanApi => {
                let key_raw = self.api_key_input.read(cx).value().trim().to_string();
                if key_raw.is_empty() {
                    self.status_error = Some("Enter a Postman API key.".into());
                    cx.notify();
                    return;
                }
                let ws_raw = self.workspace_input.read(cx).value().trim().to_string();
                let ws_opt = (!ws_raw.is_empty()).then_some(ws_raw);
                let secret = SecretString::new(key_raw);
                self.busy = true;
                cx.notify();
                let task = self.tokio.spawn(cx, async move {
                    fetch_postman_workspace_via_api(&secret, ws_opt.as_deref())
                        .await
                        .map_err(|e| e.to_string())
                });
                cx.spawn(async move |this, cx| {
                    let result = task.await;
                    let _ = this.update(cx, |view, cx| {
                        view.busy = false;
                        match result {
                            Ok(mut bundle) => {
                                let (cols, envs) = view.existing_names();
                                bundle.preview =
                                    build_preview("Postman API", &bundle, &cols, &envs);
                                view.bundle = Some(bundle);
                            }
                            Err(err) => view.status_error = Some(err),
                        }
                        cx.notify();
                    });
                })
                .detach();
                return;
            }
            ImportSourceKind::Curl => {
                let raw = self.text_input.read(cx).value().to_string();
                if raw.trim().is_empty() {
                    self.status_error = Some("Paste a curl command.".into());
                    cx.notify();
                    return;
                }
                match parse_curl(&raw) {
                    Ok(mut req) => {
                        let col = Collection {
                            name: "Imported cURL".into(),
                            ..Collection::default()
                        };
                        req.collection_id = col.id.clone();
                        if req.name.is_empty() {
                            req.name = format!("{} {}", req.method.as_str(), req.url);
                        }
                        let mut bundle = ImportBundle {
                            collections: vec![CollectionTree {
                                collection: col,
                                folders: Vec::new(),
                                requests: vec![req],
                            }],
                            environments: Vec::new(),
                            globals: None,
                            preview: Default::default(),
                            extracted_secrets: Vec::new(),
                        };
                        bundle.preview =
                            build_preview("cURL", &bundle, &existing_cols, &existing_envs);
                        self.bundle = Some(bundle);
                    }
                    Err(err) => self.status_error = Some(err.to_string()),
                }
            }
            ImportSourceKind::OpenApi => {
                let raw = self.text_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    self.status_error = Some("Enter an OpenAPI JSON/YAML path or paste spec text.".into());
                    cx.notify();
                    return;
                }
                let content = {
                    let candidate = expand_tilde(&raw);
                    if candidate.exists() && candidate.is_file() {
                        match std::fs::read_to_string(&candidate) {
                            Ok(s) => s,
                            Err(err) => {
                                self.status_error = Some(format!("Failed reading file: {err}"));
                                cx.notify();
                                return;
                            }
                        }
                    } else {
                        raw
                    }
                };
                match parse_openapi_str(&content, None) {
                    Ok((tree, warnings)) => {
                        let mut bundle = ImportBundle {
                            collections: vec![tree],
                            environments: Vec::new(),
                            globals: None,
                            preview: Default::default(),
                            extracted_secrets: Vec::new(),
                        };
                        let mut preview =
                            build_preview("OpenAPI", &bundle, &existing_cols, &existing_envs);
                        preview.compatibility_warnings = warnings;
                        bundle.preview = preview;
                        self.bundle = Some(bundle);
                    }
                    Err(err) => self.status_error = Some(err.to_string()),
                }
            }
        }
        cx.notify();
    }

    fn perform_import(&mut self, cx: &mut Context<Self>) {
        let Some(bundle) = self.bundle.take() else {
            return;
        };
        let mut report = ImportReport::default();

        let existing_cols: std::collections::HashMap<String, String> = self
            .api_store
            .list_collections()
            .unwrap_or_default()
            .into_iter()
            .map(|c| (c.name, c.id))
            .collect();

        let existing_envs: std::collections::HashMap<String, String> = self
            .api_store
            .list_environments()
            .unwrap_or_default()
            .into_iter()
            .map(|e| (e.name, e.id))
            .collect();

        let mut skipped_collections = std::collections::HashSet::new();
        let mut skipped_folders = std::collections::HashSet::new();
        let mut skipped_requests = std::collections::HashSet::new();
        let mut skipped_envs = std::collections::HashSet::new();

        if matches!(self.conflict, ConflictStrategy::Skip) {
            for tree in &bundle.collections {
                if existing_cols.contains_key(&tree.collection.name) {
                    skipped_collections.insert(tree.collection.id.clone());
                    for folder in &tree.folders {
                        skipped_folders.insert(folder.id.clone());
                    }
                    for req in &tree.requests {
                        skipped_requests.insert(req.id.clone());
                    }
                }
            }
            for env in &bundle.environments {
                if existing_envs.contains_key(&env.name) {
                    skipped_envs.insert(env.id.clone());
                }
            }
        }

        // Write extracted secrets strictly to Vault before storing sanitized metadata,
        // skipping secrets belonging to entities discarded by ConflictStrategy::Skip.
        for (key, value) in &bundle.extracted_secrets {
            if qdx_api::import::secret_key_belongs_to_skipped(
                key,
                &skipped_collections,
                &skipped_folders,
                &skipped_requests,
                &skipped_envs,
            ) {
                continue;
            }
            match self.api_store.secret_store().set_secret(key, value) {
                Ok(()) => report.secrets_stored += 1,
                Err(err) => report
                    .warnings
                    .push(format!("Failed storing vault secret '{key}': {err}")),
            }
        }

        for mut tree in bundle.collections {
            let name = tree.collection.name.clone();
            if let Some(existing_id) = existing_cols.get(&name) {
                match self.conflict {
                    ConflictStrategy::Skip => {
                        report.skipped.push(name);
                        continue;
                    }
                    ConflictStrategy::Replace => {
                        let _ = self.api_store.delete_collection(existing_id);
                    }
                    ConflictStrategy::KeepBoth => {
                        tree.collection.name = format!("{name} (imported)");
                    }
                }
            }
            if let Err(err) = self.api_store.upsert_collection(&tree.collection) {
                report.warnings.push(format!("Collection '{name}': {err}"));
                continue;
            }
            for folder in &tree.folders {
                if let Err(err) = self.api_store.upsert_folder(folder) {
                    report
                        .warnings
                        .push(format!("Folder '{}': {err}", folder.name));
                }
            }
            for req in &tree.requests {
                if let Err(err) = self.api_store.upsert_request(req) {
                    report
                        .warnings
                        .push(format!("Request '{}': {err}", req.name));
                } else {
                    report.imported_requests += 1;
                }
            }
            report.imported_collections.push(tree.collection.name);
        }

        for mut env in bundle.environments {
            let name = env.name.clone();
            if let Some(existing_id) = existing_envs.get(&name) {
                match self.conflict {
                    ConflictStrategy::Skip => {
                        report.skipped.push(format!("env:{name}"));
                        continue;
                    }
                    ConflictStrategy::Replace => {
                        let _ = self.api_store.delete_environment(existing_id);
                    }
                    ConflictStrategy::KeepBoth => {
                        env.name = format!("{name} (imported)");
                    }
                }
            }
            if let Err(err) = self.api_store.upsert_environment(&env) {
                report.warnings.push(format!("Environment '{name}': {err}"));
            } else {
                report.imported_environments.push(env.name);
            }
        }

        if let Some(globals) = bundle.globals {
            if let Err(err) = self.api_store.upsert_environment(&globals) {
                report.warnings.push(format!("Globals: {err}"));
            } else {
                report.imported_globals = true;
            }
        }

        cx.emit(PostmanImportEvent::Imported(report));
    }
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    PathBuf::from(raw)
}

impl Render for PostmanImportView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let source_ix = match self.source_kind {
            ImportSourceKind::PostmanFile => 0,
            ImportSourceKind::PostmanApi => 1,
            ImportSourceKind::Curl => 2,
            ImportSourceKind::OpenApi => 3,
        };
        let conflict_ix = match self.conflict {
            ConflictStrategy::KeepBoth => 0,
            ConflictStrategy::Replace => 1,
            ConflictStrategy::Skip => 2,
        };
        let can_import = self.bundle.is_some() && !self.busy;

        v_flex()
            .w_full()
            .min_w_0()
            .gap_3()
            .child(
                TabBar::new("api-import-source")
                    .segmented()
                    .xsmall()
                    .menu(true)
                    .selected_index(source_ix)
                    .child(Tab::new().label("Postman file"))
                    .child(Tab::new().label("Postman API"))
                    .child(Tab::new().label("cURL"))
                    .child(Tab::new().label("OpenAPI"))
                    .on_click(cx.listener(|this, ix, _, cx| {
                        this.source_kind = match *ix {
                            1 => ImportSourceKind::PostmanApi,
                            2 => ImportSourceKind::Curl,
                            3 => ImportSourceKind::OpenApi,
                            _ => ImportSourceKind::PostmanFile,
                        };
                        this.bundle = None;
                        this.status_error = None;
                        cx.notify();
                    })),
            )
            .child(match self.source_kind {
                ImportSourceKind::PostmanFile => h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.path_input).small()))
                    .child(
                        Button::new("postman-scan-btn")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .disabled(self.busy)
                            .label("Preview")
                            .on_click(cx.listener(|this, _, _, cx| this.scan_preview(cx))),
                    )
                    .into_any_element(),
                ImportSourceKind::PostmanApi => v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("API key is used once over HTTPS and never saved."),
                    )
                    .child(
                        h_flex()
                            .w_full()
                            .min_w_0()
                            .gap_2()
                            .items_center()
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(Input::new(&self.api_key_input).small().mask_toggle()),
                            )
                            .child(
                                div()
                                    .w_40()
                                    .flex_shrink_0()
                                    .child(Input::new(&self.workspace_input).small()),
                            )
                            .child(
                                Button::new("postman-api-scan")
                                    .outline()
                                    .small()
                                    .flex_shrink_0()
                                    .disabled(self.busy)
                                    .label(if self.busy { "Fetching…" } else { "Fetch" })
                                    .on_click(cx.listener(|this, _, _, cx| this.scan_preview(cx))),
                            ),
                    )
                    .into_any_element(),
                ImportSourceKind::Curl | ImportSourceKind::OpenApi => h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.text_input).small()))
                    .child(
                        Button::new("text-import-scan")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .label("Preview")
                            .on_click(cx.listener(|this, _, _, cx| this.scan_preview(cx))),
                    )
                    .into_any_element(),
            })
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .child("When a name already exists"),
                    )
                    .child(
                        TabBar::new("api-import-conflict")
                            .segmented()
                            .xsmall()
                            .flex_shrink_0()
                            .selected_index(conflict_ix)
                            .child(Tab::new().label("Keep both"))
                            .child(Tab::new().label("Replace"))
                            .child(Tab::new().label("Skip"))
                            .on_click(cx.listener(|this, ix, _, cx| {
                                this.conflict = match *ix {
                                    1 => ConflictStrategy::Replace,
                                    2 => ConflictStrategy::Skip,
                                    _ => ConflictStrategy::KeepBoth,
                                };
                                cx.notify();
                            })),
                    ),
            )
            .when_some(self.status_error.as_ref(), |el, err| {
                el.child(Alert::error("postman-import-error", err.clone()))
            })
            .child(
                div()
                    .w_full()
                    .max_h_64()
                    .overflow_y_scrollbar()
                    .border_1()
                    .border_color(cx.theme().border)
                    .rounded(cx.theme().radius)
                    .bg(cx.theme().group_box)
                    .child(if let Some(bundle) = &self.bundle {
                        let p = &bundle.preview;
                        v_flex()
                            .p_3()
                            .gap_2()
                            .child(
                                h_flex()
                                    .flex_wrap()
                                    .gap_3()
                                    .text_xs()
                                    .child(metric_chip(
                                        "Collections",
                                        p.collections.len().to_string(),
                                        cx,
                                    ))
                                    .child(metric_chip(
                                        "Folders",
                                        p.total_folders.to_string(),
                                        cx,
                                    ))
                                    .child(metric_chip(
                                        "Requests",
                                        p.total_requests.to_string(),
                                        cx,
                                    ))
                                    .child(metric_chip(
                                        "Environments",
                                        p.environments.len().to_string(),
                                        cx,
                                    ))
                                    .child(metric_chip(
                                        "Scripts",
                                        p.total_scripts.to_string(),
                                        cx,
                                    ))
                                    .child(metric_chip(
                                        "Vault secrets",
                                        p.secret_count.to_string(),
                                        cx,
                                    )),
                            )
                            .when(!p.collections.is_empty(), |col| {
                                col.child(
                                    v_flex()
                                        .gap_1()
                                        .children(p.collections.iter().map(|name| {
                                            h_flex()
                                                .gap_1p5()
                                                .items_center()
                                                .min_w_0()
                                                .child(
                                                    Icon::new(LucideIcon::Folder)
                                                        .xsmall()
                                                        .text_color(cx.theme().muted_foreground),
                                                )
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .truncate()
                                                        .child(SharedString::from(name.clone())),
                                                )
                                        })),
                                )
                            })
                            .when(!p.compatibility_warnings.is_empty(), |col| {
                                col.child(
                                    v_flex()
                                        .gap_1()
                                        .pt_2()
                                        .border_t_1()
                                        .border_color(cx.theme().border)
                                        .child(
                                            div()
                                                .text_xs()
                                                .font_weight(FontWeight::MEDIUM)
                                                .text_color(cx.theme().warning)
                                                .child(format!(
                                                    "{} compatibility notes",
                                                    p.compatibility_warnings.len()
                                                )),
                                        )
                                        .children(p.compatibility_warnings.iter().take(20).map(
                                            |w| {
                                                div()
                                                    .text_xs()
                                                    .text_color(cx.theme().muted_foreground)
                                                    .child(format!("{}: {}", w.item_name, w.message))
                                            },
                                        )),
                                )
                            })
                            .into_any_element()
                    } else {
                        div()
                            .p_4()
                            .child(render_empty_state(
                                "Nothing previewed yet",
                                Some("Choose a source above and select Preview before importing."),
                            ))
                            .into_any_element()
                    }),
            )
            .child(
                h_flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("postman-import-cancel")
                            .ghost()
                            .small()
                            .flex_shrink_0()
                            .label("Cancel")
                            .on_click(cx.listener(|_, _, _, cx| {
                                cx.emit(PostmanImportEvent::Cancelled);
                            })),
                    )
                    .child(
                        Button::new("postman-import-commit")
                            .primary()
                            .small()
                            .flex_shrink_0()
                            .disabled(!can_import)
                            .label("Import")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.perform_import(cx);
                            })),
                    ),
            )
    }
}

fn metric_chip(
    label: &str,
    value: String,
    cx: &Context<PostmanImportView>,
) -> impl IntoElement {
    h_flex()
        .gap_1()
        .items_baseline()
        .child(
            div()
                .font_family(cx.theme().mono_font_family.clone())
                .font_features(tabular_nums())
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(cx.theme().foreground)
                .child(value),
        )
        .child(
            div()
                .text_color(cx.theme().muted_foreground)
                .child(label.to_string()),
        )
}
