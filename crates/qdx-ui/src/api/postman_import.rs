use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::assets::IconName as LucideIcon;
use gpui_kit::component::{
    ActiveTheme as _, Disableable as _, Icon, Sizable as _,
    alert::Alert,
    button::{Button, ButtonVariants as _},
    checkbox::Checkbox,
    h_flex,
    input::{Input, InputState},
    link::Link,
    scroll::ScrollableElement as _,
    tab::{Tab, TabBar},
    v_flex,
};
use gpui_kit::{
    AppContext as _, Context, Entity, EventEmitter, FocusHandle, FontWeight,
    InteractiveElement as _, IntoElement, KeyDownEvent, ParentElement as _, Render, SharedString,
    StatefulInteractiveElement as _, Styled as _, Window, div, prelude::FluentBuilder as _,
};
use qdx_api::import::{
    ImportBundle, PostmanDiscoveryResult, PostmanSourceKind, build_preview,
    discover_postman_sources, fetch_postman_workspace_via_api, is_dotenv_path, parse_curl,
    parse_dotenv_path, parse_dotenv_str, parse_openapi_str, parse_postman_path,
};
use qdx_api::model::{Collection, CollectionTree, ConflictStrategy, ImportReport};
use qdx_api::store::ApiStore;
use qdx_core::SecretString;

use crate::api::tabular_nums;
use crate::results_grid::render_empty_state;
use crate::runtime::TokioBridge;

const POSTMAN_API_KEYS_URL: &str = "https://web.postman.co/settings/me/api-keys";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ImportSourceKind {
    #[default]
    PostmanFile,
    PostmanApi,
    Curl,
    OpenApi,
    Dotenv,
}

#[derive(Debug, Clone)]
pub enum PostmanImportEvent {
    Imported(ImportReport),
    Cancelled,
}

/// Tracks checkbox, Shift-range, keyboard cursor, and Select-all selection state
/// for the previewed import bundle.
#[derive(Debug, Default)]
struct ImportSelectionState {
    selected_collection_ids: HashSet<String>,
    selected_env_ids: HashSet<String>,
    import_globals: bool,
    anchor_collection_ix: Option<usize>,
    cursor_collection_ix: Option<usize>,
    anchor_env_ix: Option<usize>,
    cursor_env_ix: Option<usize>,
}

impl ImportSelectionState {
    fn reset_from_bundle(&mut self, bundle: &ImportBundle) {
        self.selected_collection_ids = bundle
            .collections
            .iter()
            .map(|t| t.collection.id.clone())
            .collect();
        self.selected_env_ids = bundle.environments.iter().map(|e| e.id.clone()).collect();
        self.import_globals = bundle.globals.is_some();
        self.anchor_collection_ix = None;
        self.cursor_collection_ix = (!bundle.collections.is_empty()).then_some(0);
        self.anchor_env_ix = None;
        self.cursor_env_ix = (!bundle.environments.is_empty()).then_some(0);
    }

    fn clear(&mut self) {
        self.selected_collection_ids.clear();
        self.selected_env_ids.clear();
        self.import_globals = false;
        self.anchor_collection_ix = None;
        self.cursor_collection_ix = None;
        self.anchor_env_ix = None;
        self.cursor_env_ix = None;
    }

    fn toggle_collection_at(
        &mut self,
        collection_ids: &[String],
        ix: usize,
        shift_held: bool,
        explicit_target: Option<bool>,
    ) {
        let Some(clicked_id) = collection_ids.get(ix) else {
            return;
        };
        let target =
            explicit_target.unwrap_or_else(|| !self.selected_collection_ids.contains(clicked_id));
        if shift_held
            && let Some(anchor) = self.anchor_collection_ix
            && anchor < collection_ids.len()
        {
            let start = anchor.min(ix);
            let end = anchor.max(ix);
            for id in &collection_ids[start..=end] {
                if target {
                    self.selected_collection_ids.insert(id.clone());
                } else {
                    self.selected_collection_ids.remove(id);
                }
            }
            self.cursor_collection_ix = Some(ix);
        } else {
            if target {
                self.selected_collection_ids.insert(clicked_id.clone());
            } else {
                self.selected_collection_ids.remove(clicked_id);
            }
            self.anchor_collection_ix = Some(ix);
            self.cursor_collection_ix = Some(ix);
        }
    }

    fn toggle_select_all_collections(&mut self, collection_ids: &[String]) {
        if collection_ids.is_empty() {
            return;
        }
        let all_selected = collection_ids
            .iter()
            .all(|id| self.selected_collection_ids.contains(id));
        if all_selected {
            self.selected_collection_ids.clear();
        } else {
            self.selected_collection_ids = collection_ids.iter().cloned().collect();
        }
    }

    fn select_all_collections(&mut self, collection_ids: &[String]) {
        self.selected_collection_ids = collection_ids.iter().cloned().collect();
    }

    fn move_collection_cursor(
        &mut self,
        collection_ids: &[String],
        delta: isize,
        shift_held: bool,
    ) {
        if collection_ids.is_empty() {
            return;
        }
        let max_ix = collection_ids.len() - 1;
        let prev = self.cursor_collection_ix.unwrap_or(0).min(max_ix);
        let next = prev.saturating_add_signed(delta).min(max_ix);
        if shift_held {
            let anchor = self.anchor_collection_ix.unwrap_or(prev).min(max_ix);
            self.anchor_collection_ix = Some(anchor);
            let start = anchor.min(next);
            let end = anchor.max(next);
            for id in &collection_ids[start..=end] {
                self.selected_collection_ids.insert(id.clone());
            }
            self.cursor_collection_ix = Some(next);
        } else {
            self.anchor_collection_ix = Some(next);
            self.cursor_collection_ix = Some(next);
        }
    }

    fn toggle_select_all_envs(&mut self, env_ids: &[String]) {
        if env_ids.is_empty() {
            return;
        }
        let all_selected = env_ids.iter().all(|id| self.selected_env_ids.contains(id));
        if all_selected {
            self.selected_env_ids.clear();
        } else {
            self.selected_env_ids = env_ids.iter().cloned().collect();
        }
    }

    fn select_all_envs(&mut self, env_ids: &[String]) {
        self.selected_env_ids = env_ids.iter().cloned().collect();
    }

    fn toggle_env_at(
        &mut self,
        env_ids: &[String],
        ix: usize,
        shift_held: bool,
        explicit_target: Option<bool>,
    ) {
        let Some(clicked_id) = env_ids.get(ix) else {
            return;
        };
        let target =
            explicit_target.unwrap_or_else(|| !self.selected_env_ids.contains(clicked_id));
        if shift_held
            && let Some(anchor) = self.anchor_env_ix
            && anchor < env_ids.len()
        {
            let start = anchor.min(ix);
            let end = anchor.max(ix);
            for id in &env_ids[start..=end] {
                if target {
                    self.selected_env_ids.insert(id.clone());
                } else {
                    self.selected_env_ids.remove(id);
                }
            }
            self.cursor_env_ix = Some(ix);
        } else {
            if target {
                self.selected_env_ids.insert(clicked_id.clone());
            } else {
                self.selected_env_ids.remove(clicked_id);
            }
            self.anchor_env_ix = Some(ix);
            self.cursor_env_ix = Some(ix);
        }
    }

    fn move_env_cursor(&mut self, env_ids: &[String], delta: isize, shift_held: bool) {
        if env_ids.is_empty() {
            return;
        }
        let max_ix = env_ids.len() - 1;
        let prev = self.cursor_env_ix.unwrap_or(0).min(max_ix);
        let next = prev.saturating_add_signed(delta).min(max_ix);
        if shift_held {
            let anchor = self.anchor_env_ix.unwrap_or(prev).min(max_ix);
            self.anchor_env_ix = Some(anchor);
            let start = anchor.min(next);
            let end = anchor.max(next);
            for id in &env_ids[start..=end] {
                self.selected_env_ids.insert(id.clone());
            }
            self.cursor_env_ix = Some(next);
        } else {
            self.anchor_env_ix = Some(next);
            self.cursor_env_ix = Some(next);
        }
    }

    fn selected_count(&self, bundle: &ImportBundle) -> usize {
        let cols = bundle
            .collections
            .iter()
            .filter(|t| self.selected_collection_ids.contains(&t.collection.id))
            .count();
        let envs = bundle
            .environments
            .iter()
            .filter(|e| self.selected_env_ids.contains(&e.id))
            .count();
        let globals = usize::from(bundle.globals.is_some() && self.import_globals);
        cols + envs + globals
    }

    fn total_count(bundle: &ImportBundle) -> usize {
        bundle.collections.len() + bundle.environments.len() + usize::from(bundle.globals.is_some())
    }
}

/// Persists only the selected collections, environments, and globals from `bundle`,
/// skipping Vault secret writes for any unselected or conflict-skipped entity.
fn apply_selected_import(
    api_store: &ApiStore,
    bundle: ImportBundle,
    selection: &ImportSelectionState,
    conflict: ConflictStrategy,
) -> ImportReport {
    let mut report = ImportReport::default();

    let existing_cols: HashMap<String, String> = api_store
        .list_collections()
        .unwrap_or_default()
        .into_iter()
        .map(|c| (c.name, c.id))
        .collect();

    let existing_envs: HashMap<String, String> = api_store
        .list_environments()
        .unwrap_or_default()
        .into_iter()
        .map(|e| (e.name, e.id))
        .collect();

    let mut skipped_collections = HashSet::new();
    let mut skipped_folders = HashSet::new();
    let mut skipped_requests = HashSet::new();
    let mut skipped_envs = HashSet::new();

    for tree in &bundle.collections {
        let unselected = !selection.selected_collection_ids.contains(&tree.collection.id);
        let conflict_skip = matches!(conflict, ConflictStrategy::Skip)
            && existing_cols.contains_key(&tree.collection.name);
        if unselected || conflict_skip {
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
        let unselected = !selection.selected_env_ids.contains(&env.id);
        let conflict_skip =
            matches!(conflict, ConflictStrategy::Skip) && existing_envs.contains_key(&env.name);
        if unselected || conflict_skip {
            skipped_envs.insert(env.id.clone());
        }
    }
    if let Some(globals) = &bundle.globals
        && !selection.import_globals
    {
        skipped_envs.insert(globals.id.clone());
    }

    // Write extracted secrets strictly to Vault before storing sanitized metadata,
    // skipping secrets belonging to unselected or ConflictStrategy::Skip entities.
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
        match api_store.secret_store().set_secret(key, value) {
            Ok(()) => report.secrets_stored += 1,
            Err(err) => report
                .warnings
                .push(format!("Failed storing vault secret '{key}': {err}")),
        }
    }

    for mut tree in bundle.collections {
        if !selection.selected_collection_ids.contains(&tree.collection.id) {
            continue;
        }
        let name = tree.collection.name.clone();
        if let Some(existing_id) = existing_cols.get(&name) {
            match conflict {
                ConflictStrategy::Skip => {
                    report.skipped.push(name);
                    continue;
                }
                ConflictStrategy::Replace => {
                    let was_pinned = api_store
                        .get_collection(existing_id)
                        .map(|c| c.pinned)
                        .unwrap_or(false);
                    tree.collection.pinned |= was_pinned;
                    let _ = api_store.delete_collection(existing_id);
                }
                ConflictStrategy::KeepBoth => {
                    tree.collection.name = format!("{name} (imported)");
                }
            }
        }
        if let Err(err) = api_store.upsert_collection(&tree.collection) {
            report.warnings.push(format!("Collection '{name}': {err}"));
            continue;
        }
        for folder in &tree.folders {
            if let Err(err) = api_store.upsert_folder(folder) {
                report
                    .warnings
                    .push(format!("Folder '{}': {err}", folder.name));
            }
        }
        for req in &tree.requests {
            if let Err(err) = api_store.upsert_request(req) {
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
        if !selection.selected_env_ids.contains(&env.id) {
            continue;
        }
        let name = env.name.clone();
        if let Some(existing_id) = existing_envs.get(&name) {
            match conflict {
                ConflictStrategy::Skip => {
                    report.skipped.push(format!("env:{name}"));
                    continue;
                }
                ConflictStrategy::Replace => {
                    let _ = api_store.delete_environment(existing_id);
                }
                ConflictStrategy::KeepBoth => {
                    env.name = format!("{name} (imported)");
                }
            }
        }
        if let Err(err) = api_store.upsert_environment(&env) {
            report.warnings.push(format!("Environment '{name}': {err}"));
        } else {
            report.imported_environments.push(env.name);
        }
    }

    if selection.import_globals
        && let Some(globals) = bundle.globals
    {
        if let Err(err) = api_store.upsert_environment(&globals) {
            report.warnings.push(format!("Globals: {err}"));
        } else {
            report.imported_globals = true;
        }
    }

    report
}

/// Tracks checkbox, Shift-range, keyboard cursor, and Select-all selection state
/// for the detected local source files list.
#[derive(Debug, Default)]
struct LocalSourceSelectionState {
    selected_paths: HashSet<PathBuf>,
    anchor_ix: Option<usize>,
    cursor_ix: Option<usize>,
}

impl LocalSourceSelectionState {
    fn reset(&mut self, visible_len: usize) {
        self.selected_paths.clear();
        self.anchor_ix = None;
        self.cursor_ix = (visible_len > 0).then_some(0);
    }

    fn toggle_at(
        &mut self,
        paths: &[PathBuf],
        ix: usize,
        shift_held: bool,
        explicit_target: Option<bool>,
    ) {
        let Some(clicked) = paths.get(ix) else {
            return;
        };
        let target = explicit_target.unwrap_or_else(|| !self.selected_paths.contains(clicked));
        if shift_held
            && let Some(anchor) = self.anchor_ix
            && anchor < paths.len()
        {
            let start = anchor.min(ix);
            let end = anchor.max(ix);
            for p in &paths[start..=end] {
                if target {
                    self.selected_paths.insert(p.clone());
                } else {
                    self.selected_paths.remove(p);
                }
            }
            self.cursor_ix = Some(ix);
        } else {
            if target {
                self.selected_paths.insert(clicked.clone());
            } else {
                self.selected_paths.remove(clicked);
            }
            self.anchor_ix = Some(ix);
            self.cursor_ix = Some(ix);
        }
    }

    fn toggle_select_all(&mut self, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        let all_selected = paths.iter().all(|p| self.selected_paths.contains(p));
        if all_selected {
            self.selected_paths.clear();
        } else {
            self.selected_paths = paths.iter().cloned().collect();
        }
    }

    fn select_all(&mut self, paths: &[PathBuf]) {
        self.selected_paths = paths.iter().cloned().collect();
    }

    fn move_cursor(&mut self, paths: &[PathBuf], delta: isize, shift_held: bool) {
        if paths.is_empty() {
            return;
        }
        let max_ix = paths.len() - 1;
        let prev = self.cursor_ix.unwrap_or(0).min(max_ix);
        let next = prev.saturating_add_signed(delta).min(max_ix);
        if shift_held {
            let anchor = self.anchor_ix.unwrap_or(prev).min(max_ix);
            self.anchor_ix = Some(anchor);
            let start = anchor.min(next);
            let end = anchor.max(next);
            for p in &paths[start..=end] {
                self.selected_paths.insert(p.clone());
            }
            self.cursor_ix = Some(next);
        } else {
            self.anchor_ix = Some(next);
            self.cursor_ix = Some(next);
        }
    }

    fn selected_ordered(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
        paths
            .iter()
            .filter(|p| self.selected_paths.contains(*p))
            .cloned()
            .collect()
    }
}

/// Parses and merges one or more local source files (Postman JSON/`.zip`/backup or `.env`)
/// into a single [`ImportBundle`], preserving Vault secret extraction and per-file warnings.
fn load_local_sources_bundle(paths: &[PathBuf]) -> ImportBundle {
    let mut merged = ImportBundle::default();
    for path in paths {
        let parsed = if is_dotenv_path(path) {
            parse_dotenv_path(path, None)
        } else {
            parse_postman_path(path)
        };
        match parsed {
            Ok(part) => {
                merged.collections.extend(part.collections);
                merged.environments.extend(part.environments);
                if merged.globals.is_none() {
                    merged.globals = part.globals;
                }
                merged.extracted_secrets.extend(part.extracted_secrets);
                merged
                    .preview
                    .compatibility_warnings
                    .extend(part.preview.compatibility_warnings);
            }
            Err(err) => merged.preview.compatibility_warnings.push(
                qdx_api::model::ImportCompatibilityWarning {
                    item_name: path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("source")
                        .to_string(),
                    message: err.to_string(),
                },
            ),
        }
    }
    merged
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
    env_name_input: Entity<InputState>,
    bundle: Option<ImportBundle>,
    selection: ImportSelectionState,
    source_selection: LocalSourceSelectionState,
    list_focus: FocusHandle,
    env_list_focus: FocusHandle,
    source_list_focus: FocusHandle,
    discovery: Option<PostmanDiscoveryResult>,
    discovering: bool,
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
                .placeholder("Paste a curl command, OpenAPI path, or .env path / KEY=VALUE")
        });
        let env_name_input =
            cx.new(|cx| InputState::new(window, cx).placeholder("Optional environment name"));

        let mut view = Self {
            api_store,
            tokio,
            source_kind: ImportSourceKind::PostmanFile,
            conflict: ConflictStrategy::KeepBoth,
            path_input,
            api_key_input,
            workspace_input,
            text_input,
            env_name_input,
            bundle: None,
            selection: ImportSelectionState::default(),
            source_selection: LocalSourceSelectionState::default(),
            list_focus: cx.focus_handle(),
            env_list_focus: cx.focus_handle(),
            source_list_focus: cx.focus_handle(),
            discovery: None,
            discovering: false,
            status_error: None,
            busy: false,
        };
        view.start_discovery(cx);
        view
    }

    fn handle_env_list_key_down(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) {
        let ids = self.env_ids();
        if ids.is_empty() {
            return;
        }
        let mods = &event.keystroke.modifiers;
        match event.keystroke.key.as_str() {
            "down" => {
                self.selection.move_env_cursor(&ids, 1, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "up" => {
                self.selection.move_env_cursor(&ids, -1, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "space" => {
                if let Some(ix) = self.selection.cursor_env_ix {
                    self.selection.toggle_env_at(&ids, ix, mods.shift, None);
                    cx.stop_propagation();
                    cx.notify();
                }
            }
            "a" if mods.platform || mods.control => {
                self.selection.select_all_envs(&ids);
                cx.stop_propagation();
                cx.notify();
            }
            _ => {}
        }
    }

    fn set_bundle(&mut self, bundle: ImportBundle) {
        self.selection.reset_from_bundle(&bundle);
        self.bundle = Some(bundle);
    }

    fn clear_bundle(&mut self) {
        self.bundle = None;
        self.selection.clear();
    }

    fn collection_ids(&self) -> Vec<String> {
        self.bundle
            .as_ref()
            .map(|b| b.collections.iter().map(|t| t.collection.id.clone()).collect())
            .unwrap_or_default()
    }

    fn env_ids(&self) -> Vec<String> {
        self.bundle
            .as_ref()
            .map(|b| b.environments.iter().map(|e| e.id.clone()).collect())
            .unwrap_or_default()
    }

    fn handle_collection_list_key_down(
        &mut self,
        event: &KeyDownEvent,
        cx: &mut Context<Self>,
    ) {
        let ids = self.collection_ids();
        if ids.is_empty() {
            return;
        }
        let mods = &event.keystroke.modifiers;
        match event.keystroke.key.as_str() {
            "down" => {
                self.selection.move_collection_cursor(&ids, 1, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "up" => {
                self.selection.move_collection_cursor(&ids, -1, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "space" => {
                if let Some(ix) = self.selection.cursor_collection_ix {
                    self.selection
                        .toggle_collection_at(&ids, ix, mods.shift, None);
                    cx.stop_propagation();
                    cx.notify();
                }
            }
            "a" if mods.platform || mods.control => {
                self.selection.select_all_collections(&ids);
                cx.stop_propagation();
                cx.notify();
            }
            _ => {}
        }
    }

    fn visible_detected_sources(&self) -> Vec<qdx_api::import::DiscoveredPostmanSource> {
        self.discovery
            .as_ref()
            .map(|d| {
                d.sources
                    .iter()
                    .filter(|s| s.kind != PostmanSourceKind::IndexedDb)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn visible_detected_paths(&self) -> Vec<PathBuf> {
        self.visible_detected_sources()
            .into_iter()
            .map(|s| s.path)
            .collect()
    }

    fn handle_source_list_key_down(&mut self, event: &KeyDownEvent, cx: &mut Context<Self>) {
        let paths = self.visible_detected_paths();
        if paths.is_empty() {
            return;
        }
        let mods = &event.keystroke.modifiers;
        match event.keystroke.key.as_str() {
            "down" => {
                self.source_selection.move_cursor(&paths, 1, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "up" => {
                self.source_selection.move_cursor(&paths, -1, mods.shift);
                cx.stop_propagation();
                cx.notify();
            }
            "space" => {
                if let Some(ix) = self.source_selection.cursor_ix {
                    self.source_selection
                        .toggle_at(&paths, ix, mods.shift, None);
                    cx.stop_propagation();
                    cx.notify();
                }
            }
            "a" if mods.platform || mods.control => {
                self.source_selection.select_all(&paths);
                cx.stop_propagation();
                cx.notify();
            }
            "enter" => {
                if !self.source_selection.selected_ordered(&paths).is_empty() {
                    self.preview_selected_local_sources(cx);
                    cx.stop_propagation();
                }
            }
            _ => {}
        }
    }

    /// Parses all checked local sources off the UI thread and merges them into one
    /// preview bundle so users can multi-select collections & environments across files.
    fn preview_selected_local_sources(&mut self, cx: &mut Context<Self>) {
        let paths = self.visible_detected_paths();
        let selected = self.source_selection.selected_ordered(&paths);
        if selected.is_empty() {
            return;
        }
        let label = if selected.len() == 1 {
            selected[0].display().to_string()
        } else {
            format!("{} local sources", selected.len())
        };
        self.status_error = None;
        self.clear_bundle();
        self.busy = true;
        cx.notify();

        let task = self.tokio.spawn(cx, async move {
            tokio::task::spawn_blocking(move || load_local_sources_bundle(&selected))
                .await
                .unwrap_or_default()
        });
        cx.spawn(async move |this, cx| {
            let mut bundle = task.await;
            let _ = this.update(cx, |view, cx| {
                view.busy = false;
                if bundle.collections.is_empty()
                    && bundle.environments.is_empty()
                    && bundle.globals.is_none()
                {
                    let detail = bundle
                        .preview
                        .compatibility_warnings
                        .first()
                        .map(|w| format!("{}: {}", w.item_name, w.message))
                        .unwrap_or_else(|| "No recognizable Postman data found in selected files.".into());
                    view.status_error = Some(detail);
                } else {
                    let (cols, envs) = view.existing_names();
                    bundle.preview = build_preview(&label, &bundle, &cols, &envs);
                    view.set_bundle(bundle);
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Runs bounded, metadata-only local Postman discovery off the UI thread.
    fn start_discovery(&mut self, cx: &mut Context<Self>) {
        if self.discovering {
            return;
        }
        self.discovering = true;
        let task = self.tokio.spawn(cx, async move {
            tokio::task::spawn_blocking(|| discover_postman_sources(None))
                .await
                .unwrap_or_default()
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |view, cx| {
                view.discovering = false;
                let visible_len = result
                    .sources
                    .iter()
                    .filter(|s| s.kind != PostmanSourceKind::IndexedDb)
                    .count();
                view.discovery = Some(result);
                view.source_selection.reset(visible_len);
                cx.notify();
            });
        })
        .detach();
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
        self.clear_bundle();
        let (existing_cols, existing_envs) = self.existing_names();

        match self.source_kind {
            ImportSourceKind::PostmanFile => {
                let raw = self.path_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    let visible = self.visible_detected_paths();
                    if !self.source_selection.selected_ordered(&visible).is_empty() {
                        self.preview_selected_local_sources(cx);
                        return;
                    }
                    self.status_error = Some(
                        "Select detected file(s) below or enter a Postman JSON, .zip, or folder path."
                            .into(),
                    );
                    cx.notify();
                    return;
                }
                let path = expand_tilde(&raw);
                let label = path.display().to_string();
                self.busy = true;
                cx.notify();
                let task = self.tokio.spawn(cx, async move {
                    tokio::task::spawn_blocking(move || {
                        if is_dotenv_path(&path) {
                            parse_dotenv_path(&path, None).map_err(|e| e.to_string())
                        } else {
                            parse_postman_path(&path).map_err(|e| e.to_string())
                        }
                    })
                    .await
                    .unwrap_or_else(|e| Err(format!("import task failed: {e}")))
                });
                cx.spawn(async move |this, cx| {
                    let result = task.await;
                    let _ = this.update(cx, |view, cx| {
                        view.busy = false;
                        match result {
                            Ok(mut bundle) => {
                                let (cols, envs) = view.existing_names();
                                bundle.preview = build_preview(&label, &bundle, &cols, &envs);
                                view.set_bundle(bundle);
                            }
                            Err(err) => view.status_error = Some(err),
                        }
                        cx.notify();
                    });
                })
                .detach();
                return;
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
                                view.set_bundle(bundle);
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
                        self.set_bundle(bundle);
                    }
                    Err(err) => self.status_error = Some(err.to_string()),
                }
            }
            ImportSourceKind::OpenApi => {
                let raw = self.text_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    self.status_error =
                        Some("Enter an OpenAPI JSON/YAML path or paste spec text.".into());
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
                        self.set_bundle(bundle);
                    }
                    Err(err) => self.status_error = Some(err.to_string()),
                }
            }
            ImportSourceKind::Dotenv => {
                let raw = self.text_input.read(cx).value().trim().to_string();
                if raw.is_empty() {
                    self.status_error =
                        Some("Enter a .env file path or paste KEY=VALUE lines.".into());
                    cx.notify();
                    return;
                }
                let env_name_raw = self.env_name_input.read(cx).value().trim().to_string();
                let env_name = (!env_name_raw.is_empty()).then_some(env_name_raw);
                let candidate = expand_tilde(&raw);
                if candidate.exists() && candidate.is_file() {
                    let label = candidate.display().to_string();
                    self.busy = true;
                    cx.notify();
                    let task = self.tokio.spawn(cx, async move {
                        tokio::task::spawn_blocking(move || {
                            parse_dotenv_path(&candidate, env_name.as_deref())
                                .map_err(|e| e.to_string())
                        })
                        .await
                        .unwrap_or_else(|e| Err(format!("dotenv import task failed: {e}")))
                    });
                    cx.spawn(async move |this, cx| {
                        let result = task.await;
                        let _ = this.update(cx, |view, cx| {
                            view.busy = false;
                            match result {
                                Ok(mut bundle) => {
                                    let (cols, envs) = view.existing_names();
                                    bundle.preview = build_preview(&label, &bundle, &cols, &envs);
                                    view.set_bundle(bundle);
                                }
                                Err(err) => view.status_error = Some(err),
                            }
                            cx.notify();
                        });
                    })
                    .detach();
                    return;
                }
                match parse_dotenv_str(&raw, env_name.as_deref()) {
                    Ok((env, secrets, warnings)) => {
                        let mut bundle = ImportBundle {
                            collections: Vec::new(),
                            environments: vec![env],
                            globals: None,
                            preview: qdx_api::model::ImportPreview {
                                compatibility_warnings: warnings,
                                ..Default::default()
                            },
                            extracted_secrets: secrets,
                        };
                        bundle.preview =
                            build_preview(".env", &bundle, &existing_cols, &existing_envs);
                        self.set_bundle(bundle);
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
        let report = apply_selected_import(&self.api_store, bundle, &self.selection, self.conflict);
        self.selection.clear();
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
            ImportSourceKind::Dotenv => 4,
        };
        let conflict_ix = match self.conflict {
            ConflictStrategy::KeepBoth => 0,
            ConflictStrategy::Replace => 1,
            ConflictStrategy::Skip => 2,
        };
        let selected_count = self
            .bundle
            .as_ref()
            .map(|b| self.selection.selected_count(b))
            .unwrap_or(0);
        let total_count = self
            .bundle
            .as_ref()
            .map(ImportSelectionState::total_count)
            .unwrap_or(0);
        let can_import = self.bundle.is_some() && !self.busy && selected_count > 0;
        let import_label = if self.bundle.is_some() && selected_count < total_count {
            format!("Import {selected_count} selected")
        } else {
            "Import".to_string()
        };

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
                    .child(Tab::new().label(".env"))
                    .on_click(cx.listener(|this, ix, _, cx| {
                        this.source_kind = match *ix {
                            1 => ImportSourceKind::PostmanApi,
                            2 => ImportSourceKind::Curl,
                            3 => ImportSourceKind::OpenApi,
                            4 => ImportSourceKind::Dotenv,
                            _ => ImportSourceKind::PostmanFile,
                        };
                        this.clear_bundle();
                        this.status_error = None;
                        cx.notify();
                    })),
            )
            .child(match self.source_kind {
                ImportSourceKind::PostmanFile => v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .child(
                        h_flex()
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
                                    .label(if self.busy { "Scanning…" } else { "Preview" })
                                    .on_click(cx.listener(|this, _, _, cx| this.scan_preview(cx))),
                            ),
                    )
                    .child(self.render_detected_sources(cx))
                    .into_any_element(),
                ImportSourceKind::PostmanApi => v_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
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
                                    .child("API key is used once over HTTPS and never saved."),
                            )
                            .child(
                                Link::new("postman-api-keys-link")
                                    .href(POSTMAN_API_KEYS_URL)
                                    .text_xs()
                                    .flex_shrink_0()
                                    .child(
                                        h_flex()
                                            .items_center()
                                            .gap_1()
                                            .child("Get API key")
                                            .child(Icon::new(LucideIcon::ExternalLink).xsmall()),
                                    ),
                            ),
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
                    .when(self.bundle.is_none(), |col| {
                        col.child(self.render_postman_api_key_help(cx))
                    })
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
                ImportSourceKind::Dotenv => h_flex()
                    .w_full()
                    .min_w_0()
                    .gap_2()
                    .items_center()
                    .child(div().flex_1().min_w_0().child(Input::new(&self.text_input).small()))
                    .child(
                        div()
                            .w_40()
                            .flex_shrink_0()
                            .child(Input::new(&self.env_name_input).small()),
                    )
                    .child(
                        Button::new("dotenv-import-scan")
                            .outline()
                            .small()
                            .flex_shrink_0()
                            .disabled(self.busy)
                            .label(if self.busy { "Reading…" } else { "Preview" })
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
                            .when(!bundle.collections.is_empty(), |col| {
                                let total_cols = bundle.collections.len();
                                let selected_cols = bundle
                                    .collections
                                    .iter()
                                    .filter(|t| {
                                        self.selection
                                            .selected_collection_ids
                                            .contains(&t.collection.id)
                                    })
                                    .count();
                                let all_cols_selected = selected_cols == total_cols;
                                let some_cols_selected = selected_cols > 0 && !all_cols_selected;
                                col.child(
                                    v_flex()
                                        .gap_1p5()
                                        .child(
                                            h_flex()
                                                .w_full()
                                                .min_w_0()
                                                .justify_between()
                                                .items_center()
                                                .gap_2()
                                                .child(
                                                    Checkbox::new(
                                                        "postman-select-all-collections",
                                                    )
                                                    .checked(all_cols_selected)
                                                    .indeterminate(some_cols_selected)
                                                    .label(format!(
                                                        "Select all ({selected_cols}/{total_cols})"
                                                    ))
                                                    .on_click(cx.listener(|this, _, _, cx| {
                                                        let ids = this.collection_ids();
                                                        this.selection
                                                            .toggle_select_all_collections(&ids);
                                                        cx.notify();
                                                    })),
                                                )
                                                .when(total_cols > 1, |row| {
                                                    row.child(
                                                        div()
                                                            .text_xs()
                                                            .text_color(
                                                                cx.theme().muted_foreground,
                                                            )
                                                            .flex_shrink_0()
                                                            .child("Shift-click or Shift+↑/↓"),
                                                    )
                                                }),
                                        )
                                        .child(
                                            v_flex()
                                                .id("postman-collections-list")
                                                .track_focus(&self.list_focus)
                                                .on_key_down(cx.listener(|this, ev, _, cx| {
                                                    this.handle_collection_list_key_down(ev, cx);
                                                }))
                                                .gap_0p5()
                                                .children(
                                                    bundle.collections.iter().enumerate().map(
                                                        |(ix, tree)| {
                                                            let col_id =
                                                                tree.collection.id.clone();
                                                            let name =
                                                                tree.collection.name.clone();
                                                            let req_count = tree.requests.len();
                                                            let checked = self
                                                                .selection
                                                                .selected_collection_ids
                                                                .contains(&col_id);
                                                            let focused_row = self
                                                                .selection
                                                                .cursor_collection_ix
                                                                == Some(ix);
                                                            h_flex()
                                                                .w_full()
                                                                .min_w_0()
                                                                .gap_2()
                                                                .items_center()
                                                                .px_1p5()
                                                                .py_1()
                                                                .rounded(cx.theme().radius)
                                                                .when(focused_row, |r| {
                                                                    r.bg(cx.theme().secondary)
                                                                })
                                                                .child(
                                                                    Checkbox::new((
                                                                        "postman-col-chk",
                                                                        ix,
                                                                    ))
                                                                    .checked(checked)
                                                                    .on_click(cx.listener(
                                                                        move |this, next, window, cx| {
                                                                            window.focus(
                                                                                &this.list_focus,
                                                                                cx,
                                                                            );
                                                                            let ids = this
                                                                                .collection_ids();
                                                                            this.selection
                                                                                .toggle_collection_at(
                                                                                    &ids,
                                                                                    ix,
                                                                                    window
                                                                                        .modifiers()
                                                                                        .shift,
                                                                                    Some(*next),
                                                                                );
                                                                            cx.notify();
                                                                        },
                                                                    )),
                                                                )
                                                                .child(
                                                                    h_flex()
                                                                        .id(("postman-col-row", ix))
                                                                        .flex_1()
                                                                        .min_w_0()
                                                                        .justify_between()
                                                                        .items_center()
                                                                        .gap_2()
                                                                        .cursor_pointer()
                                                                        .on_click(cx.listener(
                                                                            move |this,
                                                                                  ev: &gpui_kit::ClickEvent,
                                                                                  window,
                                                                                  cx| {
                                                                                window.focus(
                                                                                    &this.list_focus,
                                                                                    cx,
                                                                                );
                                                                                let ids = this
                                                                                    .collection_ids();
                                                                                let shift = ev
                                                                                    .modifiers()
                                                                                    .shift
                                                                                    || window
                                                                                        .modifiers()
                                                                                        .shift;
                                                                                this.selection
                                                                                    .toggle_collection_at(
                                                                                        &ids,
                                                                                        ix,
                                                                                        shift,
                                                                                        None,
                                                                                    );
                                                                                cx.notify();
                                                                            },
                                                                        ))
                                                                        .child(
                                                                            h_flex()
                                                                                .gap_1p5()
                                                                                .items_center()
                                                                                .flex_1()
                                                                                .min_w_0()
                                                                                .child(
                                                                                    Icon::new(
                                                                                        LucideIcon::Folder,
                                                                                    )
                                                                                    .xsmall()
                                                                                    .flex_shrink_0()
                                                                                    .text_color(
                                                                                        cx.theme()
                                                                                            .muted_foreground,
                                                                                    ),
                                                                                )
                                                                                .child(
                                                                                    div()
                                                                                        .text_xs()
                                                                                        .truncate()
                                                                                        .child(
                                                                                            SharedString::from(
                                                                                                name,
                                                                                            ),
                                                                                        ),
                                                                                ),
                                                                        )
                                                                        .child(
                                                                            div()
                                                                                .text_xs()
                                                                                .font_family(
                                                                                    cx.theme()
                                                                                        .mono_font_family
                                                                                        .clone(),
                                                                                )
                                                                                .font_features(
                                                                                    tabular_nums(),
                                                                                )
                                                                                .text_color(
                                                                                    cx.theme()
                                                                                        .muted_foreground,
                                                                                )
                                                                                .flex_shrink_0()
                                                                                .child(format!(
                                                                                    "{req_count} reqs"
                                                                                )),
                                                                        ),
                                                                )
                                                        },
                                                    ),
                                                ),
                                        ),
                                )
                            })
                            .when(
                                !bundle.environments.is_empty() || bundle.globals.is_some(),
                                |col| {
                                    let total_envs = bundle.environments.len();
                                    let selected_envs = bundle
                                        .environments
                                        .iter()
                                        .filter(|e| {
                                            self.selection.selected_env_ids.contains(&e.id)
                                        })
                                        .count();
                                    let all_envs_selected = selected_envs == total_envs;
                                    let some_envs_selected =
                                        selected_envs > 0 && !all_envs_selected;
                                    col.child(
                                        v_flex()
                                            .gap_1()
                                            .pt_2()
                                            .border_t_1()
                                            .border_color(cx.theme().border)
                                            .child(
                                                h_flex()
                                                    .w_full()
                                                    .min_w_0()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_weight(FontWeight::MEDIUM)
                                                            .text_color(
                                                                cx.theme().muted_foreground,
                                                            )
                                                            .child("Environments & globals"),
                                                    )
                                                    .when(total_envs > 1, |row| {
                                                        row.child(
                                                            h_flex()
                                                                .gap_2()
                                                                .items_center()
                                                                .flex_shrink_0()
                                                                .child(
                                                                    div()
                                                                        .text_xs()
                                                                        .text_color(
                                                                            cx.theme()
                                                                                .muted_foreground,
                                                                        )
                                                                        .child(
                                                                            "Shift-click or Shift+↑/↓",
                                                                        ),
                                                                )
                                                                .child(
                                                                    Checkbox::new(
                                                                        "postman-select-all-envs",
                                                                    )
                                                                    .checked(all_envs_selected)
                                                                    .indeterminate(
                                                                        some_envs_selected,
                                                                    )
                                                                    .label(format!(
                                                                        "Select all ({selected_envs}/{total_envs})"
                                                                    ))
                                                                    .on_click(cx.listener(
                                                                        |this, _, _, cx| {
                                                                            let ids =
                                                                                this.env_ids();
                                                                            this.selection
                                                                                .toggle_select_all_envs(
                                                                                    &ids,
                                                                                );
                                                                            cx.notify();
                                                                        },
                                                                    )),
                                                                ),
                                                        )
                                                    }),
                                            )
                                            .child(
                                                v_flex()
                                                    .id("postman-envs-list")
                                                    .track_focus(&self.env_list_focus)
                                                    .on_key_down(cx.listener(|this, ev, _, cx| {
                                                        this.handle_env_list_key_down(ev, cx);
                                                    }))
                                                    .gap_0p5()
                                                    .children(
                                                        bundle.environments.iter().enumerate().map(
                                                            |(ix, env)| {
                                                                let env_id = env.id.clone();
                                                                let checked = self
                                                                    .selection
                                                                    .selected_env_ids
                                                                    .contains(&env_id);
                                                                let focused_row = self
                                                                    .selection
                                                                    .cursor_env_ix
                                                                    == Some(ix);
                                                                let label = env.name.clone();
                                                                let vars_count =
                                                                    env.variables.len();
                                                                h_flex()
                                                                    .w_full()
                                                                    .min_w_0()
                                                                    .gap_2()
                                                                    .items_center()
                                                                    .px_1p5()
                                                                    .py_1()
                                                                    .rounded(cx.theme().radius)
                                                                    .when(focused_row, |r| {
                                                                        r.bg(cx.theme().secondary)
                                                                    })
                                                                    .child(
                                                                        Checkbox::new((
                                                                            "postman-env-chk",
                                                                            ix,
                                                                        ))
                                                                        .checked(checked)
                                                                        .on_click(cx.listener(
                                                                            move |this,
                                                                                  next,
                                                                                  window,
                                                                                  cx| {
                                                                                window.focus(
                                                                                    &this.env_list_focus,
                                                                                    cx,
                                                                                );
                                                                                let ids = this
                                                                                    .env_ids();
                                                                                this.selection
                                                                                    .toggle_env_at(
                                                                                        &ids,
                                                                                        ix,
                                                                                        window
                                                                                            .modifiers()
                                                                                            .shift,
                                                                                        Some(*next),
                                                                                    );
                                                                                cx.notify();
                                                                            },
                                                                        )),
                                                                    )
                                                                    .child(
                                                                        h_flex()
                                                                            .id((
                                                                                "postman-env-row",
                                                                                ix,
                                                                            ))
                                                                            .flex_1()
                                                                            .min_w_0()
                                                                            .justify_between()
                                                                            .items_center()
                                                                            .gap_2()
                                                                            .cursor_pointer()
                                                                            .on_click(cx.listener(
                                                                                move |this,
                                                                                      ev: &gpui_kit::ClickEvent,
                                                                                      window,
                                                                                      cx| {
                                                                                    window.focus(
                                                                                        &this.env_list_focus,
                                                                                        cx,
                                                                                    );
                                                                                    let ids = this
                                                                                        .env_ids();
                                                                                    let shift = ev
                                                                                        .modifiers()
                                                                                        .shift
                                                                                        || window
                                                                                            .modifiers()
                                                                                            .shift;
                                                                                    this.selection
                                                                                        .toggle_env_at(
                                                                                            &ids,
                                                                                            ix,
                                                                                            shift,
                                                                                            None,
                                                                                        );
                                                                                    cx.notify();
                                                                                },
                                                                            ))
                                                                            .child(
                                                                                div()
                                                                                    .text_xs()
                                                                                    .truncate()
                                                                                    .child(
                                                                                        SharedString::from(
                                                                                            label,
                                                                                        ),
                                                                                    ),
                                                                            )
                                                                            .child(
                                                                                div()
                                                                                    .text_xs()
                                                                                    .font_family(
                                                                                        cx.theme()
                                                                                            .mono_font_family
                                                                                            .clone(),
                                                                                    )
                                                                                    .font_features(
                                                                                        tabular_nums(),
                                                                                    )
                                                                                    .text_color(
                                                                                        cx.theme()
                                                                                            .muted_foreground,
                                                                                    )
                                                                                    .flex_shrink_0()
                                                                                    .child(format!(
                                                                                        "{vars_count} vars"
                                                                                    )),
                                                                            ),
                                                                    )
                                                            },
                                                        ),
                                                    ),
                                            )
                                            .when_some(bundle.globals.as_ref(), |list, globals| {
                                                let vars_count = globals.variables.len();
                                                list.child(
                                                    h_flex()
                                                        .w_full()
                                                        .min_w_0()
                                                        .justify_between()
                                                        .items_center()
                                                        .gap_2()
                                                        .px_1p5()
                                                        .child(
                                                            Checkbox::new("postman-globals-chk")
                                                                .checked(
                                                                    self.selection.import_globals,
                                                                )
                                                                .label("Globals")
                                                                .on_click(cx.listener(
                                                                    |this, next, _, cx| {
                                                                        this.selection
                                                                            .import_globals = *next;
                                                                        cx.notify();
                                                                    },
                                                                )),
                                                        )
                                                        .child(
                                                            div()
                                                                .text_xs()
                                                                .font_family(
                                                                    cx.theme()
                                                                        .mono_font_family
                                                                        .clone(),
                                                                )
                                                                .font_features(tabular_nums())
                                                                .text_color(
                                                                    cx.theme().muted_foreground,
                                                                )
                                                                .flex_shrink_0()
                                                                .child(format!("{vars_count} vars")),
                                                        ),
                                                )
                                            }),
                                    )
                                },
                            )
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
                        let hint = if self.source_kind == ImportSourceKind::PostmanApi {
                            "Enter a Postman API key above and select Fetch to preview collections and environments."
                        } else {
                            "Choose a source above and select Preview before importing."
                        };
                        div()
                            .p_4()
                            .child(render_empty_state("Nothing previewed yet", Some(hint)))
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
                            .label(import_label)
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.perform_import(cx);
                            })),
                    ),
            )
    }
}

impl PostmanImportView {
    fn render_postman_api_key_help(&self, cx: &Context<Self>) -> impl IntoElement {
        v_flex()
            .w_full()
            .min_w_0()
            .gap_1()
            .px_3()
            .py_2()
            .rounded(cx.theme().radius)
            .border_1()
            .border_color(cx.theme().border)
            .bg(cx.theme().group_box)
            .child(
                div()
                    .text_xs()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(cx.theme().foreground)
                    .child("How to get a Postman API key"),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "1. Open web.postman.co/settings/me/api-keys, or in Postman select your profile avatar (top-right) → Settings → API Keys (not the gear icon).",
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child("2. Select Generate API Key, give it a name, and copy the PMAK-… key."),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(cx.theme().muted_foreground)
                    .child(
                        "3. Paste it above and select Fetch. Leave Workspace ID blank to fetch all workspaces.",
                    ),
            )
    }

    fn render_detected_sources(&self, cx: &Context<Self>) -> impl IntoElement {
        let visible = self.visible_detected_sources();
        let total_sources = visible.len();
        let selected_sources = visible
            .iter()
            .filter(|s| self.source_selection.selected_paths.contains(&s.path))
            .count();
        let all_selected = total_sources > 0 && selected_sources == total_sources;
        let some_selected = selected_sources > 0 && !all_selected;

        v_flex()
            .w_full()
            .min_w_0()
            .gap_1p5()
            .child(
                h_flex()
                    .w_full()
                    .min_w_0()
                    .flex_wrap()
                    .justify_between()
                    .items_center()
                    .gap_2()
                    .child(if self.discovering {
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .truncate()
                            .child("Scanning local Postman folders…")
                            .into_any_element()
                    } else if total_sources == 0 {
                        div()
                            .text_xs()
                            .text_color(cx.theme().muted_foreground)
                            .truncate()
                            .child("No local Postman backups or exports detected")
                            .into_any_element()
                    } else {
                        h_flex()
                            .gap_2()
                            .items_center()
                            .min_w_0()
                            .child(
                                Checkbox::new("postman-select-all-sources")
                                    .checked(all_selected)
                                    .indeterminate(some_selected)
                                    .label(format!("Select all ({selected_sources}/{total_sources})"))
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let paths = this.visible_detected_paths();
                                        this.source_selection.toggle_select_all(&paths);
                                        cx.notify();
                                    })),
                            )
                            .when(total_sources > 1, |row| {
                                row.child(
                                    div()
                                        .text_xs()
                                        .text_color(cx.theme().muted_foreground)
                                        .flex_shrink_0()
                                        .child("Shift-click or Shift+↑/↓"),
                                )
                            })
                            .into_any_element()
                    })
                    .child(
                        h_flex()
                            .gap_1()
                            .items_center()
                            .flex_shrink_0()
                            .when(selected_sources > 0, |row| {
                                row.child(
                                    Button::new("postman-preview-selected-sources")
                                        .outline()
                                        .xsmall()
                                        .flex_shrink_0()
                                        .disabled(self.busy)
                                        .label(if self.busy {
                                            "Previewing…".to_string()
                                        } else {
                                            format!("Preview {selected_sources} selected")
                                        })
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.preview_selected_local_sources(cx);
                                        })),
                                )
                            })
                            .child(
                                Button::new("postman-rescan-btn")
                                    .ghost()
                                    .xsmall()
                                    .flex_shrink_0()
                                    .disabled(self.discovering)
                                    .tooltip("Rescan local Postman folders")
                                    .label("Rescan")
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.start_discovery(cx);
                                        cx.notify();
                                    })),
                            ),
                    ),
            )
            .when_some(self.discovery.as_ref(), |col, disc| {
                col.when(!visible.is_empty(), |col| {
                    col.child(
                        div()
                            .w_full()
                            .max_h_32()
                            .overflow_y_scrollbar()
                            .border_1()
                            .border_color(cx.theme().border)
                            .rounded(cx.theme().radius)
                            .bg(cx.theme().background)
                            .child(
                                v_flex()
                                    .id("postman-sources-list")
                                    .track_focus(&self.source_list_focus)
                                    .on_key_down(cx.listener(|this, ev, _, cx| {
                                        this.handle_source_list_key_down(ev, cx);
                                    }))
                                    .p_1()
                                    .gap_0p5()
                                    .children(visible.into_iter().enumerate().map(|(ix, src)| {
                                        let path_for_sync = src.path.clone();
                                        let checked =
                                            self.source_selection.selected_paths.contains(&src.path);
                                        let focused_row =
                                            self.source_selection.cursor_ix == Some(ix);
                                        let size_label = format_size(src.size_bytes);
                                        let kind_label = src.kind.label();
                                        let label = src.label.clone();
                                        h_flex()
                                            .w_full()
                                            .min_w_0()
                                            .gap_2()
                                            .items_center()
                                            .px_1p5()
                                            .py_1()
                                            .rounded(cx.theme().radius)
                                            .when(focused_row, |r| r.bg(cx.theme().secondary))
                                            .child(
                                                Checkbox::new(("postman-source-chk", ix))
                                                    .checked(checked)
                                                    .on_click(cx.listener(
                                                        move |this, next, window, cx| {
                                                            window.focus(
                                                                &this.source_list_focus,
                                                                cx,
                                                            );
                                                            let paths =
                                                                this.visible_detected_paths();
                                                            this.source_selection.toggle_at(
                                                                &paths,
                                                                ix,
                                                                window.modifiers().shift,
                                                                Some(*next),
                                                            );
                                                            if this
                                                                .source_selection
                                                                .selected_paths
                                                                .len()
                                                                == 1
                                                                && this
                                                                    .source_selection
                                                                    .selected_paths
                                                                    .contains(&path_for_sync)
                                                            {
                                                                let p = path_for_sync
                                                                    .display()
                                                                    .to_string();
                                                                this.path_input.update(
                                                                    cx,
                                                                    |input, cx| {
                                                                        input.set_value(
                                                                            p, window, cx,
                                                                        );
                                                                    },
                                                                );
                                                            }
                                                            cx.notify();
                                                        },
                                                    )),
                                            )
                                            .child(
                                                h_flex()
                                                    .id(("postman-source-row", ix))
                                                    .flex_1()
                                                    .min_w_0()
                                                    .justify_between()
                                                    .items_center()
                                                    .gap_2()
                                                    .cursor_pointer()
                                                    .on_click(cx.listener(
                                                        move |this,
                                                              ev: &gpui_kit::ClickEvent,
                                                              window,
                                                              cx| {
                                                            window.focus(
                                                                &this.source_list_focus,
                                                                cx,
                                                            );
                                                            let paths =
                                                                this.visible_detected_paths();
                                                            let shift = ev.modifiers().shift
                                                                || window.modifiers().shift;
                                                            this.source_selection.toggle_at(
                                                                &paths, ix, shift, None,
                                                            );
                                                            cx.notify();
                                                        },
                                                    ))
                                                    .child(
                                                        h_flex()
                                                            .min_w_0()
                                                            .flex_1()
                                                            .gap_1p5()
                                                            .items_center()
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(
                                                                        cx.theme().foreground,
                                                                    )
                                                                    .truncate()
                                                                    .child(SharedString::from(
                                                                        label,
                                                                    )),
                                                            )
                                                            .child(
                                                                div()
                                                                    .text_xs()
                                                                    .text_color(
                                                                        cx.theme().muted_foreground,
                                                                    )
                                                                    .flex_shrink_0()
                                                                    .child(kind_label),
                                                            ),
                                                    )
                                                    .child(
                                                        div()
                                                            .text_xs()
                                                            .font_family(
                                                                cx.theme()
                                                                    .mono_font_family
                                                                    .clone(),
                                                            )
                                                            .font_features(tabular_nums())
                                                            .text_color(cx.theme().muted_foreground)
                                                            .flex_shrink_0()
                                                            .child(size_label),
                                                    ),
                                            )
                                    })),
                            ),
                    )
                })
                .children(disc.notes.iter().map(|note| {
                    div()
                        .text_xs()
                        .text_color(cx.theme().muted_foreground)
                        .child(SharedString::from(note.clone()))
                }))
            })
    }
}

fn format_size(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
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

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_api::model::{ApiRequestSpec, Environment, Folder};
    use qdx_core::{MemorySecretStore, SecretStore as _};

    fn sample_bundle() -> ImportBundle {
        let collections: Vec<CollectionTree> = (0..4)
            .map(|i| CollectionTree {
                collection: Collection {
                    id: format!("c{i}"),
                    name: format!("Collection {i}"),
                    ..Collection::default()
                },
                folders: vec![Folder {
                    id: format!("f{i}"),
                    collection_id: format!("c{i}"),
                    name: format!("Folder {i}"),
                    ..Folder::default()
                }],
                requests: vec![ApiRequestSpec {
                    id: format!("r{i}"),
                    collection_id: format!("c{i}"),
                    folder_id: Some(format!("f{i}")),
                    name: format!("Req {i}"),
                    ..ApiRequestSpec::default()
                }],
            })
            .collect();
        let environments = vec![
            Environment {
                id: "e0".into(),
                name: "Dev".into(),
                ..Environment::default()
            },
            Environment {
                id: "e1".into(),
                name: "Prod".into(),
                ..Environment::default()
            },
        ];
        let globals = Some(Environment {
            id: "g0".into(),
            name: "Globals".into(),
            is_globals: true,
            ..Environment::default()
        });
        ImportBundle {
            collections,
            environments,
            globals,
            preview: Default::default(),
            extracted_secrets: vec![
                ("api:col:c0:tok".into(), SecretString::new("sec-c0")),
                ("api:auth:request:r1:token".into(), SecretString::new("sec-r1")),
                ("api:auth:folder:f2:password".into(), SecretString::new("sec-f2")),
                ("api:env:e0:key".into(), SecretString::new("sec-e0")),
                ("api:env:e1:key".into(), SecretString::new("sec-e1")),
                ("api:env:g0:key".into(), SecretString::new("sec-g0")),
            ],
        }
    }

    #[test]
    fn selection_supports_shift_range_keyboard_and_select_all() {
        let bundle = sample_bundle();
        let ids: Vec<String> = bundle
            .collections
            .iter()
            .map(|t| t.collection.id.clone())
            .collect();
        let mut sel = ImportSelectionState::default();
        sel.reset_from_bundle(&bundle);
        assert_eq!(sel.selected_count(&bundle), 7);

        // Toggle all collections off, then Shift-click forward 1..=3.
        sel.toggle_select_all_collections(&ids);
        assert!(sel.selected_collection_ids.is_empty());
        sel.toggle_collection_at(&ids, 1, false, Some(true));
        sel.toggle_collection_at(&ids, 3, true, Some(true));
        assert_eq!(sel.selected_collection_ids.len(), 3);
        assert!(!sel.selected_collection_ids.contains("c0"));
        assert!(sel.selected_collection_ids.contains("c1"));
        assert!(sel.selected_collection_ids.contains("c2"));
        assert!(sel.selected_collection_ids.contains("c3"));

        // Shift-uncheck backward range 3..=2 (anchor is still 1, so uncheck 1..=2).
        sel.toggle_collection_at(&ids, 2, true, Some(false));
        assert!(!sel.selected_collection_ids.contains("c1"));
        assert!(!sel.selected_collection_ids.contains("c2"));
        assert!(sel.selected_collection_ids.contains("c3"));

        // Keyboard Shift+Up from cursor 2 extends back to 1.
        sel.move_collection_cursor(&ids, -1, true);
        assert_eq!(sel.cursor_collection_ix, Some(1));
        assert!(sel.selected_collection_ids.contains("c1"));

        // Select all restores everything.
        sel.select_all_collections(&ids);
        assert_eq!(sel.selected_collection_ids.len(), 4);
    }

    #[test]
    fn apply_selected_import_isolates_vault_secrets_for_unselected_items() {
        let secrets = Arc::new(MemorySecretStore::new());
        let api = ApiStore::open_in_memory(secrets.clone()).unwrap();
        let bundle = sample_bundle();

        let mut sel = ImportSelectionState::default();
        sel.reset_from_bundle(&bundle);
        // Keep only collection c0 and env e0; drop c1/c2/c3, e1, and globals.
        sel.selected_collection_ids = ["c0".to_string()].into_iter().collect();
        sel.selected_env_ids = ["e0".to_string()].into_iter().collect();
        sel.import_globals = false;

        let report = apply_selected_import(&api, bundle, &sel, ConflictStrategy::KeepBoth);
        assert_eq!(report.imported_collections, vec!["Collection 0".to_string()]);
        assert_eq!(report.imported_environments, vec!["Dev".to_string()]);
        assert!(!report.imported_globals);
        assert_eq!(report.secrets_stored, 2);

        assert!(secrets.get_secret("api:col:c0:tok").unwrap().is_some());
        assert!(secrets.get_secret("api:env:e0:key").unwrap().is_some());
        assert!(secrets.get_secret("api:auth:request:r1:token").unwrap().is_none());
        assert!(secrets.get_secret("api:auth:folder:f2:password").unwrap().is_none());
        assert!(secrets.get_secret("api:env:e1:key").unwrap().is_none());
        assert!(secrets.get_secret("api:env:g0:key").unwrap().is_none());
    }

    #[test]
    fn env_selection_supports_shift_range_keyboard_and_select_all() {
        let envs = vec!["e0".to_string(), "e1".to_string(), "e2".to_string(), "e3".to_string()];
        let mut sel = ImportSelectionState::default();
        sel.selected_env_ids = envs.iter().cloned().collect();

        sel.toggle_select_all_envs(&envs);
        assert!(sel.selected_env_ids.is_empty());

        sel.toggle_env_at(&envs, 1, false, Some(true));
        sel.toggle_env_at(&envs, 3, true, Some(true));
        assert_eq!(sel.selected_env_ids.len(), 3);
        assert!(!sel.selected_env_ids.contains("e0"));
        assert!(sel.selected_env_ids.contains("e1"));
        assert!(sel.selected_env_ids.contains("e2"));
        assert!(sel.selected_env_ids.contains("e3"));

        // Uncheck range 1..=2 using Shift-click backward from anchor 1.
        sel.toggle_env_at(&envs, 2, true, Some(false));
        assert!(!sel.selected_env_ids.contains("e1"));
        assert!(!sel.selected_env_ids.contains("e2"));
        assert!(sel.selected_env_ids.contains("e3"));

        // Keyboard Shift+Up from cursor 2 extends back to 1.
        sel.move_env_cursor(&envs, -1, true);
        assert_eq!(sel.cursor_env_ix, Some(1));
        assert!(sel.selected_env_ids.contains("e1"));

        sel.select_all_envs(&envs);
        assert_eq!(sel.selected_env_ids.len(), 4);
    }

    #[test]
    fn local_source_selection_supports_shift_range_keyboard_and_select_all() {
        let paths: Vec<PathBuf> = (0..4).map(|i| PathBuf::from(format!("/tmp/col-{i}.json"))).collect();
        let mut sel = LocalSourceSelectionState::default();
        sel.reset(paths.len());
        assert!(sel.selected_paths.is_empty());

        sel.toggle_at(&paths, 1, false, Some(true));
        sel.toggle_at(&paths, 3, true, Some(true));
        assert_eq!(
            sel.selected_ordered(&paths),
            vec![paths[1].clone(), paths[2].clone(), paths[3].clone()]
        );

        // Shift-uncheck backward range 1..=2.
        sel.toggle_at(&paths, 2, true, Some(false));
        assert_eq!(sel.selected_ordered(&paths), vec![paths[3].clone()]);

        // Keyboard Shift+Up from cursor 2 extends back to 1.
        sel.move_cursor(&paths, -1, true);
        assert_eq!(sel.cursor_ix, Some(1));
        assert_eq!(
            sel.selected_ordered(&paths),
            vec![paths[1].clone(), paths[3].clone()]
        );

        sel.toggle_select_all(&paths);
        assert_eq!(sel.selected_ordered(&paths), paths);
        sel.toggle_select_all(&paths);
        assert!(sel.selected_paths.is_empty());
    }

    #[test]
    fn load_local_sources_bundle_merges_multiple_files_and_preserves_vault_secrets() {
        let dir = tempfile::TempDir::new().unwrap();
        let col_path = dir.path().join("demo.postman_collection.json");
        std::fs::write(
            &col_path,
            r#"{
                "info": { "name": "Demo API", "_postman_id": "d1", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" },
                "variable": [{ "key": "col_secret", "value": "s1", "type": "secret" }],
                "item": [{ "name": "Ping", "request": { "method": "GET", "url": "https://api.example.com/ping" } }]
            }"#,
        )
        .unwrap();
        let env_path = dir.path().join("staging.postman_environment.json");
        std::fs::write(
            &env_path,
            r#"{
                "name": "Staging",
                "values": [{ "key": "token", "value": "s2", "type": "secret", "enabled": true }]
            }"#,
        )
        .unwrap();
        let dotenv_path = dir.path().join(".env.production");
        std::fs::write(&dotenv_path, "API_KEY=s3\nHOST=prod.example.com\n").unwrap();

        let merged = load_local_sources_bundle(&[col_path, env_path, dotenv_path]);
        assert_eq!(merged.collections.len(), 1);
        assert_eq!(merged.environments.len(), 2);
        assert_eq!(merged.extracted_secrets.len(), 3);
    }

    #[test]
    fn postman_api_keys_url_points_to_https_settings_page() {
        assert_eq!(
            POSTMAN_API_KEYS_URL,
            "https://web.postman.co/settings/me/api-keys"
        );
    }
}
