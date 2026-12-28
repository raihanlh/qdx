use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{QdxError, Result};
use crate::profile::{ProfileStore, default_config_dir, validate_profile_name};
use crate::secret::{MemorySecretStore, ScopedSecretStore, SecretStore, write_private_file};

/// Identifier of the workspace that maps onto the pre-workspace on-disk layout: its state lives
/// directly in the root config dir and its secrets are written with unprefixed keys, so existing
/// OS keychain items (and their ACLs) keep working unchanged.
pub const DEFAULT_WORKSPACE_ID: &str = "default";
/// Maximum number of registered workspaces; `create` rejects new workspaces beyond this so a
/// rogue client cannot grow the manifest (and the on-disk state tree) without bound.
pub const MAX_WORKSPACES: usize = 128;
/// Maximum size, in bytes, of a workspace display name.
pub const MAX_WORKSPACE_NAME_BYTES: usize = 80;

/// Maximum length, in bytes, of a workspace id; kept in sync with [`validate_workspace_id`].
const MAX_WORKSPACE_ID_BYTES: usize = 64;
/// Maximum length of the base id before a collision suffix is appended
/// (a `"-"` + 8 hex chars suffix must keep the final id within [`MAX_WORKSPACE_ID_BYTES`]).
const MAX_BASE_ID_BYTES: usize = MAX_WORKSPACE_ID_BYTES - 9;
/// Length, in hex chars, of the random id collision suffix.
const ID_SUFFIX_HEX: usize = 8;
/// On-disk manifest version for `workspaces.toml`.
const WORKSPACES_MANIFEST_VERSION: u32 = 1;

/// Kind of a workspace, driving where its state lives and whether it persists anything at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkspaceKind {
    /// The implicit workspace mapped onto the root config dir and unprefixed secrets.
    Default,
    /// A registered workspace with private state under `<config_dir>/workspaces/<id>`.
    Local,
    /// A workspace bound to exactly one remote host entry of the root `remotes.yaml`.
    Remote,
    /// A workspace whose connection definitions live in a folder's `.qdx` directory.
    Folder,
    /// An ephemeral in-memory workspace with no on-disk state and isolated secrets.
    Scratch,
}

impl WorkspaceKind {
    /// Human-readable label shown in UI and CLI output.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Local => "Local",
            Self::Remote => "Remote",
            Self::Folder => "Folder",
            Self::Scratch => "Scratch",
        }
    }

    /// Returns `true` for kinds that never persist state on disk.
    #[must_use]
    pub fn is_ephemeral(self) -> bool {
        matches!(self, Self::Scratch)
    }
}

/// Whether a transfer relocates the source item (deleting it afterwards) or
/// copies it while leaving the source untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransferMode {
    /// Write the destination copy first, then delete the source item.
    Move,
    /// Keep the source item untouched; the destination copy is disambiguated
    /// when it collides or targets the same workspace.
    Duplicate,
}

/// How a name clash with an existing destination item is resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransferConflict {
    /// Rename the incoming copy to a unique copy name.
    #[default]
    Rename,
    /// Insert the incoming copy first, then delete the clashing destination
    /// item(s) — the replacement never leaves the destination empty on failure.
    Replace,
    /// Leave both stores untouched and report `skipped: true`.
    Skip,
}

/// One registered (or implicit default) workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceConfig {
    /// Stable identifier used in paths and secret keys (`[a-z0-9_-]`, see
    /// [`validate_workspace_id`]).
    pub id: String,
    /// Human-readable display name, unique case-insensitively across the registry.
    pub name: String,
    pub kind: WorkspaceKind,
    /// Absolute folder root for [`WorkspaceKind::Folder`] workspaces; `None` otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder_path: Option<PathBuf>,
    /// Remote host entry name this workspace is bound to for [`WorkspaceKind::Remote`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_host: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Request payload for [`WorkspaceRegistry::create`].
#[derive(Debug, Clone)]
pub struct CreateWorkspaceRequest {
    pub name: String,
    pub kind: WorkspaceKind,
    pub folder_path: Option<PathBuf>,
    pub remote_host: Option<String>,
}

/// On-disk manifest (`<config_dir>/workspaces.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WorkspaceManifest {
    version: u32,
    #[serde(default = "default_active_workspace_id")]
    active_workspace_id: String,
    #[serde(default)]
    workspaces: Vec<WorkspaceConfig>,
}

fn default_active_workspace_id() -> String {
    DEFAULT_WORKSPACE_ID.to_string()
}

/// Resolved filesystem locations for one workspace. `None` paths mark the places a workspace of
/// that kind must never touch (an ephemeral [`WorkspaceKind::Scratch`] workspace has none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkspacePaths {
    pub workspace_id: String,
    pub kind: WorkspaceKind,
    /// The root qdx config directory shared by all workspaces (`workspaces.toml`, `vault.enc`).
    pub root_config_dir: PathBuf,
    /// Private mutable state directory: the root config dir for the default workspace,
    /// `<root>/workspaces/<id>` for registered workspaces, `None` for scratch workspaces.
    pub state_dir: Option<PathBuf>,
    /// Where connection definitions are read from: `<folder>/.qdx` for folder workspaces,
    /// otherwise the state dir.
    pub definitions_dir: Option<PathBuf>,
}

impl WorkspacePaths {
    /// Path of the connection profile manifest, when the workspace stores one on disk.
    #[must_use]
    pub fn connections_path(&self) -> Option<PathBuf> {
        self.definitions_dir
            .as_ref()
            .map(|dir| dir.join("connections.toml"))
    }

    /// Path of the workspace's local API database, when it keeps one on disk. The default
    /// workspace keeps using the pre-workspace layout (`<root>/api.db`).
    #[must_use]
    pub fn db_path(&self) -> Option<PathBuf> {
        match self.kind {
            WorkspaceKind::Default => Some(self.root_config_dir.join("api.db")),
            WorkspaceKind::Local | WorkspaceKind::Remote | WorkspaceKind::Folder => {
                self.state_dir.as_ref().map(|dir| dir.join("workspace.db"))
            }
            WorkspaceKind::Scratch => None,
        }
    }

    /// Path of the workspace's persisted UI/CLI session state, when it has a state dir.
    #[must_use]
    pub fn session_path(&self) -> Option<PathBuf> {
        self.state_dir.as_ref().map(|dir| dir.join("session.json"))
    }

    /// Path of the remote-host manifest. Default and remote workspaces share the root
    /// `remotes.yaml`; local and folder workspaces keep a private copy in their state dir;
    /// scratch workspaces have none.
    #[must_use]
    pub fn remotes_path(&self) -> Option<PathBuf> {
        match self.kind {
            WorkspaceKind::Default | WorkspaceKind::Remote => {
                Some(self.root_config_dir.join("remotes.yaml"))
            }
            WorkspaceKind::Local | WorkspaceKind::Folder => {
                self.state_dir.as_ref().map(|dir| dir.join("remotes.yaml"))
            }
            WorkspaceKind::Scratch => None,
        }
    }

    /// The `.qdx` API directory of a folder workspace; `None` for every other kind.
    #[must_use]
    pub fn folder_api_dir(&self) -> Option<PathBuf> {
        if self.kind == WorkspaceKind::Folder {
            self.definitions_dir.clone()
        } else {
            None
        }
    }

    /// Returns `true` when the workspace keeps no state on disk at all.
    #[must_use]
    pub fn is_in_memory(&self) -> bool {
        self.kind == WorkspaceKind::Scratch
    }

    /// Returns the [`SecretStore`] this workspace must use: an isolated in-memory store for
    /// scratch workspaces, the untouched root store for the default workspace (preserving
    /// existing OS keychain ACLs), and a `ws:<workspace_id>:`-prefixed view over the root store
    /// for every registered workspace.
    pub fn scoped_secrets(&self, root_secrets: Arc<dyn SecretStore>) -> Result<Arc<dyn SecretStore>> {
        match self.kind {
            WorkspaceKind::Scratch => Ok(Arc::new(MemorySecretStore::new())),
            WorkspaceKind::Default => Ok(root_secrets),
            WorkspaceKind::Local | WorkspaceKind::Remote | WorkspaceKind::Folder => Ok(Arc::new(
                ScopedSecretStore::new(root_secrets, self.workspace_id.as_str())?,
            )),
        }
    }
}

/// Validates that a workspace id is safe to embed in filesystem paths and secret keys:
/// 1-64 ASCII characters from `[a-z0-9_-]`, starting with an ASCII alphanumeric, with no `.`
/// (hence no `..`), `/`, `\`, `:` or control characters — so ids can never traverse paths,
/// forge federated names, or smuggle secret-key prefixes.
pub fn validate_workspace_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id.len() <= MAX_WORKSPACE_ID_BYTES
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        && id.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
        && !id.contains("..")
        && !id.chars().any(char::is_control);
    if valid {
        Ok(())
    } else {
        Err(QdxError::Config(format!(
            "invalid workspace id '{}': use 1-64 lowercase ASCII letters, digits, '-' or '_', \
             starting with a letter or digit",
            echo_safe(id)
        )))
    }
}

/// Validates a workspace display name and returns the trimmed form: non-empty, at most
/// [`MAX_WORKSPACE_NAME_BYTES`] bytes, and free of control characters (names are shown
/// verbatim in UI and CLI output).
pub fn validate_workspace_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(QdxError::Config("workspace name must not be empty".into()));
    }
    if trimmed.len() > MAX_WORKSPACE_NAME_BYTES {
        return Err(QdxError::Config(format!(
            "workspace name must not exceed {MAX_WORKSPACE_NAME_BYTES} bytes"
        )));
    }
    if trimmed.chars().any(char::is_control) {
        return Err(QdxError::Config(
            "workspace name must not contain control characters".into(),
        ));
    }
    Ok(trimmed.to_string())
}

/// Bounds and strips control characters from untrusted text echoed in error messages, so a
/// hostile name or id cannot smuggle terminal control sequences into operator-facing output.
fn echo_safe(text: &str) -> String {
    let cleaned: String = text.chars().filter(|c| !c.is_control()).collect();
    let mut out: String = cleaned.chars().take(MAX_WORKSPACE_NAME_BYTES).collect();
    if out.len() < cleaned.len() {
        out.push('…');
    }
    out
}

/// Maps a display name onto a valid workspace id slug: lowercase ASCII alphanumerics with
/// single `-` separators, guaranteed to pass [`validate_workspace_id`].
fn slugify_workspace_name(name: &str) -> String {
    let mut slug = String::with_capacity(name.len().min(MAX_BASE_ID_BYTES));
    let mut prev_separator = true;
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_separator = false;
        } else if !prev_separator {
            slug.push('-');
            prev_separator = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    // Ids must start with an alphanumeric; a leading `_` would not.
    if slug.starts_with('_') {
        slug.insert_str(0, "ws");
    }
    slug.truncate(MAX_BASE_ID_BYTES);
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str("ws");
    }
    slug
}

/// Returns `base` when unused, otherwise `base` with a random suffix until unique.
fn unique_workspace_id(base: &str, workspaces: &[WorkspaceConfig]) -> String {
    let taken = |id: &str| workspaces.iter().any(|w| w.id == id);
    if !taken(base) {
        return base.to_string();
    }
    loop {
        let suffix = Uuid::new_v4().simple().to_string();
        let candidate = format!("{base}-{}", &suffix[..ID_SUFFIX_HEX]);
        if !taken(&candidate) {
            return candidate;
        }
    }
}

/// Validates a folder workspace's root path and returns the absolute folder to store:
/// the path must be absolute; the `.qdx` API directory inside it must never be a symlink
/// (a swapped link would silently redirect connection definitions); an existing folder is
/// canonicalized. When `creating` is set, the folder itself or its parent must exist.
fn validate_folder_path(folder_path: &Path, creating: bool) -> Result<PathBuf> {
    if !folder_path.is_absolute() {
        return Err(QdxError::Config(format!(
            "folder workspace path '{}' must be absolute",
            folder_path.display()
        )));
    }
    let api_dir = folder_path.join(".qdx");
    if let Ok(meta) = fs::symlink_metadata(&api_dir)
        && meta.file_type().is_symlink()
    {
        return Err(QdxError::Config(format!(
            "refusing folder workspace: '{}' is a symlink",
            api_dir.display()
        )));
    }
    if folder_path.exists() {
        folder_path.canonicalize().map_err(|err| {
            QdxError::Config(format!(
                "failed to resolve folder path '{}': {err}",
                folder_path.display()
            ))
        })
    } else {
        if creating {
            let parent_ok = folder_path
                .parent()
                .is_some_and(|parent| parent.exists());
            if !parent_ok {
                return Err(QdxError::Config(format!(
                    "folder workspace path '{}' does not exist and its parent does not either",
                    folder_path.display()
                )));
            }
        }
        Ok(folder_path.to_path_buf())
    }
}

/// Process-wide mutex serializing every `workspaces.toml` load -> modify -> save cycle so that
/// concurrent request handlers in this process can never interleave.
fn registry_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// RAII guard holding both the process-wide mutex and an exclusive OS lock on the
/// `workspaces.toml.lock` file, so the critical section also spans other `qdx` processes.
struct ManifestLock {
    _process: MutexGuard<'static, ()>,
    _file: File,
}

/// Persistent workspace registry backed by `<config_dir>/workspaces.toml`.
///
/// The implicit [`DEFAULT_WORKSPACE_ID`] workspace is always present in [`Self::list`] even
/// before the manifest exists on disk, so callers never need to special-case a fresh install.
pub struct WorkspaceRegistry {
    dir: PathBuf,
    manifest_path: PathBuf,
    lock_path: PathBuf,
}

impl WorkspaceRegistry {
    /// Creates a registry rooted at the platform config dir (or `$QDX_CONFIG_DIR`).
    pub fn default_store() -> Result<Self> {
        Ok(Self::with_dir(&default_config_dir()?))
    }

    /// Creates a registry rooted at an explicit directory (for tests or isolated runs).
    #[must_use]
    pub fn with_dir(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
            manifest_path: dir.join("workspaces.toml"),
            lock_path: dir.join("workspaces.toml.lock"),
        }
    }

    /// Root config directory this registry persists into.
    #[must_use]
    pub fn config_dir(&self) -> &Path {
        &self.dir
    }

    /// Creates an ephemeral in-memory [`WorkspaceConfig`] that is never written to the manifest.
    pub fn new_scratch_config(name: impl Into<String>) -> Result<WorkspaceConfig> {
        let name = validate_workspace_name(&name.into())?;
        let now = Utc::now();
        let suffix = Uuid::new_v4().simple().to_string();
        Ok(WorkspaceConfig {
            id: format!("scratch-{}", &suffix[..8]),
            name,
            kind: WorkspaceKind::Scratch,
            folder_path: None,
            remote_host: None,
            created_at: now,
            updated_at: now,
        })
    }

    /// Lists all workspaces, always including the implicit default workspace.
    pub fn list(&self) -> Result<Vec<WorkspaceConfig>> {
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        Ok(manifest.workspaces)
    }

    /// Returns one workspace by id or (case-insensitive) display name.
    pub fn get(&self, id_or_name: &str) -> Result<WorkspaceConfig> {
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        find_workspace(&manifest.workspaces, id_or_name)
            .cloned()
            .ok_or_else(|| {
                QdxError::Config(format!(
                    "workspace '{}' not found",
                    echo_safe(id_or_name)
                ))
            })
    }

    /// Returns the currently active workspace, falling back to the default workspace when the
    /// recorded id no longer resolves.
    pub fn active_workspace(&self) -> Result<WorkspaceConfig> {
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        manifest
            .workspaces
            .iter()
            .find(|w| w.id == manifest.active_workspace_id)
            .or_else(|| manifest.workspaces.first())
            .cloned()
            .ok_or_else(|| QdxError::Config("workspace registry is empty".into()))
    }

    /// Makes `id_or_name` the active workspace. Scratch workspaces are refused: they are
    /// ephemeral and never part of the persisted active session.
    pub fn set_active(&self, id_or_name: &str) -> Result<WorkspaceConfig> {
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        let found = find_workspace(&manifest.workspaces, id_or_name)
            .cloned()
            .ok_or_else(|| {
                QdxError::Config(format!(
                    "workspace '{}' not found",
                    echo_safe(id_or_name)
                ))
            })?;
        if found.kind.is_ephemeral() {
            return Err(QdxError::Config(format!(
                "scratch workspace '{}' cannot be made active",
                found.id
            )));
        }
        manifest.active_workspace_id = found.id.clone();
        self.save_manifest(&manifest)?;
        Ok(found)
    }

    /// Registers a new workspace (Local, Remote or Folder kinds only).
    pub fn create(&self, req: CreateWorkspaceRequest) -> Result<WorkspaceConfig> {
        if req.kind.is_ephemeral() {
            return Err(QdxError::Config(
                "scratch workspaces are in-memory only and cannot be registered".into(),
            ));
        }
        if req.kind == WorkspaceKind::Default {
            return Err(QdxError::Config(
                "the default workspace cannot be created manually".into(),
            ));
        }
        let name = validate_workspace_name(&req.name)?;
        let folder_path = match req.kind {
            WorkspaceKind::Folder => {
                let raw = req.folder_path.as_deref().ok_or_else(|| {
                    QdxError::Config("folder workspaces require a folder_path".into())
                })?;
                Some(validate_folder_path(raw, true)?)
            }
            _ => {
                if req.folder_path.is_some() {
                    return Err(QdxError::Config(format!(
                        "folder_path is only valid for '{}' workspaces",
                        WorkspaceKind::Folder.label()
                    )));
                }
                None
            }
        };
        let remote_host = match req.kind {
            WorkspaceKind::Remote => {
                let host = req.remote_host.as_deref().ok_or_else(|| {
                    QdxError::Config("remote workspaces require a remote_host".into())
                })?;
                validate_profile_name(host)?;
                Some(host.to_string())
            }
            _ => {
                if req.remote_host.is_some() {
                    return Err(QdxError::Config(format!(
                        "remote_host is only valid for '{}' workspaces",
                        WorkspaceKind::Remote.label()
                    )));
                }
                None
            }
        };

        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        if manifest
            .workspaces
            .iter()
            .any(|w| w.name.eq_ignore_ascii_case(&name))
        {
            return Err(QdxError::Config(format!(
                "a workspace named '{}' already exists",
                echo_safe(&name)
            )));
        }
        if manifest.workspaces.len() >= MAX_WORKSPACES {
            return Err(QdxError::Config(format!(
                "workspace limit of {MAX_WORKSPACES} reached; delete unused workspaces first"
            )));
        }
        let id = unique_workspace_id(&slugify_workspace_name(&name), &manifest.workspaces);
        validate_workspace_id(&id)?;
        let now = Utc::now();
        let ws = WorkspaceConfig {
            id,
            name,
            kind: req.kind,
            folder_path,
            remote_host,
            created_at: now,
            updated_at: now,
        };

        // Create the private state directory before registering the workspace so a filesystem
        // failure cannot leave a manifest entry that points nowhere.
        let state_dir = self.dir.join("workspaces").join(&ws.id);
        fs::create_dir_all(&state_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700))?;
        }

        manifest.workspaces.push(ws.clone());
        self.save_manifest(&manifest)?;
        Ok(ws)
    }

    /// Renames a workspace (id and paths stay stable).
    pub fn rename(&self, id_or_name: &str, new_name: &str) -> Result<WorkspaceConfig> {
        let new_name = validate_workspace_name(new_name)?;
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        let id = find_workspace(&manifest.workspaces, id_or_name)
            .map(|w| w.id.clone())
            .ok_or_else(|| {
                QdxError::Config(format!(
                    "workspace '{}' not found",
                    echo_safe(id_or_name)
                ))
            })?;
        if manifest
            .workspaces
            .iter()
            .any(|w| w.id != id && w.name.eq_ignore_ascii_case(&new_name))
        {
            return Err(QdxError::Config(format!(
                "a workspace named '{}' already exists",
                echo_safe(&new_name)
            )));
        }
        let ws = manifest
            .workspaces
            .iter_mut()
            .find(|w| w.id == id)
            .expect("workspace presence just checked");
        ws.name = new_name;
        ws.updated_at = Utc::now();
        let updated = ws.clone();
        self.save_manifest(&manifest)?;
        Ok(updated)
    }

    /// Deletes a registered workspace and its on-disk state directory. The default workspace
    /// can never be deleted; the state directory is only removed when it is strictly inside
    /// `<config_dir>/workspaces/` and not a symlink.
    pub fn delete(&self, id_or_name: &str) -> Result<WorkspaceConfig> {
        let _lock = self.lock_manifest()?;
        let mut manifest = self.load_manifest()?;
        ensure_default_workspace(&mut manifest);
        let deleted = find_workspace(&manifest.workspaces, id_or_name)
            .cloned()
            .ok_or_else(|| {
                QdxError::Config(format!(
                    "workspace '{}' not found",
                    echo_safe(id_or_name)
                ))
            })?;
        if deleted.id == DEFAULT_WORKSPACE_ID {
            return Err(QdxError::Config(
                "the default workspace cannot be deleted".into(),
            ));
        }
        if !deleted.kind.is_ephemeral() {
            // Ids come from the manifest file, which operators can hand-edit: re-validate
            // before the id is ever embedded into a removal path.
            validate_workspace_id(&deleted.id)?;
            let workspaces_root = self.dir.join("workspaces");
            let state_dir = workspaces_root.join(&deleted.id);
            if let Ok(meta) = fs::symlink_metadata(&state_dir) {
                if meta.file_type().is_symlink() {
                    return Err(QdxError::Config(format!(
                        "refusing to delete workspace '{}': state directory is a symlink",
                        deleted.id
                    )));
                }
                // Canonical containment: both sides resolve symlinks, so a redirected root or
                // state dir can never pass the strictly-inside check.
                let canon_root = workspaces_root.canonicalize().map_err(|err| {
                    QdxError::Config(format!(
                        "failed to resolve '{}': {err}",
                        workspaces_root.display()
                    ))
                })?;
                let canon_state = state_dir.canonicalize().map_err(|err| {
                    QdxError::Config(format!(
                        "failed to resolve '{}': {err}",
                        state_dir.display()
                    ))
                })?;
                if canon_state == canon_root || !canon_state.starts_with(&canon_root) {
                    return Err(QdxError::Config(format!(
                        "refusing to delete workspace '{}': state directory is outside the registry",
                        deleted.id
                    )));
                }
                fs::remove_dir_all(&state_dir)?;
            }
        }
        manifest.workspaces.retain(|w| w.id != deleted.id);
        if manifest.active_workspace_id == deleted.id {
            manifest.active_workspace_id = DEFAULT_WORKSPACE_ID.to_string();
        }
        self.save_manifest(&manifest)?;
        Ok(deleted)
    }

    /// Resolves the filesystem paths of `ws`.
    pub fn paths_for(&self, ws: &WorkspaceConfig) -> Result<WorkspacePaths> {
        let root = self.dir.clone();
        let (state_dir, definitions_dir) = match ws.kind {
            WorkspaceKind::Default => (Some(root.clone()), Some(root.clone())),
            WorkspaceKind::Scratch => (None, None),
            WorkspaceKind::Local | WorkspaceKind::Remote | WorkspaceKind::Folder => {
                validate_workspace_id(&ws.id)?;
                let state = root.join("workspaces").join(&ws.id);
                let definitions = state.clone();
                (Some(state), Some(definitions))
            }
        };
        let definitions_dir = if ws.kind == WorkspaceKind::Folder {
            let folder = ws.folder_path.as_ref().ok_or_else(|| {
                QdxError::Config(format!(
                    "folder workspace '{}' is missing its folder_path",
                    ws.id
                ))
            })?;
            Some(validate_folder_path(folder, false)?.join(".qdx"))
        } else {
            definitions_dir
        };
        Ok(WorkspacePaths {
            workspace_id: ws.id.clone(),
            kind: ws.kind,
            root_config_dir: root,
            state_dir,
            definitions_dir,
        })
    }

    /// Opens the [`ProfileStore`] of `ws`, backed by a workspace-scoped [`SecretStore`].
    pub fn open_profile_store(
        &self,
        ws: &WorkspaceConfig,
        root_secrets: Arc<dyn SecretStore>,
    ) -> Result<ProfileStore> {
        let paths = self.paths_for(ws)?;
        let secrets = paths.scoped_secrets(root_secrets)?;
        if paths.is_in_memory() {
            return Ok(ProfileStore::in_memory(secrets));
        }
        let manifest_path = paths.connections_path().ok_or_else(|| {
            QdxError::Config(format!(
                "workspace '{}' has no on-disk connections path",
                ws.id
            ))
        })?;
        // Match ProfileStore::default_store's legacy fallback: a pre-workspace `profiles.toml`
        // manifest is migrated to `connections.toml` on first open.
        if ws.kind == WorkspaceKind::Default
            && !manifest_path.exists()
            && let Some(definitions_dir) = &paths.definitions_dir
        {
            let legacy = definitions_dir.join("profiles.toml");
            if legacy.exists()
                && let Ok(raw) = fs::read(&legacy)
            {
                let _ = write_private_file(&manifest_path, &raw);
            }
        }
        Ok(ProfileStore::with_path_and_secrets(manifest_path, secrets))
    }

    /// Best-effort removes every vault entry belonging to `ws`'s profiles (and,
    /// for `Local`/`Folder` workspaces, any workspace-local `remotes.yaml` API
    /// keys) before the workspace directory is deleted. Never touches the
    /// default workspace or the root `remotes.yaml`.
    pub fn purge_profile_secrets(&self, ws: &WorkspaceConfig, root_secrets: Arc<dyn SecretStore>) {
        if ws.id == DEFAULT_WORKSPACE_ID || ws.kind == WorkspaceKind::Default || ws.kind.is_ephemeral()
        {
            return;
        }
        let Ok(paths) = self.paths_for(ws) else {
            return;
        };
        let Ok(scoped) = paths.scoped_secrets(root_secrets) else {
            return;
        };
        if let Ok(profile_store) = self.open_profile_store_with_scoped(ws, &paths, scoped.clone())
            && let Ok(profiles) = profile_store.list_profiles()
        {
            for profile in profiles {
                let _ = scoped.delete_secret(&profile.secret_key);
            }
        }
        // Only Local and Folder workspaces own a private remotes.yaml; Remote
        // workspaces share the root remotes.yaml whose keys must stay intact.
        if matches!(ws.kind, WorkspaceKind::Local | WorkspaceKind::Folder)
            && let Some(remotes_path) = paths.remotes_path()
            && remotes_path.exists()
        {
            let remote_store =
                crate::remote::RemoteHostStore::with_path_and_secrets(remotes_path, scoped.clone());
            if let Ok(remotes) = remote_store.list_remotes() {
                for remote in remotes {
                    if let Some(key) = remote.secret_key {
                        let _ = scoped.delete_secret(&key);
                    }
                }
            }
        }
    }

    fn open_profile_store_with_scoped(
        &self,
        ws: &WorkspaceConfig,
        paths: &WorkspacePaths,
        scoped: Arc<dyn SecretStore>,
    ) -> Result<ProfileStore> {
        let manifest_path = paths.connections_path().ok_or_else(|| {
            QdxError::Config(format!(
                "workspace '{}' has no on-disk connections path",
                ws.id
            ))
        })?;
        Ok(ProfileStore::with_path_and_secrets(manifest_path, scoped))
    }

    /// Acquires the process-wide mutex and an exclusive OS lock on `workspaces.toml.lock`; both
    /// are released when the returned guard is dropped. Fails closed: without the cross-process
    /// lock a concurrent save could lose a freshly created workspace.
    fn lock_manifest(&self) -> Result<ManifestLock> {
        let process = registry_mutex()
            .lock()
            .map_err(|_| QdxError::Config("workspace registry lock poisoned".into()))?;
        // The config directory is created lazily by the first manifest write, so the very
        // first mutation may still have to create it for the lock file.
        fs::create_dir_all(&self.dir)?;
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        file.lock().map_err(|err| {
            QdxError::Config(format!(
                "failed to lock '{}': {err}",
                self.lock_path.display()
            ))
        })?;
        Ok(ManifestLock {
            _process: process,
            _file: file,
        })
    }

    fn load_manifest(&self) -> Result<WorkspaceManifest> {
        if !self.manifest_path.exists() {
            return Ok(WorkspaceManifest {
                version: WORKSPACES_MANIFEST_VERSION,
                ..WorkspaceManifest::default()
            });
        }
        let raw = fs::read_to_string(&self.manifest_path)?;
        toml::from_str(&raw).map_err(|err| QdxError::Config(err.to_string()))
    }

    fn save_manifest(&self, manifest: &WorkspaceManifest) -> Result<()> {
        let mut manifest = manifest.clone();
        manifest.version = WORKSPACES_MANIFEST_VERSION;
        let bytes = toml::to_string_pretty(&manifest)
            .map_err(|err| QdxError::Config(err.to_string()))?;
        write_private_file(&self.manifest_path, bytes.as_bytes())
    }
}

/// Inserts the implicit default workspace when the manifest does not carry it yet.
fn ensure_default_workspace(manifest: &mut WorkspaceManifest) {
    if !manifest
        .workspaces
        .iter()
        .any(|w| w.id == DEFAULT_WORKSPACE_ID)
    {
        let now = Utc::now();
        manifest.workspaces.insert(
            0,
            WorkspaceConfig {
                id: DEFAULT_WORKSPACE_ID.to_string(),
                name: "Default".to_string(),
                kind: WorkspaceKind::Default,
                folder_path: None,
                remote_host: None,
                created_at: now,
                updated_at: now,
            },
        );
    }
}

/// Finds a workspace by id or (case-insensitive) display name.
fn find_workspace<'a>(
    workspaces: &'a [WorkspaceConfig],
    id_or_name: &str,
) -> Option<&'a WorkspaceConfig> {
    workspaces
        .iter()
        .find(|w| w.id == id_or_name)
        .or_else(|| {
            workspaces
                .iter()
                .find(|w| w.name.eq_ignore_ascii_case(id_or_name))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{AddProfileRequest, DriverKind, EnvironmentTag};
    use tempfile::TempDir;

    fn local_request(name: &str) -> CreateWorkspaceRequest {
        CreateWorkspaceRequest {
            name: name.to_string(),
            kind: WorkspaceKind::Local,
            folder_path: None,
            remote_host: None,
        }
    }

    fn profile_request(name: &str) -> AddProfileRequest {
        AddProfileRequest {
            name: name.to_string(),
            driver: DriverKind::Postgres,
            uri: crate::secret::SecretString::new("postgres://dev:pw@localhost:5432/main_db"),
            env: EnvironmentTag::Local,
            readonly: Some(false),
            show_all_databases: true,
            tls_mode: None,
            replace: false,
        }
    }

    #[test]
    fn registry_auto_provisions_default_workspace() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());

        // Read-only listing on a fresh install still shows exactly the implicit default.
        let listed = registry.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, DEFAULT_WORKSPACE_ID);
        assert_eq!(listed[0].name, "Default");
        assert_eq!(listed[0].kind, WorkspaceKind::Default);
        assert!(listed[0].folder_path.is_none() && listed[0].remote_host.is_none());

        let active = registry.active_workspace().unwrap();
        assert_eq!(active.id, DEFAULT_WORKSPACE_ID);

        assert_eq!(registry.get("default").unwrap().id, DEFAULT_WORKSPACE_ID);
        assert_eq!(registry.get("Default").unwrap().id, DEFAULT_WORKSPACE_ID);
        assert!(registry.get("missing").is_err());

        let paths = registry.paths_for(&listed[0]).unwrap();
        assert_eq!(paths.state_dir.as_deref(), Some(dir.path()));
        assert_eq!(paths.definitions_dir.as_deref(), Some(dir.path()));
        assert_eq!(
            paths.connections_path().unwrap(),
            dir.path().join("connections.toml")
        );
        assert_eq!(paths.db_path().unwrap(), dir.path().join("api.db"));
        assert_eq!(
            paths.remotes_path().unwrap(),
            dir.path().join("remotes.yaml")
        );
        assert_eq!(
            paths.session_path().unwrap(),
            dir.path().join("session.json")
        );
        assert_eq!(paths.folder_api_dir(), None);
        assert!(!paths.is_in_memory());
    }

    #[test]
    fn create_local_remote_and_folder_workspaces_with_resolved_paths() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());

        let local = registry.create(local_request("Team Staging")).unwrap();
        assert_eq!(local.id, "team-staging");
        assert_eq!(local.kind, WorkspaceKind::Local);

        let remote = registry
            .create(CreateWorkspaceRequest {
                name: "Prod Remote".into(),
                kind: WorkspaceKind::Remote,
                folder_path: None,
                remote_host: Some("bastion".into()),
            })
            .unwrap();
        assert_eq!(remote.id, "prod-remote");
        assert_eq!(remote.remote_host.as_deref(), Some("bastion"));

        let folder_root = dir.path().join("proj");
        fs::create_dir_all(folder_root.join(".qdx")).unwrap();
        let folder = registry
            .create(CreateWorkspaceRequest {
                name: "Proj".into(),
                kind: WorkspaceKind::Folder,
                folder_path: Some(folder_root.clone()),
                remote_host: None,
            })
            .unwrap();
        assert!(folder.folder_path.as_ref().is_some_and(|p| p.is_absolute()));

        let listed = registry.list().unwrap();
        assert_eq!(listed.len(), 4);
        assert_eq!(listed[0].id, DEFAULT_WORKSPACE_ID);

        // Local paths: private state dir, private remotes copy, workspace.db.
        let local_paths = registry.paths_for(&local).unwrap();
        let state = dir.path().join("workspaces").join("team-staging");
        assert_eq!(local_paths.state_dir.as_deref(), Some(state.as_path()));
        assert_eq!(local_paths.definitions_dir.as_deref(), Some(state.as_path()));
        assert_eq!(
            local_paths.db_path().unwrap(),
            state.join("workspace.db")
        );
        assert_eq!(
            local_paths.remotes_path().unwrap(),
            state.join("remotes.yaml")
        );
        assert_eq!(
            local_paths.connections_path().unwrap(),
            state.join("connections.toml")
        );
        assert!(state.is_dir());

        // Remote paths: workspace.db in the state dir but the shared root remotes.yaml.
        let remote_paths = registry.paths_for(&remote).unwrap();
        assert_eq!(
            remote_paths.db_path().unwrap(),
            dir.path()
                .join("workspaces")
                .join("prod-remote")
                .join("workspace.db")
        );
        assert_eq!(
            remote_paths.remotes_path().unwrap(),
            dir.path().join("remotes.yaml")
        );

        // Folder paths: definitions come from the folder's .qdx, not the state dir.
        let folder_paths = registry.paths_for(&folder).unwrap();
        let definitions = folder_paths.definitions_dir.clone().unwrap();
        assert_eq!(
            definitions,
            folder.folder_path.clone().unwrap().join(".qdx")
        );
        assert!(folder_paths.folder_api_dir().is_some());
        assert_eq!(registry.paths_for(&remote).unwrap().folder_api_dir(), None);

        // The scratch kind never resolves to disk paths.
        let scratch = WorkspaceRegistry::new_scratch_config("Scratchy").unwrap();
        assert!(scratch.id.starts_with("scratch-"));
        assert!(scratch.kind.is_ephemeral());
        let scratch_paths = registry.paths_for(&scratch).unwrap();
        assert!(scratch_paths.state_dir.is_none());
        assert!(scratch_paths.definitions_dir.is_none());
        assert!(scratch_paths.db_path().is_none());
        assert!(scratch_paths.remotes_path().is_none());
        assert!(scratch_paths.session_path().is_none());
        assert!(scratch_paths.connections_path().is_none());
        assert!(scratch_paths.is_in_memory());
    }

    #[test]
    fn create_rejects_mismatched_kind_fields() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());

        // Default and Scratch kinds can never be registered.
        assert!(registry.create(local_request_named(WorkspaceKind::Default, "D")).is_err());
        assert!(registry.create(local_request_named(WorkspaceKind::Scratch, "S")).is_err());

        // Field/kind mismatches are rejected outright.
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "Has Folder".into(),
                    kind: WorkspaceKind::Local,
                    folder_path: Some(dir.path().to_path_buf()),
                    remote_host: None,
                })
                .is_err()
        );
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "Has Remote".into(),
                    kind: WorkspaceKind::Local,
                    folder_path: None,
                    remote_host: Some("bastion".into()),
                })
                .is_err()
        );
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "No Host".into(),
                    kind: WorkspaceKind::Remote,
                    folder_path: None,
                    remote_host: None,
                })
                .is_err()
        );
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "Bad Host".into(),
                    kind: WorkspaceKind::Remote,
                    folder_path: None,
                    remote_host: Some("Not A Slug!".into()),
                })
                .is_err()
        );
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "No Folder".into(),
                    kind: WorkspaceKind::Folder,
                    folder_path: None,
                    remote_host: None,
                })
                .is_err()
        );
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "Relative".into(),
                    kind: WorkspaceKind::Folder,
                    folder_path: Some(PathBuf::from("relative/path")),
                    remote_host: None,
                })
                .is_err()
        );

        // A folder whose parent does not exist either is rejected on create.
        assert!(
            registry
                .create(CreateWorkspaceRequest {
                    name: "Missing Tree".into(),
                    kind: WorkspaceKind::Folder,
                    folder_path: Some(dir.path().join("nope").join("deeper")),
                    remote_host: None,
                })
                .is_err()
        );

        // Nothing above may have persisted an extra workspace.
        assert_eq!(registry.list().unwrap().len(), 1);
    }

    fn local_request_named(kind: WorkspaceKind, name: &str) -> CreateWorkspaceRequest {
        CreateWorkspaceRequest {
            name: name.to_string(),
            kind,
            folder_path: None,
            remote_host: None,
        }
    }

    #[test]
    fn folder_qdx_symlink_is_rejected_but_plain_dir_is_accepted() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let folder = dir.path().join("proj");
        fs::create_dir_all(&folder).unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("elsewhere"), folder.join(".qdx"))
                .unwrap();
            assert!(
                registry
                    .create(CreateWorkspaceRequest {
                        name: "Evil Link".into(),
                        kind: WorkspaceKind::Folder,
                        folder_path: Some(folder.clone()),
                        remote_host: None,
                    })
                    .is_err()
            );
            fs::remove_file(folder.join(".qdx")).unwrap();
        }
        // A plain `.qdx` directory (an existing folder workspace) is fine.
        fs::create_dir_all(folder.join(".qdx")).unwrap();
        let created = registry
            .create(CreateWorkspaceRequest {
                name: "Good Folder".into(),
                kind: WorkspaceKind::Folder,
                folder_path: Some(folder.clone()),
                remote_host: None,
            })
            .unwrap();
        assert!(created.folder_path.is_some());
        assert!(folder.join(".qdx").is_dir());
    }

    #[test]
    fn rename_updates_name_only_and_rejects_duplicates() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let ws = registry.create(local_request("Old Name")).unwrap();

        let renamed = registry.rename("old-name", "New Name").unwrap();
        assert_eq!(renamed.id, ws.id);
        assert_eq!(renamed.name, "New Name");

        // Lookups by the old name fail; id and new name resolve.
        assert!(registry.get("Old Name").is_err());
        assert_eq!(registry.get(&ws.id).unwrap().name, "New Name");
        assert_eq!(registry.get("new name").unwrap().id, ws.id);

        // Duplicate names (case-insensitive), including the default's, are rejected.
        assert!(registry.rename(&ws.id, "DEFAULT").is_err());
        let other = registry.create(local_request("Other")).unwrap();
        assert!(registry.rename(&other.id, "NEW NAME").is_err());

        // Ids and path layout are untouched by a rename.
        assert!(
            dir.path()
                .join("workspaces")
                .join("old-name")
                .is_dir()
        );
    }

    #[test]
    fn set_active_persists_and_refuses_scratch() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let ws = registry.create(local_request("Team")).unwrap();

        let active = registry.set_active(&ws.id).unwrap();
        assert_eq!(active.id, ws.id);

        // The choice is persisted for fresh registry instances.
        let reopened = WorkspaceRegistry::with_dir(dir.path());
        assert_eq!(reopened.active_workspace().unwrap().id, ws.id);

        assert!(registry.set_active("missing").is_err());

        // A scratch entry (ephemeral, hand-injected here) can never become active.
        let mut manifest = WorkspaceManifest::default();
        let scratch = WorkspaceRegistry::new_scratch_config("Temp").unwrap();
        manifest.workspaces.push(scratch.clone());
        registry.save_manifest(&manifest).unwrap();
        let err = registry.set_active(&scratch.id).unwrap_err();
        assert!(err.to_string().contains("scratch"), "{err}");
    }

    #[test]
    fn delete_removes_state_dir_resets_active_and_refuses_default() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        let b = registry.create(local_request("Beta")).unwrap();
        registry.set_active(&a.id).unwrap();

        let deleted = registry.delete(&a.id).unwrap();
        assert_eq!(deleted.id, a.id);
        assert!(
            !dir.path()
                .join("workspaces")
                .join("alpha")
                .exists()
        );
        assert_eq!(registry.list().unwrap().len(), 2);
        assert!(registry.get(&a.id).is_err());

        // Deleting the active workspace falls back to the default.
        assert_eq!(registry.active_workspace().unwrap().id, DEFAULT_WORKSPACE_ID);

        // The default workspace can never be deleted.
        let err = registry.delete("default").unwrap_err();
        assert!(err.to_string().contains("default"), "{err}");
        assert_eq!(registry.list().unwrap().len(), 2);

        // Deleting the remaining workspace keeps the other one intact.
        registry.delete(&b.id).unwrap();
        let listed = registry.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, DEFAULT_WORKSPACE_ID);
        assert!(registry.delete("missing").is_err());
    }

    #[test]
    fn delete_refuses_ids_that_escape_or_symlink_the_state_dir() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());

        // Hand-edited manifests must not be able to smuggle a path-traversing id.
        let mut manifest = WorkspaceManifest::default();
        manifest.workspaces.push(WorkspaceConfig {
            id: "../escape".into(),
            name: "Escape".into(),
            kind: WorkspaceKind::Local,
            folder_path: None,
            remote_host: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        });
        registry.save_manifest(&manifest).unwrap();
        let err = registry.delete("../escape").unwrap_err();
        assert!(
            !dir.path().parent().unwrap().join("escape").exists(),
            "parent dir must be untouched"
        );
        let _ = err;

        // A symlinked state directory is refused and left in place.
        #[cfg(unix)]
        {
            let mut manifest = WorkspaceManifest::default();
            manifest.workspaces.push(WorkspaceConfig {
                id: "linked".into(),
                name: "Linked".into(),
                kind: WorkspaceKind::Local,
                folder_path: None,
                remote_host: None,
                created_at: Utc::now(),
                updated_at: Utc::now(),
            });
            registry.save_manifest(&manifest).unwrap();
            let victim = dir.path().join("victim");
            fs::create_dir_all(&victim).unwrap();
            fs::create_dir_all(dir.path().join("workspaces")).unwrap();
            let link = dir.path().join("workspaces").join("linked");
            std::os::unix::fs::symlink(&victim, &link).unwrap();
            let err = registry.delete("linked").unwrap_err();
            assert!(err.to_string().contains("symlink"), "{err}");
            assert!(link.is_symlink());
            assert!(victim.is_dir());
        }
    }

    #[test]
    fn duplicate_names_are_rejected_case_insensitively() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        registry.create(local_request("Alpha")).unwrap();

        assert!(registry.create(local_request("alpha")).is_err());
        assert!(registry.create(local_request("ALPHA")).is_err());
        assert!(registry.create(local_request("Default")).is_err());

        // Id slugs derived from colliding names still stay unique.
        let ws = registry.create(local_request("Alpha Two")).unwrap();
        assert_eq!(ws.id, "alpha-two");
        assert_eq!(registry.list().unwrap().len(), 3);
    }

    #[test]
    fn max_workspaces_cap_is_enforced() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());

        for i in 0..MAX_WORKSPACES - 1 {
            registry
                .create(local_request(&format!("Ws {i:03}")))
                .unwrap_or_else(|err| panic!("workspace {i} rejected: {err}"));
        }
        assert_eq!(registry.list().unwrap().len(), MAX_WORKSPACES);

        let err = registry
            .create(local_request("One Too Many"))
            .unwrap_err();
        assert!(err.to_string().contains("limit"), "{err}");
        assert_eq!(registry.list().unwrap().len(), MAX_WORKSPACES);
    }

    #[test]
    #[cfg(unix)]
    fn workspaces_toml_and_dirs_use_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let ws = registry.create(local_request("Team")).unwrap();

        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("workspaces.toml")), 0o600);
        assert_eq!(mode(dir.path()), 0o700);
        let state_dir = dir.path().join("workspaces").join(&ws.id);
        assert_eq!(mode(&state_dir), 0o700);
    }

    #[test]
    fn open_profile_store_wires_default_local_and_scratch_stores() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let root_secrets = Arc::new(MemorySecretStore::new());

        // Default: store rooted at <root>/connections.toml with unprefixed secrets.
        let default_ws = registry.get(DEFAULT_WORKSPACE_ID).unwrap();
        let store = registry.open_profile_store(&default_ws, root_secrets.clone()).unwrap();
        assert_eq!(
            store.manifest_path(),
            dir.path().join("connections.toml")
        );
        store.add_profile(profile_request("local-pg")).unwrap();
        let key = store.get_profile("local-pg").unwrap().secret_key;
        assert!(root_secrets.get_secret(&key).unwrap().is_some());

        // A fresh instance reads the same manifest back.
        let store2 = registry.open_profile_store(&default_ws, root_secrets.clone()).unwrap();
        assert_eq!(store2.get_profile("local-pg").unwrap().name, "local-pg");

        // Legacy fallback: profiles.toml is migrated to connections.toml on first open.
        let legacy_dir = TempDir::new().unwrap();
        let legacy_registry = WorkspaceRegistry::with_dir(legacy_dir.path());
        let legacy_store = ProfileStore::with_path_and_secrets(
            legacy_dir.path().join("profiles.toml"),
            root_secrets.clone(),
        );
        legacy_store.add_profile(profile_request("legacy-pg")).unwrap();
        assert!(!legacy_dir.path().join("connections.toml").exists());
        let migrated = legacy_registry
            .open_profile_store(&legacy_registry.get(DEFAULT_WORKSPACE_ID).unwrap(), root_secrets.clone())
            .unwrap();
        assert!(legacy_dir.path().join("connections.toml").exists());
        assert_eq!(migrated.get_profile("legacy-pg").unwrap().name, "legacy-pg");
    }

    #[test]
    fn workspace_stores_are_secret_isolated_between_workspaces() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let root_secrets = Arc::new(MemorySecretStore::new());

        let a = registry.create(local_request("Alpha")).unwrap();
        let b = registry.create(local_request("Beta")).unwrap();

        let store_a = registry.open_profile_store(&a, root_secrets.clone()).unwrap();
        assert_eq!(
            store_a.manifest_path(),
            dir.path()
                .join("workspaces")
                .join(&a.id)
                .join("connections.toml")
        );
        store_a.add_profile(profile_request("local-pg")).unwrap();
        let key_a = store_a.get_profile("local-pg").unwrap().secret_key;

        // Alpha's secret is only visible through the ws:alpha: prefix in the root store.
        assert!(root_secrets.get_secret(&key_a).unwrap().is_none());
        assert!(
            root_secrets
                .get_secret(&format!("ws:{}:{key_a}", a.id))
                .unwrap()
                .is_some()
        );

        // Beta shares neither the manifest nor the secrets of Alpha.
        let store_b = registry.open_profile_store(&b, root_secrets.clone()).unwrap();
        assert!(store_b.get_profile("local-pg").is_err());
        assert!(
            root_secrets
                .get_secret(&format!("ws:{}:{key_a}", b.id))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn scratch_workspace_store_is_in_memory_with_isolated_secrets() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let root_secrets = Arc::new(MemorySecretStore::new());

        let scratch = WorkspaceRegistry::new_scratch_config("Scratchy").unwrap();
        let store = registry.open_profile_store(&scratch, root_secrets.clone()).unwrap();
        store.add_profile(profile_request("local-pg")).unwrap();
        let key = store.get_profile("local-pg").unwrap().secret_key;
        assert_eq!(store.get_profile("local-pg").unwrap().name, "local-pg");

        // Nothing reached disk or the root secret store.
        assert_eq!(registry.list().unwrap().len(), 1);
        assert!(!dir.path().join("workspaces").join(&scratch.id).exists());
        assert!(root_secrets.get_secret(&key).unwrap().is_none());

        // The scratch secret store is a fresh in-memory instance, unrelated to the root store.
        let scratch_secrets = registry.paths_for(&scratch).unwrap().scoped_secrets(root_secrets.clone()).unwrap();
        scratch_secrets
            .set_secret("k", &crate::secret::SecretString::new("v"))
            .unwrap();
        assert!(scratch_secrets.get_secret("k").unwrap().is_some());
        assert!(root_secrets.get_secret("k").unwrap().is_none());
    }

    #[test]
    fn validate_workspace_id_accepts_safe_slugs_and_rejects_unsafe_ones() {
        for ok in ["default", "a", "team-1", "ws_2", "0x"] {
            assert!(validate_workspace_id(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "-lead",
            "_lead",
            "Upper",
            "has space",
            "has/slash",
            "has\\slash",
            "has:colon",
            "a..b",
            "a.b",
            "dot.",
            &"x".repeat(65),
            "tab\t",
            "nl\n",
        ] {
            assert!(validate_workspace_id(bad).is_err(), "{bad}");
        }
        assert!(validate_workspace_id(&"x".repeat(64)).is_ok());
    }

    #[test]
    fn validate_workspace_name_trims_and_bounds() {
        assert_eq!(
            validate_workspace_name("  Team Alpha  ").unwrap().as_str(),
            "Team Alpha"
        );
        assert!(validate_workspace_name("   ").is_err());
        assert!(validate_workspace_name("").is_err());
        assert!(validate_workspace_name(&"x".repeat(MAX_WORKSPACE_NAME_BYTES + 1)).is_err());
        assert!(
            validate_workspace_name(&"x".repeat(MAX_WORKSPACE_NAME_BYTES))
                .is_ok()
        );
        assert!(validate_workspace_name("bad\nname").is_err());
    }

    #[test]
    fn slugified_ids_stay_valid_and_unique_under_collisions() {
        // Punctuation and mixed case collapse into a valid slug.
        assert_eq!(slugify_workspace_name("Team -- Alpha__1!"), "team-alpha-1");
        assert_eq!(slugify_workspace_name("   "), "ws");
        // Leading separators are dropped; the id always starts with an alphanumeric.
        assert_eq!(slugify_workspace_name("_leading"), "leading");
        assert_eq!(slugify_workspace_name("-_-lead"), "lead");
        let long = slugify_workspace_name(&"a".repeat(200));
        assert!(long.len() <= MAX_WORKSPACE_ID_BYTES);
        assert!(validate_workspace_id(&long).is_ok());

        let existing = vec![WorkspaceConfig {
            id: "team".into(),
            name: "Team".into(),
            kind: WorkspaceKind::Local,
            folder_path: None,
            remote_host: None,
            created_at: Utc::now(),
            updated_at: Utc::now(),
        }];
        let id = unique_workspace_id("team", &existing);
        assert!(id.starts_with("team-"));
        assert!(validate_workspace_id(&id).is_ok());
        assert_eq!(unique_workspace_id("other", &existing), "other");
    }

    #[test]
    fn workspace_kind_labels_and_ephemeral_flag() {
        assert_eq!(WorkspaceKind::Default.label(), "Default");
        assert_eq!(WorkspaceKind::Local.label(), "Local");
        assert_eq!(WorkspaceKind::Remote.label(), "Remote");
        assert_eq!(WorkspaceKind::Folder.label(), "Folder");
        assert_eq!(WorkspaceKind::Scratch.label(), "Scratch");
        assert!(WorkspaceKind::Scratch.is_ephemeral());
        assert!(!WorkspaceKind::Folder.is_ephemeral());
        assert!(!WorkspaceKind::Default.is_ephemeral());

        // Serde round-trips the snake_case tags.
        assert_eq!(
            serde_json::to_string(&WorkspaceKind::Folder).unwrap(),
            "\"folder\""
        );
        let kind: WorkspaceKind = serde_json::from_str("\"scratch\"").unwrap();
        assert_eq!(kind, WorkspaceKind::Scratch);
    }
}
