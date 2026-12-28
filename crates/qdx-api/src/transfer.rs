//! Cross-workspace transfer of collections and environments between
//! [`ApiStore`]s (Unit 2: one SQLite `workspace.db` per workspace).
//!
//! # Transfer invariants
//!
//! - **Fresh ids always.** The destination copy gets a new
//!   [`Uuid::new_v4()`] id for the collection, every folder (with the
//!   `parent_folder_id`/`collection_id` references remapped through an
//!   old-id → new-id map) and every request (`collection_id`/`folder_id`
//!   remapped), plus a fresh environment id. Folders are inserted in
//!   topological order (parents before children) so the self-referencing
//!   foreign key holds for arbitrarily nested trees.
//! - **Zero vault-reference carry-over.** Every secret value is resolved out
//!   of the *source* store (via [`ApiStore::get_collection_tree_with_secrets`]
//!   / [`ApiStore::get_environment_with_secrets`], which clear `vault_ref`)
//!   and handed to the destination's `upsert_*` methods, which re-vault the
//!   material into the destination's own workspace-scoped [`SecretStore`]
//!   under the destination's own canonical keys. Source vault references are
//!   never copied into destination rows. Pure `{{...}}` template references
//!   name a variable instead of holding material and stay inline. OAuth2
//!   access/refresh token material lives only in the vault (never in the
//!   struct), so it is copied store-to-store under the new owner's canonical
//!   keys.
//! - **Same-store safety.** A `Move` between the same store (same instance or
//!   the same canonical database file) is refused; a `Duplicate` is allowed
//!   and always disambiguates the name as `"<name> (Copy)"`,
//!   `"<name> (Copy 2)"`, ...
//! - **Conflict strategies** match destination items case-insensitively by
//!   name: `Skip` touches neither store and reports `skipped`; `Rename`
//!   derives a unique copy name; `Replace` writes the new item *first* and
//!   only deletes the replaced destination item(s) after every new write
//!   succeeded.
//! - **Atomicity.** If any destination write fails, the partially written
//!   destination tree is removed best-effort and the error is returned without
//!   touching the source. The source item is deleted *only* after every
//!   destination write (and any `Replace` cleanup) succeeded.
//! - **Globals guard.** A workspace `Globals` environment can never be moved
//!   (it is intrinsic to its workspace); duplicating it produces a plain named
//!   environment (`is_globals = false`) with a unique copy name.

use std::collections::{HashMap, HashSet};

use chrono::Utc;
use qdx_core::SecretString;
use uuid::Uuid;

use crate::error::{ApiError, Result};
use crate::model::{
    ApiRequestSpec, AuthConfig, Collection, EnvVariable, Folder, vault_key_auth_field,
};
use crate::store::{ApiStore, is_template_reference};

pub use qdx_core::{TransferConflict, TransferMode};

/// Outcome of a [`transfer_collection`] call. `collection_id` and
/// `collection_name` identify the *source* collection that was transferred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionTransferReport {
    pub collection_id: String,
    pub collection_name: String,
    pub folders_copied: usize,
    pub requests_copied: usize,
    /// Number of secret values (variables and auth fields) that were written
    /// into the destination's vault.
    pub secrets_migrated: usize,
    pub skipped: bool,
}

/// Outcome of a [`transfer_environment`] call. `environment_id` and
/// `environment_name` identify the *source* environment that was transferred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentTransferReport {
    pub environment_id: String,
    pub environment_name: String,
    pub variables_copied: usize,
    /// Number of secret variable values that were written into the
    /// destination's vault.
    pub secrets_migrated: usize,
    pub skipped: bool,
}

/// Transfers one collection (with its folders and requests) from `src` to
/// `dst`.
///
/// # Errors
///
/// Returns [`ApiError::Validation`] for a same-store `Move` (and for moving
/// into the same workspace in general), [`ApiError::NotFound`] when the source
/// collection does not exist, [`ApiError::Conflict`] when no unique copy name
/// can be derived, and storage/secret errors when any destination write fails
/// (in which case the destination is rolled back and the source untouched).
pub fn transfer_collection(
    src: &ApiStore,
    dst: &ApiStore,
    collection_id: &str,
    mode: TransferMode,
    conflict: TransferConflict,
) -> Result<CollectionTransferReport> {
    let same_store = is_same_store(src, dst);
    if same_store && mode == TransferMode::Move {
        return Err(ApiError::Validation(
            "cannot move to the same workspace".into(),
        ));
    }

    let tree = src.get_collection_tree_with_secrets(collection_id)?;
    let original_name = tree.collection.name.clone();

    // -- Resolve the destination name --------------------------------------
    let mut skipped = false;
    let final_name = if same_store {
        // Duplicates inside one workspace always disambiguate.
        unique_copy_name(&original_name, &|candidate| {
            dst.find_collection_id_by_name(candidate)
        })?
    } else {
        match conflict {
            TransferConflict::Skip => {
                if dst.find_collection_id_by_name(&original_name)?.is_some() {
                    skipped = true;
                }
                original_name.clone()
            }
            TransferConflict::Rename => {
                if dst.find_collection_id_by_name(&original_name)?.is_some() {
                    unique_copy_name(&original_name, &|candidate| {
                        dst.find_collection_id_by_name(candidate)
                    })?
                } else {
                    original_name.clone()
                }
            }
            TransferConflict::Replace => original_name.clone(),
        }
    };
    if skipped {
        return Ok(CollectionTransferReport {
            collection_id: collection_id.to_string(),
            collection_name: original_name,
            folders_copied: 0,
            requests_copied: 0,
            secrets_migrated: 0,
            skipped: true,
        });
    }

    // -- Re-id the tree with fresh UUIDs -----------------------------------
    let mut collection = tree.collection.clone();
    let new_collection_id = Uuid::new_v4().to_string();
    collection.id = new_collection_id.clone();
    collection.name = final_name;
    collection.updated_at = Utc::now();

    let mut folders = tree.folders.clone();
    let original_folder_ids: HashSet<String> =
        folders.iter().map(|folder| folder.id.clone()).collect();
    let original_parents: Vec<Option<String>> = folders
        .iter()
        .map(|folder| folder.parent_folder_id.clone())
        .collect();
    let mut folder_id_map: HashMap<String, String> = HashMap::new();
    for folder in folders.iter_mut() {
        let new_id = Uuid::new_v4().to_string();
        let old_id = std::mem::replace(&mut folder.id, new_id);
        folder_id_map.insert(old_id, folder.id.clone());
        folder.collection_id = new_collection_id.clone();
    }
    for (index, folder) in folders.iter_mut().enumerate() {
        folder.parent_folder_id = original_parents[index]
            .as_ref()
            .filter(|parent| original_folder_ids.contains(*parent))
            .and_then(|parent| folder_id_map.get(parent).cloned());
    }
    sort_folders_topologically(&mut folders);

    let mut requests = tree.requests.clone();
    let mut request_pairs: Vec<(String, String)> = Vec::with_capacity(requests.len());
    for request in requests.iter_mut() {
        let new_id = Uuid::new_v4().to_string();
        let old_id = std::mem::replace(&mut request.id, new_id);
        request_pairs.push((old_id, request.id.clone()));
        request.collection_id = new_collection_id.clone();
        request.folder_id = request
            .folder_id
            .take()
            .and_then(|folder| folder_id_map.get(&folder).cloned());
    }

    // Owner id pairs for OAuth2 runtime-token vault migration.
    let mut owner_pairs: Vec<(&'static str, String, String)> =
        Vec::with_capacity(1 + folder_id_map.len() + request_pairs.len());
    owner_pairs.push((
        "collection",
        tree.collection.id.clone(),
        new_collection_id.clone(),
    ));
    for (old_id, new_id) in &folder_id_map {
        owner_pairs.push(("folder", old_id.clone(), new_id.clone()));
    }
    for (old_id, new_id) in &request_pairs {
        owner_pairs.push(("request", old_id.clone(), new_id.clone()));
    }

    // -- Count the secret material the destination will re-vault ------------
    let mut secrets_migrated = count_variable_secrets(&collection.variables);
    secrets_migrated += count_auth_secrets(&collection.auth);
    for folder in &folders {
        secrets_migrated += count_auth_secrets(&folder.auth);
    }
    for request in &requests {
        secrets_migrated += count_auth_secrets(&request.auth);
    }

    // -- Write the destination atomically ----------------------------------
    let inserted = write_transferred_collection(dst, &collection, &folders, &requests, src, &owner_pairs);
    let oauth_copied = match inserted {
        Ok(copied) => copied,
        Err(err) => {
            // Roll the partially written destination tree back; the source is
            // never touched on failure.
            let _ = dst.delete_collection(&new_collection_id);
            return Err(err);
        }
    };
    secrets_migrated += oauth_copied;

    // -- Replace cleanup: only after every new write succeeded --------------
    if !same_store && conflict == TransferConflict::Replace {
        for existing in dst
            .list_collections()?
            .into_iter()
            .filter(|existing| {
                existing.id != new_collection_id
                    && existing.name.eq_ignore_ascii_case(&original_name)
            })
        {
            dst.delete_collection(&existing.id)?;
        }
    }

    // -- Source cleanup on Move: only now -----------------------------------
    if mode == TransferMode::Move {
        src.delete_collection(collection_id)?;
    }

    Ok(CollectionTransferReport {
        collection_id: collection_id.to_string(),
        collection_name: original_name,
        folders_copied: folders.len(),
        requests_copied: requests.len(),
        secrets_migrated,
        skipped: false,
    })
}

/// Transfers one environment from `src` to `dst`.
///
/// A workspace `Globals` environment can never be moved; duplicating it
/// produces a plain named environment (`is_globals = false`) with a unique
/// copy name in the destination.
///
/// # Errors
///
/// Returns [`ApiError::Validation`] for a same-store `Move` and for moving a
/// `Globals` environment, [`ApiError::NotFound`] when the source environment
/// does not exist, [`ApiError::Conflict`] when no unique copy name can be
/// derived, and storage/secret errors when the destination write fails.
pub fn transfer_environment(
    src: &ApiStore,
    dst: &ApiStore,
    env_id: &str,
    mode: TransferMode,
    conflict: TransferConflict,
) -> Result<EnvironmentTransferReport> {
    let same_store = is_same_store(src, dst);
    if same_store && mode == TransferMode::Move {
        return Err(ApiError::Validation(
            "cannot move to the same workspace".into(),
        ));
    }

    // Hydrated read: secret variable values are resolved from the source vault.
    let (source, resolved) = src.get_environment_with_secrets(env_id)?;
    let original_name = source.name.clone();

    if source.is_globals && mode == TransferMode::Move {
        return Err(ApiError::Validation(
            "cannot move workspace Globals environment; duplicate it instead".into(),
        ));
    }

    // -- Resolve the destination name --------------------------------------
    let mut skipped = false;
    let final_name = if source.is_globals {
        // A duplicated Globals always gets a disambiguated copy name: the
        // destination keeps at most one "Globals" row and the copy is a plain
        // environment, so it must not masquerade as the workspace globals.
        unique_copy_name(&original_name, &|candidate| {
            dst.find_environment_id_by_name(candidate)
        })?
    } else if same_store {
        unique_copy_name(&original_name, &|candidate| {
            dst.find_environment_id_by_name(candidate)
        })?
    } else {
        match conflict {
            TransferConflict::Skip => {
                if dst.find_environment_id_by_name(&original_name)?.is_some() {
                    skipped = true;
                }
                original_name.clone()
            }
            TransferConflict::Rename => {
                if dst.find_environment_id_by_name(&original_name)?.is_some() {
                    unique_copy_name(&original_name, &|candidate| {
                        dst.find_environment_id_by_name(candidate)
                    })?
                } else {
                    original_name.clone()
                }
            }
            TransferConflict::Replace => original_name.clone(),
        }
    };
    if skipped {
        return Ok(EnvironmentTransferReport {
            environment_id: env_id.to_string(),
            environment_name: original_name,
            variables_copied: 0,
            secrets_migrated: 0,
            skipped: true,
        });
    }

    // -- Re-id the environment with a fresh UUID ----------------------------
    let mut environment = source.clone();
    let new_env_id = Uuid::new_v4().to_string();
    environment.id = new_env_id.clone();
    environment.name = final_name;
    // A workspace owns exactly one Globals row: every transferred copy —
    // including a duplicated Globals — is a plain named environment.
    environment.is_globals = false;
    environment.updated_at = Utc::now();

    let mut secrets_migrated = 0usize;
    for var in environment.variables.iter_mut() {
        if var.secret {
            if let Some(value) = resolved.get(&var.key) {
                var.value = value.clone();
                if !value.is_empty() && !is_template_reference(value) {
                    secrets_migrated += 1;
                }
            } else {
                // The source vault no longer holds this variable; never carry
                // a dangling reference into the destination.
                var.value.clear();
            }
            var.initial_value = None;
        }
        var.vault_ref = None;
    }
    let variables_copied = environment.variables.len();

    dst.upsert_environment(&environment)?;

    // -- Replace cleanup: only after the new write succeeded ----------------
    if !same_store && conflict == TransferConflict::Replace {
        for existing in dst
            .list_environments()?
            .into_iter()
            .filter(|existing| {
                !existing.is_globals
                    && existing.id != new_env_id
                    && existing.name.eq_ignore_ascii_case(&original_name)
            })
        {
            dst.delete_environment(&existing.id)?;
        }
    }

    // -- Source cleanup on Move: only now -----------------------------------
    if mode == TransferMode::Move {
        src.delete_environment(env_id)?;
    }

    Ok(EnvironmentTransferReport {
        environment_id: env_id.to_string(),
        environment_name: original_name,
        variables_copied,
        secrets_migrated,
        skipped: false,
    })
}

/// `true` when `src` and `dst` are the same store instance or the same
/// database file (compared via canonical paths), so a `Move` would delete
/// what it just wrote. Two distinct in-memory stores are never "the same".
fn is_same_store(src: &ApiStore, dst: &ApiStore) -> bool {
    if std::ptr::eq(src, dst) {
        return true;
    }
    match (src.path(), dst.path()) {
        (Some(src_path), Some(dst_path)) => {
            if src_path == dst_path {
                return true;
            }
            match (src_path.canonicalize(), dst_path.canonicalize()) {
                (Ok(src_canonical), Ok(dst_canonical)) => src_canonical == dst_canonical,
                _ => false,
            }
        }
        _ => false,
    }
}

/// Returns `"<name> (Copy)"`, `"<name> (Copy 2)"`, ... for the first name the
/// `taken` probe reports as unused.
fn unique_copy_name(
    name: &str,
    taken: &dyn Fn(&str) -> Result<Option<String>>,
) -> Result<String> {
    for n in 1..10_000u32 {
        let candidate = if n == 1 {
            format!("{name} (Copy)")
        } else {
            format!("{name} (Copy {n})")
        };
        if taken(&candidate)?.is_none() {
            return Ok(candidate);
        }
    }
    Err(ApiError::Conflict(format!(
        "could not derive a unique copy name for '{name}'"
    )))
}

/// Orders folders so every parent precedes its children (required by the
/// self-referencing `parent_folder_id` foreign key during insertion).
/// Cycles cannot exist in stored data (the foreign key forbids them); any
/// remnant is appended defensively in input order.
fn sort_folders_topologically(folders: &mut Vec<Folder>) {
    let mut ordered: Vec<Folder> = Vec::with_capacity(folders.len());
    let mut placed: HashSet<String> = HashSet::new();
    let mut remaining: Vec<Folder> = std::mem::take(folders);
    while !remaining.is_empty() {
        let mut progressed = false;
        let mut deferred = Vec::new();
        for folder in remaining {
            if folder
                .parent_folder_id
                .as_ref()
                .is_none_or(|parent| placed.contains(parent))
            {
                placed.insert(folder.id.clone());
                ordered.push(folder);
                progressed = true;
            } else {
                deferred.push(folder);
            }
        }
        remaining = deferred;
        if !progressed {
            break;
        }
    }
    ordered.append(&mut remaining);
    *folders = ordered;
}

/// Writes the transferred collection into `dst`: the collection, its folders
/// (topologically ordered) and its requests, then copies OAuth2 access/refresh
/// token material into the destination vault under the new owners' canonical
/// keys. Any failure leaves the rollback to the caller.
fn write_transferred_collection(
    dst: &ApiStore,
    collection: &Collection,
    folders: &[Folder],
    requests: &[ApiRequestSpec],
    src: &ApiStore,
    owner_pairs: &[(&'static str, String, String)],
) -> Result<usize> {
    let mut oauth_copied = 0usize;
    dst.upsert_collection(collection)?;
    for folder in folders {
        dst.upsert_folder(folder)?;
    }
    for request in requests {
        dst.upsert_request(request)?;
    }
    for (scope, old_owner, new_owner) in owner_pairs {
        oauth_copied += copy_oauth2_runtime_tokens(src, dst, scope, old_owner, new_owner)?;
    }
    Ok(oauth_copied)
}

/// Copies OAuth2 access/refresh token material from the source vault to the
/// destination vault under the new owner's canonical keys. The token values
/// never live inside the [`AuthConfig`] struct (only vault references do), so
/// this store-to-store copy is the only way to migrate them without touching
/// SQLite.
fn copy_oauth2_runtime_tokens(
    src: &ApiStore,
    dst: &ApiStore,
    scope: &str,
    old_owner: &str,
    new_owner: &str,
) -> Result<usize> {
    let mut copied = 0usize;
    for field in ["access_token", "refresh_token"] {
        let old_key = vault_key_auth_field(scope, old_owner, field);
        let Some(value) = src.resolve_secret(&old_key)? else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let new_key = vault_key_auth_field(scope, new_owner, field);
        dst.secret_store()
            .set_secret(&new_key, &SecretString::new(value.expose().to_string()))
            .map_err(|err| ApiError::Secret(err.to_string()))?;
        copied += 1;
    }
    Ok(copied)
}

/// Number of secret variables holding real (non-template) material.
fn count_variable_secrets(vars: &[EnvVariable]) -> usize {
    vars.iter()
        .filter(|var| var.secret && has_secret_material(&var.value))
        .count()
}

/// `true` for a non-empty value that is not a pure `{{...}}` template
/// reference (templates name a variable instead of holding secret material).
fn has_secret_material(value: &str) -> bool {
    !value.is_empty() && !is_template_reference(value)
}

/// Number of [`AuthConfig`] secret fields currently holding material, matching
/// the fields [`crate::store`]'s sanitizers vault on write. OAuth2 access and
/// refresh tokens are counted by the vault-copy step, not here.
fn count_auth_secrets(auth: &AuthConfig) -> usize {
    match auth {
        AuthConfig::Inherit | AuthConfig::NoAuth => 0,
        AuthConfig::Bearer { token, .. } => usize::from(has_secret_material(token)),
        AuthConfig::Basic { password, .. } => usize::from(has_secret_material(password)),
        AuthConfig::ApiKey { value, .. } => usize::from(has_secret_material(value)),
        AuthConfig::Digest { password, .. } => usize::from(has_secret_material(password)),
        AuthConfig::AwsSigV4 {
            secret_access_key,
            session_token,
            ..
        } => {
            usize::from(has_secret_material(secret_access_key))
                + session_token
                    .as_deref()
                    .map_or(0, |token| usize::from(has_secret_material(token)))
        }
        AuthConfig::OAuth2 { client_secret, .. } => usize::from(has_secret_material(client_secret)),
    }
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use qdx_core::{MemorySecretStore, QdxError, SecretStore, WorkspaceKind, WorkspacePaths};
    use tempfile::TempDir;

    use super::*;
    use crate::model::{
        CollectionTree, Environment, OAuth2GrantType, vault_key_collection_var, vault_key_env_var,
    };

    const COL_VAR_SECRET: &str = "hunter2-col-var";
    const COL_BEARER_SECRET: &str = "tok-col-bearer-123";
    const FOLDER_BASIC_SECRET: &str = "pw-folder-basic-9";
    const FOLDER_L3_SECRET: &str = "tok-folder-l3-raw";
    const REQUEST_KEY_SECRET: &str = "sk-request-apikey-77";
    const OAUTH_CLIENT_SECRET: &str = "oauth-client-secret-1";
    const OAUTH_ACCESS: &str = "oauth-access-token-555";
    const OAUTH_REFRESH: &str = "oauth-refresh-token-666";
    const ENV_SECRET: &str = "sk-env-42";
    const GLOBALS_SECRET: &str = "gtok-globals-11";

    /// One local workspace with its own workspace.db and `ws:<id>:` secret
    /// namespace, remembering its state dir for raw-byte inspection.
    struct TestWorkspace {
        state_dir: PathBuf,
        store: ApiStore,
    }

    impl TestWorkspace {
        fn db_bytes(&self) -> Vec<u8> {
            let mut bytes =
                fs::read(self.state_dir.join("workspace.db")).expect("read workspace.db");
            for suffix in ["-wal", "-shm"] {
                let sidecar = self.state_dir.join(format!("workspace.db{suffix}"));
                if sidecar.exists() {
                    bytes.extend(fs::read(&sidecar).expect("read sidecar"));
                }
            }
            bytes
        }
    }

    fn workspace_paths(root: &Path, id: &str) -> WorkspacePaths {
        let state = root.join("workspaces").join(id);
        WorkspacePaths {
            workspace_id: id.to_string(),
            kind: WorkspaceKind::Local,
            root_config_dir: root.to_path_buf(),
            state_dir: Some(state.clone()),
            definitions_dir: Some(state),
        }
    }

    fn open_workspace(root: &Path, id: &str, secrets: Arc<dyn SecretStore>) -> TestWorkspace {
        let state_dir = root.join("workspaces").join(id);
        let store =
            ApiStore::open_for_workspace(&workspace_paths(root, id), secrets).expect("open workspace");
        TestWorkspace { state_dir, store }
    }

    /// Two independent local workspaces ("ws-a" and "ws-b") sharing one root
    /// memory vault.
    fn two_workspaces() -> (TempDir, TestWorkspace, TestWorkspace) {
        let dir = TempDir::new().expect("tempdir");
        let root: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let a = open_workspace(dir.path(), "ws-a", root.clone());
        let b = open_workspace(dir.path(), "ws-b", root);
        (dir, a, b)
    }

    fn assert_no_plaintext(bytes: &[u8], secrets: &[&str]) {
        for secret in secrets {
            assert!(
                !bytes
                    .windows(secret.len())
                    .any(|window| window == secret.as_bytes()),
                "destination database leaked plaintext secret: {secret}"
            );
        }
    }

    fn secret_var(key: &str, value: &str) -> EnvVariable {
        EnvVariable {
            key: key.to_string(),
            value: value.to_string(),
            initial_value: None,
            enabled: true,
            secret: true,
            vault_ref: None,
            description: None,
        }
    }

    /// Builds the transfer fixture in `ws`:
    /// - one collection "Payments" with a secret variable + Bearer auth,
    /// - a 3-level nested folder tree L1 → L2 → L3 (folder auth with real
    ///   material on L1/L3, a pure template token on L2),
    /// - a root-level request (ApiKey auth) and a request inside L3 (OAuth2
    ///   auth whose runtime tokens are seeded into the vault),
    /// - one environment "staging" with a secret and a plain variable.
    ///
    /// Returns `(collection_id, environment_id)`.
    fn seed_fixture(ws: &TestWorkspace) -> (String, String) {
        let store = &ws.store;
        let mut collection = Collection::default();
        collection.name = "Payments".into();
        collection
            .variables
            .push(secret_var("DB_PASSWORD", COL_VAR_SECRET));
        collection.auth = AuthConfig::Bearer {
            token: COL_BEARER_SECRET.into(),
            vault_ref: None,
        };
        store.upsert_collection(&collection).expect("upsert collection");

        let l1 = Folder {
            collection_id: collection.id.clone(),
            name: "L1".into(),
            auth: AuthConfig::Basic {
                username: "alice".into(),
                password: FOLDER_BASIC_SECRET.into(),
                vault_ref: None,
            },
            ..Folder::default()
        };
        let l2 = Folder {
            collection_id: collection.id.clone(),
            parent_folder_id: Some(l1.id.clone()),
            name: "L2".into(),
            auth: AuthConfig::Bearer {
                token: "{{folder_token}}".into(),
                vault_ref: None,
            },
            ..Folder::default()
        };
        let l3 = Folder {
            collection_id: collection.id.clone(),
            parent_folder_id: Some(l2.id.clone()),
            name: "L3".into(),
            auth: AuthConfig::Bearer {
                token: FOLDER_L3_SECRET.into(),
                vault_ref: None,
            },
            ..Folder::default()
        };
        store.upsert_folder(&l1).expect("upsert L1");
        store.upsert_folder(&l2).expect("upsert L2");
        store.upsert_folder(&l3).expect("upsert L3");

        let mut root_request = ApiRequestSpec::default();
        root_request.collection_id = collection.id.clone();
        root_request.name = "Root request".into();
        root_request.auth = AuthConfig::ApiKey {
            key: "X-Key".into(),
            value: REQUEST_KEY_SECRET.into(),
            location: crate::model::ApiKeyLocation::Header,
            vault_ref: None,
        };
        store.upsert_request(&root_request).expect("upsert request");

        let mut oauth_request = ApiRequestSpec::default();
        oauth_request.collection_id = collection.id.clone();
        oauth_request.folder_id = Some(l3.id.clone());
        oauth_request.name = "OAuth request".into();
        oauth_request.auth = AuthConfig::OAuth2 {
            grant_type: OAuth2GrantType::ClientCredentials,
            auth_url: None,
            token_url: "https://auth.example.com/token".into(),
            client_id: "client".into(),
            client_secret: OAUTH_CLIENT_SECRET.into(),
            scope: None,
            audience: None,
            redirect_port: None,
            client_secret_vault_ref: None,
            access_token_vault_ref: None,
            refresh_token_vault_ref: None,
        };
        store.upsert_request(&oauth_request).expect("upsert oauth request");
        // Seed runtime token material into the source vault, exactly as an
        // OAuth flow would after storing the request.
        for (field, value) in [("access_token", OAUTH_ACCESS), ("refresh_token", OAUTH_REFRESH)] {
            store
                .secret_store()
                .set_secret(
                    &vault_key_auth_field("request", &oauth_request.id, field),
                    &SecretString::new(value),
                )
                .expect("seed oauth token");
        }

        let mut env = Environment::default();
        env.name = "staging".into();
        env.variables.push(secret_var("API_KEY", ENV_SECRET));
        env.variables.push(EnvVariable::plain("region", "eu-west-1"));
        store.upsert_environment(&env).expect("upsert env");

        (collection.id.to_string(), env.id.to_string())
    }

    fn find_collection(store: &ApiStore, name: &str) -> Collection {
        store
            .list_collections()
            .expect("list collections")
            .into_iter()
            .find(|collection| collection.name == name)
            .unwrap_or_else(|| panic!("no collection named {name}"))
    }

    /// Source vault keys that `seed_fixture` material ends up under.
    fn fixture_vault_keys(ws: &TestWorkspace, col_id: &str, tree: &CollectionTree) -> Vec<String> {
        let mut keys = vec![
            vault_key_collection_var(col_id, "DB_PASSWORD"),
            vault_key_auth_field("collection", col_id, "token"),
        ];
        for folder in &tree.folders {
            keys.push(vault_key_auth_field("folder", &folder.id, "password"));
            keys.push(vault_key_auth_field("folder", &folder.id, "token"));
        }
        for request in &tree.requests {
            keys.push(vault_key_auth_field("request", &request.id, "value"));
            keys.push(vault_key_auth_field("request", &request.id, "client_secret"));
            keys.push(vault_key_auth_field("request", &request.id, "access_token"));
            keys.push(vault_key_auth_field("request", &request.id, "refresh_token"));
        }
        keys.retain(|key| {
            ws.store
                .resolve_secret(key)
                .expect("vault read")
                .is_some()
        });
        keys
    }

    // -- Collection transfer -------------------------------------------------

    #[test]
    fn transfer_collection_move_re_ids_migrates_secrets_and_cleans_source() {
        let (_dir, a, b) = two_workspaces();
        let (col_id, _env_id) = seed_fixture(&a);
        let src_col = a.store.get_collection(&col_id).expect("src collection");
        let src_tree = a.store.get_collection_tree(&col_id).expect("src tree");
        let src_vault_keys = fixture_vault_keys(&a, &col_id, &src_tree);
        assert!(!src_vault_keys.is_empty());

        let report = transfer_collection(
            &a.store,
            &b.store,
            &col_id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect("move collection");
        assert_eq!(report.collection_id, col_id);
        assert_eq!(report.collection_name, "Payments");
        assert_eq!(report.folders_copied, 3);
        assert_eq!(report.requests_copied, 2);
        assert!(!report.skipped);
        // Collection var + collection bearer + folder L1 basic + folder L3
        // bearer + request apikey + OAuth2 client secret + access + refresh.
        assert_eq!(report.secrets_migrated, 8);

        // Source is gone; destination carries a fresh collection id.
        assert!(a.store.list_collections().expect("src collections").is_empty());
        assert!(a.store.list_folders().expect("src folders").is_empty());
        assert!(a.store.list_requests().expect("src requests").is_empty());
        let dst_col = find_collection(&b.store, "Payments");
        assert_ne!(dst_col.id, src_col.id);

        // Fresh ids everywhere; references remapped; nesting preserved.
        let dst_tree = b.store.get_collection_tree(&dst_col.id).expect("dst tree");
        assert_eq!(dst_tree.folders.len(), 3);
        assert_eq!(dst_tree.requests.len(), 2);
        let dst_folder = |name: &str| -> Folder {
            dst_tree
                .folders
                .iter()
                .find(|folder| folder.name == name)
                .expect("folder")
                .clone()
        };
        let l1 = dst_folder("L1");
        let l2 = dst_folder("L2");
        let l3 = dst_folder("L3");
        for (folder, src_folder) in [
            (&l1, &src_tree.folders[0]),
            (&l2, &src_tree.folders[1]),
            (&l3, &src_tree.folders[2]),
        ] {
            assert_ne!(folder.id, src_folder.id, "fresh folder ids");
            assert_eq!(folder.collection_id, dst_col.id);
            assert!(src_vault_keys.iter().all(|key| !key.contains(&folder.id)));
        }
        assert_eq!(l1.parent_folder_id, None);
        assert_eq!(l2.parent_folder_id.as_deref(), Some(l1.id.as_str()));
        assert_eq!(l3.parent_folder_id.as_deref(), Some(l2.id.as_str()));
        for request in &dst_tree.requests {
            let src_request = src_tree
                .requests
                .iter()
                .find(|src| src.name == request.name)
                .expect("src request");
            assert_ne!(request.id, src_request.id, "fresh request ids");
            assert_eq!(request.collection_id, dst_col.id);
        }
        let dst_oauth = dst_tree
            .requests
            .iter()
            .find(|request| request.name == "OAuth request")
            .expect("oauth request");
        assert_eq!(dst_oauth.folder_id.as_deref(), Some(l3.id.as_str()));

        // Secrets resolve from the destination's scoped vault under new keys.
        let dst_var = &dst_col
            .variables
            .iter()
            .find(|var| var.key == "DB_PASSWORD")
            .expect("dst var");
        assert_eq!(dst_var.value, "");
        assert_eq!(
            b.store
                .resolve_secret(dst_var.vault_ref.as_deref().expect("vault ref"))
                .expect("vault read")
                .expect("secret")
                .expose(),
            COL_VAR_SECRET
        );
        assert!(matches!(
            &dst_col.auth,
            AuthConfig::Bearer { token, vault_ref }
                if token.is_empty() && vault_ref.is_some()
        ));
        assert!(matches!(
            &l1.auth,
            AuthConfig::Basic { password, vault_ref, .. }
                if password.is_empty() && vault_ref.is_some()
        ));
        // The L2 template token stays inline without touching the vault.
        assert!(matches!(
            &l2.auth,
            AuthConfig::Bearer { token, vault_ref }
                if token == "{{folder_token}}" && vault_ref.is_none()
        ));
        assert!(matches!(
            &dst_oauth.auth,
            AuthConfig::OAuth2 { client_secret, client_secret_vault_ref, access_token_vault_ref, refresh_token_vault_ref, .. }
                if client_secret.is_empty()
                    && client_secret_vault_ref.is_some()
                    && access_token_vault_ref.as_deref()
                        == Some(vault_key_auth_field("request", &dst_oauth.id, "access_token").as_str())
                    && refresh_token_vault_ref.as_deref()
                        == Some(vault_key_auth_field("request", &dst_oauth.id, "refresh_token").as_str())
        ));
        for (field, expected) in [("access_token", OAUTH_ACCESS), ("refresh_token", OAUTH_REFRESH)] {
            assert_eq!(
                b.store
                    .resolve_secret(&vault_key_auth_field("request", &dst_oauth.id, field))
                    .expect("vault read")
                    .expect("runtime token")
                    .expose(),
                expected,
                "oauth {field} migrated under the new owner id"
            );
        }

        // Source vault keys are deleted on Move.
        for key in &src_vault_keys {
            assert!(
                a.store.resolve_secret(key).expect("vault read").is_none(),
                "source vault key {key} must be deleted on move"
            );
        }

        // The environment was not part of the collection transfer.
        assert_eq!(a.store.list_environments().expect("src envs").len(), 1);

        // Raw destination database bytes hold zero plaintext secrets.
        let bytes = b.db_bytes();
        assert_no_plaintext(
            &bytes,
            &[
                COL_VAR_SECRET,
                COL_BEARER_SECRET,
                FOLDER_BASIC_SECRET,
                FOLDER_L3_SECRET,
                REQUEST_KEY_SECRET,
                OAUTH_CLIENT_SECRET,
                OAUTH_ACCESS,
                OAUTH_REFRESH,
                ENV_SECRET,
                GLOBALS_SECRET,
            ],
        );
    }

    #[test]
    fn transfer_collection_duplicate_preserves_source_and_vault() {
        let (_dir, a, b) = two_workspaces();
        let (col_id, _) = seed_fixture(&a);

        let report = transfer_collection(
            &a.store,
            &b.store,
            &col_id,
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .expect("duplicate collection");
        assert!(!report.skipped);

        // Source untouched: collection, tree and vault keys all intact.
        assert_eq!(a.store.list_collections().expect("src").len(), 1);
        assert!(a.store.get_collection_tree(&col_id).is_ok());
        assert!(
            a.store
                .resolve_secret(&vault_key_collection_var(&col_id, "DB_PASSWORD"))
                .expect("vault read")
                .is_some(),
            "source vault key preserved on duplicate"
        );

        // Destination copy resolves the same material under its own keys.
        let dst_col = find_collection(&b.store, "Payments");
        assert_ne!(dst_col.id, col_id);
        let dst_var = &dst_col.variables[0];
        assert_eq!(dst_var.value, "");
        assert_eq!(
            b.store
                .resolve_secret(dst_var.vault_ref.as_deref().expect("dst vault ref"))
                .expect("vault read")
                .expect("secret")
                .expose(),
            COL_VAR_SECRET
        );

        let bytes = b.db_bytes();
        assert_no_plaintext(&bytes, &[COL_VAR_SECRET, COL_BEARER_SECRET]);
    }

    #[test]
    fn transfer_collection_same_store_move_rejected_duplicate_renames() {
        let (_dir, a, _b) = two_workspaces();
        let (col_id, _) = seed_fixture(&a);

        let err = transfer_collection(
            &a.store,
            &a.store,
            &col_id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect_err("same-store move must be rejected");
        assert!(matches!(err, ApiError::Validation(_)), "{err}");
        assert!(err.to_string().contains("cannot move to the same workspace"));
        assert_eq!(a.store.list_collections().expect("list").len(), 1);

        // Duplicate works inside one workspace and always disambiguates,
        // regardless of the conflict mode.
        let first = transfer_collection(
            &a.store,
            &a.store,
            &col_id,
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .expect("duplicate 1");
        assert_eq!(first.collection_name, "Payments");
        assert_eq!(find_collection(&a.store, "Payments (Copy)").name, "Payments (Copy)");

        let second = transfer_collection(
            &a.store,
            &a.store,
            &col_id,
            TransferMode::Duplicate,
            TransferConflict::Skip,
        )
        .expect("duplicate 2 ignores the conflict mode");
        assert_eq!(second.collection_name, "Payments");
        assert_eq!(find_collection(&a.store, "Payments (Copy 2)").name, "Payments (Copy 2)");
        assert_eq!(a.store.list_collections().expect("list").len(), 3);
    }

    #[test]
    fn transfer_collection_conflict_modes() {
        let (_dir, a, b) = two_workspaces();
        let (col_id, _) = seed_fixture(&a);

        // Pre-existing conflicting collection in the destination.
        let mut existing = Collection::default();
        existing.name = "Payments".into();
        let existing_marker = ApiRequestSpec {
            collection_id: existing.id.clone(),
            name: "Old marker".into(),
            ..ApiRequestSpec::default()
        };
        b.store.upsert_collection(&existing).expect("seed dst");
        b.store
            .upsert_request(&existing_marker)
            .expect("seed dst request");

        // Skip: nothing changes anywhere.
        let report = transfer_collection(
            &a.store,
            &b.store,
            &col_id,
            TransferMode::Move,
            TransferConflict::Skip,
        )
        .expect("skip transfer");
        assert!(report.skipped);
        assert_eq!(report.folders_copied, 0);
        assert_eq!(report.requests_copied, 0);
        assert_eq!(b.store.list_collections().expect("dst").len(), 1);
        assert_eq!(
            b.store.get_request(&existing_marker.id).expect("kept").name,
            "Old marker"
        );
        assert_eq!(a.store.list_collections().expect("src kept").len(), 1);

        // Rename: the copy lands under a unique name.
        let report = transfer_collection(
            &a.store,
            &b.store,
            &col_id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect("rename transfer");
        assert!(!report.skipped);
        assert_eq!(find_collection(&b.store, "Payments (Copy)").name, "Payments (Copy)");
        assert_eq!(b.store.list_collections().expect("dst").len(), 2);

        // Replace: the new tree is written first, then the old one deleted.
        // (The previous step moved the source away, so re-seed a fresh source
        // copy with the same name.)
        let (col_id, _) = seed_fixture(&a);
        let report = transfer_collection(
            &a.store,
            &b.store,
            &col_id,
            TransferMode::Move,
            TransferConflict::Replace,
        )
        .expect("replace transfer");
        assert!(!report.skipped);
        let listed = b.store.list_collections().expect("dst");
        assert_eq!(listed.len(), 2, "the renamed copy remains, the old clashing collection is replaced");
        let replaced = &listed
            .iter()
            .find(|collection| collection.name == "Payments")
            .expect("replaced collection");
        assert_ne!(replaced.id, existing.id);
        let tree = b.store.get_collection_tree(&replaced.id).expect("tree");
        assert_eq!(tree.requests.len(), 2, "replaced content comes from the source");
        assert!(tree.requests.iter().all(|request| request.name != "Old marker"));
        assert!(a.store.list_collections().expect("src emptied by move").is_empty());
    }

    /// A destination vault wrapper that fails the Nth `set_secret` call, used
    /// to exercise the atomic rollback path deterministically.
    struct FailOnNthSet {
        inner: MemorySecretStore,
        fail_on: usize,
        calls: AtomicUsize,
    }

    impl FailOnNthSet {
        fn new(fail_on: usize) -> Self {
            Self {
                inner: MemorySecretStore::new(),
                fail_on,
                calls: AtomicUsize::new(0),
            }
        }
    }

    impl SecretStore for FailOnNthSet {
        fn set_secret(&self, key: &str, value: &SecretString) -> qdx_core::Result<()> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
            if call == self.fail_on {
                return Err(QdxError::Config(format!(
                    "injected vault failure on write #{call}"
                )));
            }
            self.inner.set_secret(key, value)
        }

        fn get_secret(&self, key: &str) -> qdx_core::Result<Option<SecretString>> {
            self.inner.get_secret(key)
        }

        fn delete_secret(&self, key: &str) -> qdx_core::Result<()> {
            self.inner.delete_secret(key)
        }
    }

    #[test]
    fn transfer_collection_rolls_back_destination_and_keeps_source_on_failure() {
        let dir = TempDir::new().expect("tempdir");
        let src_root: Arc<dyn SecretStore> = Arc::new(MemorySecretStore::new());
        let dst_root = Arc::new(FailOnNthSet::new(3));
        let a = open_workspace(dir.path(), "ws-a", src_root.clone());
        let b = open_workspace(dir.path(), "ws-b", dst_root.clone());
        let (col_id, _) = seed_fixture(&a);
        // Destination vault write order: #1 collection var, #2 collection
        // bearer, #3 folder L1 basic password (fails). L2 carries only a
        // template token (no write), L3's bearer would have been #4.
        let src_vault_keys = {
            let tree = a.store.get_collection_tree(&col_id).expect("src tree");
            fixture_vault_keys(&a, &col_id, &tree)
        };

        let err = transfer_collection(
            &a.store,
            &b.store,
            &col_id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect_err("destination failure must abort the transfer");
        assert!(matches!(err, ApiError::Secret(_)), "{err}");
        assert!(err.to_string().contains("injected vault failure"));

        // Destination rolled back to empty; source fully intact.
        assert!(b.store.list_collections().expect("dst collections").is_empty());
        assert!(b.store.list_folders().expect("dst folders").is_empty());
        assert!(b.store.list_requests().expect("dst requests").is_empty());

        let src_tree = a.store.get_collection_tree(&col_id).expect("src intact");
        assert_eq!(src_tree.folders.len(), 3);
        assert_eq!(src_tree.requests.len(), 2);
        for key in &src_vault_keys {
            assert!(
                a.store.resolve_secret(key).expect("vault read").is_some(),
                "source vault key {key} must survive a failed transfer"
            );
        }
    }

    // -- Environment transfer -------------------------------------------------

    #[test]
    fn transfer_environment_move_and_duplicate_migrate_secrets() {
        let (_dir, a, b) = two_workspaces();
        let (_col_id, env_id) = seed_fixture(&a);
        let src_key = vault_key_env_var(&env_id, "API_KEY");

        // -- Move --
        let report = transfer_environment(
            &a.store,
            &b.store,
            &env_id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect("move env");
        assert_eq!(report.environment_id, env_id);
        assert_eq!(report.environment_name, "staging");
        assert_eq!(report.variables_copied, 2);
        assert_eq!(report.secrets_migrated, 1);
        assert!(!report.skipped);

        assert!(a.store.list_environments().expect("src envs").is_empty());
        assert!(
            a.store.resolve_secret(&src_key).expect("vault read").is_none(),
            "source env vault key deleted on move"
        );
        let dst_envs = b.store.list_environments().expect("dst envs");
        assert_eq!(dst_envs.len(), 1);
        let dst_env = &dst_envs[0];
        assert_ne!(dst_env.id, env_id);
        assert_eq!(dst_env.name, "staging");
        assert!(!dst_env.is_globals);
        assert_eq!(dst_env.variables.len(), 2);
        let dst_secret = dst_env
            .variables
            .iter()
            .find(|var| var.key == "API_KEY")
            .expect("secret var");
        assert_eq!(dst_secret.value, "");
        assert_eq!(
            b.store
                .resolve_secret(dst_secret.vault_ref.as_deref().expect("vault ref"))
                .expect("vault read")
                .expect("secret")
                .expose(),
            ENV_SECRET
        );
        let dst_plain = dst_env
            .variables
            .iter()
            .find(|var| var.key == "region")
            .expect("plain var");
        assert_eq!(dst_plain.value, "eu-west-1");

        let bytes = b.db_bytes();
        assert_no_plaintext(&bytes, &[ENV_SECRET, GLOBALS_SECRET]);

        // -- Duplicate (source preserved). The destination already holds a
        // "staging" from the move above, so Rename disambiguates the copy.
        let (_col_id, env_id) = seed_fixture(&a);
        let report = transfer_environment(
            &a.store,
            &b.store,
            &env_id,
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .expect("duplicate env");
        assert!(!report.skipped);
        assert_eq!(report.secrets_migrated, 1);
        assert_eq!(a.store.list_environments().expect("src kept").len(), 1);
        assert!(
            a.store
                .resolve_secret(&vault_key_env_var(&env_id, "API_KEY"))
                .expect("vault read")
                .is_some(),
            "source env vault key preserved on duplicate"
        );
        let dst_envs = b.store.list_environments().expect("dst envs");
        assert_eq!(dst_envs.len(), 2);
        assert!(dst_envs.iter().any(|env| env.name == "staging (Copy)"));
    }

    #[test]
    fn transfer_environment_globals_move_rejected_duplicate_becomes_plain() {
        let (_dir, a, b) = two_workspaces();

        let mut globals = Environment::default();
        globals.name = "Globals".into();
        globals.is_globals = true;
        globals
            .variables
            .push(secret_var("GLOBAL_TOKEN", GLOBALS_SECRET));
        a.store.upsert_environment(&globals).expect("upsert globals");

        // Move is refused outright.
        let err = transfer_environment(
            &a.store,
            &b.store,
            &globals.id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect_err("globals move must be rejected");
        assert!(matches!(err, ApiError::Validation(_)), "{err}");
        assert!(
            err.to_string()
                .contains("cannot move workspace Globals environment")
        );
        assert_eq!(a.store.list_environments().expect("src").len(), 1);

        // Duplicate lands as a plain named environment with a unique name.
        let report = transfer_environment(
            &a.store,
            &b.store,
            &globals.id,
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .expect("duplicate globals");
        assert_eq!(report.environment_name, "Globals");
        let dst_envs = b.store.list_environments().expect("dst envs");
        assert_eq!(dst_envs.len(), 1);
        let dst_env = &dst_envs[0];
        assert_ne!(dst_env.id, globals.id);
        assert!(!dst_env.is_globals, "globals duplicate must not be globals");
        assert_eq!(dst_env.name, "Globals (Copy)");
        let dst_var = &dst_env.variables[0];
        assert_eq!(
            b.store
                .resolve_secret(dst_var.vault_ref.as_deref().expect("vault ref"))
                .expect("vault read")
                .expect("secret")
                .expose(),
            GLOBALS_SECRET
        );

        // Same-store duplicate of globals also demotes the copy.
        let copy = transfer_environment(
            &a.store,
            &a.store,
            &globals.id,
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .expect("same-store duplicate globals");
        assert_eq!(copy.environment_name, "Globals");
        let envs = a.store.list_environments().expect("envs");
        assert_eq!(envs.iter().filter(|env| env.is_globals).count(), 1);
        let copies = envs.iter().filter(|env| !env.is_globals).collect::<Vec<_>>();
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].name, "Globals (Copy)");
    }

    #[test]
    fn transfer_environment_conflict_and_same_store_rules() {
        let (_dir, a, b) = two_workspaces();
        let (_col_id, env_id) = seed_fixture(&a);

        // Pre-existing conflicting environment in the destination.
        let mut existing = Environment::default();
        existing.name = "staging".into();
        existing
            .variables
            .push(EnvVariable::plain("old_marker", "do-not-keep"));
        b.store.upsert_environment(&existing).expect("seed dst");

        // Skip leaves both stores untouched.
        let report = transfer_environment(
            &a.store,
            &b.store,
            &env_id,
            TransferMode::Move,
            TransferConflict::Skip,
        )
        .expect("skip transfer");
        assert!(report.skipped);
        assert_eq!(b.store.list_environments().expect("dst").len(), 1);
        assert_eq!(a.store.list_environments().expect("src").len(), 1);

        // Rename appends the copy suffix.
        transfer_environment(
            &a.store,
            &b.store,
            &env_id,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect("rename transfer");
        let dst = b.store.list_environments().expect("dst");
        assert_eq!(dst.len(), 2);
        assert!(dst.iter().any(|env| env.name == "staging (Copy)"));

        // Replace inserts first, then removes the old clashing rows.
        let (_col_id, env_id) = seed_fixture(&a);
        transfer_environment(
            &a.store,
            &b.store,
            &env_id,
            TransferMode::Move,
            TransferConflict::Replace,
        )
        .expect("replace transfer");
        let staged = b
            .store
            .list_environments()
            .expect("dst")
            .into_iter()
            .filter(|env| env.name == "staging")
            .collect::<Vec<_>>();
        assert_eq!(staged.len(), 1, "old clashing environment replaced");
        assert!(
            staged[0]
                .variables
                .iter()
                .all(|var| var.key != "old_marker"),
            "replaced content comes from the source"
        );

        // Same-store move is refused; same-store duplicate renames.
        let (_, other_env) = seed_fixture(&a);
        let err = transfer_environment(
            &a.store,
            &a.store,
            &other_env,
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect_err("same-store env move must be rejected");
        assert!(matches!(err, ApiError::Validation(_)));
        let report = transfer_environment(
            &a.store,
            &a.store,
            &other_env,
            TransferMode::Duplicate,
            TransferConflict::Skip,
        )
        .expect("same-store env duplicate");
        assert_eq!(report.environment_name, "staging");
        assert!(
            a.store
                .list_environments()
                .expect("envs")
                .iter()
                .any(|env| env.name == "staging (Copy)")
        );
    }

    #[test]
    fn missing_source_items_report_not_found() {
        let (_dir, a, b) = two_workspaces();
        let err = transfer_collection(
            &a.store,
            &b.store,
            "missing-collection",
            TransferMode::Move,
            TransferConflict::Rename,
        )
        .expect_err("missing collection");
        assert!(matches!(err, ApiError::NotFound(_)));
        let err = transfer_environment(
            &a.store,
            &b.store,
            "missing-env",
            TransferMode::Duplicate,
            TransferConflict::Rename,
        )
        .expect_err("missing environment");
        assert!(matches!(err, ApiError::NotFound(_)));
    }
}
