//! Workspace management for the CLI: listing, creating, switching, renaming and
//! deleting workspaces, and moving or duplicating database connections, API
//! collections, and environments between two workspaces.
//!
//! Everything here is registry-driven: workspaces are resolved by exact id or
//! (case-insensitive) display name through [`WorkspaceRegistry`], and every
//! [`ApiStore`] is opened through [`ApiStore::open_for_workspace`] so each
//! workspace keeps its own SQLite database and its own scoped vault keys. Names
//! and paths that originate from the registry or from imports are escaped with
//! [`sanitize_terminal_text`] before they are echoed into the terminal.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;

use clap::{Args, Subcommand, ValueEnum};
use comfy_table::{ContentArrangement, Table, presets::UTF8_FULL_CONDENSED};
use qdx_api::store::ApiStore;
use qdx_api::transfer::{
    CollectionTransferReport, EnvironmentTransferReport, TransferConflict, TransferMode,
    transfer_collection, transfer_environment,
};
use qdx_core::{
    CreateWorkspaceRequest, DEFAULT_WORKSPACE_ID, ProfileStore, ProfileTransferReport, QdxError,
    Result, SecretStore, WorkspaceConfig, WorkspaceKind, WorkspacePaths, WorkspaceRegistry,
    split_federated_name, transfer_profile,
};
use serde::Serialize;

use crate::api::map_api_err;
use crate::format::{SimpleFormat, sanitize_terminal_text};

/// `qdx workspaces` — manage workspaces and move data between them.
#[derive(Debug, Args)]
pub struct WorkspacesArgs {
    #[command(subcommand)]
    pub action: WorkspacesCmd,
}

#[derive(Debug, Subcommand)]
pub enum WorkspacesCmd {
    /// List all registered workspaces and the active one.
    List {
        #[arg(long, default_value = "table")]
        format: SimpleFormat,
    },
    /// Register a new workspace (`--kind folder` needs `--path`, `--kind remote` needs `--remote`).
    Create {
        name: String,
        #[arg(long, default_value = "local")]
        kind: WorkspaceKindArg,
        /// Absolute folder root for `--kind folder` (its connections live in `<folder>/.qdx`).
        #[arg(long)]
        path: Option<PathBuf>,
        /// Remote host entry name (from `qdx remotes`) this workspace is bound to.
        #[arg(long)]
        remote: Option<String>,
    },
    /// Make a workspace the active one (persisted in the workspace manifest).
    Use { workspace: String },
    /// Rename a workspace (ids and on-disk paths stay stable).
    Rename { workspace: String, new_name: String },
    /// Delete a workspace and its on-disk state. The default workspace can never be deleted.
    Delete {
        workspace: String,
        /// Confirm the deletion (the command refuses to run destructive without it).
        #[arg(long)]
        yes: bool,
    },
    /// Move an API collection (with folders, requests and secrets) to another workspace.
    MoveCollection {
        collection: String,
        /// Destination workspace (id or name).
        #[arg(long)]
        to: String,
        /// Source workspace (id or name; defaults to the active workspace).
        #[arg(long)]
        from: Option<String>,
        /// How a same-named collection at the destination is handled.
        #[arg(long, default_value = "rename")]
        conflict: TransferConflictArg,
    },
    /// Copy an API collection to another workspace, keeping the source untouched.
    DuplicateCollection {
        collection: String,
        /// Destination workspace (id or name).
        #[arg(long)]
        to: String,
        /// Source workspace (id or name; defaults to the active workspace).
        #[arg(long)]
        from: Option<String>,
        /// How a same-named collection at the destination is handled.
        #[arg(long, default_value = "rename")]
        conflict: TransferConflictArg,
    },
    /// Move an API environment (with its variables and secrets) to another workspace.
    MoveEnvironment {
        environment: String,
        /// Destination workspace (id or name).
        #[arg(long)]
        to: String,
        /// Source workspace (id or name; defaults to the active workspace).
        #[arg(long)]
        from: Option<String>,
        /// How a same-named environment at the destination is handled.
        #[arg(long, default_value = "rename")]
        conflict: TransferConflictArg,
    },
    /// Copy an API environment to another workspace, keeping the source untouched.
    DuplicateEnvironment {
        environment: String,
        /// Destination workspace (id or name).
        #[arg(long)]
        to: String,
        /// Source workspace (id or name; defaults to the active workspace).
        #[arg(long)]
        from: Option<String>,
        /// How a same-named environment at the destination is handled.
        #[arg(long, default_value = "rename")]
        conflict: TransferConflictArg,
    },
    /// Move a database connection profile (and its vaulted credential) to another workspace.
    MoveConnection {
        connection: String,
        /// Destination workspace (id or name).
        #[arg(long)]
        to: String,
        /// Source workspace (id or name; defaults to the active workspace).
        #[arg(long)]
        from: Option<String>,
        /// How a same-named connection at the destination is handled.
        #[arg(long, default_value = "rename")]
        conflict: TransferConflictArg,
    },
    /// Copy a database connection profile to another workspace, keeping the source untouched.
    DuplicateConnection {
        connection: String,
        /// Destination workspace (id or name).
        #[arg(long)]
        to: String,
        /// Source workspace (id or name; defaults to the active workspace).
        #[arg(long)]
        from: Option<String>,
        /// How a same-named connection at the destination is handled.
        #[arg(long, default_value = "rename")]
        conflict: TransferConflictArg,
    },
}

/// CLI-facing workspace kind selector (the ephemeral Scratch and the implicit
/// Default kinds are never registrable, so they are not offered here).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum WorkspaceKindArg {
    /// Private state under `<config_dir>/workspaces/<id>`.
    Local,
    /// Bound to exactly one remote host entry of the root `remotes.yaml`.
    Remote,
    /// Connection definitions read from a folder's `.qdx` directory.
    Folder,
}

impl WorkspaceKindArg {
    fn to_workspace_kind(self) -> WorkspaceKind {
        match self {
            Self::Local => WorkspaceKind::Local,
            Self::Remote => WorkspaceKind::Remote,
            Self::Folder => WorkspaceKind::Folder,
        }
    }
}

/// CLI-facing conflict strategy for transfers, mirroring
/// [`qdx_api::transfer::TransferConflict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TransferConflictArg {
    /// Rename the incoming copy to `"<name> (Copy)"`, `"<name> (Copy 2)"`, ...
    Rename,
    /// Insert the incoming copy first, then delete the clashing destination item.
    Replace,
    /// Leave both workspaces untouched and report the transfer as skipped.
    Skip,
}

impl TransferConflictArg {
    fn to_conflict(self) -> TransferConflict {
        match self {
            Self::Rename => TransferConflict::Rename,
            Self::Replace => TransferConflict::Replace,
            Self::Skip => TransferConflict::Skip,
        }
    }
}

/// The workspace this `qdx` invocation resolved against, with everything
/// workspace-aware commands need: the registry, the workspace's resolved paths
/// and the root secret store every workspace scopes its secrets against.
pub struct WorkspaceContext {
    pub config: WorkspaceConfig,
    pub paths: WorkspacePaths,
    pub registry: Arc<WorkspaceRegistry>,
    pub root_secrets: Arc<dyn SecretStore>,
}

impl WorkspaceContext {
    /// Resolves the invocation's workspace: `workspace_override` (id or name)
    /// when given, the persisted active workspace otherwise. Uses the default
    /// registry and the root vault (the default workspace's secret store).
    pub fn resolve(workspace_override: Option<&str>) -> Result<Self> {
        let registry = Arc::new(WorkspaceRegistry::default_store()?);
        let config = match workspace_override {
            Some(name) => registry.get(name)?,
            None => registry.active_workspace()?,
        };
        let paths = registry.paths_for(&config)?;
        let root_secrets = default_root_secret_store()?;
        Ok(Self {
            config,
            paths,
            registry,
            root_secrets,
        })
    }

    /// The workspace-scoped [`ProfileStore`] of this workspace.
    pub fn open_profile_store(&self) -> Result<ProfileStore> {
        self.registry
            .open_profile_store(&self.config, self.root_secrets.clone())
    }

    /// Opens this workspace's [`ApiStore`]: its own SQLite database (the
    /// default workspace keeps using `<config_dir>/api.db`) and its own scoped
    /// vault view over the root secrets.
    pub fn open_api_store(&self) -> qdx_api::error::Result<ApiStore> {
        ApiStore::open_for_workspace(&self.paths, self.root_secrets.clone())
    }
}

/// The root secret store every workspace scopes its secrets against: the
/// default workspace's own encrypted vault. Used when no workspace context was
/// supplied (direct CLI invocations and tests).
pub(crate) fn default_root_secret_store() -> Result<Arc<dyn SecretStore>> {
    Ok(Arc::new(ProfileStore::default_store()?)
        .secret_store()
        .clone())
}

/// Runs `qdx workspaces` against the default registry and root vault.
pub fn run_workspaces_cli<W: Write>(
    args: WorkspacesArgs,
    stdout: &mut W,
) -> Result<()> {
    let registry = WorkspaceRegistry::default_store()?;
    let root_secrets = default_root_secret_store()?;
    run_workspaces_cli_with(&registry, root_secrets, args, stdout)
}

/// Runs `qdx workspaces` with an injected registry and root secret store (for
/// tests and embedded callers).
pub fn run_workspaces_cli_with<W: Write>(
    registry: &WorkspaceRegistry,
    root_secrets: Arc<dyn SecretStore>,
    args: WorkspacesArgs,
    stdout: &mut W,
) -> Result<()> {
    match args.action {
        WorkspacesCmd::List { format } => {
            let active = registry.active_workspace()?;
            let entries: Vec<WorkspaceListEntry> = registry
                .list()?
                .iter()
                .map(|ws| WorkspaceListEntry::from_config(ws, &active.id))
                .collect();
            write_workspace_list(stdout, &active.id, &entries, format)
        }
        WorkspacesCmd::Create {
            name,
            kind,
            path,
            remote,
        } => {
            let created = registry.create(CreateWorkspaceRequest {
                name,
                kind: kind.to_workspace_kind(),
                folder_path: path,
                remote_host: remote,
            })?;
            writeln!(
                stdout,
                "Created workspace '{}' (id: {}, kind: {}).",
                sanitize_terminal_text(&created.name),
                created.id,
                created.kind.label()
            )?;
            if let Some(folder) = &created.folder_path {
                writeln!(
                    stdout,
                    "Folder root: {} (connections in its .qdx directory).",
                    sanitize_terminal_text(&folder.display().to_string())
                )?;
            }
            if let Some(host) = &created.remote_host {
                writeln!(
                    stdout,
                    "Bound to remote host: {}.",
                    sanitize_terminal_text(host)
                )?;
            }
            Ok(())
        }
        WorkspacesCmd::Use { workspace } => {
            let activated = registry.set_active(&workspace)?;
            writeln!(
                stdout,
                "Active workspace is now '{}' ({}).",
                sanitize_terminal_text(&activated.name),
                activated.id
            )?;
            Ok(())
        }
        WorkspacesCmd::Rename {
            workspace,
            new_name,
        } => {
            let renamed = registry.rename(&workspace, &new_name)?;
            writeln!(
                stdout,
                "Renamed workspace to '{}' (id unchanged: {}).",
                sanitize_terminal_text(&renamed.name),
                renamed.id
            )?;
            Ok(())
        }
        WorkspacesCmd::Delete { workspace, yes } => {
            let target = registry.get(&workspace)?;
            if target.id == DEFAULT_WORKSPACE_ID {
                return Err(QdxError::Config(
                    "the default workspace cannot be deleted".into(),
                ));
            }
            if !yes {
                return Err(QdxError::Config(format!(
                    "refusing to delete workspace '{}' without --yes",
                    target.id
                )));
            }
            // Best-effort purge of scoped profile and API vault secrets before
            // removing the workspace directory so entries do not linger orphaned.
            registry.purge_profile_secrets(&target, root_secrets.clone());
            if let Ok(paths) = registry.paths_for(&target)
                && let Ok(api) = ApiStore::open_for_workspace(&paths, root_secrets.clone())
            {
                api.purge_all_secrets();
            }
            let deleted = registry.delete(&workspace)?;
            writeln!(
                stdout,
                "Deleted workspace '{}' ({}).",
                sanitize_terminal_text(&deleted.name),
                deleted.id
            )?;
            Ok(())
        }
        WorkspacesCmd::MoveCollection {
            collection,
            to,
            from,
            conflict,
        } => run_transfer(
            registry,
            root_secrets,
            stdout,
            TransferRequest {
                from: from.as_deref(),
                to: &to,
                item: &collection,
                mode: TransferMode::Move,
                conflict: conflict.to_conflict(),
            },
            TransferKind::Collection,
        ),
        WorkspacesCmd::DuplicateCollection {
            collection,
            to,
            from,
            conflict,
        } => run_transfer(
            registry,
            root_secrets,
            stdout,
            TransferRequest {
                from: from.as_deref(),
                to: &to,
                item: &collection,
                mode: TransferMode::Duplicate,
                conflict: conflict.to_conflict(),
            },
            TransferKind::Collection,
        ),
        WorkspacesCmd::MoveEnvironment {
            environment,
            to,
            from,
            conflict,
        } => run_transfer(
            registry,
            root_secrets,
            stdout,
            TransferRequest {
                from: from.as_deref(),
                to: &to,
                item: &environment,
                mode: TransferMode::Move,
                conflict: conflict.to_conflict(),
            },
            TransferKind::Environment,
        ),
        WorkspacesCmd::DuplicateEnvironment {
            environment,
            to,
            from,
            conflict,
        } => run_transfer(
            registry,
            root_secrets,
            stdout,
            TransferRequest {
                from: from.as_deref(),
                to: &to,
                item: &environment,
                mode: TransferMode::Duplicate,
                conflict: conflict.to_conflict(),
            },
            TransferKind::Environment,
        ),
        WorkspacesCmd::MoveConnection {
            connection,
            to,
            from,
            conflict,
        } => run_connection_transfer(
            registry,
            root_secrets,
            stdout,
            TransferRequest {
                from: from.as_deref(),
                to: &to,
                item: &connection,
                mode: TransferMode::Move,
                conflict: conflict.to_conflict(),
            },
        ),
        WorkspacesCmd::DuplicateConnection {
            connection,
            to,
            from,
            conflict,
        } => run_connection_transfer(
            registry,
            root_secrets,
            stdout,
            TransferRequest {
                from: from.as_deref(),
                to: &to,
                item: &connection,
                mode: TransferMode::Duplicate,
                conflict: conflict.to_conflict(),
            },
        ),
    }
}

// ---------------------------------------------------------------------------
// Transfer plumbing
// ---------------------------------------------------------------------------

/// What kind of API item a transfer command moves or duplicates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TransferKind {
    Collection,
    Environment,
}

/// Resolved arguments of one transfer invocation.
struct TransferRequest<'a> {
    from: Option<&'a str>,
    to: &'a str,
    item: &'a str,
    mode: TransferMode,
    conflict: TransferConflict,
}

fn run_transfer<W: Write>(
    registry: &WorkspaceRegistry,
    root_secrets: Arc<dyn SecretStore>,
    stdout: &mut W,
    request: TransferRequest<'_>,
    kind: TransferKind,
) -> Result<()> {
    let src_ws = match request.from {
        Some(name) => registry.get(name)?,
        None => registry.active_workspace()?,
    };
    let dst_ws = registry.get(request.to)?;
    if src_ws.id == dst_ws.id && request.mode == TransferMode::Move {
        return Err(QdxError::Config(
            "cannot move to the same workspace; duplicate it instead".into(),
        ));
    }

    let src_paths = registry.paths_for(&src_ws)?;
    let dst_paths = registry.paths_for(&dst_ws)?;
    let src = ApiStore::open_for_workspace(&src_paths, root_secrets.clone()).map_err(map_api_err)?;
    let dst = ApiStore::open_for_workspace(&dst_paths, root_secrets.clone()).map_err(map_api_err)?;

    match kind {
        TransferKind::Collection => {
            let id = resolve_collection_id(&src, request.item)?;
            let report = transfer_collection(&src, &dst, &id, request.mode, request.conflict)
                .map_err(map_api_err)?;
            write_collection_report(stdout, &report, request.mode, &src_ws, &dst_ws)?;
        }
        TransferKind::Environment => {
            let id = resolve_environment_id(&src, request.item)?;
            let report = transfer_environment(&src, &dst, &id, request.mode, request.conflict)
                .map_err(map_api_err)?;
            write_environment_report(stdout, &report, request.mode, &src_ws, &dst_ws)?;
        }
    }

    // A folder workspace's on-disk `.qdx` directory is the source of truth its
    // users see: re-sync whichever side of the transfer it was on.
    for (ws, paths, store) in [(&src_ws, &src_paths, &src), (&dst_ws, &dst_paths, &dst)] {
        if let Some(folder_api_dir) = paths.folder_api_dir() {
            let written = store
                .sync_to_folder(&folder_api_dir)
                .map_err(map_api_err)?;
            writeln!(
                stdout,
                "Synced folder workspace '{}' ({} file(s)).",
                sanitize_terminal_text(&ws.name),
                written
            )?;
        }
    }
    Ok(())
}

/// Resolves a collection reference: exact id first, then a unique
/// case-insensitive name match.
fn resolve_collection_id(api: &ApiStore, reference: &str) -> Result<String> {
    let collections = api.list_collections().map_err(map_api_err)?;
    if let Some(found) = collections.iter().find(|c| c.id == reference) {
        return Ok(found.id.clone());
    }
    let matches: Vec<_> = collections
        .iter()
        .filter(|c| c.name.eq_ignore_ascii_case(reference))
        .collect();
    match matches.len() {
        1 => Ok(matches[0].id.clone()),
        0 => Err(QdxError::Config(format!(
            "collection '{reference}' not found in the source workspace"
        ))),
        _ => Err(QdxError::Config(format!(
            "collection name '{reference}' is ambiguous; pass its exact id instead"
        ))),
    }
}

/// Resolves an environment reference: exact id first, then a unique
/// case-insensitive name match.
fn resolve_environment_id(api: &ApiStore, reference: &str) -> Result<String> {
    let environments = api.list_environments().map_err(map_api_err)?;
    if let Some(found) = environments.iter().find(|e| e.id == reference) {
        return Ok(found.id.clone());
    }
    let matches: Vec<_> = environments
        .iter()
        .filter(|e| e.name.eq_ignore_ascii_case(reference))
        .collect();
    match matches.len() {
        1 => Ok(matches[0].id.clone()),
        0 => Err(QdxError::Config(format!(
            "environment '{reference}' not found in the source workspace"
        ))),
        _ => Err(QdxError::Config(format!(
            "environment name '{reference}' is ambiguous; pass its exact id instead"
        ))),
    }
}

fn write_collection_report<W: Write>(
    stdout: &mut W,
    report: &CollectionTransferReport,
    mode: TransferMode,
    src_ws: &WorkspaceConfig,
    dst_ws: &WorkspaceConfig,
) -> Result<()> {
    let name = sanitize_terminal_text(&report.collection_name);
    if report.skipped {
        writeln!(
            stdout,
            "Skipped: collection '{name}' already exists in '{}' (conflict=skip); nothing changed.",
            sanitize_terminal_text(&dst_ws.name)
        )?;
        return Ok(());
    }
    let verb = if mode == TransferMode::Move {
        "Moved"
    } else {
        "Duplicated"
    };
    writeln!(
        stdout,
        "{verb} collection '{name}' from '{}' to '{}': {} folder(s), {} request(s), {} secret(s) migrated.",
        sanitize_terminal_text(&src_ws.name),
        sanitize_terminal_text(&dst_ws.name),
        report.folders_copied,
        report.requests_copied,
        report.secrets_migrated
    )?;
    if mode == TransferMode::Duplicate {
        writeln!(stdout, "The source collection was kept untouched.")?;
    }
    Ok(())
}

fn write_environment_report<W: Write>(
    stdout: &mut W,
    report: &EnvironmentTransferReport,
    mode: TransferMode,
    src_ws: &WorkspaceConfig,
    dst_ws: &WorkspaceConfig,
) -> Result<()> {
    let name = sanitize_terminal_text(&report.environment_name);
    if report.skipped {
        writeln!(
            stdout,
            "Skipped: environment '{name}' already exists in '{}' (conflict=skip); nothing changed.",
            sanitize_terminal_text(&dst_ws.name)
        )?;
        return Ok(());
    }
    let verb = if mode == TransferMode::Move {
        "Moved"
    } else {
        "Duplicated"
    };
    writeln!(
        stdout,
        "{verb} environment '{name}' from '{}' to '{}': {} variable(s), {} secret(s) migrated.",
        sanitize_terminal_text(&src_ws.name),
        sanitize_terminal_text(&dst_ws.name),
        report.variables_copied,
        report.secrets_migrated
    )?;
    if mode == TransferMode::Duplicate {
        writeln!(stdout, "The source environment was kept untouched.")?;
    }
    Ok(())
}

fn run_connection_transfer<W: Write>(
    registry: &WorkspaceRegistry,
    root_secrets: Arc<dyn SecretStore>,
    stdout: &mut W,
    request: TransferRequest<'_>,
) -> Result<()> {
    let src_ws = match request.from {
        Some(name) => registry.get(name)?,
        None => registry.active_workspace()?,
    };
    let dst_ws = registry.get(request.to)?;
    if src_ws.id == dst_ws.id && request.mode == TransferMode::Move {
        return Err(QdxError::Config(
            "cannot move to the same workspace; duplicate it instead".into(),
        ));
    }
    if split_federated_name(request.item).is_some() {
        return Err(QdxError::Config(format!(
            "connection '{}' is a remote connection and cannot be transferred across workspaces",
            sanitize_terminal_text(request.item)
        )));
    }
    let src_store = registry.open_profile_store(&src_ws, root_secrets.clone())?;
    let dst_store = registry.open_profile_store(&dst_ws, root_secrets)?;
    let report = transfer_profile(
        &src_store,
        &dst_store,
        request.item,
        request.mode,
        request.conflict,
    )?;
    write_connection_report(stdout, &report, request.mode, &src_ws, &dst_ws)
}

fn write_connection_report<W: Write>(
    stdout: &mut W,
    report: &ProfileTransferReport,
    mode: TransferMode,
    src_ws: &WorkspaceConfig,
    dst_ws: &WorkspaceConfig,
) -> Result<()> {
    let source = sanitize_terminal_text(&report.source_name);
    let dest = sanitize_terminal_text(&report.destination_name);
    if report.skipped {
        writeln!(
            stdout,
            "Skipped: connection '{source}' already exists in '{}' (conflict=skip); nothing changed.",
            sanitize_terminal_text(&dst_ws.name)
        )?;
        return Ok(());
    }
    let verb = if mode == TransferMode::Move {
        "Moved"
    } else {
        "Duplicated"
    };
    if report.destination_name != report.source_name {
        writeln!(
            stdout,
            "{verb} connection '{source}' as '{dest}' from '{}' to '{}': {} secret(s) migrated.",
            sanitize_terminal_text(&src_ws.name),
            sanitize_terminal_text(&dst_ws.name),
            report.secrets_migrated
        )?;
    } else {
        writeln!(
            stdout,
            "{verb} connection '{source}' from '{}' to '{}': {} secret(s) migrated.",
            sanitize_terminal_text(&src_ws.name),
            sanitize_terminal_text(&dst_ws.name),
            report.secrets_migrated
        )?;
    }
    if mode == TransferMode::Duplicate {
        writeln!(stdout, "The source connection was kept untouched.")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Listing
// ---------------------------------------------------------------------------

/// One serializable row of `qdx workspaces list`. Registry names and folder
/// paths are escaped before they are stored, so no output format can carry
/// terminal control sequences.
#[derive(Debug, Serialize)]
struct WorkspaceListEntry {
    id: String,
    name: String,
    kind: &'static str,
    is_active: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    folder_path: Option<String>,
}

impl WorkspaceListEntry {
    fn from_config(ws: &WorkspaceConfig, active_id: &str) -> Self {
        Self {
            id: sanitize_terminal_text(&ws.id),
            name: sanitize_terminal_text(&ws.name),
            kind: ws.kind.label(),
            is_active: ws.id == active_id,
            remote_host: ws
                .remote_host
                .as_deref()
                .map(|host| format!("remote:{host}"))
                .as_deref()
                .map(sanitize_terminal_text),
            folder_path: ws
                .folder_path
                .as_ref()
                .map(|path| sanitize_terminal_text(&path.display().to_string())),
        }
    }

    /// Where this workspace's connections live, for the table column.
    fn target(&self) -> &str {
        if let Some(host) = &self.remote_host {
            return host;
        }
        if let Some(folder) = &self.folder_path {
            return folder;
        }
        ""
    }
}

fn write_workspace_list<W: Write>(
    stdout: &mut W,
    active_id: &str,
    entries: &[WorkspaceListEntry],
    format: SimpleFormat,
) -> Result<()> {
    match format {
        SimpleFormat::Json => {
            serde_json::to_writer_pretty(&mut *stdout, &entries)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            writeln!(stdout)?;
        }
        SimpleFormat::Yaml => {
            let yaml = serde_yaml_ng::to_string(&entries)
                .map_err(|err| QdxError::Serialization(err.to_string()))?;
            write!(stdout, "{yaml}")?;
        }
        SimpleFormat::Table => {
            let mut table = Table::new();
            table
                .load_style(UTF8_FULL_CONDENSED)
                .set_content_arrangement(ContentArrangement::Dynamic)
                .set_header(["Active", "Name", "Id", "Kind", "Target"]);
            for entry in entries {
                table.add_row([
                    if entry.is_active { "*" } else { "" },
                    entry.name.as_str(),
                    entry.id.as_str(),
                    entry.kind,
                    entry.target(),
                ]);
            }
            writeln!(stdout, "{table}")?;
            writeln!(stdout, "Active workspace: {active_id}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_api::model::{Collection, Environment, vault_key_collection_var, vault_key_env_var};
    use qdx_core::{MemorySecretStore, WorkspaceKind};
    use tempfile::TempDir;

    fn memory_root() -> Arc<dyn SecretStore> {
        Arc::new(MemorySecretStore::new())
    }

    fn local_request(name: &str) -> CreateWorkspaceRequest {
        CreateWorkspaceRequest {
            name: name.to_string(),
            kind: WorkspaceKind::Local,
            folder_path: None,
            remote_host: None,
        }
    }

    fn open_ws_api(
        registry: &WorkspaceRegistry,
        ws: &WorkspaceConfig,
        root: &Arc<dyn SecretStore>,
    ) -> ApiStore {
        ApiStore::open_for_workspace(&registry.paths_for(ws).unwrap(), root.clone()).unwrap()
    }

    /// Seeds a collection with one vaulted secret variable; returns its id.
    fn seed_collection(api: &ApiStore, name: &str) -> String {
        let mut collection = Collection::default();
        collection.name = name.to_string();
        api.upsert_collection(&collection).unwrap();
        api.set_collection_variable(&collection.id, "API_TOKEN", "token-123", true)
            .unwrap();
        collection.id
    }

    /// Seeds an environment with one vaulted secret variable; returns its id.
    fn seed_environment(api: &ApiStore, name: &str) -> String {
        let env = Environment {
            name: name.to_string(),
            ..Environment::default()
        };
        api.upsert_environment(&env).unwrap();
        api.set_env_variable(&env.id, "DB_PASSWORD", "pw-123", true)
            .unwrap();
        env.id
    }

    fn run<W: Write>(
        registry: &WorkspaceRegistry,
        root: &Arc<dyn SecretStore>,
        args: WorkspacesArgs,
        out: &mut W,
    ) -> Result<()> {
        run_workspaces_cli_with(registry, root.clone(), args, out)
    }

    #[test]
    fn list_renders_table_json_and_yaml() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        registry.create(local_request("Team Staging")).unwrap();
        let mut out = Vec::new();

        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::List {
                    format: SimpleFormat::Table,
                },
            },
            &mut out,
        )
        .unwrap();
        let table = String::from_utf8(out.clone()).unwrap();
        assert!(table.contains("Team Staging"));
        assert!(table.contains("team-staging"));
        assert!(table.contains("Default"));
        assert!(table.contains("Active workspace: default"));

        let mut out = Vec::new();
        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::List {
                    format: SimpleFormat::Json,
                },
            },
            &mut out,
        )
        .unwrap();
        let parsed: serde_json::Value = serde_json::from_slice(&out).unwrap();
        let entries = parsed.as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["id"], "default");
        assert_eq!(entries[0]["kind"], "Default");
        assert!(entries[0]["is_active"].as_bool().unwrap());
        assert_eq!(entries[1]["id"], "team-staging");
        assert!(!entries[1]["is_active"].as_bool().unwrap());
        // A local workspace must not invent a remote host or folder path.
        assert!(entries[1].get("remote_host").is_none());
        assert!(entries[1].get("folder_path").is_none());

        let mut out = Vec::new();
        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::List {
                    format: SimpleFormat::Yaml,
                },
            },
            &mut out,
        )
        .unwrap();
        let yaml = String::from_utf8(out).unwrap();
        assert!(yaml.contains("- id: default"));
        assert!(yaml.contains("kind: Default"));
    }

    #[test]
    fn create_local_remote_and_folder_workspaces() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let folder_root = dir.path().join("proj");
        std::fs::create_dir_all(folder_root.join(".qdx")).unwrap();
        let mut out = Vec::new();

        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Create {
                    name: "Team Staging".into(),
                    kind: WorkspaceKindArg::Local,
                    path: None,
                    remote: None,
                },
            },
            &mut out,
        )
        .unwrap();
        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Create {
                    name: "Prod Remote".into(),
                    kind: WorkspaceKindArg::Remote,
                    path: None,
                    remote: Some("bastion".into()),
                },
            },
            &mut out,
        )
        .unwrap();
        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Create {
                    name: "Proj".into(),
                    kind: WorkspaceKindArg::Folder,
                    path: Some(folder_root.clone()),
                    remote: None,
                },
            },
            &mut out,
        )
        .unwrap();

        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("id: team-staging"));
        assert!(output.contains("kind: Remote"));
        assert!(output.contains("Bound to remote host: bastion"));
        assert!(output.contains("kind: Folder"));
        assert!(output.contains("Folder root:"));

        // The workspace kinds are persisted as requested.
        assert_eq!(registry.get("team-staging").unwrap().kind, WorkspaceKind::Local);
        assert_eq!(
            registry.get("prod-remote").unwrap().remote_host.as_deref(),
            Some("bastion")
        );
        assert_eq!(
            registry.get("proj").unwrap().kind,
            WorkspaceKind::Folder
        );

        // Kind/field mismatches are refused before anything is registered.
        let mut out = Vec::new();
        let err = run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Create {
                    name: "No Host".into(),
                    kind: WorkspaceKindArg::Remote,
                    path: None,
                    remote: None,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("remote_host"), "{err}");
        let err = run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Create {
                    name: "No Path".into(),
                    kind: WorkspaceKindArg::Folder,
                    path: None,
                    remote: None,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("folder_path"), "{err}");
        let err = run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Create {
                    name: "Wrong Field".into(),
                    kind: WorkspaceKindArg::Local,
                    path: Some(folder_root.clone()),
                    remote: None,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("folder_path"), "{err}");
        assert_eq!(registry.list().unwrap().len(), 4);
    }

    #[test]
    fn use_and_rename_persist_across_registry_instances() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let ws = registry.create(local_request("Team")).unwrap();
        let mut out = Vec::new();

        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Use {
                    workspace: "team".into(),
                },
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(
            WorkspaceRegistry::with_dir(dir.path())
                .active_workspace()
                .unwrap()
                .id,
            ws.id
        );

        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Rename {
                    workspace: "team".into(),
                    new_name: "Platform".into(),
                },
            },
            &mut out,
        )
        .unwrap();
        let reopened = WorkspaceRegistry::with_dir(dir.path());
        assert_eq!(reopened.get("team").unwrap().name, "Platform");
        assert!(reopened.get("Team").is_err(), "the old name must resolve no more");

        // The id (and so the state dir) is untouched by a rename.
        assert!(dir.path().join("workspaces").join("team").is_dir());
    }

    #[test]
    fn delete_requires_yes_and_never_deletes_default() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let ws = registry.create(local_request("Doomed")).unwrap();
        let mut out = Vec::new();

        // The default workspace is refused even with --yes.
        let err = run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Delete {
                    workspace: "default".into(),
                    yes: true,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("default"), "{err}");
        assert_eq!(registry.list().unwrap().len(), 2);

        // Without --yes nothing is deleted.
        let err = run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Delete {
                    workspace: "doomed".into(),
                    yes: false,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("--yes"), "{err}");
        assert!(registry.get("doomed").is_ok());

        run(
            &registry,
            &memory_root(),
            WorkspacesArgs {
                action: WorkspacesCmd::Delete {
                    workspace: "doomed".into(),
                    yes: true,
                },
            },
            &mut out,
        )
        .unwrap();
        assert!(registry.get("doomed").is_err());
        assert!(!dir.path().join("workspaces").join(&ws.id).exists());
    }

    #[test]
    fn move_collection_migrates_secrets_and_syncs_folder_targets() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        let folder_root = dir.path().join("proj");
        std::fs::create_dir_all(&folder_root).unwrap();
        let folder = registry
            .create(CreateWorkspaceRequest {
                name: "Proj".into(),
                kind: WorkspaceKind::Folder,
                folder_path: Some(folder_root.clone()),
                remote_host: None,
            })
            .unwrap();
        let root = memory_root();

        let collection_id = seed_collection(&open_ws_api(&registry, &a, &root), "Payments");
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveCollection {
                    collection: "Payments".into(),
                    to: "proj".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Moved collection 'Payments'"), "{output}");
        assert!(output.contains("1 secret(s) migrated"), "{output}");
        assert!(output.contains("Synced folder workspace 'Proj'"), "{output}");

        // The source store no longer carries the collection...
        let src = open_ws_api(&registry, &a, &root);
        assert!(src.list_collections().unwrap().is_empty());
        // ... and the folder workspace (re-opened from its .qdx import) does.
        let dst = open_ws_api(&registry, &folder, &root);
        let trees = dst.list_collection_trees().unwrap();
        assert_eq!(trees.len(), 1);
        assert_eq!(trees[0].collection.name, "Payments");
        // The secret was re-vaulted under the destination workspace's scoped keys.
        let vault_ref = trees[0].collection.variables[0]
            .vault_ref
            .clone()
            .expect("secret variable keeps a vault ref");
        assert_eq!(
            dst.resolve_secret(&vault_ref)
                .unwrap()
                .map(|s| s.expose().to_string()),
            Some("token-123".into())
        );
        let new_collection_id = trees[0].collection.id.clone();
        assert_ne!(new_collection_id, collection_id, "fresh ids at the destination");
        let scoped_key = format!(
            "ws:{}:{}",
            folder.id,
            vault_key_collection_var(&new_collection_id, "API_TOKEN")
        );
        assert_eq!(
            root.get_secret(&scoped_key)
                .unwrap()
                .map(|s| s.expose().to_string()),
            Some("token-123".into()),
            "the secret must live under the destination's scoped vault key"
        );

        // The folder workspace's `.qdx` directory was re-synced with the collection.
        let collections_dir = folder_root.join(".qdx").join("collections");
        assert!(
            std::fs::read_dir(&collections_dir).unwrap().next().is_some(),
            "the folder target must be synced after the transfer"
        );
    }

    #[test]
    fn duplicate_collection_keeps_source_and_the_destination_name() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        let b = registry.create(local_request("Beta")).unwrap();
        let root = memory_root();

        seed_collection(&open_ws_api(&registry, &a, &root), "Payments");
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateCollection {
                    collection: "Payments".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Duplicated collection 'Payments'"), "{output}");
        assert!(output.contains("kept untouched"), "{output}");

        let src = open_ws_api(&registry, &a, &root);
        assert_eq!(src.list_collections().unwrap().len(), 1, "source kept");
        let dst = open_ws_api(&registry, &b, &root);
        let trees = dst.list_collection_trees().unwrap();
        assert_eq!(trees.len(), 1);
        // No name clash at the destination: the copy keeps the original name
        // (the `(Copy)` disambiguation only applies to a real clash, e.g. a
        // same-workspace duplicate below).
        assert_eq!(trees[0].collection.name, "Payments");
        let vault_ref = trees[0].collection.variables[0]
            .vault_ref
            .clone()
            .expect("copied secret variable keeps a vault ref");
        assert_eq!(
            dst.resolve_secret(&vault_ref)
                .unwrap()
                .map(|s| s.expose().to_string()),
            Some("token-123".into()),
            "the duplicate must carry its own vault entry in the destination workspace"
        );

        // Duplicating within one workspace always disambiguates the name.
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateCollection {
                    collection: "Payments".into(),
                    to: "beta".into(),
                    from: Some("beta".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let dst = open_ws_api(&registry, &b, &root);
        let names: Vec<String> = dst
            .list_collections()
            .unwrap()
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert!(names.contains(&"Payments (Copy)".to_string()), "{names:?}");
    }

    #[test]
    fn move_environment_migrates_secret_variables_to_scoped_keys() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        let b = registry.create(local_request("Beta")).unwrap();
        let root = memory_root();

        let env_id = seed_environment(&open_ws_api(&registry, &a, &root), "staging");
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveEnvironment {
                    environment: "STAGING".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Moved environment 'staging'"), "{output}");
        assert!(output.contains("1 secret(s) migrated"), "{output}");

        let src = open_ws_api(&registry, &a, &root);
        assert!(src.list_environments().unwrap().is_empty());
        let dst = open_ws_api(&registry, &b, &root);
        let environments = dst.list_environments().unwrap();
        assert_eq!(environments.len(), 1);
        let new_env_id = environments[0].id.clone();
        assert_ne!(new_env_id, env_id, "fresh ids at the destination");
        let resolved = dst
            .get_environment_with_secrets(&new_env_id)
            .unwrap()
            .1;
        assert_eq!(resolved.get("DB_PASSWORD").map(String::as_str), Some("pw-123"));

        // The value is stored under the destination workspace's scoped vault key.
        let scoped_key = format!(
            "ws:{}:{}",
            b.id,
            vault_key_env_var(&new_env_id, "DB_PASSWORD")
        );
        assert_eq!(
            root.get_secret(&scoped_key)
                .unwrap()
                .map(|s| s.expose().to_string()),
            Some("pw-123".into())
        );
    }

    #[test]
    fn globals_environment_cannot_move_but_duplicates_into_a_plain_copy() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        let b = registry.create(local_request("Beta")).unwrap();
        let root = memory_root();

        let src = open_ws_api(&registry, &a, &root);
        src.set_global_variable("SHARED_TOKEN", "tok-9", true).unwrap();

        // Moving workspace Globals is intrinsic-only and therefore refused.
        let mut out = Vec::new();
        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveEnvironment {
                    environment: "Globals".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Globals"), "{err}");
        assert!(open_ws_api(&registry, &a, &root).get_globals().unwrap().is_some());
        assert!(open_ws_api(&registry, &b, &root).list_environments().unwrap().is_empty());

        // Duplicating Globals (duplicate-environment sources the active
        // workspace) produces a plain named environment with the secret.
        registry.set_active(&a.id).unwrap();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateEnvironment {
                    environment: "Globals".into(),
                    to: "beta".into(),
                    from: None,
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Duplicated environment 'Globals'"), "{output}");

        let dst = open_ws_api(&registry, &b, &root);
        let copies = dst.list_environments().unwrap();
        assert_eq!(copies.len(), 1);
        assert!(!copies[0].is_globals, "a copied Globals is a plain environment");
        assert_eq!(copies[0].name, "Globals (Copy)");
        let resolved = dst.get_environment_with_secrets(&copies[0].id).unwrap().1;
        assert_eq!(resolved.get("SHARED_TOKEN").map(String::as_str), Some("tok-9"));
        // The source Globals environment is untouched.
        assert!(open_ws_api(&registry, &a, &root).get_globals().unwrap().is_some());
    }

    #[test]
    fn move_defaults_the_source_to_the_active_workspace_and_resolves_names() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        let b = registry.create(local_request("Beta")).unwrap();
        registry.set_active(&a.id).unwrap();
        let root = memory_root();

        seed_environment(&open_ws_api(&registry, &a, &root), "staging");
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveEnvironment {
                    environment: "staging".into(),
                    to: "BETA".into(),
                    from: None,
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(
            output.contains("from 'Alpha' to 'Beta'"),
            "source defaults to the active workspace: {output}"
        );
        assert!(open_ws_api(&registry, &a, &root).list_environments().unwrap().is_empty());
        assert_eq!(open_ws_api(&registry, &b, &root).list_environments().unwrap().len(), 1);
    }

    #[test]
    fn cli_parses_the_global_workspace_flag_with_workspaces_subcommands() {
        use crate::{Cli, Commands};
        use clap::Parser;

        let cli = Cli::try_parse_from(["qdx", "--workspace", "team", "workspaces", "list"]).unwrap();
        assert_eq!(cli.workspace.as_deref(), Some("team"));
        assert!(matches!(cli.command, Some(Commands::Workspaces(_))));

        // The flag also attaches to other subcommands (global).
        let cli = Cli::try_parse_from(["qdx", "connections", "list", "--workspace", "prod"]).unwrap();
        assert_eq!(cli.workspace.as_deref(), Some("prod"));

        // Transfer flags parse as specified.
        let cli = Cli::try_parse_from([
            "qdx",
            "workspaces",
            "move-collection",
            "Payments",
            "--to",
            "beta",
            "--from",
            "alpha",
            "--conflict",
            "replace",
        ])
        .unwrap();
        let Some(Commands::Workspaces(args)) = cli.command else {
            panic!("expected workspaces command");
        };
        let WorkspacesCmd::MoveCollection {
            collection,
            to,
            from,
            conflict,
        } = args.action
        else {
            panic!("expected move-collection");
        };
        assert_eq!(collection, "Payments");
        assert_eq!(to, "beta");
        assert_eq!(from.as_deref(), Some("alpha"));
        assert_eq!(conflict, TransferConflictArg::Replace);
    }

    #[test]
    fn move_into_the_same_workspace_is_refused() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        registry.set_active(&a.id).unwrap();
        let root = memory_root();
        seed_collection(&open_ws_api(&registry, &a, &root), "Payments");

        let mut out = Vec::new();
        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveCollection {
                    collection: "Payments".into(),
                    to: "alpha".into(),
                    from: None,
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("same workspace"), "{err}");
        // Nothing was deleted.
        assert_eq!(open_ws_api(&registry, &a, &root).list_collections().unwrap().len(), 1);
    }

    #[test]
    fn unknown_source_or_target_workspaces_are_refused() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let a = registry.create(local_request("Alpha")).unwrap();
        registry.set_active(&a.id).unwrap();
        let root = memory_root();
        seed_collection(&open_ws_api(&registry, &a, &root), "Payments");

        let mut out = Vec::new();
        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveCollection {
                    collection: "Payments".into(),
                    to: "missing".into(),
                    from: None,
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("missing"), "{err}");

        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveCollection {
                    collection: "Payments".into(),
                    to: "alpha".into(),
                    from: Some("ghost".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("ghost"), "{err}");

        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveCollection {
                    collection: "Nope".into(),
                    to: "alpha".into(),
                    from: Some("ghost".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("ghost"), "{err}");
    }

    #[test]
    fn delete_purges_scoped_secrets_and_duplicate_env_accepts_from() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let root = memory_root();
        let mut out = Vec::new();

        let alpha = registry.create(local_request("Alpha")).unwrap();
        let beta = registry.create(local_request("Beta")).unwrap();

        // Add a profile secret and an API environment secret inside Alpha.
        let alpha_profiles = registry.open_profile_store(&alpha, root.clone()).unwrap();
        let prof = alpha_profiles
            .add_profile(qdx_core::AddProfileRequest {
                name: "alpha-db".into(),
                driver: qdx_core::DriverKind::Postgres,
                env: qdx_core::EnvironmentTag::Local,
                readonly: Some(true),
                show_all_databases: false,
                tls_mode: None,
                uri: qdx_core::SecretString::new("postgres://u:pw@localhost/alpha"),
                replace: true,
            })
            .unwrap();
        let alpha_api = open_ws_api(&registry, &alpha, &root);
        let env_id = seed_environment(&alpha_api, "AlphaEnv");
        let prof_vault_key = format!("ws:{}:{}", alpha.id, prof.secret_key);
        let env_vault_key = format!("ws:{}:api:env:{env_id}:DB_PASSWORD", alpha.id);
        assert!(root.get_secret(&prof_vault_key).unwrap().is_some());
        assert!(root.get_secret(&env_vault_key).unwrap().is_some());

        // duplicate-environment accepts --from to copy from non-active Alpha to Beta.
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateEnvironment {
                    environment: "AlphaEnv".into(),
                    to: beta.id.clone(),
                    from: Some(alpha.id.clone()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let beta_api = open_ws_api(&registry, &beta, &root);
        assert_eq!(beta_api.list_environments().unwrap().len(), 1);

        // Deleting Alpha purges Alpha's scoped vault secrets without touching Beta's.
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::Delete {
                    workspace: alpha.id.clone(),
                    yes: true,
                },
            },
            &mut out,
        )
        .unwrap();
        assert!(
            root.get_secret(&prof_vault_key).unwrap().is_none(),
            "profile secret should be purged on delete"
        );
        assert!(
            root.get_secret(&env_vault_key).unwrap().is_none(),
            "env secret should be purged on delete"
        );
        let beta_env = &beta_api.list_environments().unwrap()[0];
        let (_, resolved) = beta_api.get_environment_with_secrets(&beta_env.id).unwrap();
        assert_eq!(resolved.get("DB_PASSWORD").map(String::as_str), Some("pw-123"));
    }

    #[test]
    fn move_connection_migrates_secret_to_scoped_key_and_folder_workspace() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let folder_root = dir.path().join("project");
        std::fs::create_dir_all(&folder_root).unwrap();
        let alpha = registry.create(local_request("Alpha")).unwrap();
        let folder = registry
            .create(CreateWorkspaceRequest {
                name: "Project".into(),
                kind: WorkspaceKind::Folder,
                folder_path: Some(folder_root.clone()),
                remote_host: None,
            })
            .unwrap();
        let root = memory_root();

        let alpha_store = registry.open_profile_store(&alpha, root.clone()).unwrap();
        let added = alpha_store
            .add_profile(qdx_core::AddProfileRequest {
                name: "analytics-pg".into(),
                driver: qdx_core::DriverKind::Postgres,
                env: qdx_core::EnvironmentTag::Prod,
                readonly: Some(true),
                show_all_databases: false,
                tls_mode: Some(qdx_core::TlsMode::VerifyFull),
                uri: qdx_core::SecretString::new(
                    "postgres://reader:secret-conn-pw@db.internal:5432/analytics?sslmode=verify-full",
                ),
                replace: false,
            })
            .unwrap();
        let src_vault_key = format!("ws:{}:{}", alpha.id, added.secret_key);

        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveConnection {
                    connection: "analytics-pg".into(),
                    to: "project".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Moved connection 'analytics-pg'"), "{output}");

        assert!(alpha_store.get_profile("analytics-pg").is_err());
        assert!(root.get_secret(&src_vault_key).unwrap().is_none());

        let folder_store = registry.open_profile_store(&folder, root.clone()).unwrap();
        let moved = folder_store.get_profile("analytics-pg").unwrap();
        assert_ne!(moved.secret_key, added.secret_key);
        let dst_vault_key = format!("ws:{}:{}", folder.id, moved.secret_key);
        assert!(root.get_secret(&dst_vault_key).unwrap().is_some());

        let toml_path = folder_root.join(".qdx").join("connections.toml");
        let raw_toml = std::fs::read_to_string(&toml_path).unwrap();
        assert!(raw_toml.contains("analytics-pg"));
        assert!(!raw_toml.contains("secret-conn-pw"));
    }

    #[test]
    fn duplicate_connection_keeps_source_and_supports_same_workspace_copy() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let alpha = registry.create(local_request("Alpha")).unwrap();
        let beta = registry.create(local_request("Beta")).unwrap();
        let root = memory_root();

        let alpha_store = registry.open_profile_store(&alpha, root.clone()).unwrap();
        alpha_store
            .add_profile(qdx_core::AddProfileRequest {
                name: "app-pg".into(),
                driver: qdx_core::DriverKind::Postgres,
                env: qdx_core::EnvironmentTag::Development,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: Some(qdx_core::TlsMode::Require),
                uri: qdx_core::SecretString::new("postgres://dev:dev-pw@localhost/app?sslmode=require"),
                replace: false,
            })
            .unwrap();

        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateConnection {
                    connection: "app-pg".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("Duplicated connection 'app-pg'"), "{output}");
        assert!(output.contains("kept untouched"), "{output}");

        assert!(alpha_store.get_profile("app-pg").is_ok());
        let beta_store = registry.open_profile_store(&beta, root.clone()).unwrap();
        assert!(beta_store.get_profile("app-pg").is_ok());

        // Same-workspace duplicate creates `<name>-copy`.
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateConnection {
                    connection: "app-pg".into(),
                    to: "beta".into(),
                    from: Some("beta".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap();
        let output = String::from_utf8(out).unwrap();
        assert!(output.contains("as 'app-pg-copy'"), "{output}");
        assert!(beta_store.get_profile("app-pg-copy").is_ok());
    }

    #[test]
    fn move_connection_conflicts_and_guards() {
        let dir = TempDir::new().unwrap();
        let registry = WorkspaceRegistry::with_dir(dir.path());
        let alpha = registry.create(local_request("Alpha")).unwrap();
        let beta = registry.create(local_request("Beta")).unwrap();
        let root = memory_root();

        let alpha_store = registry.open_profile_store(&alpha, root.clone()).unwrap();
        let beta_store = registry.open_profile_store(&beta, root.clone()).unwrap();
        alpha_store
            .add_profile(qdx_core::AddProfileRequest {
                name: "shared-pg".into(),
                driver: qdx_core::DriverKind::Postgres,
                env: qdx_core::EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: Some(qdx_core::TlsMode::Disable),
                uri: qdx_core::SecretString::new("postgres://u:new-pw@new-host/db?sslmode=disable"),
                replace: false,
            })
            .unwrap();
        beta_store
            .add_profile(qdx_core::AddProfileRequest {
                name: "shared-pg".into(),
                driver: qdx_core::DriverKind::Postgres,
                env: qdx_core::EnvironmentTag::Local,
                readonly: Some(false),
                show_all_databases: false,
                tls_mode: Some(qdx_core::TlsMode::Disable),
                uri: qdx_core::SecretString::new("postgres://u:old-pw@old-host/db?sslmode=disable"),
                replace: false,
            })
            .unwrap();

        // Same-workspace move refused.
        let mut out = Vec::new();
        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveConnection {
                    connection: "shared-pg".into(),
                    to: "alpha".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("cannot move to the same workspace"));

        // Federated remote name refused.
        let err = run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::DuplicateConnection {
                    connection: "prod-host/shared-pg".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Rename,
                },
            },
            &mut out,
        )
        .unwrap_err();
        assert!(err.to_string().contains("remote connection"));

        // conflict=skip leaves both untouched.
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveConnection {
                    connection: "shared-pg".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Skip,
                },
            },
            &mut out,
        )
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("Skipped:"));
        assert!(alpha_store.get_profile("shared-pg").is_ok());
        assert_eq!(beta_store.get_profile("shared-pg").unwrap().host, "old-host");

        // conflict=replace overwrites destination and removes source.
        let mut out = Vec::new();
        run(
            &registry,
            &root,
            WorkspacesArgs {
                action: WorkspacesCmd::MoveConnection {
                    connection: "shared-pg".into(),
                    to: "beta".into(),
                    from: Some("alpha".into()),
                    conflict: TransferConflictArg::Replace,
                },
            },
            &mut out,
        )
        .unwrap();
        assert!(alpha_store.get_profile("shared-pg").is_err());
        assert_eq!(beta_store.get_profile("shared-pg").unwrap().host, "new-host");
    }
}
