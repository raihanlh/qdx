//! SQLite driver for qdx: one database in a single local file, or in memory (`:memory:`).
//!
//! A SQLite database has one schema, `main`, which is the driver's namespace; its containers
//! are the tables and views `sqlite_master` lists.
//!
//! Every call runs on a blocking thread and holds the connection for its whole duration, so
//! a connection is used by one thread at a time and its settings always belong to the call in
//! progress. Nothing a caller types reaches SQLite before the policy has parsed it: only the
//! statement the policy hands back runs, exactly as rendered.
//!
//! Read-only is enforced three times over. A readonly profile opens the file with
//! `SQLITE_OPEN_READ_ONLY`, so SQLite itself refuses every change. Every call under a readonly
//! policy is run with `PRAGMA query_only` on and with no database attachable, whether or not
//! the profile could write. And a call is interrupted when it outlives the policy's timeout.

mod conn;
mod query;
mod schema;

use std::sync::Arc;

use async_trait::async_trait;
use qdx_core::{
    BrowseRequest, ConnectionHealth, ConnectionProfile, DatabaseDriver, DriverCapabilities,
    DriverFactory, DriverKind, ExecutionPolicy, ExplainPlan, JoinSuggestion, MutationResult,
    ObjectSchema, ObjectStats, QdxError, QueryResult, Result, SchemaTree, SecretString, StagedEdit,
    parse_connection_uri,
};
use rusqlite::limits::Limit;

use crate::conn::Slot;

/// The one namespace of a SQLite database: every object lives in the `main` schema.
pub const NAMESPACE: &str = "main";

pub use crate::conn::{MAX_CELL_BYTES, MAX_RESULT_BYTES, METADATA_TIMEOUT_MS};
pub use crate::query::MAX_STAGED_EDITS;

/// SQLite [`DriverFactory`] implementation backed by `rusqlite`.
#[derive(Debug, Default)]
pub struct SqliteDriverFactory;

impl SqliteDriverFactory {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl DriverFactory for SqliteDriverFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::Sqlite
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = SqliteDriver::connect(profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active SQLite driver holding the one connection to the database.
pub struct SqliteDriver {
    slot: Arc<Slot>,
    /// The profile may never change the database, whatever policy a call carries.
    profile_readonly: bool,
}

impl SqliteDriver {
    /// Opens the database the stored URI names: read-only when the profile is readonly, and
    /// read-write (creating the file if it does not exist) otherwise.
    ///
    /// The file is opened here rather than on first use, so a path that cannot be opened is
    /// reported where an unreachable server would be.
    pub async fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let path = database_path(secret_uri.expose())?;
        let read_only = profile.readonly;
        let slot = tokio::task::spawn_blocking(move || Slot::open(&path, read_only))
            .await
            .map_err(|_| QdxError::Query("the SQLite connection could not be opened".into()))??;
        Ok(Self {
            slot: Arc::new(slot),
            profile_readonly: read_only,
        })
    }
}

impl std::fmt::Debug for SqliteDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The database path is left out: a driver may well end up in a log line.
        f.debug_struct("SqliteDriver")
            .field("profile_readonly", &self.profile_readonly)
            .finish_non_exhaustive()
    }
}

/// The file, or `:memory:`, a stored `sqlite://` URI names, read by the same rules that
/// accept it for a profile: never as a SQLite `file:` URI, so none of SQLite's own URI
/// parameters can reach the engine.
fn database_path(uri: &str) -> Result<String> {
    let parsed = parse_connection_uri(DriverKind::Sqlite, uri)?;
    parsed
        .database
        .filter(|path| !path.is_empty())
        .ok_or_else(|| QdxError::InvalidUri("the SQLite URI names no database file".into()))
}

/// How SQLite itself is holding the database while a readonly call runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadonlyGuards {
    /// `PRAGMA query_only` is on: SQLite refuses every change, whatever statement asks.
    pub query_only: bool,
    /// How many databases may be attached; a readonly call allows none.
    pub attached_limit: i32,
}

impl SqliteDriver {
    /// Reports the readonly guards as SQLite holds them for a readonly call.
    pub async fn readonly_guards(&self) -> Result<ReadonlyGuards> {
        self.slot
            .read(METADATA_TIMEOUT_MS, |conn| {
                let query_only: i64 = conn.query_row("PRAGMA query_only", [], |row| row.get(0))?;
                Ok(ReadonlyGuards {
                    query_only: query_only != 0,
                    attached_limit: conn.limit(Limit::SQLITE_LIMIT_ATTACHED)?,
                })
            })
            .await
    }
}

/// Refuses a namespace other than the database's only schema.
fn ensure_namespace(namespace: &str) -> Result<()> {
    if namespace.eq_ignore_ascii_case(NAMESPACE) {
        return Ok(());
    }
    Err(QdxError::Query(format!(
        "unknown schema '{namespace}': a SQLite database has only the '{NAMESPACE}' schema"
    )))
}

#[async_trait]
impl DatabaseDriver for SqliteDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::Sqlite
    }

    fn capabilities(&self) -> DriverCapabilities {
        DriverCapabilities::SQL
            | DriverCapabilities::EXPLAIN
            | DriverCapabilities::TRANSACTIONS
            | DriverCapabilities::SCHEMA_STRICT
            | DriverCapabilities::FOREIGN_KEYS
    }

    async fn health_check(&self) -> Result<ConnectionHealth> {
        schema::health_check(&self.slot).await
    }

    async fn list_databases(&self) -> Result<Vec<String>> {
        Ok(vec![NAMESPACE.to_string()])
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        schema::introspect_schema(&self.slot).await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        ensure_namespace(namespace)?;
        schema::describe_object(&self.slot, name).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        ensure_namespace(namespace)?;
        schema::object_stats(&self.slot, name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
        ensure_namespace(namespace)?;
        query::count_rows(&self.slot, namespace, name, filter, policy).await
    }

    async fn suggest_joins(
        &self,
        namespace: Option<&str>,
        object: Option<&str>,
    ) -> Result<Vec<JoinSuggestion>> {
        schema::suggest_joins(&self.slot, namespace, object).await
    }

    async fn execute_query(
        &self,
        query: &str,
        policy: &ExecutionPolicy,
    ) -> Result<Vec<QueryResult>> {
        query::execute_query(&self.slot, query, policy, self.profile_readonly).await
    }

    async fn browse_object(
        &self,
        request: &BrowseRequest,
        policy: &ExecutionPolicy,
    ) -> Result<QueryResult> {
        ensure_namespace(&request.namespace)?;
        query::browse_object(&self.slot, request, policy).await
    }

    async fn explain_query(
        &self,
        query: &str,
        analyze: bool,
        policy: &ExecutionPolicy,
    ) -> Result<ExplainPlan> {
        query::explain_query(&self.slot, query, analyze, policy).await
    }

    async fn apply_staged_edits(
        &self,
        edits: &[StagedEdit],
        policy: &ExecutionPolicy,
    ) -> Result<MutationResult> {
        query::apply_staged_edits(&self.slot, edits, policy, self.profile_readonly).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uri_names_a_plain_file_or_memory() {
        for (uri, path) in [
            ("sqlite:///abs/app.db", "/abs/app.db"),
            ("sqlite://rel/app.db", "rel/app.db"),
            ("sqlite://./app.db", "./app.db"),
            ("sqlite://:memory:", ":memory:"),
            ("sqlite::memory:", ":memory:"),
            ("sqlite:///tmp/with%20space.db", "/tmp/with space.db"),
            ("SQLITE:///App.db", "/App.db"),
        ] {
            assert_eq!(database_path(uri).unwrap(), path, "{uri}");
        }
    }

    #[test]
    fn a_uri_that_smuggles_sqlite_parameters_is_refused() {
        for uri in [
            "postgres://localhost/app",
            "sqlite://",
            "file:/tmp/app.db?mode=rw",
            "sqlite:///tmp/app.db?vfs=unix",
            "sqlite:///tmp/app.db#frag",
            "sqlite://user:pw@/tmp/app.db",
        ] {
            assert!(database_path(uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn only_the_one_schema_is_known() {
        assert!(ensure_namespace("main").is_ok());
        assert!(ensure_namespace("MAIN").is_ok());
        let err = ensure_namespace("public").unwrap_err();
        assert!(err.to_string().contains("only the 'main' schema"), "{err}");
    }
}
