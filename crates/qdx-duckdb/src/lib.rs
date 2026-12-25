//! DuckDB driver for qdx: an analytical database in a single local file, or in memory
//! (`:memory:`).
//!
//! A DuckDB database holds schemas, which are the driver's namespaces (`main` in every
//! database, more where a user made them); their containers are the tables and views the
//! `duckdb_tables()` and `duckdb_views()` catalog functions list. Only the database the
//! connection opened is read: nothing of the engine's own catalogs, and nothing attached.
//!
//! Every call runs on a blocking thread and holds the connection for its whole duration, so
//! a connection is used by one thread at a time and its state always belongs to the call in
//! progress. Nothing a caller types reaches DuckDB before the policy has parsed it: only the
//! statement the policy hands back runs, exactly as rendered.
//!
//! Read-only is enforced three times over. A readonly profile opens a file with
//! `AccessMode::ReadOnly`, so DuckDB itself refuses every change, and a readonly connection
//! (file or memory) is closed down before it is used: no external access, no local file
//! system for the engine, and a locked configuration. Every call under a
//! readonly policy also runs inside a transaction the engine holds read-only, whether or not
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

use crate::conn::Slot;

/// The schema every DuckDB database has, and the namespace of an object when none is named.
pub const NAMESPACE: &str = "main";

pub use crate::conn::{MAX_CELL_BYTES, MAX_RESULT_BYTES, METADATA_TIMEOUT_MS, ReadonlyGuards};
pub use crate::query::MAX_STAGED_EDITS;

/// DuckDB [`DriverFactory`] implementation backed by the `duckdb` crate.
#[derive(Debug, Default)]
pub struct DuckDbDriverFactory;

impl DuckDbDriverFactory {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl DriverFactory for DuckDbDriverFactory {
    fn kind(&self) -> DriverKind {
        DriverKind::DuckDb
    }

    async fn connect(
        &self,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Arc<dyn DatabaseDriver>> {
        let driver = DuckDbDriver::connect(profile, secret_uri).await?;
        Ok(Arc::new(driver))
    }
}

/// Active DuckDB driver holding the one connection to the database.
pub struct DuckDbDriver {
    slot: Arc<Slot>,
    /// The profile may never change the database, whatever policy a call carries.
    profile_readonly: bool,
}

impl DuckDbDriver {
    /// Opens the database the stored URI names: read-only and closed down when the profile is
    /// readonly, and read-write (creating the file if it does not exist) otherwise.
    ///
    /// The file is opened here rather than on first use, so a path that cannot be opened is
    /// reported where an unreachable server would be.
    pub async fn connect(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let path = database_path(secret_uri.expose())?;
        let read_only = profile.readonly;
        let slot = tokio::task::spawn_blocking(move || Slot::open(&path, read_only))
            .await
            .map_err(|_| QdxError::Query("the DuckDB connection could not be opened".into()))??;
        Ok(Self {
            slot: Arc::new(slot),
            profile_readonly: read_only,
        })
    }
}

impl std::fmt::Debug for DuckDbDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The database path is left out: a driver may well end up in a log line.
        f.debug_struct("DuckDbDriver")
            .field("profile_readonly", &self.profile_readonly)
            .finish_non_exhaustive()
    }
}

/// The file, or `:memory:`, a stored `duckdb://` URI names, read by the same rules that
/// accept it for a profile: a plain file name, never with an engine setting attached.
fn database_path(uri: &str) -> Result<String> {
    let parsed = parse_connection_uri(DriverKind::DuckDb, uri)?;
    parsed
        .database
        .filter(|path| !path.is_empty())
        .ok_or_else(|| QdxError::InvalidUri("the DuckDB URI names no database file".into()))
}

#[async_trait]
impl DatabaseDriver for DuckDbDriver {
    fn kind(&self) -> DriverKind {
        DriverKind::DuckDb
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
        schema::list_databases(&self.slot).await
    }

    async fn introspect_schema(&self) -> Result<SchemaTree> {
        schema::introspect_schema(&self.slot).await
    }

    async fn describe_object(&self, namespace: &str, name: &str) -> Result<ObjectSchema> {
        schema::describe_object(&self.slot, namespace, name).await
    }

    async fn object_stats(&self, namespace: &str, name: &str) -> Result<ObjectStats> {
        schema::object_stats(&self.slot, namespace, name).await
    }

    async fn count_rows(
        &self,
        namespace: &str,
        name: &str,
        filter: Option<&str>,
        policy: &ExecutionPolicy,
    ) -> Result<u64> {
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

impl DuckDbDriver {
    /// Reports the readonly guards as DuckDB holds them for the connection.
    pub async fn readonly_guards(&self) -> Result<ReadonlyGuards> {
        self.slot.readonly_guards().await
    }

    /// For the tests that prove what the *engine* refuses on its own: runs `sql` exactly as
    /// DuckDB sees it, with no policy in front of it and asking for read-write, which is the
    /// most any call could ever ask. A readonly profile is still held to read-only, by the
    /// access mode it was opened with and by the transaction of the call.
    #[doc(hidden)]
    pub async fn attempt_as_engine(&self, sql: String) -> Result<()> {
        self.slot
            .run(conn::Mode::ReadWrite, METADATA_TIMEOUT_MS, move |conn| {
                conn.execute_batch(&sql)?;
                Ok(())
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_uri_names_a_plain_file_or_memory() {
        for (uri, path) in [
            ("duckdb:///abs/app.duckdb", "/abs/app.duckdb"),
            ("duckdb://rel/app.duckdb", "rel/app.duckdb"),
            ("duckdb://./app.duckdb", "./app.duckdb"),
            ("duckdb://:memory:", ":memory:"),
            ("duckdb::memory:", ":memory:"),
            (
                "duckdb:///tmp/with%20space.duckdb",
                "/tmp/with space.duckdb",
            ),
            ("DUCKDB:///App.db", "/App.db"),
        ] {
            assert_eq!(database_path(uri).unwrap(), path, "{uri}");
        }
    }

    #[test]
    fn a_uri_that_smuggles_duckdb_settings_is_refused() {
        for uri in [
            "postgres://localhost/app",
            "sqlite:///tmp/app.db",
            "duckdb://",
            "duckdb:///tmp/app.duckdb?access_mode=read_write",
            "duckdb:///tmp/app.duckdb#frag",
            "duckdb://user:pw@/tmp/app.duckdb",
            "file:/tmp/app.duckdb",
        ] {
            assert!(database_path(uri).is_err(), "{uri}");
        }
    }
}
