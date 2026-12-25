//! Opening the DuckDB connection, and the deadline, error and byte rules every call runs under.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use duckdb::{AccessMode, Config, Connection};
use qdx_core::{QdxError, Result};
use tokio::runtime::Handle;

/// Aggregate bytes of decoded rows one query batch keeps. Every row is charged as it arrives
/// and a batch that reaches this is cut short with a warning.
///
/// It bounds what qdx keeps, not what the engine builds: a string or a list DuckDB makes is
/// the engine's own memory until it is decoded (see the note on [`MAX_CELL_BYTES`]).
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest `String` or `Bytes` cell kept; anything larger is cut down to this size.
///
/// DuckDB builds a value whole before qdx sees it, so unlike SQLite there is no engine limit
/// that stops a larger one from existing: the cap applies as soon as the value is decoded.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Deadline, in milliseconds, of the calls that take no policy (`health_check`, schema
/// introspection, ...).
pub const METADATA_TIMEOUT_MS: u64 = 5_000;

/// Longest error text handed back, so a small statement cannot make qdx allocate a huge
/// message.
const MAX_ERROR_BYTES: usize = 1024;
const TRUNCATED_SUFFIX: &str = "… [truncated]";

/// The in-memory database: it lives only as long as the connection keeps it open.
pub(crate) const MEMORY_PATH: &str = ":memory:";

/// The extensions readonly queries may need on first use and cannot load once the connection
/// is locked down (`json` for the JSON functions, `core_functions` for `count_if` and its
/// kin). Each is loaded before the lockdown, and only when the engine reports it as already
/// on this computer: compiled in, or installed earlier by the user. Nothing is downloaded for
/// a readonly connection, and no other name is ever loaded.
const EXTENSIONS_FOR_READS: &[&str] = &["core_functions", "json"];

/// What one call may do to the database while it holds the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Changes nothing: the call runs inside a read-only transaction.
    ReadOnly,
    /// May change the database.
    ReadWrite,
}

/// Why a call on the connection failed: DuckDB itself, or a rule qdx enforces on the way.
#[derive(Debug)]
pub(crate) enum OpError {
    Duck(duckdb::Error),
    Qdx(QdxError),
}

impl From<duckdb::Error> for OpError {
    fn from(err: duckdb::Error) -> Self {
        Self::Duck(err)
    }
}

impl From<QdxError> for OpError {
    fn from(err: QdxError) -> Self {
        Self::Qdx(err)
    }
}

/// The outcome of the part of a call that runs on the connection.
pub(crate) type OpResult<T> = std::result::Result<T, OpError>;

/// How DuckDB itself is holding a readonly connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadonlyGuards {
    /// The access mode of the database: `read_only` for a file opened readonly. An in-memory
    /// database cannot be opened read-only; it is empty, and the other guards and the
    /// read-only transaction of every call hold it instead.
    pub access_mode: String,
    /// External access is refused (`enable_external_access` is off): no file is read or
    /// written, nothing is attached, and no extension is loaded or installed.
    pub external_access_refused: bool,
    /// The local file system is disabled for the engine: it can read the database it already
    /// holds open, and nothing else on disk.
    pub local_filesystem_disabled: bool,
    /// The configuration is locked: no `SET` or `RESET` changes any of this.
    pub configuration_locked: bool,
}

/// The connection to the database, shared by every call of one driver.
///
/// Each call runs on a blocking thread and holds the connection for its whole duration, so
/// only one thread ever uses it at a time and its state always belongs to the call in progress.
pub(crate) struct Slot {
    /// The profile is readonly: every call is held to read-only, whatever mode it asks for.
    /// A file is then opened with `AccessMode::ReadOnly`, so DuckDB itself refuses every
    /// change to it; an in-memory database cannot be opened that way, so there the read-only
    /// transaction of each call is what refuses one.
    profile_read_only: bool,
    connection: Mutex<Connection>,
}

impl Slot {
    /// Opens the connection to the file `path`, or to a private in-memory database when
    /// `path` is `:memory:`.
    ///
    /// A readonly file is opened read-only, so DuckDB refuses every change to it from the
    /// start. A readonly connection, file or memory, is then closed down for good before it
    /// is used: the extensions already installed on the computer that reads may need are
    /// loaded first, then no external access is possible (`enable_external_access = false`),
    /// the local file system is disabled for the engine, and the configuration is locked so
    /// none of this can be undone. What is left is reading the database already open, which
    /// is all a readonly connection is for.
    pub(crate) fn open(path: &str, read_only: bool) -> Result<Self> {
        if path.eq_ignore_ascii_case(MEMORY_PATH) {
            let connection = Connection::open_in_memory().map_err(|err| {
                QdxError::Connection(format!(
                    "DuckDB could not open the in-memory database: {}",
                    describe(&err)
                ))
            })?;
            let slot = Self {
                profile_read_only: read_only,
                connection: Mutex::new(connection),
            };
            slot.lock_down(true)?;
            return Ok(slot);
        }
        let mut config = Config::default();
        if read_only {
            config = config.access_mode(AccessMode::ReadOnly).map_err(|err| {
                QdxError::Connection(format!(
                    "DuckDB could not be configured: {}",
                    describe(&err)
                ))
            })?;
        }
        let connection = Connection::open_with_flags(path, config).map_err(|err| {
            QdxError::Connection(format!(
                "DuckDB could not open the database: {}",
                describe(&err)
            ))
        })?;
        let slot = Self {
            profile_read_only: read_only,
            connection: Mutex::new(connection),
        };
        slot.lock_down(read_only)?;
        Ok(slot)
    }

    fn lock(&self) -> MutexGuard<'_, Connection> {
        self.connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Closes a connection down and fails closed when DuckDB does not confirm every guard.
    ///
    /// Every connection disables external access and locks configuration. Readonly and
    /// in-memory connections additionally disable `LocalFileSystem`; writable on-disk files
    /// keep `LocalFileSystem` enabled so DuckDB can commit their own WAL.
    fn lock_down(&self, disable_local_fs: bool) -> Result<()> {
        let conn = self.lock();
        let refuse = |what: &str, err: &duckdb::Error| {
            QdxError::Connection(format!(
                "DuckDB could not {what} for the connection: {}",
                describe(err)
            ))
        };
        // Only an extension that is already on this computer is loaded, never one that would
        // have to be downloaded: the catalog of extensions says which ones those are. Loading
        // is a no-op for one that is already loaded.
        let installed = conn
            .prepare("SELECT extension_name FROM duckdb_extensions() WHERE installed")
            .and_then(|mut stmt| {
                stmt.query_map([], |row| row.get::<_, String>(0))?
                    .collect::<duckdb::Result<Vec<_>>>()
            })
            .unwrap_or_else(|err| {
                // A catalog that cannot be read only means no extension is preloaded: the
                // guards below do not depend on it.
                tracing::debug!(error = %describe(&err), "DuckDB's extension catalog could not be read");
                Vec::new()
            });
        for name in EXTENSIONS_FOR_READS {
            if installed.iter().any(|loaded| loaded == name) {
                // The name is one of two fixed words, never anything a caller typed.
                conn.execute_batch(&format!("LOAD {name}"))
                    .map_err(|err| refuse("load an extension already installed", &err))?;
            }
        }
        let lockdown_sql = if disable_local_fs {
            "SET memory_limit = '256MB'; \
             SET threads = 2; \
             SET max_temp_directory_size = '64MB'; \
             SET enable_external_access = false; \
             SET disabled_filesystems = 'LocalFileSystem'; \
             SET lock_configuration = true;"
        } else {
            "SET memory_limit = '256MB'; \
             SET threads = 2; \
             SET max_temp_directory_size = '64MB'; \
             SET enable_external_access = false; \
             SET lock_configuration = true;"
        };
        conn.execute_batch(lockdown_sql)
            .map_err(|err| refuse("lock down", &err))?;
        let guards = guards(&conn).map_err(|err| refuse("confirm the guards of", &err))?;
        let (threads, memory_limit): (i64, String) = conn
            .query_row(
                "SELECT current_setting('threads'), current_setting('memory_limit')",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .map_err(|err| refuse("confirm resource limits of", &err))?;
        let ok = guards.external_access_refused
            && guards.configuration_locked
            && threads <= 2
            && !memory_limit.is_empty()
            && (!disable_local_fs || guards.local_filesystem_disabled);
        if !ok {
            return Err(QdxError::Connection(
                "DuckDB did not lock down the connection as asked; refusing to use it".into(),
            ));
        }
        drop(conn);
        Ok(())
    }

    /// Reports the readonly guards as DuckDB holds them for the connection.
    pub(crate) async fn readonly_guards(self: &Arc<Self>) -> Result<ReadonlyGuards> {
        self.read(METADATA_TIMEOUT_MS, |conn| {
            guards(conn).map_err(OpError::from)
        })
        .await
    }

    /// [`Self::run`] for a call that only reads.
    pub(crate) async fn read<T, F>(self: &Arc<Self>, timeout_ms: u64, op: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> OpResult<T> + Send + 'static,
    {
        self.run(Mode::ReadOnly, timeout_ms, op).await
    }

    /// Runs `op` on the connection, on a blocking thread, with the database held to `mode`
    /// and nothing running for longer than `timeout_ms`.
    pub(crate) async fn run<T, F>(self: &Arc<Self>, mode: Mode, timeout_ms: u64, op: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(&mut Connection) -> OpResult<T> + Send + 'static,
    {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);
        let slot = Arc::clone(self);
        let runtime = Handle::current();
        let joined =
            tokio::task::spawn_blocking(move || slot.call(mode, deadline, timeout_ms, runtime, op))
                .await;
        match joined {
            Ok(outcome) => outcome,
            // The call panicked or the runtime shut down under it; the connection is still
            // released, since the panic unwound through the operations that held it.
            Err(_) => Err(QdxError::Query("the DuckDB call did not complete".into())),
        }
    }

    /// The part of a call that runs with the connection held, on a blocking thread.
    fn call<T>(
        self: Arc<Self>,
        mode: Mode,
        deadline: Instant,
        timeout_ms: u64,
        runtime: Handle,
        op: impl FnOnce(&mut Connection) -> OpResult<T>,
    ) -> Result<T> {
        let poisoned = self.connection.is_poisoned();
        let mut conn = self.lock();
        // A call that panicked between its `BEGIN` and its end must not leave a transaction
        // open for the next one.
        if poisoned && let Err(err) = rollback_if_open(&conn) {
            tracing::debug!(error = %err, "DuckDB connection may not be in autocommit mode");
        }
        // Every engine failure is reported through `report`, which alone knows the
        // deadline and can tell a timeout from a refusal.
        let report = |err: OpError| match err {
            OpError::Qdx(err) => err,
            OpError::Duck(err) => duck_error(err, deadline, timeout_ms),
        };
        let mode = if self.profile_read_only {
            // The profile is readonly: a call that asks for read-write, which is the most a
            // readonly policy could ever ask, is held to read-only all the same.
            Mode::ReadOnly
        } else {
            mode
        };
        let interrupt = match enter_mode(&mut conn, mode, deadline, timeout_ms) {
            Ok(()) => InterruptAt::arm(runtime, conn.interrupt_handle(), deadline),
            Err(refused) => return Err(report(refused)),
        };
        let outcome = op(&mut conn);
        // Disarmed before the connection is let go, so its interrupt can only have reached
        // this call.
        drop(interrupt);
        let finished = outcome.and_then(|value| leave_mode(&mut conn, mode).map(|()| value));
        // Whatever became of the call, the connection is handed on with no transaction open:
        // a batch that left one is rolled back here (with a warning from the caller when it
        // ended normally), and so is one a call that failed or timed out left behind.
        if let Err(err) = rollback_if_open(&conn) {
            tracing::debug!(error = %err, "DuckDB connection may not be in autocommit mode");
        }
        finished.map_err(report)
    }
}

/// How DuckDB holds the connection: the access mode, and the three guards a readonly
/// connection is closed down with.
fn guards(conn: &Connection) -> duckdb::Result<ReadonlyGuards> {
    let (access_mode, external_access, configuration_locked) = conn.query_row(
        "SELECT current_setting('access_mode'), current_setting('enable_external_access'), \
                current_setting('lock_configuration')",
        [],
        |row| Ok((row.get(0)?, row.get::<_, bool>(1)?, row.get::<_, bool>(2)?)),
    )?;
    Ok(ReadonlyGuards {
        access_mode,
        external_access_refused: !external_access,
        local_filesystem_disabled: filesystem_disabled(conn),
        configuration_locked,
    })
}

/// Whether the engine refuses the local file system. DuckDB does not read the setting back
/// (`current_setting('disabled_filesystems')` is always empty), so it is asked for a file
/// that does not exist: with the file system disabled it refuses before it looks.
fn filesystem_disabled(conn: &Connection) -> bool {
    conn.query_row("SELECT * FROM glob('__qdx__')", [], |_| Ok(()))
        .err()
        .is_some_and(|err| {
            err.to_string()
                .contains("has been disabled by configuration")
        })
}

/// Gets the connection ready for a call in `mode`: nothing waits for longer than the
/// deadline, and a readonly call runs inside a transaction the engine itself holds read-only.
fn enter_mode(
    conn: &mut Connection,
    mode: Mode,
    deadline: Instant,
    timeout_ms: u64,
) -> OpResult<()> {
    // The wait for an earlier call on the same connection counts toward the deadline, so a
    // caller is answered within the timeout however busy the connection is.
    if Instant::now() >= deadline {
        return Err(QdxError::Timeout(timeout_ms).into());
    }
    if mode == Mode::ReadOnly {
        // DuckDB then refuses every write, whatever statement asks for one.
        conn.execute_batch("BEGIN TRANSACTION READ ONLY")?;
    }
    Ok(())
}

/// Ends what `mode` started. A read-only transaction is rolled back however the call went;
/// an open one would hold the connection for the next call.
fn leave_mode(conn: &mut Connection, mode: Mode) -> OpResult<()> {
    if mode != Mode::ReadOnly {
        return Ok(());
    }
    conn.execute_batch("ROLLBACK")?;
    Ok(())
}

/// Rolls back a transaction the last statement left open, and reports whether there was one.
pub(crate) fn rollback_if_open(conn: &Connection) -> duckdb::Result<bool> {
    match conn.execute_batch("ROLLBACK") {
        Ok(()) => Ok(true),
        Err(err) if says_no_transaction(&err) => Ok(false),
        Err(err) => Err(err),
    }
}

/// Whether DuckDB answered that no transaction was open to roll back.
pub(crate) fn says_no_transaction(err: &duckdb::Error) -> bool {
    err.to_string()
        .to_ascii_lowercase()
        .contains("no transaction is active")
}

/// The qdx error for a failed DuckDB call. An operation DuckDB gave up because it was
/// interrupted at its deadline is reported as the timeout it was; anything else keeps
/// DuckDB's own words, cut to a bounded length.
fn duck_error(err: duckdb::Error, deadline: Instant, timeout_ms: u64) -> QdxError {
    let text = err.to_string();
    if text.starts_with("INTERRUPT Error") && Instant::now() >= deadline {
        tracing::debug!(timeout_ms, "DuckDB call gave up at its deadline");
        return QdxError::Timeout(timeout_ms);
    }
    QdxError::Query(describe(&err))
}

/// DuckDB's description of `err`, never longer than [`MAX_ERROR_BYTES`].
fn describe(err: &duckdb::Error) -> String {
    truncate_utf8(&err.to_string(), MAX_ERROR_BYTES)
}

/// Interrupts the connection when a deadline passes.
///
/// The timer and the call share a lock: an interrupt is only ever delivered while the call
/// it was armed for still holds the connection, so it cannot land on the next call's query.
/// (DuckDB ignores one that arrives while no query is running.)
struct InterruptAt {
    task: Option<tokio::task::JoinHandle<()>>,
    /// Set to `false` by the call under `gate` once its operation is over.
    armed: Arc<AtomicBool>,
    /// Held by the timer while it interrupts and by the call while it disarms.
    gate: Arc<Mutex<()>>,
}

impl InterruptAt {
    fn arm(runtime: Handle, interrupt: Arc<duckdb::InterruptHandle>, deadline: Instant) -> Self {
        let armed = Arc::new(AtomicBool::new(true));
        let gate = Arc::new(Mutex::new(()));
        let timer_armed = Arc::clone(&armed);
        let timer_gate = Arc::clone(&gate);
        let task = runtime.spawn(async move {
            tokio::time::sleep_until(deadline.into()).await;
            // The call holds `gate` for the instant it disarms, so this wait is brief.
            let _turn = timer_gate.lock().unwrap_or_else(PoisonError::into_inner);
            if timer_armed.load(Ordering::Relaxed) {
                interrupt.interrupt();
            }
        });
        Self {
            task: Some(task),
            armed,
            gate,
        }
    }
}

impl Drop for InterruptAt {
    fn drop(&mut self) {
        {
            let _turn = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            self.armed.store(false, Ordering::Relaxed);
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Cuts `text` to at most `max_bytes`, on a UTF-8 character boundary, and marks it when
/// something was cut.
pub(crate) fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let kept = max_bytes.saturating_sub(TRUNCATED_SUFFIX.len());
    format!("{}{TRUNCATED_SUFFIX}", &text[..char_boundary(text, kept)])
}

/// The start byte of the character that contains byte `index`, i.e. the latest position at
/// or before it where a UTF-8 string may be cut.
pub(crate) fn char_boundary(text: &str, index: usize) -> usize {
    let mut cut = index.min(text.len());
    while !text.is_char_boundary(cut) {
        cut -= 1;
    }
    cut
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database file holding one table `t`, and the path DuckDB is handed. The file does
    /// not exist before DuckDB creates it: an existing file that is not a DuckDB database
    /// (an empty one included) is refused rather than overwritten.
    fn database() -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.duckdb");
        let path = path.to_string_lossy().into_owned();
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (x INTEGER)")
            .unwrap();
        (dir, path)
    }

    /// The readonly guards as DuckDB holds them for the connection.
    async fn guards_of(slot: &Arc<Slot>) -> ReadonlyGuards {
        slot.readonly_guards().await.unwrap()
    }

    /// Runs `sql` exactly as DuckDB sees it, with no policy in front of it, and returns
    /// DuckDB's complaint, or `none` when it went through.
    async fn attempt(slot: &Arc<Slot>, mode: Mode, sql: String) -> String {
        slot.run(mode, 5_000, move |conn| {
            conn.execute_batch(&sql)?;
            Ok(())
        })
        .await
        .map_or_else(|err| err.to_string(), |()| "none".to_string())
    }

    #[tokio::test]
    async fn a_readonly_connection_is_locked_down_and_refuses_changes_at_the_engine() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("other.duckdb");
        let other_path = other.to_string_lossy().into_owned();
        Connection::open(&other_path).unwrap();
        let csv = dir.path().join("t.csv");
        let csv_path = csv.to_string_lossy().into_owned();
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, true).unwrap());

        assert_eq!(
            guards_of(&slot).await,
            ReadonlyGuards {
                access_mode: "read_only".into(),
                external_access_refused: true,
                local_filesystem_disabled: true,
                configuration_locked: true,
            }
        );
        // The connection was opened read-only and locked down: it stays that way for a call
        // that asks for read-write, which is the most a readonly policy could ever ask.
        // (`Mode::ReadWrite` is only reachable through these tests: the policy refuses a
        // write on a readonly profile before the connection is touched.)
        for (sql, refused_by) in [
            ("INSERT INTO t VALUES (1)".to_string(), "read-only mode"),
            ("DELETE FROM t".to_string(), "read-only mode"),
            ("UPDATE t SET x = 2".to_string(), "read-only mode"),
            ("DROP TABLE t".to_string(), "read-only mode"),
            ("CREATE TABLE z (y INTEGER)".to_string(), "read-only mode"),
            (
                format!("ATTACH '{other_path}' AS other"),
                "disabled by configuration",
            ),
            (
                format!("COPY t TO '{}'", csv_path),
                "disabled by configuration",
            ),
            (
                format!("SELECT * FROM read_csv('{csv_path}')"),
                "disabled by configuration",
            ),
            (
                "SELECT * FROM read_parquet('x.parquet')".to_string(),
                "disabled by configuration",
            ),
            (
                "SELECT * FROM glob('*')".to_string(),
                "disabled by configuration",
            ),
            ("INSTALL httpfs".to_string(), "disabled"),
            ("LOAD parquet".to_string(), "disabled"),
            ("SET threads = 1".to_string(), "locked"),
            ("SET enable_external_access = true".to_string(), "locked"),
            ("SET disabled_filesystems = ''".to_string(), "locked"),
        ] {
            let complaint = attempt(&slot, Mode::ReadWrite, sql.clone()).await;
            assert!(complaint.contains(refused_by), "{sql}: {complaint}");
        }
        assert!(!csv.exists());

        // What only reads still goes through.
        for sql in [
            "SELECT count(*) FROM t",
            "SELECT count_if(x > 0) FROM t",
            "SELECT * FROM duckdb_tables()",
        ] {
            assert_eq!(
                attempt(&slot, Mode::ReadWrite, sql.to_string()).await,
                "none",
                "{sql}"
            );
        }
        drop(slot);
        drop(file);
    }

    #[tokio::test]
    async fn a_readonly_connection_loads_only_the_extensions_already_installed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.duckdb");
        let path = path.to_string_lossy().into_owned();
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (x INTEGER)")
            .unwrap();
        let slot = Arc::new(Slot::open(&path, true).unwrap());
        // Whether the JSON functions answer depends only on whether the extension is on this
        // computer already: it is never downloaded for a readonly connection. (The locked
        // connection itself can no longer ask: the catalog of extensions reads the disk.)
        let json_installed = Connection::open_in_memory()
            .unwrap()
            .query_row(
                "SELECT count(*) FROM duckdb_extensions() WHERE extension_name = 'json' AND installed",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            > 0;
        let json = attempt(
            &slot,
            Mode::ReadWrite,
            "SELECT '{\"k\": 1}'::JSON -> 'k'".to_string(),
        )
        .await;
        if json_installed {
            assert_eq!(json, "none");
        } else {
            assert!(json.contains("disabled by configuration"), "{json}");
        }
    }

    #[tokio::test]
    async fn a_writable_connection_is_held_read_only_for_every_readonly_call() {
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, false).unwrap());

        // `automatic`: the access mode of a file opened for writing. External access is
        // refused and configuration is locked on every connection; LocalFileSystem stays
        // enabled only so DuckDB can commit the open database's own WAL.
        let guards = guards_of(&slot).await;
        assert_eq!(guards.access_mode, "automatic");
        assert!(guards.external_access_refused);
        assert!(guards.configuration_locked);
        assert!(!guards.local_filesystem_disabled);
        let csv_err = attempt(
            &slot,
            Mode::ReadWrite,
            "SELECT * FROM read_csv('x.csv')".to_string(),
        )
        .await;
        assert!(
            csv_err.contains("disabled by configuration")
                || csv_err.contains("enable_external_access")
                || csv_err.contains("external access"),
            "read_csv should be refused: {csv_err}"
        );
        for sql in ["INSERT INTO t VALUES (1)", "DELETE FROM t"] {
            let complaint = attempt(&slot, Mode::ReadOnly, sql.to_string()).await;
            assert!(complaint.contains("read-only mode"), "{sql}: {complaint}");
        }

        // A call that may write gets the connection back.
        assert_eq!(
            attempt(
                &slot,
                Mode::ReadWrite,
                "INSERT INTO t VALUES (1)".to_string()
            )
            .await,
            "none"
        );
        // And the next readonly call finds the row it wrote: data stays, mode does not.
        assert_eq!(
            attempt(&slot, Mode::ReadOnly, "SELECT count(*) FROM t".to_string()).await,
            "none"
        );
        drop(slot);
        drop(file);
    }

    #[tokio::test]
    async fn a_call_that_outlives_its_deadline_is_interrupted() {
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, false).unwrap());
        let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 1000000000) \
                       SELECT max(x) FROM c";

        let started = Instant::now();
        let err = slot
            .read(200, move |conn| {
                let max: i64 = conn.query_row(runaway, [], |row| row.get(0))?;
                Ok(max)
            })
            .await
            .unwrap_err();
        assert!(matches!(err, QdxError::Timeout(200)), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );

        // The connection is handed on in the state every call expects: no statement running,
        // no transaction open (a call that may write runs none of its own), and still
        // answering.
        let state = slot
            .run(Mode::ReadWrite, 5_000, |conn| {
                Ok((
                    conn.query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))?,
                    rollback_if_open(conn)?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(state, (0, false));
        assert_eq!(
            slot.run(Mode::ReadOnly, 5_000, |conn| {
                Ok(conn.query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))?)
            })
            .await
            .unwrap(),
            0
        );
        // The interrupt of one call never reaches the next: a call that starts right after a
        // timed-out one runs to its end.
        assert_eq!(
            slot.run(Mode::ReadOnly, 5_000, |conn| {
                let n: i64 =
                    conn.query_row("SELECT count(*) FROM range(1000)", [], |row| row.get(0))?;
                Ok(n)
            })
            .await
            .unwrap(),
            1000
        );
        drop(slot);
        drop(file);
    }

    #[tokio::test]
    async fn an_in_memory_database_lives_in_the_one_connection() {
        let memory = Arc::new(Slot::open(MEMORY_PATH, false).unwrap());
        assert_eq!(
            memory
                .run(Mode::ReadWrite, 5_000, |conn| {
                    conn.execute_batch("CREATE TABLE t (x INTEGER); INSERT INTO t VALUES (1)")?;
                    Ok(())
                })
                .await
                .unwrap(),
            ()
        );
        // A readonly call reads the same database the writable one wrote: the read-only
        // transaction goes on for it, the data does not go away.
        assert_eq!(
            attempt(
                &memory,
                Mode::ReadOnly,
                "SELECT count(*) FROM t".to_string()
            )
            .await,
            "none"
        );
        assert!(
            attempt(
                &memory,
                Mode::ReadOnly,
                "INSERT INTO t VALUES (2)".to_string()
            )
            .await
            .contains("read-only mode")
        );

        // Opened for a readonly profile, an in-memory database is empty, locked down, and
        // stays that way.
        let locked = Arc::new(Slot::open(MEMORY_PATH, true).unwrap());
        let guards = guards_of(&locked).await;
        assert_eq!(guards.access_mode, "automatic");
        assert!(guards.external_access_refused);
        assert!(guards.local_filesystem_disabled && guards.configuration_locked);
        for (sql, refused_by) in [
            ("CREATE TABLE t (x INTEGER)".to_string(), "read-only mode"),
            (
                "SELECT * FROM read_csv('x.csv')".to_string(),
                "disabled by configuration",
            ),
        ] {
            let complaint = attempt(&locked, Mode::ReadWrite, sql.clone()).await;
            assert!(complaint.contains(refused_by), "{sql}: {complaint}");
        }
        assert_eq!(
            attempt(&locked, Mode::ReadWrite, "SELECT version()".to_string()).await,
            "none"
        );
    }

    #[test]
    fn limits_are_the_documented_sizes() {
        assert_eq!(MAX_RESULT_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_CELL_BYTES, 1024 * 1024);
    }

    #[test]
    fn error_text_is_cut_on_a_character_boundary() {
        let short = "attempt to write a readonly database";
        assert_eq!(truncate_utf8(short, MAX_ERROR_BYTES), short);

        // Each `é` is two bytes, so a limit that falls inside one must back up to its start.
        let long = "é".repeat(600);
        let cut = truncate_utf8(&long, MAX_ERROR_BYTES);
        assert!(cut.ends_with(TRUNCATED_SUFFIX));
        assert!(cut.len() <= MAX_ERROR_BYTES);
        assert_eq!(
            char_boundary(&long, MAX_ERROR_BYTES - 1),
            MAX_ERROR_BYTES - 2
        );
        assert_eq!(char_boundary(&long, MAX_ERROR_BYTES), MAX_ERROR_BYTES);
    }
}
