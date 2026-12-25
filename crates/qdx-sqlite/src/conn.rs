//! Opening the SQLite connection, and the deadline, error and byte rules every call runs under.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use qdx_core::{QdxError, Result};
use rusqlite::{
    Connection, ErrorCode, InterruptHandle, OpenFlags, config::DbConfig, limits::Limit,
};
use tokio::runtime::Handle;

/// Aggregate bytes of decoded rows one query batch keeps. Every row is charged as it arrives
/// and a batch that reaches this is cut short with a warning.
///
/// It bounds the engine too: no string, blob or row SQLite builds in memory may be larger,
/// since a larger one could never have been kept.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest `String` or `Bytes` cell kept; anything larger is cut down to this size.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Most columns a row may have, on every connection. Each cell is copied out as its row is
/// decoded and charged to the byte budget, so the engine is not left free to build a row of
/// its default 2,000 columns for qdx to walk.
pub const MAX_COLUMNS: usize = 256;
/// Deadline, in milliseconds, of the calls that take no policy (`health_check`, schema
/// introspection, ...).
pub const METADATA_TIMEOUT_MS: u64 = 5_000;

/// Longest error text handed back, so a small statement cannot make qdx allocate a huge
/// message.
const MAX_ERROR_BYTES: usize = 1024;
const TRUNCATED_SUFFIX: &str = "… [truncated]";
/// How long a call blocked on a lock held by another connection waits before it looks at its
/// deadline again.
const LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// How many other databases a connection may have attached: none, on every connection and
/// for a call in either mode. The engine then refuses `ATTACH` and the one `VACUUM INTO`
/// makes for its copy, so no file but the profile's own is ever within reach.
const NO_ATTACHED_DATABASES: i32 = 0;

/// The flags of a connection that must not change the database. `SQLITE_OPEN_URI` is
/// deliberately absent: the stored URI is read by qdx and handed over as a plain file name,
/// never with SQLite's own `file:` parameters (`vfs`, `mode`, ...) attached.
fn read_only_flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX
}

/// The flags of a connection that may change the database; a file that does not exist yet is
/// created, as the `sqlite3` shell does.
fn read_write_flags() -> OpenFlags {
    OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
}

/// What one call may do to the database while it holds the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Changes nothing: `PRAGMA query_only` is on.
    ReadOnly,
    /// May change the profile's own database. No other database can be reached in either
    /// mode, since nothing can be attached.
    ReadWrite,
}

/// Why a call on the connection failed: SQLite itself, or a rule qdx enforces on the way.
#[derive(Debug)]
pub(crate) enum OpError {
    Sqlite(rusqlite::Error),
    Qdx(QdxError),
}

impl From<rusqlite::Error> for OpError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

impl From<QdxError> for OpError {
    fn from(err: QdxError) -> Self {
        Self::Qdx(err)
    }
}

/// The outcome of the part of a call that runs on the connection.
pub(crate) type OpResult<T> = std::result::Result<T, OpError>;

/// The connection to the database, shared by every call of one driver.
///
/// Each call runs on a blocking thread and holds the connection for its whole duration, so
/// only one thread ever uses it at a time (it is opened without its own mutex) and its
/// settings always belong to the call in progress.
pub(crate) struct Slot {
    /// The connection was opened with `SQLITE_OPEN_READ_ONLY`: SQLite itself then refuses
    /// every change to the database file, whatever a later call asks for.
    opened_read_only: bool,
    connection: Mutex<Connection>,
}

impl Slot {
    /// Opens the connection to the file `path`, or to a private in-memory database when
    /// `path` is `:memory:`.
    ///
    /// No second database can be attached to the connection, whichever way it was opened:
    /// `ATTACH` (and the one `VACUUM INTO` makes for its copy) is refused from the start, so
    /// nothing outside the profile's own database is ever within reach. A connection that
    /// must not change the database is closed down a second time over: SQLite is also told
    /// to refuse every change (`PRAGMA query_only`). Loading extensions stays disabled on
    /// every connection: nothing here ever turns it on.
    pub(crate) fn open(path: &str, read_only: bool) -> Result<Self> {
        let flags = if read_only {
            read_only_flags()
        } else {
            read_write_flags()
        };
        let connection = Connection::open_with_flags(path, flags).map_err(|err| {
            QdxError::Connection(format!(
                "SQLite could not open the database: {}",
                describe(&err)
            ))
        })?;
        let slot = Self {
            opened_read_only: read_only,
            connection: Mutex::new(connection),
        };
        {
            let conn = slot
                .connection
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let harden = |err: &rusqlite::Error| {
                QdxError::Connection(format!(
                    "SQLite could not harden the connection: {}",
                    describe(err)
                ))
            };
            // The defensive switch turns off the legacy ways of corrupting a database from
            // SQL: writing `sqlite_master` directly, `PRAGMA writable_schema`, and
            // `PRAGMA journal_mode = OFF`.
            conn.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
                .map_err(|err| harden(&err))?;
            // No second database can ever be attached: the limit is set here, before the
            // connection is handed out, and put back by every call. A call that may write
            // then reaches the profile's own database and no other, just as a readonly one
            // does.
            conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, NO_ATTACHED_DATABASES)
                .map_err(|err| harden(&err))?;
            // The engine runs inside qdx's own process, so a value it builds is qdx's memory:
            // cap each value at 2 MiB (still enough for per-cell truncation over `MAX_CELL_BYTES`)
            // and cap total engine heap at 64 MiB so a wide row cannot allocate gigabytes.
            conn.set_limit(
                Limit::SQLITE_LIMIT_LENGTH,
                i32::try_from(MAX_CELL_BYTES.saturating_mul(2).saturating_add(1))
                    .unwrap_or(i32::MAX),
            )
            .map_err(|err| harden(&err))?;
            conn.execute_batch("PRAGMA hard_heap_limit = 67108864;")
                .map_err(|err| harden(&err))?;
            // No row is wider than `MAX_COLUMNS` either: its cells are copied out one by one
            // as it is decoded, so the engine is not asked for a row of 2,000 columns.
            conn.set_limit(
                Limit::SQLITE_LIMIT_COLUMN,
                i32::try_from(MAX_COLUMNS).unwrap_or(i32::MAX),
            )
            .map_err(|err| harden(&err))?;
            if read_only {
                enter_mode(&conn, &slot, Mode::ReadOnly).map_err(OpError::at_open)?;
            }
        }
        Ok(slot)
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
            Err(_) => Err(QdxError::Query("the SQLite call did not complete".into())),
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
        let mut conn = self.connection.lock().unwrap_or_else(|poisoned| {
            let conn: MutexGuard<Connection> = poisoned.into_inner();
            // A call that panicked between a `BEGIN` of its own and its end must not leave
            // the database locked.
            if !conn.is_autocommit() {
                let _ = conn.execute_batch("ROLLBACK");
            }
            conn
        });
        // Every engine failure is reported through `report`, which alone knows the
        // deadline and can tell a timeout from a refusal.
        let report = |err: OpError| match err {
            OpError::Qdx(err) => err,
            OpError::Sqlite(err) => sqlite_error(err, deadline, timeout_ms),
        };
        let interrupt = match prepare(&mut conn, &self, mode, deadline, timeout_ms) {
            Ok(()) => InterruptAt::arm(runtime, conn.get_interrupt_handle(), deadline),
            Err(refused) => return Err(report(refused)),
        };
        let outcome = op(&mut conn);
        // Disarmed before the connection is let go, so its interrupt can only have reached
        // this call.
        drop(interrupt);
        outcome.map_err(report)
    }
}

/// Gets the connection ready for a call in `mode`: it waits for nothing longer than the
/// deadline, and SQLite confirms the switch of mode.
fn prepare(
    conn: &mut Connection,
    slot: &Slot,
    mode: Mode,
    deadline: Instant,
    timeout_ms: u64,
) -> OpResult<()> {
    // The wait for an earlier call on the same connection counts toward the deadline, so a
    // caller is answered within the timeout however busy the connection is.
    if Instant::now() >= deadline {
        return Err(QdxError::Timeout(timeout_ms).into());
    }
    // A lock held by another process is waited for until the deadline and no longer.
    conn.busy_handler(Some(move |_waits: i32| {
        std::thread::sleep(LOCK_POLL_INTERVAL);
        Instant::now() < deadline
    }))?;
    enter_mode(conn, slot, mode)
}

/// Puts the connection in `mode` for the call about to run, and fails closed when SQLite does
/// not confirm the switch.
///
/// The mode is re-asserted by every call rather than left on the connection, so it is always
/// the one of the call in progress. A connection opened read-only is never put back: it stays
/// `query_only` whatever mode is asked for. What a call that may write does not get back is
/// the attached-database limit: it stays at `NO_ATTACHED_DATABASES` in both modes, so a write
/// policy reaches the profile's own database and no other.
fn enter_mode(conn: &Connection, slot: &Slot, mode: Mode) -> OpResult<()> {
    let read_only = slot.opened_read_only || mode == Mode::ReadOnly;
    conn.execute_batch(if read_only {
        "PRAGMA query_only = ON"
    } else {
        "PRAGMA query_only = OFF"
    })?;
    let reported: i64 = conn.query_row("PRAGMA query_only", [], |row| row.get(0))?;
    // Re-assert the attached-database and heap limits rather than trusting them to have
    // survived the last call.
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, NO_ATTACHED_DATABASES)?;
    let attached_limit = conn.limit(Limit::SQLITE_LIMIT_ATTACHED)?;
    conn.execute_batch("PRAGMA hard_heap_limit = 67108864;")?;
    let heap_limit: i64 = conn.query_row("PRAGMA hard_heap_limit", [], |row| row.get(0))?;
    if (reported != 0) != read_only
        || attached_limit != NO_ATTACHED_DATABASES
        || heap_limit != 67_108_864
    {
        return Err(QdxError::ReadOnlyViolation(format!(
            "SQLite did not switch to {} mode; refusing to run the call",
            if read_only { "read-only" } else { "read-write" }
        ))
        .into());
    }
    Ok(())
}

impl OpError {
    /// The error to report when the connection is being opened, where nothing can have
    /// timed out and every failure is one of the connection.
    fn at_open(self) -> QdxError {
        match self {
            Self::Qdx(err) => err,
            Self::Sqlite(err) => QdxError::Connection(describe(&err)),
        }
    }
}

/// The qdx error for a failed SQLite call. An operation SQLite gave up because it was
/// interrupted, or a lock it could not get before the deadline, is reported as the timeout it
/// was; anything else keeps SQLite's own words, cut to a bounded length.
fn sqlite_error(err: rusqlite::Error, deadline: Instant, timeout_ms: u64) -> QdxError {
    let gave_up = matches!(
        err.sqlite_error_code(),
        Some(ErrorCode::OperationInterrupted | ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    );
    if gave_up && Instant::now() >= deadline {
        tracing::debug!(timeout_ms, "SQLite call gave up at its deadline");
        return QdxError::Timeout(timeout_ms);
    }
    QdxError::Query(describe(&err))
}

/// SQLite's description of `err`, never longer than [`MAX_ERROR_BYTES`].
fn describe(err: &rusqlite::Error) -> String {
    truncate_utf8(&err.to_string(), MAX_ERROR_BYTES)
}

/// Interrupts the connection when a deadline passes.
///
/// It is armed while a call holds the connection and disarmed before the connection is let
/// go, so the interrupt can only reach the call it was armed for: SQLite ignores one that
/// arrives while no statement is running, and the flag makes a timer that fired a moment too
/// late leave the next call alone.
struct InterruptAt {
    task: Option<tokio::task::JoinHandle<()>>,
    armed: Arc<AtomicBool>,
}

impl InterruptAt {
    fn arm(runtime: Handle, interrupt: InterruptHandle, deadline: Instant) -> Self {
        let armed = Arc::new(AtomicBool::new(true));
        let still_armed = Arc::clone(&armed);
        let task = runtime.spawn(async move {
            tokio::time::sleep_until(deadline.into()).await;
            if still_armed.load(Ordering::Relaxed) {
                interrupt.interrupt();
            }
        });
        Self {
            task: Some(task),
            armed,
        }
    }
}

impl Drop for InterruptAt {
    fn drop(&mut self) {
        self.armed.store(false, Ordering::Relaxed);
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

    /// A database file holding one table `t`, and the path SQLite is handed.
    fn database() -> (tempfile::NamedTempFile, String) {
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = file.path().to_string_lossy().into_owned();
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE t (x)")
            .unwrap();
        (file, path)
    }

    /// The readonly guards as SQLite holds them for a call in `mode`: whether it is
    /// `query_only`, and how many other databases it may have attached.
    async fn guards(slot: &Arc<Slot>, mode: Mode) -> (bool, i32) {
        slot.run(mode, 5_000, |conn| {
            let query_only: i64 = conn.query_row("PRAGMA query_only", [], |row| row.get(0))?;
            Ok((query_only != 0, conn.limit(Limit::SQLITE_LIMIT_ATTACHED)?))
        })
        .await
        .unwrap()
    }

    /// Runs `sql` exactly as SQLite sees it, with no policy in front of it, and returns
    /// SQLite's complaint, or `none` when it went through.
    async fn attempt(slot: &Arc<Slot>, mode: Mode, sql: String) -> String {
        slot.run(mode, 5_000, move |conn| {
            conn.execute_batch(&sql)?;
            Ok(())
        })
        .await
        .map_or_else(|err| err.to_string(), |()| "none".to_string())
    }

    #[tokio::test]
    async fn a_read_only_connection_refuses_changes_at_the_engine() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy.db");
        let written = dir.path().join("written");
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, true).unwrap());

        // The connection was opened read-only: it stays that way for a call that asks for
        // read-write, which is the most a readonly policy could ever ask.
        assert_eq!(guards(&slot, Mode::ReadWrite).await, (true, 0));
        for (sql, refused_by) in [
            (
                "INSERT INTO t VALUES (1)".to_string(),
                "attempt to write a readonly database",
            ),
            (
                "DELETE FROM t".to_string(),
                "attempt to write a readonly database",
            ),
            (
                "ATTACH DATABASE ':memory:' AS other".to_string(),
                "too many attached databases",
            ),
            // `VACUUM INTO` writes its copy through a database it attaches for the purpose,
            // so it is the attached-database limit of 0 that stops it.
            (
                format!("VACUUM INTO '{}'", copy.display()),
                "too many attached databases",
            ),
            (
                format!("SELECT writefile('{}', 'x')", written.display()),
                "no such function: writefile",
            ),
            (
                "SELECT readfile('/etc/hosts')".to_string(),
                "no such function: readfile",
            ),
            // The function exists but is never authorized: loading is never switched on.
            (
                "SELECT load_extension('evil')".to_string(),
                "not authorized",
            ),
        ] {
            let complaint = attempt(&slot, Mode::ReadWrite, sql.clone()).await;
            assert!(complaint.contains(refused_by), "{sql}: {complaint}");
        }
        assert!(!copy.exists() && !written.exists());

        // What only reads still goes through.
        assert_eq!(
            attempt(&slot, Mode::ReadWrite, "SELECT count(*) FROM t".to_string()).await,
            "none"
        );

        // A value the engine would build in qdx's own memory is bounded to 2 × MAX_CELL_BYTES
        // before anything is allocated for it; a value of exactly that size is fine.
        let sql_limit = MAX_CELL_BYTES.saturating_mul(2).saturating_add(1);
        assert_eq!(
            attempt(
                &slot,
                Mode::ReadWrite,
                format!("SELECT zeroblob({sql_limit})")
            )
            .await,
            "none"
        );
        assert_eq!(
            attempt(
                &slot,
                Mode::ReadWrite,
                format!("SELECT zeroblob({})", sql_limit + 1)
            )
            .await,
            "query error: string or blob too big"
        );
        // A wide row attempting to allocate hundreds of MiB is stopped by hard_heap_limit.
        let wide = format!(
            "SELECT {}",
            vec!["hex(zeroblob(1000000))"; MAX_COLUMNS].join(",")
        );
        let wide_err = attempt(&slot, Mode::ReadOnly, wide).await;
        assert_ne!(wide_err, "none", "wide row must hit SQLite heap limit");
        drop(slot);
        drop(file);
    }

    #[tokio::test]
    async fn a_writable_connection_is_held_read_only_for_every_readonly_call() {
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, false).unwrap());

        assert_eq!(guards(&slot, Mode::ReadOnly).await, (true, 0));
        for (sql, refused_by) in [
            (
                "INSERT INTO t VALUES (1)",
                "attempt to write a readonly database",
            ),
            ("DELETE FROM t", "attempt to write a readonly database"),
        ] {
            let complaint = attempt(&slot, Mode::ReadOnly, sql.to_string()).await;
            assert!(complaint.contains(refused_by), "{sql}: {complaint}");
        }

        // A call that may write gets the connection back, and only that: it may change the
        // profile's own database, with no more attached than a readonly call.
        assert_eq!(guards(&slot, Mode::ReadWrite).await, (false, 0));
        assert_eq!(
            attempt(
                &slot,
                Mode::ReadWrite,
                "INSERT INTO t VALUES (1)".to_string()
            )
            .await,
            "none"
        );

        // The next readonly call finds the guards back on: a call that may write leaves
        // nothing behind for one that may not.
        assert_eq!(guards(&slot, Mode::ReadOnly).await, (true, 0));
        assert_eq!(
            attempt(&slot, Mode::ReadOnly, "DELETE FROM t".to_string()).await,
            "query error: attempt to write a readonly database"
        );
        assert_eq!(
            attempt(&slot, Mode::ReadOnly, "SELECT count(*) FROM t".to_string()).await,
            "none"
        );
        drop(slot);
        drop(file);
    }

    #[tokio::test]
    async fn no_second_database_can_be_reached_in_either_mode() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy.db");
        // Another database on the machine, holding a row of its own.
        let (other_file, other_path) = database();
        Connection::open(&other_path)
            .unwrap()
            .execute_batch("INSERT INTO t VALUES ('kept')")
            .unwrap();
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, false).unwrap());

        // The limit is put on before the connection is handed out, not left to its first call.
        assert_eq!(
            slot.connection
                .lock()
                .unwrap()
                .limit(Limit::SQLITE_LIMIT_ATTACHED)
                .unwrap(),
            NO_ATTACHED_DATABASES
        );

        // A call that may write changes its own database and nothing else: the limit stays
        // at 0 for it as for a readonly call, so neither `ATTACH` nor the one `VACUUM INTO`
        // makes for its copy goes through, and the other file stays out of reach.
        for (mode, query_only) in [(Mode::ReadOnly, true), (Mode::ReadWrite, false)] {
            assert_eq!(guards(&slot, mode).await, (query_only, 0), "{mode:?}");
            for (sql, refused_by) in [
                (
                    format!("ATTACH DATABASE '{}' AS other", other_path),
                    "too many attached databases",
                ),
                (
                    "ATTACH DATABASE ':memory:' AS other".to_string(),
                    "too many attached databases",
                ),
                (
                    format!("VACUUM INTO '{}'", copy.display()),
                    "too many attached databases",
                ),
            ] {
                let complaint = attempt(&slot, mode, sql.clone()).await;
                assert!(complaint.contains(refused_by), "{mode:?} {sql}: {complaint}");
            }
            // Nothing stayed attached for the statement after, let alone the next call.
            assert_eq!(
                attempt(&slot, mode, "SELECT * FROM other.t".to_string()).await,
                "query error: no such table: other.t"
            );
        }

        // The other database was neither read nor written, and no copy of the profile's
        // database was made.
        let kept: String = Connection::open(&other_path)
            .unwrap()
            .query_row("SELECT x FROM t", [], |row| row.get(0))
            .unwrap();
        assert_eq!(kept, "kept");
        assert!(!copy.exists());
        drop(slot);
        drop((file, other_file, dir));
    }

    #[tokio::test]
    async fn a_call_that_outlives_its_deadline_is_interrupted() {
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, false).unwrap());
        let runaway = "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c WHERE x < 100000000) \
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

        // A lock held by another connection is waited for until the deadline and no longer.
        let holder = Connection::open(&path).unwrap();
        holder
            .execute_batch("BEGIN EXCLUSIVE; INSERT INTO t VALUES (9);")
            .unwrap();
        let started = Instant::now();
        let err = slot
            .run(Mode::ReadWrite, 300, |conn| {
                conn.execute_batch("INSERT INTO t VALUES (1)")?;
                Ok(())
            })
            .await
            .unwrap_err();
        assert!(matches!(err, QdxError::Timeout(300)), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        holder.execute_batch("ROLLBACK").unwrap();

        // The connection is handed on in the state every call expects: no statement running,
        // no transaction open, and still answering.
        let state = slot
            .read(5_000, |conn| {
                Ok((
                    conn.is_autocommit(),
                    conn.query_row("SELECT count(*) FROM t", [], |row| row.get::<_, i64>(0))?,
                ))
            })
            .await
            .unwrap();
        assert_eq!(state, (true, 0));
        drop(slot);
        drop(file);
    }

    #[tokio::test]
    async fn an_in_memory_database_lives_in_the_one_connection() {
        let memory = Arc::new(Slot::open(":memory:", false).unwrap());
        assert_eq!(
            memory
                .run(Mode::ReadWrite, 5_000, |conn| {
                    conn.execute_batch("CREATE TABLE t (x); INSERT INTO t VALUES (1)")?;
                    Ok(())
                })
                .await
                .unwrap(),
            ()
        );
        // A readonly call reads the same database the writable one wrote: the guards go on
        // for it, the data does not go away.
        assert_eq!(guards(&memory, Mode::ReadOnly).await, (true, 0));
        assert_eq!(
            attempt(
                &memory,
                Mode::ReadOnly,
                "SELECT count(*) FROM t".to_string()
            )
            .await,
            "none"
        );
        assert_eq!(
            attempt(
                &memory,
                Mode::ReadOnly,
                "INSERT INTO t VALUES (2)".to_string()
            )
            .await,
            "query error: attempt to write a readonly database"
        );

        // Its writable calls change it and nothing else: no file can be attached to it and
        // `VACUUM INTO` cannot copy it out, in either mode.
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("copy.db");
        assert_eq!(guards(&memory, Mode::ReadWrite).await, (false, 0));
        for mode in [Mode::ReadOnly, Mode::ReadWrite] {
            for (sql, refused_by) in [
                (
                    "ATTACH DATABASE ':memory:' AS other".to_string(),
                    "too many attached databases",
                ),
                (
                    format!("VACUUM INTO '{}'", copy.display()),
                    "too many attached databases",
                ),
            ] {
                let complaint = attempt(&memory, mode, sql.clone()).await;
                assert!(complaint.contains(refused_by), "{mode:?} {sql}: {complaint}");
            }
        }
        assert!(!copy.exists());
        drop(dir);

        // Opened read-only, an in-memory database is empty and stays that way.
        let locked = Arc::new(Slot::open(":memory:", true).unwrap());
        assert_eq!(guards(&locked, Mode::ReadWrite).await, (true, 0));
        assert_eq!(
            attempt(&locked, Mode::ReadWrite, "CREATE TABLE t (x)".to_string()).await,
            "query error: attempt to write a readonly database"
        );
        assert_eq!(
            attempt(
                &locked,
                Mode::ReadWrite,
                "SELECT sqlite_version()".to_string()
            )
            .await,
            "none"
        );
    }

    #[test]
    fn limits_are_the_documented_sizes() {
        assert_eq!(MAX_RESULT_BYTES, 16 * 1024 * 1024);
        assert_eq!(MAX_CELL_BYTES, 1024 * 1024);
        assert_eq!(MAX_COLUMNS, 256);
    }

    #[tokio::test]
    async fn a_row_is_never_wider_than_the_column_limit() {
        let (file, path) = database();
        let slot = Arc::new(Slot::open(&path, false).unwrap());
        // The limit holds for a call in either mode: nothing of a call puts it back.
        for mode in [Mode::ReadOnly, Mode::ReadWrite] {
            let limit = slot
                .run(mode, 5_000, |conn| Ok(conn.limit(Limit::SQLITE_LIMIT_COLUMN)?))
                .await
                .unwrap();
            assert_eq!(Ok(limit), i32::try_from(MAX_COLUMNS), "{mode:?}");
        }

        // As many result columns as the limit allows go through; one more is refused by the
        // engine, before there is any row to hold.
        let select = |columns: usize| format!("SELECT {}", vec!["1"; columns].join(","));
        assert_eq!(
            attempt(&slot, Mode::ReadOnly, select(MAX_COLUMNS)).await,
            "none"
        );
        let refused = attempt(&slot, Mode::ReadOnly, select(MAX_COLUMNS + 1)).await;
        assert!(refused.contains("too many columns"), "{refused}");

        // Nor can a table with a wider row be made to read from.
        let create = |name: &str, columns: usize| {
            let names = (0..columns).map(|ix| format!("c{ix}")).collect::<Vec<_>>();
            format!("CREATE TABLE {name} ({})", names.join(","))
        };
        assert_eq!(
            attempt(&slot, Mode::ReadWrite, create("wide", MAX_COLUMNS)).await,
            "none"
        );
        let refused = attempt(&slot, Mode::ReadWrite, create("too_wide", MAX_COLUMNS + 1)).await;
        assert!(refused.contains("too many columns"), "{refused}");

        // A connection opened read-only is held to the same width.
        let locked = Arc::new(Slot::open(&path, true).unwrap());
        let refused = attempt(&locked, Mode::ReadWrite, select(MAX_COLUMNS + 1)).await;
        assert!(refused.contains("too many columns"), "{refused}");
        drop((slot, locked));
        drop(file);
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
