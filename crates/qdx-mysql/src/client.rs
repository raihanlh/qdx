//! The server a profile names, and the connection, deadline, TLS, size and error rules every
//! call runs under.
//!
//! A connection is opened for each call and dropped when the call ends. Nothing it did can
//! carry over to another call: not a session setting, not an open transaction, and not a
//! statement abandoned when its deadline passed. A connection that outlived its deadline is
//! never reused, and the server is asked, on a connection of its own, to stop the statement
//! it was running (`KILL QUERY`).
//!
//! Credentials come from the user information of the URI alone. Every query pair of the URI
//! is dropped: the pairs the client library accepts are settings of its own (`socket`,
//! `setup`, `init`, `pool_min`, `compress`, ...) that would ride along with, and possibly
//! against, the ones set here for every connection. Whether a connection encrypts comes from
//! the profile's `tls_mode`: under `Prefer` only a server that offers no TLS at all gets a
//! plaintext connection, and a TLS attempt that fails for any other reason is an error.
//!
//! The client library is given no `LOCAL INFILE` handler, so a server that asks for a file on
//! this machine, in answer to any statement, is refused by the library itself.

use std::fmt;
use std::time::{Duration, Instant};

use mysql_async::prelude::Queryable;
use mysql_async::{Conn, DriverError, Error as MysqlError, IoError, OptsBuilder, Params, SslOpts};
use percent_encoding::percent_decode_str;
use qdx_core::{
    ConnectionProfile, DriverKind, QdxError, Result, SecretString, TlsMode, parse_connection_uri,
    redact_secrets,
};
use url::Url;

use crate::decode::{ByteBudget, Fetched, column_metas};

/// Largest amount of decoded rows kept for one batch of statements, however large a result
/// the server would send: a row that does not fit is dropped and the result is marked
/// truncated at this limit.
///
/// One bound is the protocol's: the library buffers a whole row packet before it is decoded,
/// so the per-cell limit below applies to a row no larger than [`MAX_PACKET_BYTES`], and a
/// larger one is refused as a packet error.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;
/// Longest `String` or `Json` cell kept; anything larger is cut down to this size.
pub const MAX_CELL_BYTES: usize = 1024 * 1024;
/// Deadline, in milliseconds, of the calls that take no policy (`health_check`, schema
/// introspection, ...).
pub const METADATA_TIMEOUT_MS: u64 = 5_000;
/// Most rows a listing of the `information_schema` catalog asks the server for.
pub const MAX_CATALOG_ROWS: usize = 100_000;

/// Largest packet read from the server. A row is one packet, so this is also the largest row
/// that can be decoded: the whole result budget, with room for the protocol's framing.
const MAX_PACKET_BYTES: usize = MAX_RESULT_BYTES + 1024 * 1024;
const MIB: usize = 1024 * 1024;
/// Longest error text handed back, so a small statement cannot make qdx allocate a huge
/// message.
const MAX_ERROR_BYTES: usize = 1024;
/// Most time spent on opening a connection, within the deadline of the call that needs it.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Most time spent on the connection that asks the server to stop a statement abandoned at
/// its deadline.
const CANCEL_TIMEOUT: Duration = Duration::from_secs(5);
const KEEPALIVE: Duration = Duration::from_secs(30);
/// The wait the server allows an idle connection; given here so the library need not ask.
const WAIT_TIMEOUT_SECS: usize = 28_800;
/// Largest `max_statement_time` MariaDB accepts, in seconds: one year.
const MAX_MARIADB_STATEMENT_SECS: u64 = 31_536_000;
const TRUNCATED_SUFFIX: &str = "… [truncated]";

/// Server error codes qdx reads as something other than a failed query.
mod code {
    pub const UNKNOWN_DATABASE: u16 = 1049;
    pub const DB_ACCESS_DENIED: u16 = 1044;
    pub const ACCESS_DENIED: u16 = 1045;
    pub const ACCESS_DENIED_NO_PASSWORD: u16 = 1698;
    pub const TABLE_ACCESS_DENIED: u16 = 1142;
    pub const COLUMN_ACCESS_DENIED: u16 = 1143;
    pub const QUERY_INTERRUPTED: u16 = 1317;
    pub const READ_ONLY_TRANSACTION: u16 = 1792;
    /// MariaDB: the statement outlived `max_statement_time`.
    pub const STATEMENT_TIMEOUT: u16 = 1969;
    /// MySQL: the statement outlived `max_execution_time`.
    pub const QUERY_TIMEOUT: u16 = 3024;
}

/// How a call connects over TLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tls {
    /// Plaintext.
    Off,
    /// TLS when the server offers it, plaintext when it does not.
    Preferred,
    /// TLS without authenticating the server: the self-signed deployment.
    Unverified,
    /// TLS with the certificate chain and the host name verified.
    Verified,
}

impl Tls {
    fn from_mode(mode: TlsMode) -> Self {
        match mode {
            TlsMode::Disable => Self::Off,
            TlsMode::Prefer => Self::Preferred,
            TlsMode::Require => Self::Unverified,
            TlsMode::VerifyFull => Self::Verified,
        }
    }

    /// The TLS settings the client library connects with, or `None` for plaintext. A server
    /// that cannot complete the handshake of `Self::Verified` or `Self::Preferred` is an
    /// error, never a reason to fall back to plaintext: only a server that offers no TLS at
    /// all gets a plaintext connection, and only under `Preferred`.
    fn ssl_opts(self) -> Option<SslOpts> {
        match self {
            Self::Off => None,
            Self::Preferred | Self::Verified => Some(SslOpts::default()),
            Self::Unverified => Some(
                SslOpts::default()
                    .with_danger_accept_invalid_certs(true)
                    .with_danger_skip_domain_validation(true),
            ),
        }
    }
}

/// The TLS settings a profile with `tls_mode` connects with, or `None` for plaintext.
///
/// `Disable` is plaintext. `Prefer` and `VerifyFull` verify the certificate chain and the
/// host name. `Require` encrypts without authenticating the server, as it does for
/// PostgreSQL and MongoDB: it is the mode of the self-signed deployment.
#[must_use]
pub fn tls_options(tls_mode: TlsMode) -> Option<SslOpts> {
    Tls::from_mode(tls_mode).ssl_opts()
}

/// Whether the server, in `err`, said it offers no TLS: the one error `Prefer` answers with
/// a plaintext connection.
#[must_use]
fn offers_no_tls(err: &MysqlError) -> bool {
    matches!(
        err,
        MysqlError::Driver(DriverError::NoClientSslFlagFromServer)
    )
}

/// Whether an attempt to connect with TLS, made under `tls` and failed with `err`, may be
/// followed by one in plaintext. Only `Prefer` allows that, and only for a server that offers
/// no TLS at all. Every other failure of the encrypted attempt is final: a handshake that was
/// refused or broke (a certificate that did not verify, a connection closed, a server that
/// answered with an error) never ends in a plaintext connection carrying the credentials.
#[must_use]
fn falls_back_to_plaintext(tls: Tls, err: &MysqlError) -> bool {
    tls == Tls::Preferred && offers_no_tls(err)
}

/// The statement that bounds the next one on the server itself, if the server has such a
/// setting. MySQL takes milliseconds and binds `SELECT` statements only; MariaDB takes whole
/// seconds and binds every statement.
fn timeout_statement(kind: DriverKind, timeout_ms: u64) -> Option<String> {
    match kind {
        DriverKind::Mysql => Some(format!(
            "SET SESSION max_execution_time = {}",
            timeout_ms.max(1).min(u64::from(u32::MAX))
        )),
        DriverKind::MariaDb => Some(format!(
            "SET SESSION max_statement_time = {}",
            timeout_ms
                .max(1)
                .div_ceil(1000)
                .min(MAX_MARIADB_STATEMENT_SECS)
        )),
        _ => None,
    }
}

/// The server of one profile: where a connection is opened, how it is encrypted and
/// authenticated, and which secret has to stay out of every error.
pub(crate) struct Endpoint {
    kind: DriverKind,
    /// Everything but TLS and the database, which each connection attempt sets itself.
    opts: OptsBuilder,
    tls: Tls,
    /// The database the URI names, when the profile does not override it.
    uri_database: Option<String>,
    /// The URI as stored, which is never sent again: it is kept only so that the password in
    /// it can be kept out of an error message.
    secret: SecretString,
}

impl Endpoint {
    /// Reads the profile and its URI into an endpoint. Nothing is sent: an unreachable server
    /// is reported by the first call.
    pub(crate) fn connect(
        kind: DriverKind,
        profile: &ConnectionProfile,
        secret_uri: &SecretString,
    ) -> Result<Self> {
        let uri = secret_uri.expose().trim();
        parse_connection_uri(kind, uri)?;
        let url = Url::parse(uri).map_err(|err| QdxError::InvalidUri(err.to_string()))?;
        let host = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| QdxError::InvalidUri("URI is missing a host".into()))?;
        let opts = OptsBuilder::default()
            .ip_or_hostname(host)
            .tcp_port(url.port().unwrap_or_else(|| kind.default_port()))
            .user(decode(url.username()).filter(|user| !user.is_empty()))
            .pass(
                url.password()
                    .and_then(decode)
                    .filter(|password| !password.is_empty()),
            )
            // Always TCP: the library would otherwise reconnect through the socket the
            // server reports, which is not the address the profile names.
            .prefer_socket(Some(false))
            .tcp_keepalive(Some(KEEPALIVE))
            .max_allowed_packet(Some(MAX_PACKET_BYTES))
            .wait_timeout(Some(WAIT_TIMEOUT_SECS));
        Ok(Self {
            kind,
            opts,
            tls: Tls::from_mode(profile.tls_mode),
            uri_database: url
                .path()
                .trim_start_matches('/')
                .split('/')
                .next()
                .filter(|segment| !segment.is_empty())
                .and_then(decode),
            secret: SecretString::new(uri.to_string()),
        })
    }

    pub(crate) fn kind(&self) -> DriverKind {
        self.kind
    }

    /// The database the URI names, when the profile does not override it.
    pub(crate) fn uri_database(&self) -> Option<&str> {
        self.uri_database.as_deref()
    }

    /// Opens a connection with `database` as the one unqualified names resolve in. The
    /// connection is new, never taken from a pool, so that nothing of an earlier call can be
    /// left on it.
    ///
    /// A connection that encrypts is attempted once. Only under `Prefer`, and only when the
    /// server said it offers no TLS at all, is it attempted again in plaintext
    /// ([`falls_back_to_plaintext`]); any other failure of that attempt is the call's error.
    pub(crate) async fn open(&self, database: Option<&str>) -> Result<Session> {
        let plaintext = self.opts.clone().db_name(database);
        let Some(ssl) = self
            .tls
            .ssl_opts()
            .map(|opts| self.trust_system_roots(opts))
        else {
            // `Disable`: plaintext is what the profile asked for, and the only attempt.
            return match self.establish(plaintext).await {
                Ok(session) => Ok(session),
                Err(err) => Err(self.mapped_error(err)),
            };
        };
        match self.establish(plaintext.clone().ssl_opts(ssl)).await {
            Ok(session) => Ok(session),
            Err(err) if falls_back_to_plaintext(self.tls, &err) => {
                tracing::warn!(
                    kind = %self.kind.display_name(),
                    "the server offers no TLS: connecting in plaintext, as `Prefer` allows"
                );
                match self.establish(plaintext).await {
                    Ok(session) => Ok(session),
                    Err(err) => Err(self.mapped_error(err)),
                }
            }
            // Nothing else is tried: in particular not plaintext.
            Err(err) => Err(self.mapped_error(err)),
        }
    }

    /// Opens a connection with `opts`, as the session of one call. The library's error comes
    /// back as it is, so that the caller can tell one failure from another before it is put
    /// into words.
    async fn establish(&self, opts: OptsBuilder) -> std::result::Result<Session, MysqlError> {
        Conn::new(opts).await.map(|conn| {
            Session::new(
                conn,
                self.kind,
                SecretString::new(self.secret.expose().to_string()),
            )
        })
    }

    /// Adds the certificates this machine trusts to `opts`, so that a server certificate
    /// issued for the operator's own organization verifies like it does for the other
    /// drivers. The library's own roots stay in place as well.
    fn trust_system_roots(&self, opts: SslOpts) -> SslOpts {
        let certs = rustls_native_certs::load_native_certs();
        for err in &certs.errors {
            tracing::debug!(error = %err, "a system certificate could not be read");
        }
        if certs.certs.is_empty() {
            return opts;
        }
        opts.with_root_certs(
            certs
                .certs
                .iter()
                .map(|cert| cert.as_ref().to_vec().into())
                .collect(),
        )
    }

    /// Asks the server, on a connection of its own, to stop the statement of connection `id`.
    /// MySQL stops a `SELECT` by `max_execution_time` by itself, but nothing else: a write
    /// that outlived its deadline would run on otherwise. Best effort: a server that cannot
    /// be reached now, or refuses, leaves nothing to do.
    async fn cancel(&self, id: u32) {
        let stopped = tokio::time::timeout(CANCEL_TIMEOUT, async {
            let Session { mut conn, .. } = self.open(None).await?;
            conn.query_drop(format!("KILL QUERY {id}"))
                .await
                .map_err(|err| self.mapped_error(err))?;
            conn.disconnect()
                .await
                .map_err(|err| self.mapped_error(err))
        })
        .await;
        let outcome = match stopped {
            Ok(Ok(())) => "the statement was stopped",
            Ok(Err(err)) => {
                return tracing::debug!(connection = id, %err, "could not ask the server to stop the statement");
            }
            Err(_elapsed) => "no answer to the request to stop the statement",
        };
        tracing::debug!(connection = id, outcome);
    }

    fn mapped_error(&self, err: MysqlError) -> QdxError {
        mapped_error(self.kind, &self.secret, METADATA_TIMEOUT_MS, err)
    }
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither the credentials nor the URI are printed: a driver may well end up in a log.
        f.debug_struct("MySqlEndpoint")
            .field("kind", &self.kind)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

/// Percent-decodes a component of the URI (the user, the password, or the database), as the
/// server expects the name itself rather than its encoding. Bytes that do not decode to valid
/// UTF-8 name nothing.
fn decode(component: &str) -> Option<String> {
    percent_decode_str(component)
        .decode_utf8()
        .ok()
        .map(|text| text.into_owned())
}

/// A connection for the duration of one call.
pub(crate) struct Session {
    conn: Conn,
    kind: DriverKind,
    /// Server-side bound of one statement, in milliseconds.
    timeout_ms: u64,
    secret: SecretString,
}

/// What the server answered to one statement.
pub(crate) enum Outcome {
    /// A result set, read up to the caps of the call.
    Rows(Fetched),
    /// A statement that changed something, with the rows it reports having written.
    Mutation(u64),
}

impl Session {
    fn new(conn: Conn, kind: DriverKind, secret: SecretString) -> Self {
        Self {
            conn,
            kind,
            timeout_ms: METADATA_TIMEOUT_MS,
            secret,
        }
    }

    /// The id the server gave this connection.
    pub(crate) fn id(&self) -> u32 {
        self.conn.id()
    }

    fn set_timeout(&mut self, timeout_ms: u64) {
        self.timeout_ms = timeout_ms.max(1);
    }

    fn error(&self, err: MysqlError) -> QdxError {
        mapped_error(self.kind, &self.secret, self.timeout_ms, err)
    }

    /// Bounds the next statement on the server itself, so that a statement the client stops
    /// waiting for is stopped by the server too. Re-asserted before every statement, since
    /// one statement of a write batch can clear it for the ones after it.
    async fn assert_timeout(&mut self) -> Result<()> {
        let Some(statement) = timeout_statement(self.kind, self.timeout_ms) else {
            return Ok(());
        };
        if let Err(err) = self.conn.query_drop(statement.as_str()).await {
            // MariaDB older than 10.1 has no such setting: there only the client's deadline
            // bounds the statement. MySQL is asked for it or the call fails.
            if self.kind != DriverKind::MariaDb {
                return Err(self.error(err));
            }
            let err = self.error(err).to_string();
            tracing::debug!(%err, "the server would not take max_statement_time; only the client's deadline bounds the statement");
        }
        Ok(())
    }

    /// Runs one statement that returns no rows (`START TRANSACTION`, `COMMIT`, ...).
    pub(crate) async fn run_drop(&mut self, sql: &str) -> Result<()> {
        self.assert_timeout().await?;
        self.conn
            .query_drop(sql)
            .await
            .map_err(|err| self.error(err))
    }

    /// Runs one statement and reads its rows as they arrive, keeping at most `max_rows` plus
    /// one (the extra row proves the cap was hit) within `budget`. Once nothing more is kept,
    /// the rest of the result is read and discarded when `drain` is set, so that the
    /// statements that follow can run on this connection; otherwise reading stops here.
    pub(crate) async fn run(
        &mut self,
        sql: &str,
        max_rows: usize,
        budget: &mut ByteBudget,
        drain: bool,
    ) -> Result<Outcome> {
        self.assert_timeout().await?;
        // The connection is borrowed apart from the rest, so that an error can be mapped
        // while the statement still holds the connection.
        let Session {
            conn,
            kind,
            secret,
            timeout_ms,
        } = self;
        let error = |err| mapped_error(*kind, secret, *timeout_ms, err);
        let mut result = conn.query_iter(sql).await.map_err(error)?;
        let Some(columns) = result.columns() else {
            // No result set: a statement that changed something.
            let affected = result.affected_rows();
            result.drop_result().await.map_err(error)?;
            return Ok(Outcome::Mutation(affected));
        };
        let mut fetched = Fetched::new(column_metas(&columns), max_rows);
        while !fetched.full() {
            let Some(row) = result.next().await.map_err(error)? else {
                break;
            };
            fetched.decode_and_keep(&row, budget);
        }
        if fetched.full() {
            if !drain {
                return Ok(Outcome::Rows(fetched));
            }
            result.drop_result().await.map_err(error)?;
        }
        Ok(Outcome::Rows(fetched))
    }

    /// Runs one statement with bound parameters (a prepared statement): no value is ever
    /// written into its text, so none depends on how the server reads a literal.
    pub(crate) async fn run_prepared(&mut self, sql: &str, params: Params) -> Result<u64> {
        self.assert_timeout().await?;
        let Session {
            conn,
            kind,
            secret,
            timeout_ms,
        } = self;
        let error = |err| mapped_error(*kind, secret, *timeout_ms, err);
        let result = conn.exec_iter(sql, params).await.map_err(error)?;
        let affected = result.affected_rows();
        result.drop_result().await.map_err(error)?;
        Ok(affected)
    }
}

/// Opens a connection, runs `body` on it under one deadline, and drops the connection.
///
/// When the deadline passes, the connection is dropped with its statement still in flight
/// (nothing reuses it), the server is asked to stop that statement, and the call reports the
/// timeout.
pub(crate) async fn call<T>(
    endpoint: &Endpoint,
    database: Option<&str>,
    timeout_ms: u64,
    body: impl AsyncFnOnce(&mut Session) -> Result<T>,
) -> Result<T> {
    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms.max(1));
    let connect = deadline.min(CONNECT_TIMEOUT);
    let mut session = match tokio::time::timeout(connect, endpoint.open(database)).await {
        Err(_elapsed) => {
            return Err(QdxError::Connection(format!(
                "{} did not answer within {} ms",
                endpoint.kind.display_name(),
                connect.as_millis()
            )));
        }
        Ok(Ok(session)) => session,
        Ok(Err(err)) => return Err(err),
    };
    session.set_timeout(timeout_ms);
    let id = session.id();
    let left = deadline.saturating_sub(start.elapsed());
    match tokio::time::timeout(left, body(&mut session)).await {
        Ok(result) => result,
        Err(_elapsed) => {
            tracing::debug!(
                timeout_ms,
                connection = id,
                "the call outlived its deadline; its connection is dropped"
            );
            drop(session);
            endpoint.cancel(id).await;
            Err(QdxError::Timeout(timeout_ms))
        }
    }
}

/// The error qdx reports for one of the library's errors: bounded in length, freed of the
/// credentials and of the URI they came from, and mapped by what it says.
fn mapped_error(
    kind: DriverKind,
    secret: &SecretString,
    timeout_ms: u64,
    err: MysqlError,
) -> QdxError {
    let name = kind.display_name();
    let clean =
        |text: &str| truncate_utf8(&redact_secrets(text, &[secret.expose()]), MAX_ERROR_BYTES);
    match err {
        MysqlError::Server(server) => {
            let message = clean(&server.message);
            match server.code {
                code::ACCESS_DENIED | code::ACCESS_DENIED_NO_PASSWORD => {
                    QdxError::Unauthorized(format!("{name} rejected the credentials: {message}"))
                }
                code::DB_ACCESS_DENIED | code::TABLE_ACCESS_DENIED | code::COLUMN_ACCESS_DENIED => {
                    QdxError::Forbidden(format!("{name} refused access: {message}"))
                }
                code::UNKNOWN_DATABASE => {
                    QdxError::Connection(format!("{name} has no database to connect to: {message}"))
                }
                code::QUERY_TIMEOUT | code::STATEMENT_TIMEOUT | code::QUERY_INTERRUPTED => {
                    QdxError::Timeout(timeout_ms)
                }
                code::READ_ONLY_TRANSACTION => QdxError::ReadOnlyViolation(format!(
                    "{name} refused a change under a read-only transaction: {message}"
                )),
                _ => QdxError::Query(format!(
                    "{name} error {} ({}): {message}",
                    server.code, server.state
                )),
            }
        }
        MysqlError::Io(IoError::Io(io)) => QdxError::Connection(format!(
            "{name} could not be reached or closed the connection: {}",
            clean(&io.to_string())
        )),
        MysqlError::Io(IoError::Tls(tls)) => QdxError::Connection(format!(
            "the TLS handshake with the {name} server failed: {}",
            clean(&tls.to_string())
        )),
        MysqlError::Driver(DriverError::NoClientSslFlagFromServer) => {
            QdxError::Connection(format!("the {name} server offers no TLS"))
        }
        MysqlError::Driver(DriverError::PacketTooLarge) => QdxError::Query(format!(
            "a packet from the {name} server exceeded the {} MiB limit; narrow the query",
            MAX_PACKET_BYTES / MIB
        )),
        MysqlError::Driver(DriverError::ConnectionClosed) => {
            QdxError::Connection(format!("{name} closed the connection"))
        }
        MysqlError::Driver(driver) => QdxError::Query(format!(
            "{name} driver error: {}",
            clean(&driver.to_string())
        )),
        MysqlError::Url(url) => QdxError::InvalidUri(clean(&url.to_string())),
        MysqlError::Other(other) => {
            QdxError::Query(format!("{name} error: {}", clean(&other.to_string())))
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

/// The start byte of the character that contains byte `index`: the latest position at or
/// before it where a UTF-8 string may be cut.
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
    use mysql_async::{Opts, ServerError};
    use qdx_core::EnvironmentTag;

    fn profile(kind: DriverKind, tls_mode: TlsMode) -> ConnectionProfile {
        ConnectionProfile {
            name: "db".into(),
            driver: kind,
            env: EnvironmentTag::Local,
            readonly: false,
            show_all_databases: false,
            host: "db.internal".into(),
            port: Some(3306),
            database: None,
            username: None,
            tls_mode,
            secret_key: String::new(),
            remote: None,
            created_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
            updated_at: chrono::DateTime::<chrono::Utc>::MIN_UTC,
        }
    }

    fn endpoint(kind: DriverKind, uri: &str, tls_mode: TlsMode) -> Endpoint {
        Endpoint::connect(
            kind,
            &profile(kind, tls_mode),
            &SecretString::new(uri.to_string()),
        )
        .unwrap()
    }

    fn options(endpoint: &Endpoint) -> Opts {
        endpoint.opts.clone().into()
    }

    #[test]
    fn tls_modes_map_to_the_client_library_settings() {
        assert_eq!(tls_options(TlsMode::Disable), None);
        let prefer = tls_options(TlsMode::Prefer).unwrap();
        let verify = tls_options(TlsMode::VerifyFull).unwrap();
        assert_eq!(prefer, SslOpts::default());
        assert_eq!(verify, SslOpts::default());
        assert!(!prefer.accept_invalid_certs() && !prefer.skip_domain_validation());
        let require = tls_options(TlsMode::Require).unwrap();
        assert!(require.accept_invalid_certs() && require.skip_domain_validation());
    }

    #[test]
    fn server_side_timeouts_are_set_per_flavor() {
        assert_eq!(
            timeout_statement(DriverKind::Mysql, 10_000).as_deref(),
            Some("SET SESSION max_execution_time = 10000")
        );
        assert_eq!(
            timeout_statement(DriverKind::Mysql, 0).as_deref(),
            Some("SET SESSION max_execution_time = 1")
        );
        assert_eq!(
            timeout_statement(DriverKind::Mysql, u64::MAX).as_deref(),
            Some("SET SESSION max_execution_time = 4294967295")
        );
        assert_eq!(
            timeout_statement(DriverKind::MariaDb, 10_000).as_deref(),
            Some("SET SESSION max_statement_time = 10")
        );
        // Rounded up: a statement never gets less time than what is left.
        assert_eq!(
            timeout_statement(DriverKind::MariaDb, 10_001).as_deref(),
            Some("SET SESSION max_statement_time = 11")
        );
        assert_eq!(
            timeout_statement(DriverKind::MariaDb, u64::MAX).as_deref(),
            Some("SET SESSION max_statement_time = 31536000")
        );
        assert_eq!(timeout_statement(DriverKind::Postgres, 1), None);
        assert!(offers_no_tls(&MysqlError::Driver(
            DriverError::NoClientSslFlagFromServer
        )));
        assert!(!offers_no_tls(&MysqlError::Driver(
            DriverError::ConnectionClosed
        )));
    }

    #[test]
    fn the_endpoint_reads_the_uri_and_nothing_else() {
        for kind in [DriverKind::Mysql, DriverKind::MariaDb] {
            let built = endpoint(
                kind,
                "mysql://root:p%40ss@db.internal:3307/shop?socket=/tmp/other.sock&pool_min=50",
                TlsMode::VerifyFull,
            );
            let opts = options(&built);
            assert_eq!(opts.ip_or_hostname(), "db.internal");
            assert_eq!(opts.tcp_port(), 3307);
            assert_eq!(opts.user(), Some("root"));
            assert_eq!(opts.pass(), Some("p@ss"));
            // No socket, no pool setting of the URI's, and a bounded packet size.
            assert!(!opts.prefer_socket());
            assert_eq!(opts.max_allowed_packet(), Some(MAX_PACKET_BYTES));
            assert_eq!(built.uri_database(), Some("shop"));
            assert_eq!(built.tls, Tls::Verified);
            assert_eq!(built.kind(), kind);
            // The default port, and a percent-decoded database.
            let bare = endpoint(kind, "mysql://db.internal/my%20db", TlsMode::Disable);
            assert_eq!(options(&bare).tcp_port(), 3306);
            assert_eq!(options(&bare).user(), None);
            assert_eq!(bare.uri_database(), Some("my db"));
            assert_eq!(bare.tls, Tls::Off);
        }
        // A URI saved for the other kind is refused before anything is sent.
        for (kind, uri) in [
            (DriverKind::Mysql, "mariadb://db.internal/shop"),
            (DriverKind::MariaDb, "mariadbs://db.internal/shop"),
            (DriverKind::Mysql, "postgres://db.internal/shop"),
            (DriverKind::Mysql, "mysql:///shop"),
        ] {
            let err = Endpoint::connect(
                kind,
                &profile(kind, TlsMode::Disable),
                &SecretString::new(uri.to_string()),
            )
            .err()
            .unwrap_or_else(|| panic!("{uri} went through"));
            assert!(matches!(err, QdxError::InvalidUri(_)), "{uri}: {err}");
        }
    }

    #[test]
    fn errors_are_mapped_bounded_and_freed_of_credentials() {
        let kind = DriverKind::Mysql;
        let secret = SecretString::new("mysql://root:s3cr3t@db.internal/shop");
        let server = |code: u16, message: &str| {
            MysqlError::Server(ServerError {
                code,
                message: message.into(),
                state: "28000".into(),
            })
        };
        assert!(matches!(
            mapped_error(
                kind,
                &secret,
                1,
                server(1045, "Access denied for user 'root'")
            ),
            QdxError::Unauthorized(_)
        ));
        assert!(matches!(
            mapped_error(kind, &secret, 1, server(1142, "SELECT command denied")),
            QdxError::Forbidden(_)
        ));
        assert!(matches!(
            mapped_error(kind, &secret, 7_500, server(3024, "timed out")),
            QdxError::Timeout(7_500)
        ));
        assert!(matches!(
            mapped_error(
                DriverKind::MariaDb,
                &secret,
                7_500,
                server(1969, "timed out")
            ),
            QdxError::Timeout(7_500)
        ));
        assert!(matches!(
            mapped_error(kind, &secret, 1, server(1792, "read only")),
            QdxError::ReadOnlyViolation(_)
        ));
        let err = mapped_error(
            kind,
            &secret,
            1,
            server(1064, "You have an error near 's3cr3t'"),
        );
        let text = err.to_string();
        assert!(text.contains("1064 (28000)"), "{text}");
        assert!(
            !text.contains("s3cr3t") && text.contains("[REDACTED]"),
            "{text}"
        );
        // A long message is cut on a character boundary.
        let long = "é".repeat(2_000);
        let text = mapped_error(kind, &secret, 1, server(1064, &long)).to_string();
        assert!(text.ends_with(TRUNCATED_SUFFIX), "{text}");
        assert!(text.len() < MAX_ERROR_BYTES + 128, "{}", text.len());
        assert!(matches!(
            mapped_error(
                kind,
                &secret,
                1,
                MysqlError::Io(IoError::Io(std::io::Error::other("refused")))
            ),
            QdxError::Connection(_)
        ));
        assert!(matches!(
            mapped_error(
                kind,
                &secret,
                1,
                MysqlError::Driver(DriverError::PacketTooLarge)
            ),
            QdxError::Query(_)
        ));
        // The endpoint's own Debug output never shows the password.
        let endpoint = endpoint(
            kind,
            "mysql://root:s3cr3t@db.internal/shop",
            TlsMode::Require,
        );
        assert!(!format!("{endpoint:?}").contains("s3cr3t"));
    }

    #[test]
    fn only_prefer_falls_back_to_plaintext_and_only_for_a_server_without_tls() {
        let no_tls = MysqlError::Driver(DriverError::NoClientSslFlagFromServer);
        assert!(offers_no_tls(&no_tls));
        assert!(falls_back_to_plaintext(Tls::Preferred, &no_tls));
        // The same server is an error, never a plaintext connection, in every other mode.
        for tls in [Tls::Off, Tls::Unverified, Tls::Verified] {
            assert!(!falls_back_to_plaintext(tls, &no_tls), "{tls:?}");
        }
        // No other failure of the encrypted attempt falls back, not even under `Prefer`: a
        // connection refused, closed or oversized, or a server that answered with an error,
        // is final.
        let failures = [
            MysqlError::Io(IoError::Io(std::io::Error::other("connection refused"))),
            MysqlError::Driver(DriverError::ConnectionClosed),
            MysqlError::Driver(DriverError::PacketTooLarge),
            MysqlError::Server(ServerError {
                code: 1045,
                message: "Access denied for user 'root'".into(),
                state: "28000".into(),
            }),
        ];
        for tls in [Tls::Off, Tls::Preferred, Tls::Unverified, Tls::Verified] {
            for err in &failures {
                assert!(!falls_back_to_plaintext(tls, err), "{tls:?}: {err}");
            }
        }
    }

    #[tokio::test]
    async fn a_failed_encrypted_attempt_is_never_followed_by_a_plaintext_one() {
        use std::io::ErrorKind;
        use std::net::TcpListener;

        /// Closes, without a word, every connection queued on the non-blocking `listener`,
        /// and returns how many there were.
        fn close_connections(listener: &TcpListener) -> usize {
            let mut closed = 0;
            loop {
                match listener.accept() {
                    Ok((socket, _)) => {
                        closed += 1;
                        drop(socket);
                    }
                    Err(err) if err.kind() == ErrorKind::WouldBlock => return closed,
                    Err(err) => panic!("could not accept a connection: {err}"),
                }
            }
        }

        // A server that says nothing: an attempt fails there before it learns whether the
        // server offers TLS, which is not a failure `Prefer` may answer in plaintext.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let uri = format!("mysql://root:s3cr3t@127.0.0.1:{port}/shop");
        for (tls_mode, mode) in [
            (TlsMode::Prefer, "Prefer"),
            (TlsMode::Require, "Require"),
            (TlsMode::VerifyFull, "VerifyFull"),
        ] {
            let endpoint = endpoint(DriverKind::Mysql, &uri, tls_mode);
            let opened = endpoint.open(Some("shop"));
            tokio::pin!(opened);
            let mut connections = 0;
            let outcome = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    tokio::select! {
                        outcome = &mut opened => break outcome,
                        // Closing the connection is what ends the attempt.
                        _ = tokio::time::sleep(Duration::from_millis(2)) => {
                            connections += close_connections(&listener);
                        }
                    }
                }
            })
            .await
            .unwrap_or_else(|_| panic!("{mode}: the attempt did not end"));
            // `open` has returned, so nothing more connects. Anything queued now would be a
            // plaintext attempt that went on after the encrypted one failed.
            connections += close_connections(&listener);
            let err = outcome
                .err()
                .unwrap_or_else(|| panic!("{mode} connected to a server that says nothing"));
            assert!(matches!(err, QdxError::Connection(_)), "{mode}: {err}");
            assert!(!err.to_string().contains("s3cr3t"), "{mode}: {err}");
            assert_eq!(
                connections, 1,
                "{mode}: one attempt, and none in plaintext after it failed"
            );
        }
    }

    #[tokio::test]
    async fn an_unreachable_server_is_a_connection_error_without_the_password() {
        let endpoint = endpoint(
            DriverKind::MariaDb,
            "mariadb://root:s3cr3t@127.0.0.1:1/shop",
            TlsMode::Disable,
        );
        let err = endpoint.open(Some("shop")).await.err().unwrap();
        assert!(matches!(err, QdxError::Connection(_)), "{err}");
        assert!(!err.to_string().contains("s3cr3t"), "{err}");
        // A deadline that passes is a timeout, and the body never gets to run.
        let ran = tokio::time::timeout(
            Duration::from_secs(20),
            call(&endpoint, None, 50, async |_session: &mut Session| Ok(())),
        )
        .await
        .unwrap();
        assert!(matches!(ran, Err(QdxError::Connection(_))), "{ran:?}");
    }
}
