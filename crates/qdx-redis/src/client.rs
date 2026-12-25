//! Connection setup for the Redis driver: how a stored URI is read, how the profile's TLS mode
//! is enforced over it, and the error and deadline handling every driver call goes through.

use std::fmt;
use std::sync::Once;
use std::time::Duration;

use qdx_core::{ConnectionProfile, QdxError, Result, SecretString, TlsMode, redact_secrets};
use redis::{
    AsyncConnectionConfig, Client, ConnectionAddr, ErrorKind, IntoConnectionInfo,
    RedisConnectionInfo, aio::MultiplexedConnection,
};
use url::Url;

/// Client-side deadline for driver calls that carry no [`qdx_core::ExecutionPolicy`] of their
/// own: health, schema and metadata calls. Every operation runs under one such deadline
/// (`RedisDriver::within`); Redis has no server-side time bound for ordinary commands, so the
/// client-side one is the only bound a slow command has.
pub const METADATA_TIMEOUT: Duration = Duration::from_millis(METADATA_TIMEOUT_MS);
/// [`METADATA_TIMEOUT`] in the unit `QdxError::Timeout` reports.
pub const METADATA_TIMEOUT_MS: u64 = 15_000;

/// Longest one attempt to open a connection may take, from DNS lookup to `AUTH` and `SELECT`.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_PORT: u16 = 6379;

/// Where a stored Redis URI points. The password never lives here: it goes straight from the
/// URI into the connection settings redis-rs keeps (whose `Debug` redacts it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisUri {
    pub host: String,
    pub port: u16,
    /// Database index the connection is bound to; `0` when the URI names none.
    pub db: i64,
    pub username: Option<String>,
    /// `rediss://` or `valkeys://`.
    pub encrypted: bool,
    /// The URI ends in `#insecure`: skip verifying the server certificate.
    pub insecure_fragment: bool,
}

impl RedisUri {
    /// The database as qdx names it everywhere: its index in decimal (`"0"`, `"2"`).
    #[must_use]
    pub fn db_label(&self) -> String {
        self.db.to_string()
    }
}

/// Name the driver reports to the server with `CLIENT SETINFO LIB-NAME`.
const LIB_NAME: &str = "qdx";

/// Largest error message kept from a Redis client or server reply.
const MAX_REDIS_ERROR_BYTES: usize = 4096;

/// Reads a Redis connection URI with the same URL parser every qdx component uses, so the
/// credential this presents is the one the profile store validated and [`redact_secrets`]
/// redacts: the password is percent-decoded exactly once. `valkey://` and `valkeys://` are the
/// plaintext and TLS schemes of the wire-compatible Valkey server, read here as `redis://` and
/// `rediss://`. Returns the URI and its password, when there is one.
fn read_uri(raw: &str) -> Result<(RedisUri, Option<String>)> {
    let invalid = |detail: &str| QdxError::InvalidUri(format!("Redis URI {detail}"));
    let parsed = Url::parse(raw.trim()).map_err(|_| invalid("is not a valid URL"))?;

    let encrypted = match parsed.scheme().to_ascii_lowercase().as_str() {
        "redis" | "valkey" => false,
        "rediss" | "valkeys" => true,
        _ => {
            return Err(invalid(
                "must start with redis://, rediss://, valkey:// or valkeys://",
            ));
        }
    };

    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .map(|host| host.trim_start_matches('[').trim_end_matches(']'))
        .map(str::to_string)
        .ok_or_else(|| invalid("is missing a host"))?;

    let path = parsed.path().strip_prefix('/').unwrap_or_default();
    let db = if path.is_empty() {
        0
    } else if !path.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(
            "path must be a numeric database index such as /0 or /2",
        ));
    } else {
        path.parse::<u32>()
            .map_err(|_| invalid("database index is out of range"))? as i64
    };

    let insecure_fragment = match (encrypted, parsed.fragment()) {
        (true, None) => false,
        (true, Some("insecure")) => true,
        (true, Some(_)) => {
            return Err(invalid("may only carry the '#insecure' fragment"));
        }
        (false, Some(_)) => {
            return Err(invalid(
                "carries '#insecure' but is not a rediss:// or valkeys:// URI",
            ));
        }
        (false, None) => false,
    };

    // RESP3 changes the shape of nearly every reply (maps, sets, doubles), so the driver speaks
    // RESP2 only; a URI asking for RESP3 is refused rather than quietly downgraded.
    if parsed.query_pairs().any(|(key, value)| {
        key.eq_ignore_ascii_case("protocol")
            && !matches!(value.to_ascii_lowercase().as_str(), "2" | "resp2")
    }) {
        return Err(invalid(
            "asks for RESP3 ('protocol'), which qdx does not support",
        ));
    }

    // The URL parser hands the userinfo back still percent-encoded; it is decoded here,
    // exactly once, to the bytes the server will see (and that qdx's error redaction covers).
    let decode = |part: &str| {
        percent_encoding::percent_decode(part.as_bytes())
            .decode_utf8()
            .map(|text| text.into_owned())
            .map_err(|_| invalid("carries a username or password that is not valid UTF-8"))
    };
    let username = match parsed.username() {
        "" => None,
        username => Some(decode(username)?),
    };
    let password = match parsed.password() {
        Some("") | None => None,
        Some(password) => Some(decode(password)?),
    };

    Ok((
        RedisUri {
            host,
            port: parsed.port().unwrap_or(DEFAULT_PORT),
            db,
            username,
            encrypted,
            insecure_fragment,
        },
        password,
    ))
}

/// Reads a Redis URI as [`read_uri`] does, without its password. Every refusal names what is
/// wrong with the URI and never quotes the URI itself, so a credential in it cannot come back
/// in an error.
pub fn parse_redis_uri(raw: &str) -> Result<RedisUri> {
    read_uri(raw).map(|(uri, _)| uri)
}

/// How the connection is encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Plaintext,
    /// TLS; with `insecure` set the server certificate is not verified.
    Tls {
        insecure: bool,
    },
}

impl Transport {
    /// The transport `tls_mode` mandates for a profile stored with `uri`.
    ///
    /// The URI alone is never trusted to carry the profile's mode, exactly as for the
    /// PostgreSQL and MongoDB drivers:
    /// - `Require` and `VerifyFull` turn TLS on even when the URI omitted or disabled it.
    ///   `Require` does not authenticate the server (the usual self-signed deployment, and what
    ///   the `#insecure` fragment of a stored URI records); `VerifyFull` always verifies the
    ///   certificate chain and host name, so a weakening fragment is never inherited.
    /// - `Disable` is plaintext, and a URI that asks for TLS is refused rather than quietly
    ///   downgraded: the two disagree, and resolving that is the user's call to make.
    /// - `Prefer` keeps whatever the URI specified.
    pub fn enforced(tls_mode: TlsMode, uri: &RedisUri) -> Result<Self> {
        Ok(match tls_mode {
            TlsMode::Require => Self::Tls { insecure: true },
            TlsMode::VerifyFull => Self::Tls { insecure: false },
            TlsMode::Disable => {
                if uri.encrypted {
                    return Err(QdxError::InvalidUri(
                        "the Redis URI asks for TLS (rediss:// or valkeys://) but the profile's \
                         TLS mode is 'disable'; choose a matching TLS mode"
                            .into(),
                    ));
                }
                Self::Plaintext
            }
            TlsMode::Prefer => match uri.encrypted {
                false => Self::Plaintext,
                true => Self::Tls {
                    insecure: uri.insecure_fragment,
                },
            },
        })
    }
}

static CRYPTO_INIT: Once = Once::new();

/// Makes `ring` the process-wide `rustls` crypto provider before the first TLS connection.
///
/// `redis` builds its client config from the process default. It would pick `ring` by itself
/// from the crate features of this workspace, but only when no default is installed yet; by
/// installing the provider here, explicitly, the Redis driver uses the same `ring` provider as
/// the PostgreSQL driver whichever of them connects first, and never whatever else might be
/// installed later. Installing twice is not an error here: the first installation wins.
fn ensure_rustls_crypto() {
    CRYPTO_INIT.call_once(|| {
        #[expect(
            deprecated,
            reason = "uses ring crypto provider matching the PostgreSQL driver"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A `redis::Client` built from a stored profile URI, plus what the driver needs to know
/// about where it connects.
#[derive(Clone)]
pub struct RedisClient {
    client: Client,
    uri: RedisUri,
    transport: Transport,
}

impl fmt::Debug for RedisClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisClient")
            .field("host", &self.uri.host)
            .field("port", &self.uri.port)
            .field("db", &self.uri.db)
            .field("transport", &self.transport)
            .finish()
    }
}

impl RedisClient {
    /// Builds the client for `profile` from its stored URI.
    ///
    /// The connection settings are assembled field by field from the parsed URI instead of
    /// handing redis-rs the URI string: qdx then has exactly one reading of the credential,
    /// the one its profile store and sanitizer use, and `RESP2` is pinned.
    pub fn build(profile: &ConnectionProfile, secret_uri: &SecretString) -> Result<Self> {
        let (uri, password) = read_uri(secret_uri.expose())?;
        let transport = Transport::enforced(profile.tls_mode, &uri)?;
        if matches!(transport, Transport::Tls { .. }) {
            ensure_rustls_crypto();
        }

        let addr = match transport {
            Transport::Plaintext => ConnectionAddr::Tcp(uri.host.clone(), uri.port),
            Transport::Tls { insecure } => ConnectionAddr::TcpTls {
                host: uri.host.clone(),
                port: uri.port,
                insecure,
                tls_params: None,
            },
        };
        let mut settings = RedisConnectionInfo::default()
            .set_db(uri.db)
            .set_lib_name(LIB_NAME, env!("CARGO_PKG_VERSION"));
        if let Some(username) = uri.username.as_deref() {
            settings = settings.set_username(username);
        }
        if let Some(password) = password.as_deref() {
            settings = settings.set_password(password);
        }

        let connection_info = addr
            .into_connection_info()
            .map_err(|err| map_redis_error(err, secret_uri.expose()))?
            .set_redis_settings(settings);
        let client = Client::open(connection_info)
            .map_err(|err| map_redis_error(err, secret_uri.expose()))?;

        Ok(Self {
            client,
            uri,
            transport,
        })
    }

    /// Database index the connection is bound to, as qdx names it (`"0"`, `"2"`).
    #[must_use]
    pub fn db_label(&self) -> String {
        self.uri.db_label()
    }

    #[must_use]
    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The address and credentials the client connects with, as redis-rs keeps them.
    #[must_use]
    pub fn connection_info(&self) -> &redis::ConnectionInfo {
        self.client.get_connection_info()
    }

    /// Opens the multiplexed connection every later command shares.
    ///
    /// One reply timeout is not set here on purpose: each caller wraps its commands in
    /// [`bounded`] with its own deadline, and a second, independent timer would only produce
    /// two different timeouts for one stalled command.
    pub async fn connect(&self, secret_to_redact: &str) -> Result<MultiplexedConnection> {
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(CONNECT_TIMEOUT))
            .set_response_timeout(None);
        self.client
            .get_multiplexed_async_connection_with_config(&config)
            .await
            .map_err(|err| map_redis_error(err, secret_to_redact))
    }
}

/// Maps a `redis` error to qdx's error type.
///
/// The text is bounded first, on a character boundary, and redacted against the connection
/// secret; redis-rs never puts the password in an error, but a server reply is not qdx's to
/// trust for size or content. A server reply keeps its Redis form (`ERR ...`, `NOPERM ...`).
#[must_use]
pub fn map_redis_error(err: redis::RedisError, secret_to_redact: &str) -> QdxError {
    let text = match (err.code(), err.detail()) {
        (Some(code), Some(detail)) => format!("{code} {detail}"),
        (Some(code), None) => code.to_string(),
        _ => err.to_string(),
    };
    let text = redact_secrets(
        &truncate_utf8(&text, MAX_REDIS_ERROR_BYTES),
        &[secret_to_redact],
    );
    match err.kind() {
        ErrorKind::InvalidClientConfig => {
            QdxError::InvalidUri(format!("invalid Redis connection settings: {text}"))
        }
        ErrorKind::AuthenticationFailed => {
            QdxError::Connection(format!("Redis authentication failed: {text}"))
        }
        ErrorKind::Io => QdxError::Connection(format!("Redis connection error: {text}")),
        _ => QdxError::Query(format!("Redis error: {text}")),
    }
}

/// True when redis-rs reports that the connection a failed command ran on must be replaced:
/// it was closed, its replies can no longer be parsed, or the credentials were refused.
#[must_use]
pub fn connection_is_spent(err: &redis::RedisError) -> bool {
    err.is_unrecoverable_error()
}

/// Cuts `text` to at most `max_bytes`, on a character boundary, ending it with a marker
/// whenever anything was cut. A text that already fits is returned untouched.
#[must_use]
pub fn truncate_utf8(text: &str, max_bytes: usize) -> String {
    const MARKER: &str = "… [truncated]";
    if text.len() <= max_bytes {
        return text.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + MARKER.len());
    out.push_str(&text[..end]);
    out.push_str(MARKER);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use qdx_core::{ConnectionProfile, EnvironmentTag};

    fn profile(tls_mode: TlsMode) -> ConnectionProfile {
        ConnectionProfile {
            name: "cache".into(),
            driver: qdx_core::DriverKind::Redis,
            env: EnvironmentTag::Local,
            readonly: true,
            show_all_databases: false,
            host: "cache.internal".into(),
            port: Some(6379),
            database: Some("0".into()),
            username: None,
            tls_mode,
            secret_key: String::new(),
            remote: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn addr_of(client: &RedisClient) -> String {
        format!("{:?}", client.connection_info().addr())
    }

    /// The error a server sends for `reply`, decoded by redis-rs's own parser.
    fn server_error(reply: &[u8]) -> redis::RedisError {
        match redis::parse_redis_value(reply) {
            Err(err) => err,
            Ok(value) => value.extract_error().expect_err("an error reply"),
        }
    }

    #[test]
    fn uri_is_read_once_with_the_shared_parser() {
        for (raw, host, port, db, username, encrypted, insecure) in [
            (
                "redis://cache.internal",
                "cache.internal",
                6379,
                0,
                None,
                false,
                false,
            ),
            (
                " redis://cache.internal:6380/ ",
                "cache.internal",
                6380,
                0,
                None,
                false,
                false,
            ),
            (
                "redis://cache.internal/7",
                "cache.internal",
                6379,
                7,
                None,
                false,
                false,
            ),
            (
                "valkey://app:p%40ss@cache.internal/2",
                "cache.internal",
                6379,
                2,
                Some("app"),
                false,
                false,
            ),
            (
                "valkeys://cache.internal/#insecure",
                "cache.internal",
                6379,
                0,
                None,
                true,
                true,
            ),
            ("rediss://[::1]:6380/1", "::1", 6380, 1, None, true, false),
        ] {
            let uri = parse_redis_uri(raw).unwrap_or_else(|err| panic!("{raw}: {err}"));
            assert_eq!(uri.host, host, "{raw}");
            assert_eq!(uri.port, port, "{raw}");
            assert_eq!(uri.db, db, "{raw}");
            assert_eq!(uri.username.as_deref(), username, "{raw}");
            assert_eq!(uri.encrypted, encrypted, "{raw}");
            assert_eq!(uri.insecure_fragment, insecure, "{raw}");
            assert_eq!(uri.db_label(), db.to_string(), "{raw}");
        }

        // Anything qdx does not support is refused by name, and the URI (with its credential)
        // is never quoted back.
        for (raw, detail) in [
            ("postgres://app:s3cr3t@h:5432/app", "must start with"),
            ("redis+unix://:s3cr3t@/tmp/redis.sock", "Redis URI"),
            ("unix://:s3cr3t@/tmp/redis.sock", "Redis URI"),
            ("redis://:s3cr3t@/2", "Redis URI"),
            ("redis://h/app", "numeric database index"),
            ("redis://h/999999999999", "out of range"),
            ("rediss://h#s3cr3t", "'#insecure' fragment"),
            ("redis://h#insecure", "is not a rediss://"),
            ("rediss://h/?protocol=resp3", "RESP3"),
            ("rediss://h/?protocol=3", "RESP3"),
        ] {
            let err = parse_redis_uri(raw)
                .err()
                .unwrap_or_else(|| panic!("{raw} must be refused"));
            assert!(err.to_string().contains(detail), "{raw}: {err}");
            assert!(!err.to_string().contains("s3cr3t"), "{raw}: {err}");
        }
    }

    #[test]
    fn profile_tls_mode_wins_over_the_uri() {
        let plain = parse_redis_uri("redis://cache.internal:6379/0").unwrap();
        let tls = parse_redis_uri("valkeys://cache.internal:6379/0#insecure").unwrap();

        // `Require` and `VerifyFull` encrypt whatever the URI says; only `Require` skips
        // verifying the server, and a weakening fragment never carries over into `VerifyFull`.
        for uri in [&plain, &tls] {
            assert_eq!(
                Transport::enforced(TlsMode::Require, uri).unwrap(),
                Transport::Tls { insecure: true }
            );
            assert_eq!(
                Transport::enforced(TlsMode::VerifyFull, uri).unwrap(),
                Transport::Tls { insecure: false }
            );
        }

        // `Disable` is plaintext, but refuses a URI that asks for TLS instead of downgrading it.
        assert_eq!(
            Transport::enforced(TlsMode::Disable, &plain).unwrap(),
            Transport::Plaintext
        );
        let err = Transport::enforced(TlsMode::Disable, &tls).unwrap_err();
        assert!(matches!(err, QdxError::InvalidUri(_)), "{err}");

        // `Prefer` keeps exactly what the URI specified.
        assert_eq!(
            Transport::enforced(TlsMode::Prefer, &plain).unwrap(),
            Transport::Plaintext
        );
        assert_eq!(
            Transport::enforced(TlsMode::Prefer, &tls).unwrap(),
            Transport::Tls { insecure: true }
        );
        let verified = parse_redis_uri("rediss://cache.internal").unwrap();
        assert_eq!(
            Transport::enforced(TlsMode::Prefer, &verified).unwrap(),
            Transport::Tls { insecure: false }
        );
    }

    #[test]
    fn client_is_built_from_the_parsed_uri_not_from_the_uri_string() {
        let client = RedisClient::build(
            &profile(TlsMode::Disable),
            &SecretString::new("valkey://app:p%40ss%3Aword@cache.internal:6380/3"),
        )
        .unwrap();
        assert_eq!(addr_of(&client), "Tcp(\"cache.internal\", 6380)");
        let info = client.connection_info();
        // The userinfo is percent-decoded exactly once, to the bytes the server sees and
        // that the sanitizer's redaction of a stored URI covers.
        assert_eq!(info.redis_settings().password(), Some("p@ss:word"));
        assert_eq!(info.redis_settings().username(), Some("app"));
        assert_eq!(info.redis_settings().db(), 3);
        assert_eq!(client.db_label(), "3");
        assert_eq!(client.transport(), Transport::Plaintext);
        assert!(client.connection_info().addr().is_supported());
        // RESP2 is pinned, whatever a caller might later put into the URI.
        assert_eq!(
            client.connection_info().redis_settings().protocol(),
            redis::ProtocolVersion::RESP2
        );
        assert_eq!(
            client.connection_info().redis_settings().lib_name(),
            Some(LIB_NAME)
        );

        // Password without a username is the common Redis form and is kept as such.
        let password_only = RedisClient::build(
            &profile(TlsMode::Disable),
            &SecretString::new("redis://:s3cr3t@cache.internal"),
        )
        .unwrap();
        let info = password_only.connection_info();
        assert_eq!(info.redis_settings().username(), None);
        assert_eq!(info.redis_settings().password(), Some("s3cr3t"));
        assert_eq!(info.redis_settings().db(), 0);
        assert_eq!(password_only.db_label(), "0");

        // The profile's mode decides the address, and the client's own Debug output never
        // carries the credential.
        let tls = RedisClient::build(
            &profile(TlsMode::VerifyFull),
            &SecretString::new("redis://:s3cr3t@cache.internal:6380/1"),
        )
        .unwrap();
        assert_eq!(
            addr_of(&tls),
            "TcpTls { host: \"cache.internal\", port: 6380, insecure: false, tls_params: None }"
        );
        let shown = format!("{tls:?} {client:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");

        // A URI that does not parse, or that contradicts the profile, is refused without the
        // credential.
        for (tls_mode, uri) in [
            (TlsMode::Disable, "rediss://:s3cr3t@cache.internal"),
            (TlsMode::Disable, "postgres://:s3cr3t@cache.internal/app"),
            (
                TlsMode::Disable,
                "redis://:s3cr3t@cache.internal/not-a-number",
            ),
        ] {
            let err = RedisClient::build(&profile(tls_mode), &SecretString::new(uri))
                .err()
                .unwrap_or_else(|| panic!("{uri} must be refused"));
            assert!(!err.to_string().contains("s3cr3t"), "{uri}: {err}");
        }
    }

    #[test]
    fn errors_are_bounded_redacted_and_sorted_by_kind() {
        let secret = "redis://:s3cr3t@cache.internal:6379/0";
        let mapped = map_redis_error(
            server_error(b"-WRONGTYPE Operation against a key holding the wrong kind of value\r\n"),
            secret,
        );
        assert_eq!(
            mapped.to_string(),
            "query error: Redis error: WRONGTYPE Operation against a key holding the wrong kind \
             of value"
        );

        // A server reply quoting the credential has it removed ...
        let mapped = map_redis_error(server_error(b"-ERR bad password s3cr3t\r\n"), secret);
        assert_eq!(
            mapped.to_string(),
            "query error: Redis error: ERR bad password [REDACTED]"
        );

        // ... and a huge reply is cut on a character boundary before it is formatted.
        let huge = format!("-ERR {}\r\n", "é".repeat(10_000));
        let mapped = map_redis_error(server_error(huge.as_bytes()), secret);
        let text = mapped.to_string();
        assert!(text.len() < MAX_REDIS_ERROR_BYTES + 128, "{}", text.len());
        assert!(text.ends_with("… [truncated]"), "{text}");

        // A refused login, an unreachable server and a refused setting each keep their kind.
        assert!(matches!(
            map_redis_error(
                server_error(b"-WRONGPASS invalid username-password pair or user is disabled.\r\n"),
                secret
            ),
            QdxError::Query(_)
        ));
        let dropped = redis::RedisError::from(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert!(matches!(
            map_redis_error(dropped, secret),
            QdxError::Connection(_)
        ));
        assert!(matches!(
            map_redis_error(
                redis::RedisError::from((
                    ErrorKind::InvalidClientConfig,
                    "Invalid database number"
                )),
                secret
            ),
            QdxError::InvalidUri(_)
        ));

        // Only an error that leaves the connection unusable marks it as spent.
        assert!(connection_is_spent(&redis::RedisError::from(
            std::io::Error::from(std::io::ErrorKind::BrokenPipe)
        )));
        assert!(!connection_is_spent(&server_error(
            b"-ERR syntax error\r\n"
        )));

        assert_eq!(truncate_utf8("é", 4), "é");
        assert_eq!(truncate_utf8("éé", 3), "é… [truncated]");
    }
}
