use std::future::Future;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::serve::Listener;
use qdx_core::{QdxError, Result, write_private_file};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;
use tokio::time::{Sleep, timeout};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// Maximum time a peer gets to finish its TLS handshake before the connection is dropped.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum number of TLS handshakes in flight at once; further connections are dropped.
const TLS_MAX_CONCURRENT_HANDSHAKES: usize = 64;
/// Maximum number of established TLS connections kept open at once, whatever their
/// authentication state; a connection is dropped once its handshake completes if none is free.
const TLS_MAX_ACTIVE_CONNECTIONS: usize = 64;
/// Maximum number of plaintext loopback connections served at once, whatever their
/// authentication state; the plaintext twin of [`TLS_MAX_ACTIVE_CONNECTIONS`].
const LOOPBACK_MAX_ACTIVE_CONNECTIONS: usize = 64;
/// Maximum time an established connection may go without its peer sending anything before it
/// is closed. A peer that connects (or completes its TLS handshake) and then stays silent
/// gives its connection slot back instead of holding it for as long as it keeps the socket
/// open. Only application data counts: the deadline is re-armed whenever a read delivers
/// bytes, and a read that finds none after it has passed fails with `TimedOut`.
const CONNECTION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const IDLE_TIMEOUT_MESSAGE: &str = "closed after the idle timeout";
/// Minimum interval between two warnings about connections dropped at a budget, so a flood of
/// dropped connections cannot turn into a flood of log lines.
const BUDGET_WARN_INTERVAL: Duration = Duration::from_secs(10);
/// Pause after an accept error before an accept loop tries again.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);
const TLS_LISTENER_CLOSED: &str = "TLS listener closed";

/// Names every self-signed certificate covers, so local clients can always connect.
const BUILTIN_SANS: [&str; 3] = ["localhost", "127.0.0.1", "::1"];
/// Extra names one certificate is given at most, so a repeated `--tls-san` cannot grow it
/// without bound.
const MAX_EXTRA_TLS_SANS: usize = 64;

/// Ensures a local self-signed TLS certificate (`mcp-cert.pem`) and private key (`mcp-key.pem`)
/// exist in `config_dir` (stored with `0o600` permissions on Unix), covering the built-in
/// loopback names. See [`ensure_self_signed_tls_files_for`] for a certificate that also has to
/// cover other names.
pub fn ensure_self_signed_tls_files(config_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    ensure_self_signed_tls_files_for(config_dir, None, &[])
}

/// Ensures the local self-signed certificate and private key exist in `config_dir` (stored with
/// `0o600` permissions on Unix) and cover every requested name: the built-in loopback names,
/// `bind_ip` when it is a specific address, and the validated `extra_sans`. An existing
/// certificate is kept while it covers them all and replaced when it lacks one, so a name added
/// through `--tls-san` takes effect while the trust clients placed in the certificate survives
/// every other restart.
pub fn ensure_self_signed_tls_files_for(
    config_dir: &Path,
    bind_ip: Option<IpAddr>,
    extra_sans: &[String],
) -> Result<(PathBuf, PathBuf)> {
    let tls_dir = config_dir.join("tls");
    let cert_path = tls_dir.join("mcp-cert.pem");
    let key_path = tls_dir.join("mcp-key.pem");
    let sans = requested_sans(bind_ip, extra_sans)?;

    if cert_path.exists() && key_path.exists() {
        match coverage_of(&cert_path, &sans) {
            Coverage::Complete => return Ok((cert_path, key_path)),
            Coverage::Missing(missing) => tracing::info!(
                missing = ?missing,
                "replacing the self-signed MCP certificate, which lacks requested SANs"
            ),
            Coverage::Unknown(reason) => tracing::warn!(
                reason = %reason,
                "replacing the self-signed MCP certificate, which cannot be read"
            ),
        }
    }

    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|err| QdxError::Config(format!("failed to generate self-signed cert: {err}")))?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    write_private_file(&cert_path, cert_pem.as_bytes())?;
    write_private_file(&key_path, key_pem.as_bytes())?;
    Ok((cert_path, key_path))
}

/// The names a certificate generated for this daemon has to cover, validated and without
/// duplicates: the built-in loopback names, then `bind_ip` unless it is unspecified (clients
/// never connect to `0.0.0.0` or `::`), then `extra_sans`.
fn requested_sans(bind_ip: Option<IpAddr>, extra_sans: &[String]) -> Result<Vec<String>> {
    let mut sans: Vec<String> = BUILTIN_SANS.iter().map(|san| (*san).to_string()).collect();
    if let Some(ip) = bind_ip
        && !ip.is_unspecified()
    {
        push_unique(&mut sans, ip.to_string());
    }
    for san in parse_tls_sans(extra_sans)? {
        push_unique(&mut sans, san);
    }
    Ok(sans)
}

fn push_unique(sans: &mut Vec<String>, san: String) {
    if !sans.contains(&san) {
        sans.push(san);
    }
}

/// Validates and normalizes extra SANs as an operator supplies them (`--tls-san`): each item
/// may itself be a comma-separated list and surrounding whitespace is ignored. A name that is
/// neither an IP address nor a valid DNS name is an error rather than silently left out, since
/// a certificate entry no client could match would look like working configuration.
pub fn parse_tls_sans<I>(raw: I) -> Result<Vec<String>>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let mut sans = Vec::new();
    for item in raw {
        for part in item.as_ref().split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let san = normalize_tls_san(part)
                .map_err(|reason| QdxError::Config(format!("invalid --tls-san value: {reason}")))?;
            push_unique(&mut sans, san);
        }
    }
    if sans.len() > MAX_EXTRA_TLS_SANS {
        return Err(QdxError::Config(format!(
            "at most {MAX_EXTRA_TLS_SANS} extra TLS SANs are supported, got {}",
            sans.len()
        )));
    }
    Ok(sans)
}

/// One SAN in the form it is generated and compared in: an IP address in its canonical textual
/// form, a DNS name in lowercase.
fn normalize_tls_san(raw: &str) -> std::result::Result<String, String> {
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    // One trailing dot names the same absolute name; anything else malformed is rejected.
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if !is_valid_dns_name(name) {
        return Err(format!(
            "'{raw}' is neither an IP address nor a valid DNS name"
        ));
    }
    Ok(name.to_ascii_lowercase())
}

/// Whether `name` is a host name a TLS client can match: dot-separated labels of 1–63 ASCII
/// letters, digits and hyphens, at most 253 characters in total, optionally starting with a
/// single `*.` wildcard label. Case does not matter.
pub(crate) fn is_valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let name = name.strip_prefix("*.").unwrap_or(name);
    name.split('.').all(is_valid_dns_label)
}

fn is_valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !label.starts_with('-')
        && !label.ends_with('-')
}

/// Whether the certificate in a file covers the names requested of it.
#[derive(Debug, PartialEq, Eq)]
enum Coverage {
    Complete,
    /// The names the certificate lacks.
    Missing(Vec<String>),
    /// Nothing is assumed about a certificate that cannot be read; `reason` says why.
    Unknown(&'static str),
}

fn coverage_of(cert_path: &Path, requested: &[String]) -> Coverage {
    let Some(der) = pem_certificate_der(cert_path) else {
        return Coverage::Unknown("the file holds no readable PEM certificate");
    };
    let Some(existing) = certificate_sans(der.as_ref()) else {
        return Coverage::Unknown("the certificate has no readable subjectAltName extension");
    };
    let existing: Vec<String> = existing.iter().map(|san| san.to_ascii_lowercase()).collect();
    let missing: Vec<String> = requested
        .iter()
        .filter(|san| !existing.contains(&san.to_ascii_lowercase()))
        .cloned()
        .collect();
    if missing.is_empty() {
        Coverage::Complete
    } else {
        Coverage::Missing(missing)
    }
}

/// The first certificate in the PEM file `cert_path`, when there is a readable one.
fn pem_certificate_der(cert_path: &Path) -> Option<CertificateDer<'static>> {
    Some(CertificateDer::pem_file_iter(cert_path).ok()?.next()?.ok()?)
}

const DER_SEQUENCE: u8 = 0x30;
const DER_OID: u8 = 0x06;
const DER_OCTET_STRING: u8 = 0x04;
/// `[3] EXPLICIT`: the extensions field of a TBSCertificate.
const DER_EXTENSIONS: u8 = 0xA3;
/// `subjectAltName`, OID 2.5.29.17.
const DER_SUBJECT_ALT_NAME_OID: &[u8] = &[0x55, 0x1D, 0x11];
/// `[2] IMPLICIT IA5String`: `dNSName`.
const DER_DNS_NAME: u8 = 0x82;
/// `[7] IMPLICIT OCTET STRING`: `iPAddress`.
const DER_IP_ADDRESS: u8 = 0x87;

/// Subject alternative names of the certificate in `der`: DNS names as written in it and IP
/// addresses in their textual form. `None` unless the bytes are a certificate with a
/// subjectAltName extension that could be read in full, so a caller never mistakes unreadable
/// bytes for a certificate that covers something.
fn certificate_sans(der: &[u8]) -> Option<Vec<String>> {
    let (certificate, _) = read_element(der)?;
    if certificate.tag != DER_SEQUENCE {
        return None;
    }
    let (tbs_certificate, _) = read_element(certificate.content)?;
    if tbs_certificate.tag != DER_SEQUENCE {
        return None;
    }
    let extensions = elements(tbs_certificate.content)
        .find(|element| element.tag == DER_EXTENSIONS)?;
    // The `[3]` tag wraps the SEQUENCE OF Extension.
    let (extension_list, _) = read_element(extensions.content)?;
    if extension_list.tag != DER_SEQUENCE {
        return None;
    }

    let mut sans = None;
    for extension in elements(extension_list.content) {
        if extension.tag != DER_SEQUENCE {
            continue;
        }
        let mut fields = elements(extension.content);
        let Some(oid) = fields.next() else {
            continue;
        };
        if oid.tag != DER_OID || oid.content != DER_SUBJECT_ALT_NAME_OID {
            continue;
        }
        // A `critical BOOLEAN DEFAULT FALSE` precedes the value only when true.
        let value = fields.find(|element| element.tag == DER_OCTET_STRING)?;
        let (general_names, _) = read_element(value.content)?;
        if general_names.tag != DER_SEQUENCE {
            return None;
        }
        let mut names = Vec::new();
        for general_name in elements(general_names.content) {
            match general_name.tag {
                DER_DNS_NAME => {
                    names.push(String::from_utf8(general_name.content.to_vec()).ok()?);
                }
                DER_IP_ADDRESS => names.push(ip_address_san(general_name.content)?.to_string()),
                // Other name kinds (e-mail addresses, directory names, ...) are not names a
                // client connects by.
                _ => {}
            }
        }
        sans = Some(names);
    }
    sans
}

/// The address an `iPAddress` general name carries: 4 bytes for IPv4, 16 for IPv6.
fn ip_address_san(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes)
            .ok()
            .map(|octets| IpAddr::V4(Ipv4Addr::from(octets))),
        16 => <[u8; 16]>::try_from(bytes)
            .ok()
            .map(|segments| IpAddr::V6(Ipv6Addr::from(segments))),
        _ => None,
    }
}

/// One DER element: its identifier octet and contents octets.
#[derive(Clone, Copy)]
struct DerElement<'a> {
    tag: u8,
    content: &'a [u8],
}

/// Reads the element at the start of `der` and returns it with the bytes after it.
fn read_element(der: &[u8]) -> Option<(DerElement<'_>, &[u8])> {
    let (&tag, rest) = der.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = match first {
        short @ 0x00..=0x7f => (usize::from(short), rest),
        // Indefinite lengths are BER, not DER.
        0x80 => return None,
        long => {
            let count = usize::from(long & 0x7f);
            if count > std::mem::size_of::<usize>() {
                return None;
            }
            let (bytes, rest) = rest.split_at_checked(count)?;
            let mut length = 0usize;
            for &byte in bytes {
                length = length.checked_shl(8)?.checked_add(usize::from(byte))?;
            }
            (length, rest)
        }
    };
    let (content, rest) = rest.split_at_checked(length)?;
    Some((DerElement { tag, content }, rest))
}

/// Iterates the elements directly contained in a constructed value, such as a SEQUENCE.
fn elements(content: &[u8]) -> impl Iterator<Item = DerElement<'_>> {
    let mut rest = content;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let (element, tail) = read_element(rest)?;
        rest = tail;
        Some(element)
    })
}

/// Exports ONLY the public certificate PEM (`mcp-cert.pem`) so remote clients can trust the
/// local MCP daemon. Never exports the private key.
pub fn export_public_cert(config_dir: &Path, dest: &Path) -> Result<PathBuf> {
    let (cert_path, _) = ensure_self_signed_tls_files(config_dir)?;
    let bytes = fs::read(&cert_path)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dest, &bytes)?;
    Ok(dest.to_path_buf())
}

/// Builds a `tokio_rustls::TlsAcceptor` from the local self-signed certificate and private key.
pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    #[expect(
        deprecated,
        reason = "uses ring crypto provider matching qdx-pg and mongodb"
    )]
    let _ = rustls::crypto::ring::default_provider().install_default();
    #[expect(
        deprecated,
        reason = "uses ring crypto provider matching qdx-pg and mongodb"
    )]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
        .map_err(|err| QdxError::Config(format!("failed to read TLS cert PEM: {err}")))?
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|err| QdxError::Config(format!("invalid TLS cert PEM: {err}")))?;
    if certs.is_empty() {
        return Err(QdxError::Config(
            "TLS cert file contains no certificates".into(),
        ));
    }

    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|err| QdxError::Config(format!("invalid TLS key PEM: {err}")))?;

    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| QdxError::Config(format!("TLS protocol error: {err}")))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|err| QdxError::Config(format!("TLS server config error: {err}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// A negotiated TLS connection that occupies a slot in [`TLS_MAX_ACTIVE_CONNECTIONS`] for as
/// long as it lives. Dropping the connection closes it and releases the slot.
pub struct TlsConnection {
    stream: TlsStream<TcpStream>,
    /// Held for the whole connection, not just the handshake: a peer that completes its
    /// handshake and then stays idle, never sending an authenticated request, occupies a slot
    /// exactly like a legitimate one, so it cannot do so without bound. Its stay is bounded
    /// by `idle_sleep` instead.
    _connection_permit: OwnedSemaphorePermit,
    /// Read-idle deadline, re-armed with `idle_timeout` whenever a read delivers data. Once it
    /// has fired with nothing arriving, the next read fails with `TimedOut` (see
    /// [`poll_read_with_idle_timeout`]), so the serving side drops the connection and with it
    /// the slot above.
    idle_sleep: Pin<Box<Sleep>>,
    idle_timeout: Duration,
}

impl TlsConnection {
    fn new(
        stream: TlsStream<TcpStream>,
        connection_permit: OwnedSemaphorePermit,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            stream,
            _connection_permit: connection_permit,
            idle_sleep: Box::pin(tokio::time::sleep(idle_timeout)),
            idle_timeout,
        }
    }
}

impl AsyncRead for TlsConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Every field is `Unpin`, so they can be reached through the pin.
        let this = self.get_mut();
        poll_read_with_idle_timeout(
            &mut this.stream,
            &mut this.idle_sleep,
            this.idle_timeout,
            cx,
            buf,
        )
    }
}

/// Polls `stream` for data under the read-idle deadline `idle_sleep`.
///
/// A read that delivers data re-arms the deadline to `idle_timeout` from now. A read that
/// finds nothing once the deadline has passed fails with [`io::ErrorKind::TimedOut`] instead
/// of staying pending, which makes the serving side drop the connection (and with it the
/// slot it holds). The deadline is only consulted while `stream` itself has nothing to
/// deliver, so data that arrives in time is delivered rather than dropped, and a peer that
/// closed its socket is still reported as EOF rather than as a timeout.
fn poll_read_with_idle_timeout<IO>(
    stream: &mut IO,
    idle_sleep: &mut Pin<Box<Sleep>>,
    idle_timeout: Duration,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>>
where
    IO: AsyncRead + Unpin,
{
    let before = buf.filled().len();
    let polled = Pin::new(stream).poll_read(cx, buf);
    if buf.filled().len() > before {
        idle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + idle_timeout);
    } else if polled.is_pending() && idle_sleep.as_mut().poll(cx).is_ready() {
        return Poll::Ready(Err(io::Error::new(
            io::ErrorKind::TimedOut,
            IDLE_TIMEOUT_MESSAGE,
        )));
    }
    polled
}

/// Gate for a warning that a flood of connections would otherwise emit once per dropped
/// connection: it lets one line through per interval.
#[derive(Debug)]
struct LogThrottle {
    interval: Duration,
    last: Option<Instant>,
}

impl LogThrottle {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last: None,
        }
    }

    /// Whether a line may be emitted at `now`; records it whenever this is `true`.
    fn admit_at(&mut self, now: Instant) -> bool {
        if self
            .last
            .is_some_and(|last| now.duration_since(last) < self.interval)
        {
            return false;
        }
        self.last = Some(now);
        true
    }

    fn admit(&mut self) -> bool {
        self.admit_at(Instant::now())
    }
}

impl AsyncWrite for TlsConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Non-blocking TLS `Listener` adapter for `axum::serve`.
///
/// A background task accepts TCP connections, bounds and times the TLS handshakes, bounds the
/// established connections, and hands completed [`TlsConnection`]s to `axum::serve` over a
/// channel. Dropping the listener aborts that task, which releases the port.
pub struct TlsListener {
    tcp: Arc<TcpListener>,
    acceptor: TlsAcceptor,
    local_addr: SocketAddr,
    /// Owned by the listener rather than by the accept task, so restarting that task never
    /// hands out a fresh set of slots next to the ones still held by open connections.
    connection_permits: Arc<Semaphore>,
    /// Idle timeout given to every connection this listener hands out
    /// ([`CONNECTION_IDLE_TIMEOUT`] in production; shorter in tests).
    idle_timeout: Duration,
    rx: mpsc::Receiver<(TlsConnection, SocketAddr)>,
    accept_task: JoinHandle<()>,
}

impl TlsListener {
    pub fn bind_existing(tcp: TcpListener, acceptor: TlsAcceptor) -> io::Result<Self> {
        Self::bind_with_limits(
            tcp,
            acceptor,
            TLS_MAX_ACTIVE_CONNECTIONS,
            CONNECTION_IDLE_TIMEOUT,
        )
    }

    fn bind_with_limits(
        tcp: TcpListener,
        acceptor: TlsAcceptor,
        max_active_connections: usize,
        idle_timeout: Duration,
    ) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        let tcp = Arc::new(tcp);
        let connection_permits = Arc::new(Semaphore::new(max_active_connections));
        let (tx, rx) = mpsc::channel(TLS_MAX_CONCURRENT_HANDSHAKES);
        let accept_task = spawn_accept_task(
            Arc::clone(&tcp),
            acceptor.clone(),
            Arc::clone(&connection_permits),
            tx,
            idle_timeout,
        );
        Ok(Self {
            tcp,
            acceptor,
            local_addr,
            connection_permits,
            idle_timeout,
            rx,
            accept_task,
        })
    }

    /// Accepts the next fully negotiated TLS connection.
    ///
    /// Fails with `BrokenPipe` once the accept task is gone instead of waiting forever.
    pub async fn accept_tls(&mut self) -> io::Result<(TlsConnection, SocketAddr)> {
        self.rx
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, TLS_LISTENER_CLOSED))
    }

    /// Restarts the accept task on a fresh channel (used when the previous one stopped).
    fn restart_accept_task(&mut self) {
        let (tx, rx) = mpsc::channel(TLS_MAX_CONCURRENT_HANDSHAKES);
        self.rx = rx;
        self.accept_task = spawn_accept_task(
            Arc::clone(&self.tcp),
            self.acceptor.clone(),
            Arc::clone(&self.connection_permits),
            tx,
            self.idle_timeout,
        );
    }

    #[cfg(test)]
    fn free_connection_slots(&self) -> usize {
        self.connection_permits.available_permits()
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        // Ties the accept task (and with it the bound port) to the lifetime of the listener.
        self.accept_task.abort();
    }
}

/// Accept loop: never exits on an accept error (logs and backs off instead), bounds concurrent
/// handshakes and established connections with semaphores, and times out each handshake.
fn spawn_accept_task(
    tcp: Arc<TcpListener>,
    acceptor: TlsAcceptor,
    connection_permits: Arc<Semaphore>,
    tx: mpsc::Sender<(TlsConnection, SocketAddr)>,
    idle_timeout: Duration,
) -> JoinHandle<()> {
    let handshake_permits = Arc::new(Semaphore::new(TLS_MAX_CONCURRENT_HANDSHAKES));
    let mut handshake_limit_warn = LogThrottle::new(BUDGET_WARN_INTERVAL);
    tokio::spawn(async move {
        loop {
            match tcp.accept().await {
                Ok((stream, addr)) => {
                    // Gate handshakes before bearer auth: drop the connection when the limit is hit.
                    let Ok(permit) = handshake_permits.clone().try_acquire_owned() else {
                        // A flood of connections dropped here must not flood the log in turn.
                        if handshake_limit_warn.admit() {
                            tracing::warn!(
                                %addr,
                                "TLS handshake limit reached; dropping connection (further \
                                 warnings suppressed for 10 s)"
                            );
                        }
                        continue;
                    };
                    tokio::spawn(handshake(
                        acceptor.clone(),
                        stream,
                        addr,
                        Arc::clone(&connection_permits),
                        tx.clone(),
                        permit,
                        idle_timeout,
                    ));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "TLS accept failed; retrying");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    })
}

/// Completes one TLS handshake within [`TLS_HANDSHAKE_TIMEOUT`] and hands the connection to
/// the serving side.
///
/// `_handshake_permit` is held for the handshake only. The connection stays open afterwards,
/// typically before any request has been authenticated, so it takes a slot of its own that is
/// released once the whole connection has been dropped, at the latest when its peer stays
/// silent for `idle_timeout`.
async fn handshake(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    addr: SocketAddr,
    connection_permits: Arc<Semaphore>,
    tx: mpsc::Sender<(TlsConnection, SocketAddr)>,
    _handshake_permit: OwnedSemaphorePermit,
    idle_timeout: Duration,
) {
    match timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
        Ok(Ok(tls_stream)) => {
            let Ok(connection_permit) = connection_permits.try_acquire_owned() else {
                tracing::warn!(%addr, "TLS connection limit reached; dropping connection");
                return;
            };
            let connection = TlsConnection::new(tls_stream, connection_permit, idle_timeout);
            let _ = tx.send((connection, addr)).await;
        }
        Ok(Err(err)) => {
            tracing::warn!(%addr, error = %err, "TLS handshake failed");
        }
        Err(_) => {
            tracing::warn!(%addr, "TLS handshake timed out; dropping connection");
        }
    }
}

impl Listener for TlsListener {
    type Io = TlsConnection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            // `Listener::accept` cannot return an error, so a stopped accept task is restarted
            // (after a pause, never a busy loop) rather than awaited forever.
            match self.accept_tls().await {
                Ok(pair) => return pair,
                Err(err) => {
                    tracing::error!(error = %err, "MCP TLS accept task stopped; restarting it");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                    self.restart_accept_task();
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// A plaintext TCP connection accepted by a [`ConnectionLimitedListener`]. It occupies one of
/// the listener's connection slots for as long as it lives and is closed once its peer falls
/// silent. Dropping the connection closes the socket and releases the slot.
pub struct LimitedTcpConnection {
    stream: TcpStream,
    /// The plaintext twin of the slot [`TlsConnection`] holds: taken at accept time and kept
    /// for the whole life of the connection, authenticated or not.
    _connection_permit: OwnedSemaphorePermit,
    /// Read-idle deadline, re-armed with `idle_timeout` whenever a read delivers data; see
    /// [`poll_read_with_idle_timeout`].
    idle_sleep: Pin<Box<Sleep>>,
    idle_timeout: Duration,
}

impl LimitedTcpConnection {
    fn new(
        stream: TcpStream,
        connection_permit: OwnedSemaphorePermit,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            stream,
            _connection_permit: connection_permit,
            idle_sleep: Box::pin(tokio::time::sleep(idle_timeout)),
            idle_timeout,
        }
    }
}

impl AsyncRead for LimitedTcpConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Every field is `Unpin`, so they can be reached through the pin.
        let this = self.get_mut();
        poll_read_with_idle_timeout(
            &mut this.stream,
            &mut this.idle_sleep,
            this.idle_timeout,
            cx,
            buf,
        )
    }
}

impl AsyncWrite for LimitedTcpConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Bounded `Listener` adapter for the plaintext loopback MCP `TcpListener`, so it gets the
/// same protection as [`TlsListener`]: at most [`LOOPBACK_MAX_ACTIVE_CONNECTIONS`] connections
/// are served at once (further ones are closed as soon as they are accepted) and a connection
/// whose peer stops sending is closed after [`CONNECTION_IDLE_TIMEOUT`]. A local process can
/// therefore no longer exhaust the daemon's sockets by opening them and holding them idle.
pub struct ConnectionLimitedListener {
    tcp: TcpListener,
    connection_permits: Arc<Semaphore>,
    idle_timeout: Duration,
    /// Gates the warning about connections dropped at the limit.
    limit_warn: LogThrottle,
}

impl ConnectionLimitedListener {
    #[must_use]
    pub fn new(tcp: TcpListener) -> Self {
        Self::with_limits(
            tcp,
            LOOPBACK_MAX_ACTIVE_CONNECTIONS,
            CONNECTION_IDLE_TIMEOUT,
        )
    }

    fn with_limits(
        tcp: TcpListener,
        max_active_connections: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            tcp,
            connection_permits: Arc::new(Semaphore::new(max_active_connections)),
            idle_timeout,
            limit_warn: LogThrottle::new(BUDGET_WARN_INTERVAL),
        }
    }

    /// Waits for the next connection and takes a slot for it. `None` when no slot was free:
    /// the connection was then closed instead of being served.
    async fn accept_limited(&mut self) -> Option<(LimitedTcpConnection, SocketAddr)> {
        loop {
            match self.tcp.accept().await {
                Ok((stream, addr)) => {
                    // Gate connections before bearer auth: drop the connection when the limit is hit.
                    let Ok(permit) = self.connection_permits.clone().try_acquire_owned() else {
                        if self.limit_warn.admit() {
                            tracing::warn!(
                                %addr,
                                "MCP loopback connection limit reached; dropping connection \
                                 (further warnings suppressed for 10 s)"
                            );
                        }
                        return None;
                    };
                    return Some((
                        LimitedTcpConnection::new(stream, permit, self.idle_timeout),
                        addr,
                    ));
                }
                Err(err) => {
                    tracing::warn!(error = %err, "MCP loopback accept failed; retrying");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            }
        }
    }

    #[cfg(test)]
    fn free_connection_slots(&self) -> usize {
        self.connection_permits.available_permits()
    }
}

impl Listener for ConnectionLimitedListener {
    type Io = LimitedTcpConnection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        // A connection dropped at the limit is skipped and the next one is awaited, which
        // parks until a peer connects, so this never spins.
        loop {
            if let Some(accepted) = self.accept_limited().await {
                return accepted;
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Client-side verifier that accepts the self-signed test certificate.
    #[derive(Debug)]
    struct AcceptAnyServerCert;

    impl ServerCertVerifier for AcceptAnyServerCert {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _message: &[u8],
            _cert: &CertificateDer<'_>,
            _dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ED25519,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
            ]
        }
    }

    #[expect(
        deprecated,
        reason = "uses ring crypto provider matching qdx-pg and mongodb"
    )]
    fn ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
        Arc::new(rustls::crypto::ring::default_provider())
    }

    fn tls_connector() -> tokio_rustls::TlsConnector {
        let mut client_cfg = rustls::ClientConfig::builder_with_provider(ring_provider())
            .with_safe_default_protocol_versions()
            .expect("default protocol versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
            .with_no_client_auth();
        client_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        tokio_rustls::TlsConnector::from(Arc::new(client_cfg))
    }

    async fn tls_listener_pair() -> (TempDir, TlsListener) {
        tls_listener_with_limits(TLS_MAX_ACTIVE_CONNECTIONS, CONNECTION_IDLE_TIMEOUT).await
    }

    /// Listener with the given connection limit and idle timeout, which the tests shorten so
    /// they need not wait the production 30 s.
    async fn tls_listener_with_limits(
        max_connections: usize,
        idle_timeout: Duration,
    ) -> (TempDir, TlsListener) {
        let dir = TempDir::new().unwrap();
        let (cert_path, key_path) = ensure_self_signed_tls_files(dir.path()).unwrap();
        let acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listener = TlsListener::bind_with_limits(tcp, acceptor, max_connections, idle_timeout)
            .unwrap();
        (dir, listener)
    }

    async fn loopback_listener_with_limits(
        max_connections: usize,
        idle_timeout: Duration,
    ) -> ConnectionLimitedListener {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ConnectionLimitedListener::with_limits(tcp, max_connections, idle_timeout)
    }

    fn localhost() -> ServerName<'static> {
        ServerName::try_from("localhost".to_string()).expect("valid server name")
    }

    /// Connects a client and returns both sides once the handshake completed. The caller
    /// decides how long the client stays open and whether it sends anything.
    async fn connect_both(
        listener: &mut TlsListener,
        connector: &tokio_rustls::TlsConnector,
    ) -> (tokio_rustls::client::TlsStream<TcpStream>, TlsConnection) {
        let addr = listener.local_addr().unwrap();
        let client = connector.connect(localhost(), TcpStream::connect(addr).await.unwrap());
        let (client, accepted) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(client, listener.accept_tls())
        })
        .await
        .expect("TLS handshake within the handshake timeout");
        (
            client.expect("client side of the handshake completes"),
            accepted
                .expect("connection is handed to the serving side")
                .0,
        )
    }

    /// Connects a client and returns the server side once the handshake completed.
    async fn connect(
        listener: &mut TlsListener,
        connector: &tokio_rustls::TlsConnector,
    ) -> TlsConnection {
        connect_both(listener, connector).await.1
    }

    /// Awaits `fut` for up to 10 s. For outputs that have no `Debug` and so cannot be
    /// `unwrap`ped out of a `timeout`.
    async fn within<T>(what: &str, fut: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(10), fut)
            .await
            .unwrap_or_else(|_| panic!("{what} within 10 s"))
    }

    /// Connects a client that the accept loop has no slot for and returns once the server has
    /// closed it, without ever writing a byte (EOF or a TLS error).
    async fn assert_server_closes(connector: &tokio_rustls::TlsConnector, listener: &TlsListener) {
        let addr = listener.local_addr().unwrap();
        let mut stream = connector
            .connect(localhost(), TcpStream::connect(addr).await.unwrap())
            .await;
        if let Ok(stream) = stream.as_mut() {
            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
                .await
                .expect("the server closes the connection");
            assert!(
                matches!(read, Ok(0)) || read.is_err(),
                "expected EOF or a TLS error, got {read:?}"
            );
        }
    }

    /// Stops the accept task from outside the listener and waits for the abort to take effect
    /// (the task owns the channel's only sender, so it must be gone for the channel to close).
    async fn stop_accept_task(listener: &TlsListener) {
        let accept_task = listener.accept_task.abort_handle();
        accept_task.abort();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !accept_task.is_finished() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "accept task must stop once aborted"
            );
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test]
    async fn completed_handshakes_are_forwarded_to_the_serving_side() {
        let (_dir, mut listener) = tls_listener_pair().await;
        let addr = listener.local_addr().unwrap();
        let connector = tls_connector();

        let client = async {
            let tcp = TcpStream::connect(addr).await.unwrap();
            let mut tls = connector
                .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
                .await
                .unwrap();
            tls.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.unwrap();
            buf
        };
        let server = async {
            let (mut stream, peer) = listener.accept_tls().await.unwrap();
            assert_eq!(peer.ip().to_string(), "127.0.0.1");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            stream.write_all(b"pong").await.unwrap();
            stream.flush().await.unwrap();
        };

        let (pong, ()) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(client, server)
        })
        .await
        .expect("TLS round trip within the handshake timeout");
        assert_eq!(&pong, b"pong");
    }

    #[tokio::test]
    async fn accept_tls_reports_broken_pipe_once_the_accept_task_is_gone() {
        let (_dir, mut listener) = tls_listener_pair().await;
        stop_accept_task(&listener).await;

        // `TlsConnection` has no `Debug`, so `unwrap_err` cannot be used here.
        let err = match tokio::time::timeout(Duration::from_secs(5), listener.accept_tls())
            .await
            .expect("accept_tls must fail instead of waiting forever")
        {
            Err(err) => err,
            Ok(_) => panic!("accept_tls must fail once the accept task is gone"),
        };
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(err.to_string(), TLS_LISTENER_CLOSED);
    }

    #[tokio::test]
    async fn a_connection_holds_its_slot_for_its_whole_lifetime() {
        let (_dir, mut listener) = tls_listener_with_limits(1, CONNECTION_IDLE_TIMEOUT).await;
        let connector = tls_connector();
        assert_eq!(listener.free_connection_slots(), 1);

        let held = connect(&mut listener, &connector).await;
        // The handshake is over and no request was ever authenticated, yet the connection is
        // still open: its slot stays taken instead of being freed with the handshake.
        assert_eq!(listener.free_connection_slots(), 0);

        // With no slot left the next peer is closed as soon as its handshake completes.
        assert_server_closes(&connector, &listener).await;
        assert_eq!(listener.free_connection_slots(), 0);

        // Closing the held connection releases its slot, so the next peer is served again.
        drop(held);
        assert_eq!(listener.free_connection_slots(), 1);
        let _served = connect(&mut listener, &connector).await;
        assert_eq!(listener.free_connection_slots(), 0);
    }

    #[tokio::test]
    async fn connection_slots_survive_an_accept_task_restart() {
        let (_dir, mut listener) = tls_listener_with_limits(1, CONNECTION_IDLE_TIMEOUT).await;
        let connector = tls_connector();
        let _held = connect(&mut listener, &connector).await;
        assert_eq!(listener.free_connection_slots(), 0);

        // A restarted accept loop keeps counting the connection that is still open.
        stop_accept_task(&listener).await;
        listener.restart_accept_task();
        assert_server_closes(&connector, &listener).await;
        assert_eq!(listener.free_connection_slots(), 0);
    }

    #[tokio::test]
    async fn listener_accept_restarts_a_stopped_accept_task_instead_of_hanging() {
        let (_dir, mut listener) = tls_listener_pair().await;
        let addr = listener.local_addr().unwrap();
        stop_accept_task(&listener).await;

        let connector = tls_connector();
        let client = async {
            // Give the listener time to observe the closed channel and restart its accept task.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let tcp = TcpStream::connect(addr).await.unwrap();
            connector
                .connect(ServerName::try_from("localhost".to_string()).unwrap(), tcp)
                .await
                .unwrap()
        };
        let (stream, peer) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(listener.accept(), client).0
        })
        .await
        .expect("accept restarts the accept loop and returns the new connection");
        drop(stream);
        assert!(peer.ip().is_loopback());
    }

    #[tokio::test]
    async fn dropping_the_listener_aborts_the_accept_task_and_releases_the_port() {
        let (_dir, listener) = tls_listener_pair().await;
        let addr = listener.local_addr().unwrap();

        drop(listener);

        let mut rebound = false;
        for _ in 0..200 {
            if TcpListener::bind(addr).await.is_ok() {
                rebound = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            rebound,
            "port {addr} must be released after the listener is dropped"
        );
    }

    /// SANs of the certificate in `path`, sorted so comparisons do not depend on their order.
    fn cert_sans_of(path: &Path) -> Vec<String> {
        let der = pem_certificate_der(path).expect("PEM certificate");
        let mut sans = certificate_sans(der.as_ref()).expect("a readable subjectAltName extension");
        sans.sort();
        sans
    }

    #[test]
    fn extra_sans_are_validated_and_normalized() {
        // Repeatable or comma-separated, trimmed either way; IP addresses are canonicalized
        // and DNS names lowercased.
        assert_eq!(
            parse_tls_sans(["box.example.com", "10.0.0.5,FE80::1", " *.Example.COM "]).unwrap(),
            ["box.example.com", "10.0.0.5", "fe80::1", "*.example.com"]
        );
        // Blank items only separate names, and duplicates collapse.
        assert_eq!(parse_tls_sans(["", " ,", "a.com,A.COM"]).unwrap(), ["a.com"]);

        // A name no client could match is an error, not something silently left out.
        let long_label = format!("{}.com", "a".repeat(64));
        for bad in [
            "https://box.example.com",
            "box example.com",
            "under_score.example.com",
            "box..example.com",
            "box.example.com..",
            "-box.example.com",
            "box-.example.com",
            "*",
            "*.*.example.com",
            "例え.jp",
            long_label.as_str(),
        ] {
            let err = parse_tls_sans([bad]).unwrap_err();
            assert!(err.to_string().contains(bad), "{err}");
            assert!(err.to_string().contains("--tls-san"), "{err}");
        }

        let too_many = (0..=MAX_EXTRA_TLS_SANS).map(|i| format!("host{i}.example.com"));
        assert!(
            parse_tls_sans(too_many).is_err(),
            "the number of extra SANs is bounded"
        );
    }

    #[test]
    fn certificate_covers_extra_sans_and_a_specific_bind_address() {
        let dir = TempDir::new().unwrap();
        let bind_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        let extra = parse_tls_sans(["box.example.com,192.0.2.10"]).unwrap();

        let (cert_path, key_path) =
            ensure_self_signed_tls_files_for(dir.path(), Some(bind_ip), &extra).unwrap();

        assert_eq!(
            cert_sans_of(&cert_path),
            [
                "127.0.0.1",
                "192.0.2.10",
                "192.0.2.7",
                "::1",
                "box.example.com",
                "localhost",
            ]
        );
        build_tls_acceptor(&cert_path, &key_path).unwrap();
    }

    #[test]
    fn certificate_is_replaced_only_when_it_lacks_a_requested_name() {
        let dir = TempDir::new().unwrap();
        let (cert_path, _) = ensure_self_signed_tls_files(dir.path()).unwrap();
        let original = fs::read(&cert_path).unwrap();

        // Asking again, for a loopback or unspecified bind address, keeps the certificate, so
        // clients that were given it keep trusting the daemon.
        for bind_ip in [
            None,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        ] {
            let (cert, _) = ensure_self_signed_tls_files_for(dir.path(), bind_ip, &[]).unwrap();
            assert_eq!(fs::read(&cert).unwrap(), original, "{bind_ip:?}");
        }

        // A name the certificate lacks gets it replaced ...
        let extra = parse_tls_sans(["box.example.com"]).unwrap();
        let (cert, key) = ensure_self_signed_tls_files_for(dir.path(), None, &extra).unwrap();
        let replaced = fs::read(&cert).unwrap();
        assert_ne!(replaced, original);
        assert!(cert_sans_of(&cert).contains(&"box.example.com".to_string()));
        build_tls_acceptor(&cert, &key).unwrap();

        // ... as does binding a specific address ...
        let bind_ip = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7));
        let (cert, key) =
            ensure_self_signed_tls_files_for(dir.path(), Some(bind_ip), &extra).unwrap();
        let rebound = fs::read(&cert).unwrap();
        assert_ne!(rebound, replaced);
        assert!(cert_sans_of(&cert).contains(&"2001:db8::7".to_string()));
        build_tls_acceptor(&cert, &key).unwrap();

        // ... while a later start that asks for less keeps the wider certificate.
        let (cert, _) = ensure_self_signed_tls_files(dir.path()).unwrap();
        assert_eq!(fs::read(&cert).unwrap(), rebound);

        // A file that is not a readable certificate is replaced rather than trusted.
        fs::write(&cert_path, "not a certificate").unwrap();
        assert!(matches!(coverage_of(&cert_path, &[]), Coverage::Unknown(_)));
        assert!(matches!(
            coverage_of(&dir.path().join("missing.pem"), &[]),
            Coverage::Unknown(_)
        ));
        let (cert, _) = ensure_self_signed_tls_files(dir.path()).unwrap();
        assert_eq!(cert_sans_of(&cert), ["127.0.0.1", "::1", "localhost"]);
    }

    #[test]
    fn subject_alt_names_are_read_from_the_certificate_bytes() {
        let dir = TempDir::new().unwrap();
        let (cert_path, _) = ensure_self_signed_tls_files(dir.path()).unwrap();
        let der = pem_certificate_der(&cert_path).unwrap();
        let mut sans = certificate_sans(der.as_ref()).unwrap();
        sans.sort();
        assert_eq!(sans, ["127.0.0.1", "::1", "localhost"]);

        // Bytes that are not a whole certificate report nothing, so they never count as covered.
        assert_eq!(certificate_sans(b"not a certificate"), None);
        let half = der.as_ref().len() / 2;
        assert_eq!(certificate_sans(&der.as_ref()[..half]), None);
    }
}
