use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::serve::Listener;
use qdx_core::{QdxError, Result, write_private_file};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// Maximum time a peer may take to complete its TLS handshake after the TCP connection is
/// accepted. Stalled peers are dropped instead of holding a socket and a task indefinitely.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upper bound on TLS handshakes in flight at the same time. Connections that arrive while the
/// budget is exhausted are closed immediately rather than queued.
const MAX_IN_FLIGHT_HANDSHAKES: usize = 64;

/// Upper bound on the TLS handshakes one client address may have in flight at the same time, so
/// a peer stalling its handshakes cannot take every slot of [`MAX_IN_FLIGHT_HANDSHAKES`] and
/// keep every other client out.
const MAX_IN_FLIGHT_HANDSHAKES_PER_PEER: usize = 8;

/// Upper bound on the addresses a [`PeerBudget`] tracks. Addresses without a slot in flight are
/// forgotten once it is reached, so peers scattering their connections over many addresses (a
/// whole IPv6 range, for example) cannot grow the table without limit.
const MAX_TRACKED_PEERS: usize = 4_096;

/// Pause (in milliseconds) before retrying `accept` after a transient listener error such as
/// `EMFILE`.
const ACCEPT_RETRY_DELAY_MS: u64 = 50;

/// Minimum delay between two warnings about an exhausted handshake budget. A peer flooding the
/// listener with connections must not be able to flood the logs as well.
const HANDSHAKE_BUDGET_WARN_INTERVAL_SECS: u64 = 10;

/// Gate granting the right to emit a log line at most once per fixed interval of wall-clock time.
struct LogThrottle {
    interval_secs: u64,
    /// Epoch seconds of the last granted claim (`0` = none granted yet).
    last_claim_secs: AtomicU64,
}

impl LogThrottle {
    const fn new(interval_secs: u64) -> Self {
        Self {
            interval_secs,
            last_claim_secs: AtomicU64::new(0),
        }
    }

    /// Grants exactly one claim per `interval_secs`: concurrent callers race on a single
    /// compare-and-swap, so only the first one wins. A clock that jumps backwards never re-opens
    /// the gate early.
    fn claim(&self, now_secs: u64) -> bool {
        claim_slot(&self.last_claim_secs, self.interval_secs, now_secs)
    }
}

static HANDSHAKE_BUDGET_WARN_THROTTLE: LogThrottle =
    LogThrottle::new(HANDSHAKE_BUDGET_WARN_INTERVAL_SECS);

/// Same gate for the per-address handshake budget.
static PEER_HANDSHAKE_BUDGET_WARN_THROTTLE: LogThrottle =
    LogThrottle::new(HANDSHAKE_BUDGET_WARN_INTERVAL_SECS);

/// Minimum delay between two warnings sharing one [`claim_warn_slot`] static, so a condition hit
/// on every connection or request (an exhausted connection budget, an unreadable manifest) cannot
/// turn into a flood of log lines.
const WARN_SLOT_INTERVAL_SECS: u64 = 10;

/// Grants exactly one claim per `interval_secs` on the gate `last_claim_secs` (epoch seconds of
/// the last granted claim, `0` = none granted yet): concurrent callers race on a single
/// compare-and-swap, so only the first one wins. A clock that jumps backwards never re-opens the
/// gate early.
fn claim_slot(last_claim_secs: &AtomicU64, interval_secs: u64, now_secs: u64) -> bool {
    let last = last_claim_secs.load(Ordering::Relaxed);
    if now_secs.saturating_sub(last) < interval_secs {
        return false;
    }
    last_claim_secs
        .compare_exchange(last, now_secs, Ordering::Relaxed, Ordering::Relaxed)
        .is_ok()
}

/// Whole seconds since the Unix epoch (`0` if the clock is set before it).
pub(crate) fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether the caller may emit a `warn!` for the condition tracked by `last_warned_at`, a static
/// holding the epoch seconds of the last warning it let through (`0` = none yet). At most one
/// caller per [`WARN_SLOT_INTERVAL_SECS`] wins, whoever calls concurrently.
pub(crate) fn claim_warn_slot(last_warned_at: &AtomicU64, now_secs: u64) -> bool {
    claim_slot(last_warned_at, WARN_SLOT_INTERVAL_SECS, now_secs)
}

/// Warns about a connection closed for exhausting the handshake budget, at most once per
/// [`HANDSHAKE_BUDGET_WARN_INTERVAL_SECS`].
fn warn_handshake_budget_exhausted(addr: SocketAddr) {
    if HANDSHAKE_BUDGET_WARN_THROTTLE.claim(epoch_secs()) {
        tracing::warn!(
            %addr,
            "qdx remote API TLS listener: too many pending handshakes, closing connection"
        );
    }
}

/// Warns about a connection closed for exhausting the handshake budget of its address, at most
/// once per [`HANDSHAKE_BUDGET_WARN_INTERVAL_SECS`].
fn warn_peer_handshake_budget_exhausted(addr: SocketAddr, max_per_peer: usize) {
    if PEER_HANDSHAKE_BUDGET_WARN_THROTTLE.claim(epoch_secs()) {
        tracing::warn!(
            %addr,
            max = max_per_peer,
            "qdx remote API TLS listener: too many pending handshakes from this address, closing connection"
        );
    }
}

/// Slots granted per client address, so one peer can never take more than its share of a
/// global budget, whichever listener hands the slots out.
///
/// Every address gets a semaphore of `max_per_peer` permits. Addresses without a slot in
/// flight are forgotten once the table reaches [`MAX_TRACKED_PEERS`]; one holding a slot never
/// is, since its budget would otherwise be rebuilt from scratch.
#[derive(Debug)]
pub(crate) struct PeerBudget {
    semaphores: Mutex<HashMap<IpAddr, Arc<Semaphore>>>,
    max_per_peer: usize,
}

impl PeerBudget {
    pub(crate) fn new(max_per_peer: usize) -> Self {
        Self {
            semaphores: Mutex::new(HashMap::new()),
            max_per_peer,
        }
    }

    /// Takes one of `peer`'s slots, or `None` while they are all taken. The slot is returned
    /// as soon as the returned permit is dropped.
    pub(crate) fn try_acquire(&self, peer: IpAddr) -> Option<OwnedSemaphorePermit> {
        let mut semaphores = self
            .semaphores
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !semaphores.contains_key(&peer) && semaphores.len() >= MAX_TRACKED_PEERS {
            // The table holds one handle per address; an address with a slot taken holds more.
            semaphores.retain(|_, semaphore| Arc::strong_count(semaphore) > 1);
        }
        semaphores
            .entry(peer)
            .or_insert_with(|| Arc::new(Semaphore::new(self.max_per_peer)))
            .clone()
            .try_acquire_owned()
            .ok()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsConfig {
    Disabled,
    AutoSelfSigned { extra_sans: Vec<String> },
    CustomFiles { cert_path: PathBuf, key_path: PathBuf },
}

fn normalized_sans(extra_sans: &[String]) -> Vec<String> {
    let mut sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    for raw in extra_sans {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !sans.iter().any(|existing| existing == trimmed) {
            sans.push(trimmed.to_string());
        }
    }
    sans
}

/// Ensures a self-signed TLS certificate (`remote-cert.pem`) and private key (`remote-key.pem`)
/// exist in `<config_dir>/tls` (stored with `0o600` permissions on Unix) covering localhost and
/// any configured `extra_sans` (DNS names or IPs).
pub fn ensure_remote_self_signed_tls_files(
    config_dir: &Path,
    extra_sans: &[String],
) -> Result<(PathBuf, PathBuf)> {
    let tls_dir = config_dir.join("tls");
    let cert_path = tls_dir.join("remote-cert.pem");
    let key_path = tls_dir.join("remote-key.pem");
    let sans_path = tls_dir.join("remote-sans.txt");

    let sans = normalized_sans(extra_sans);
    let sans_marker = sans.join("\n");

    if cert_path.exists()
        && key_path.exists()
        && fs::read_to_string(&sans_path).ok().as_deref() == Some(sans_marker.as_str())
    {
        return Ok((cert_path, key_path));
    }

    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|err| QdxError::Config(format!("failed to generate self-signed cert: {err}")))?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    write_private_file(&cert_path, cert_pem.as_bytes())?;
    write_private_file(&key_path, key_pem.as_bytes())?;
    write_private_file(&sans_path, sans_marker.as_bytes())?;
    Ok((cert_path, key_path))
}

/// Exports ONLY the public certificate PEM (`remote-cert.pem`) so remote `qdx` clients can trust
/// this host. Never exports the private key.
pub fn export_remote_public_cert(
    config_dir: &Path,
    extra_sans: &[String],
    dest: &Path,
) -> Result<PathBuf> {
    let (cert_path, _) = ensure_remote_self_signed_tls_files(config_dir, extra_sans)?;
    let bytes = fs::read(&cert_path)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(dest, &bytes)?;
    Ok(dest.to_path_buf())
}

pub fn install_rustls_ring_provider() {
    #[expect(
        deprecated,
        reason = "uses ring crypto provider matching qdx-pg and mongodb"
    )]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Builds a `tokio_rustls::TlsAcceptor` from the given certificate and private key PEM files.
pub fn build_tls_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
    install_rustls_ring_provider();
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

/// Caps of the handshakes a [`TlsListener`] keeps in flight.
#[derive(Debug, Clone, Copy)]
struct HandshakeLimits {
    /// Handshakes in flight at the same time, whichever their address.
    max_in_flight: usize,
    /// Handshakes in flight at the same time for one client address.
    max_per_peer: usize,
}

impl HandshakeLimits {
    /// Caps of the remote API server.
    const SERVER: Self = Self {
        max_in_flight: MAX_IN_FLIGHT_HANDSHAKES,
        max_per_peer: MAX_IN_FLIGHT_HANDSHAKES_PER_PEER,
    };
}

/// Non-blocking TLS `Listener` adapter for `axum::serve`.
///
/// A dedicated task accepts TCP connections, bounds (globally and per client address) and
/// times out the handshakes, and forwards the established TLS streams over a channel. Dropping
/// the listener aborts that task, so a stopped server never keeps accepting connections in the
/// background.
pub struct TlsListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
    accept_task: tokio::task::JoinHandle<()>,
}

impl TlsListener {
    pub fn bind_existing(tcp: TcpListener, acceptor: TlsAcceptor) -> io::Result<Self> {
        Self::bind_with_limits(tcp, acceptor, HandshakeLimits::SERVER)
    }

    /// [`TlsListener::bind_existing`] with explicit handshake caps.
    fn bind_with_limits(
        tcp: TcpListener,
        acceptor: TlsAcceptor,
        limits: HandshakeLimits,
    ) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(limits.max_in_flight);
        let handshake_budget = Arc::new(Semaphore::new(limits.max_in_flight));
        let peer_budget = Arc::new(PeerBudget::new(limits.max_per_peer));
        let accept_task = tokio::spawn(async move {
            loop {
                // A failed `accept` (EMFILE, ECONNABORTED, ...) is transient: log it and keep
                // serving instead of silently abandoning every current and future client.
                let (stream, addr) = match tcp.accept().await {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            retry_ms = ACCEPT_RETRY_DELAY_MS,
                            "qdx remote API TLS listener: accept failed, retrying"
                        );
                        sleep(Duration::from_millis(ACCEPT_RETRY_DELAY_MS)).await;
                        continue;
                    }
                };
                let Ok(permit) = handshake_budget.clone().try_acquire_owned() else {
                    warn_handshake_budget_exhausted(addr);
                    continue;
                };
                let Some(peer_permit) = peer_budget.try_acquire(addr.ip()) else {
                    // `stream` and `permit` are dropped here, which closes the connection at
                    // once and returns the global slot it had taken.
                    warn_peer_handshake_budget_exhausted(addr, limits.max_per_peer);
                    continue;
                };
                let acc = acceptor.clone();
                let sender = tx.clone();
                tokio::spawn(async move {
                    // Held until the handshake finished (or timed out), so peers that never
                    // send a ClientHello can exceed neither budget.
                    let _permit = permit;
                    let _peer_permit = peer_permit;
                    match timeout(TLS_HANDSHAKE_TIMEOUT, acc.accept(stream)).await {
                        Ok(Ok(tls_stream)) => {
                            let _ = sender.send((tls_stream, addr)).await;
                        }
                        Ok(Err(err)) => {
                            tracing::debug!(
                                %addr,
                                error = %err,
                                "qdx remote API TLS listener: handshake failed"
                            );
                        }
                        Err(_) => {
                            tracing::debug!(%addr, "qdx remote API TLS listener: handshake timed out");
                        }
                    }
                });
            }
        });

        Ok(Self {
            local_addr,
            rx,
            accept_task,
        })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            // Every sender is gone, so the accept task has exited and the listening socket is
            // already closed: no connection can ever arrive again. `Listener::accept` cannot
            // return an `io::Error`, so fail loudly and let the serve task end instead of
            // parking it forever on a dead channel while the daemon still looks alive.
            None => {
                tracing::error!(
                    "qdx remote API TLS listener: accept loop stopped, no further connections will be served"
                );
                panic!("qdx remote API TLS listener accept loop stopped");
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Binds a listener with `limits`, backed by a fresh self-signed certificate, and returns
    /// it with its address, the certificate path (for trusting clients) and a handle to the
    /// accept task.
    async fn bound_listener(
        dir: &Path,
        limits: HandshakeLimits,
    ) -> (TlsListener, SocketAddr, PathBuf, tokio::task::AbortHandle) {
        let (cert_path, key_path) = ensure_remote_self_signed_tls_files(dir, &[]).unwrap();
        let acceptor = build_tls_acceptor(&cert_path, &key_path).unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let listener = TlsListener::bind_with_limits(tcp, acceptor, limits).unwrap();
        let accept_task = listener.accept_task.abort_handle();
        (listener, addr, cert_path, accept_task)
    }

    /// Waits for the accept task to end. Its accept loop never returns on its own, so a task
    /// that finished was aborted; one that keeps running fails the test at the deadline.
    async fn assert_accept_task_aborted(accept_task: tokio::task::AbortHandle) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !accept_task.is_finished() {
            assert!(
                Instant::now() < deadline,
                "accept task must be aborted once the listener is dropped"
            );
            sleep(Duration::from_millis(10)).await;
        }
    }

    fn client_config_trusting(cert_path: &Path) -> Arc<rustls::ClientConfig> {
        install_rustls_ring_provider();
        #[expect(
            deprecated,
            reason = "uses ring crypto provider matching qdx-pg and mongodb"
        )]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_file_iter(cert_path).unwrap() {
            roots.add(cert.unwrap()).unwrap();
        }
        Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        )
    }

    async fn tls_client(
        config: Arc<rustls::ClientConfig>,
        addr: SocketAddr,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let stream = TcpStream::connect(addr).await.unwrap();
        tokio_rustls::TlsConnector::from(config)
            .connect(ServerName::try_from("localhost").unwrap(), stream)
            .await
            .unwrap()
    }

    #[test]
    fn log_throttle_grants_one_claim_per_interval() {
        let throttle = LogThrottle::new(10);
        assert!(throttle.claim(1_000), "the first claim is always granted");
        for now in 1_001..1_010 {
            assert!(!throttle.claim(now), "a claim within the interval must be refused");
        }
        assert!(throttle.claim(1_010), "the interval has elapsed");
        // A clock jumping backwards must not re-open the gate early.
        assert!(!throttle.claim(500));
    }

    #[test]
    fn log_throttle_grants_exactly_one_concurrent_claim() {
        let throttle = LogThrottle::new(10);
        let granted = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| throttle.claim(1_000)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .filter(|granted| *granted)
                .count()
        });
        assert_eq!(granted, 1, "exactly one concurrent caller must win");
    }

    #[test]
    fn warn_slot_grants_one_claim_per_interval() {
        let slot = AtomicU64::new(0);
        assert!(
            claim_warn_slot(&slot, 1_000),
            "the first claim is always granted"
        );
        for now in (1_000 + 1)..(1_000 + WARN_SLOT_INTERVAL_SECS) {
            assert!(
                !claim_warn_slot(&slot, now),
                "a claim within the interval must be refused"
            );
        }
        assert_eq!(
            slot.load(Ordering::Relaxed),
            1_000,
            "a refused claim must not move the deadline"
        );
        assert!(
            claim_warn_slot(&slot, 1_000 + WARN_SLOT_INTERVAL_SECS),
            "the interval has elapsed"
        );
        // A clock jumping backwards must not re-open the gate early.
        assert!(!claim_warn_slot(&slot, 500));
    }

    #[test]
    fn warn_slot_grants_exactly_one_concurrent_claim() {
        let slot = AtomicU64::new(0);
        let granted = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| scope.spawn(|| claim_warn_slot(&slot, 1_000)))
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().unwrap())
                .filter(|granted| *granted)
                .count()
        });
        assert_eq!(granted, 1, "exactly one concurrent caller must win");
    }

    #[test]
    fn peer_budget_caps_the_slots_of_one_address_and_frees_them_when_dropped() {
        let budget = PeerBudget::new(3);
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let other = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        let mut held: Vec<_> = (0..3)
            .map(|_| budget.try_acquire(peer).expect("within the budget"))
            .collect();
        assert!(
            budget.try_acquire(peer).is_none(),
            "the budget of the address is exhausted"
        );
        assert!(
            budget.try_acquire(other).is_some(),
            "another address has a budget of its own"
        );

        // Dropping the permit returns its slot.
        drop(held.pop());
        let reacquired = budget.try_acquire(peer).expect("the freed slot is reusable");
        assert!(budget.try_acquire(peer).is_none());

        // A full table forgets the addresses without a slot in flight, never one holding a
        // slot: its budget would otherwise be rebuilt from scratch.
        for i in 0..MAX_TRACKED_PEERS {
            let address = IpAddr::V4(Ipv4Addr::from(u32::try_from(i).unwrap()));
            drop(budget.try_acquire(address));
        }
        let table = budget.semaphores.lock().unwrap();
        assert!(table.len() <= MAX_TRACKED_PEERS);
        assert!(table.contains_key(&peer));
        assert!(!table.contains_key(&other));
        drop(table);
        assert!(budget.try_acquire(peer).is_none());
        drop(reacquired);
    }

    #[tokio::test]
    async fn forwards_completed_handshakes_and_cleans_up_on_drop() {
        let dir = tempfile::TempDir::new().unwrap();
        let (mut listener, addr, cert_path, accept_task) =
            bound_listener(dir.path(), HandshakeLimits::SERVER).await;
        assert_eq!(Listener::local_addr(&listener).unwrap(), addr);

        let client_config = client_config_trusting(&cert_path);
        let mut client = tls_client(client_config.clone(), addr).await;
        client.write_all(b"ping").await.unwrap();

        // The serve side receives the decrypted application bytes of the accepted peer.
        let (mut server_stream, peer) =
            tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .expect("handshake was not forwarded");
        assert!(peer.ip().is_loopback());
        let mut buf = [0u8; 4];
        server_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        // Dropping the listener aborts the accept task and releases the listening socket.
        drop(listener);
        assert_accept_task_aborted(accept_task).await;

        let deadline = Instant::now() + Duration::from_secs(5);
        while TcpStream::connect(addr).await.is_ok() {
            assert!(
                Instant::now() < deadline,
                "listening socket must be closed once the listener is dropped"
            );
            sleep(Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn connections_over_the_global_handshake_budget_are_closed_immediately() {
        // The per-address cap sits far above the global one, so only the global budget can
        // refuse a connection here.
        const LIMITS: HandshakeLimits = HandshakeLimits {
            max_in_flight: 3,
            max_per_peer: 1_000,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let (listener, addr, _cert_path, accept_task) = bound_listener(dir.path(), LIMITS).await;

        // Peers that never send a ClientHello each hold one in-flight permit.
        let mut stalled = Vec::new();
        for _ in 0..LIMITS.max_in_flight {
            stalled.push(TcpStream::connect(addr).await.unwrap());
        }
        sleep(Duration::from_millis(100)).await;
        let mut over_budget = TcpStream::connect(addr).await.unwrap();
        let mut byte = [0u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(5), over_budget.read(&mut byte))
            .await
            .expect("connection over the budget must be closed without waiting for the timeout")
            .unwrap();
        assert_eq!(read, 0, "expected EOF");

        // The in-budget connections are still parked on their handshake, not closed.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), stalled[0].read(&mut byte))
                .await
                .is_err()
        );

        drop(listener);
        assert_accept_task_aborted(accept_task).await;
    }

    #[tokio::test]
    async fn handshakes_of_one_address_over_their_budget_are_closed_immediately() {
        // The global budget sits far above the per-address one, so only the per-address cap
        // can refuse a connection here.
        const LIMITS: HandshakeLimits = HandshakeLimits {
            max_in_flight: 1_000,
            max_per_peer: 2,
        };
        let dir = tempfile::TempDir::new().unwrap();
        let (listener, addr, _cert_path, accept_task) = bound_listener(dir.path(), LIMITS).await;
        let mut byte = [0u8; 1];

        // Two connections of one address that never send a ClientHello hold both of its
        // slots...
        let mut stalled = Vec::new();
        for _ in 0..LIMITS.max_per_peer {
            stalled.push(TcpStream::connect(addr).await.unwrap());
        }
        sleep(Duration::from_millis(100)).await;

        // ...so a third one from it is closed at once, although the global budget is free.
        let mut over_budget = TcpStream::connect(addr).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), over_budget.read(&mut byte))
            .await
            .expect("a handshake over the budget of its address must be closed without waiting for the timeout")
            .unwrap();
        assert_eq!(read, 0, "expected EOF");

        // The in-budget connections are still parked on their handshake, not closed.
        assert!(
            tokio::time::timeout(Duration::from_millis(200), stalled[0].read(&mut byte))
                .await
                .is_err()
        );

        // Closing one of them frees its slot: a new handshake of the address is admitted again
        // and, like the others, stays parked instead of being closed.
        drop(stalled.pop());
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut admitted = None;
        while admitted.is_none() {
            assert!(
                Instant::now() < deadline,
                "a freed slot must admit a new handshake of the address"
            );
            sleep(Duration::from_millis(20)).await;
            let mut conn = TcpStream::connect(addr).await.unwrap();
            if timeout(Duration::from_millis(200), conn.read(&mut byte))
                .await
                .is_err()
            {
                admitted = Some(conn);
            }
        }
        drop(admitted);

        drop(listener);
        assert_accept_task_aborted(accept_task).await;
    }
}
