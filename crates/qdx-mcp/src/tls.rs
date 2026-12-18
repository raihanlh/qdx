use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::serve::Listener;
use qdx_core::{QdxError, Result, write_private_file};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::{TlsAcceptor, server::TlsStream};

/// Ensures a local self-signed TLS certificate (`mcp-cert.pem`) and private key (`mcp-key.pem`)
/// exist in `config_dir` (stored with `0o600` permissions on Unix).
pub fn ensure_self_signed_tls_files(config_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    let tls_dir = config_dir.join("tls");
    let cert_path = tls_dir.join("mcp-cert.pem");
    let key_path = tls_dir.join("mcp-key.pem");

    if cert_path.exists() && key_path.exists() {
        return Ok((cert_path, key_path));
    }

    let sans = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    let certified = rcgen::generate_simple_self_signed(sans)
        .map_err(|err| QdxError::Config(format!("failed to generate self-signed cert: {err}")))?;
    let cert_pem = certified.cert.pem();
    let key_pem = certified.key_pair.serialize_pem();

    write_private_file(&cert_path, cert_pem.as_bytes())?;
    write_private_file(&key_path, key_pem.as_bytes())?;
    Ok((cert_path, key_path))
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

/// Non-blocking TLS `Listener` adapter for `axum::serve`.
pub struct TlsListener {
    local_addr: SocketAddr,
    rx: mpsc::Receiver<(TlsStream<TcpStream>, SocketAddr)>,
}

impl TlsListener {
    pub fn bind_existing(tcp: TcpListener, acceptor: TlsAcceptor) -> io::Result<Self> {
        let local_addr = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while let Ok((stream, addr)) = tcp.accept().await {
                let acc = acceptor.clone();
                let sender = tx.clone();
                tokio::spawn(async move {
                    if let Ok(tls_stream) = acc.accept(stream).await {
                        let _ = sender.send((tls_stream, addr)).await;
                    }
                });
            }
        });
        Ok(Self { local_addr, rx })
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(pair) => pair,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}
