use std::sync::{Arc, Once};

use qdx_core::{QdxError, Result, TlsMode};
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use tokio_postgres_rustls::MakeRustlsConnect;

static CRYPTO_INIT: Once = Once::new();

pub(crate) fn ensure_rustls_crypto() {
    CRYPTO_INIT.call_once(|| {
        #[expect(deprecated, reason = "uses ring crypto provider matching mongodb")]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// TLS verifier matching PostgreSQL `libpq` `sslmode=require` / `sslmode=prefer`:
/// negotiates encrypted TLS without rejecting self-signed or private CA certificates.
#[derive(Debug)]
struct NoCertVerification {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for NoCertVerification {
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
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub(crate) fn build_tls_connector(tls_mode: TlsMode) -> Result<MakeRustlsConnect> {
    ensure_rustls_crypto();
    #[expect(deprecated, reason = "uses ring crypto provider matching mongodb")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let client_config = match tls_mode {
        TlsMode::VerifyFull => {
            let mut roots = rustls::RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            roots.add_parsable_certificates(native.certs);
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| QdxError::Connection(format!("TLS config error: {err}")))?
                .with_root_certificates(roots)
                .with_no_client_auth()
        }
        TlsMode::Prefer | TlsMode::Require | TlsMode::Disable => {
            let algorithms = provider.signature_verification_algorithms;
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| QdxError::Connection(format!("TLS config error: {err}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerification { algorithms }))
                .with_no_client_auth()
        }
    };

    Ok(MakeRustlsConnect::new(client_config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_tls_connectors_for_all_modes() {
        assert!(build_tls_connector(TlsMode::Prefer).is_ok());
        assert!(build_tls_connector(TlsMode::Require).is_ok());
        assert!(build_tls_connector(TlsMode::VerifyFull).is_ok());
    }
}
