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

/// TLS verifier matching PostgreSQL `libpq` `sslmode=prefer`: negotiates encrypted TLS without
/// authenticating the server.
///
/// It is wired up for [`TlsMode::Prefer`] only, which an operator has to pick explicitly;
/// [`TlsMode::Require`] and [`TlsMode::VerifyFull`] always use the verified configuration.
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

/// Builds the rustls [`rustls::ClientConfig`] for `tls_mode`.
///
/// - [`TlsMode::Require`] and [`TlsMode::VerifyFull`]: system + webpki roots, so the server
///   certificate chain and host name are verified before the session continues.
/// - [`TlsMode::Prefer`]: encrypted but unverified, matching libpq `sslmode=prefer`.
/// - [`TlsMode::Disable`]: refused, since a disabled profile must use `NoTls` rather than a
///   TLS connector.
fn build_client_config(tls_mode: TlsMode) -> Result<rustls::ClientConfig> {
    ensure_rustls_crypto();
    #[expect(deprecated, reason = "uses ring crypto provider matching mongodb")]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let client_config = match tls_mode {
        TlsMode::VerifyFull | TlsMode::Require => {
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
        TlsMode::Prefer => {
            let algorithms = provider.signature_verification_algorithms;
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| QdxError::Connection(format!("TLS config error: {err}")))?
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertVerification { algorithms }))
                .with_no_client_auth()
        }
        TlsMode::Disable => {
            return Err(QdxError::Connection(
                "TLS is disabled for this profile; no TLS connector can be built".into(),
            ));
        }
    };

    Ok(client_config)
}

pub(crate) fn build_tls_connector(tls_mode: TlsMode) -> Result<MakeRustlsConnect> {
    Ok(MakeRustlsConnect::new(build_client_config(tls_mode)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Debug rendering of the client config, which names the installed certificate verifier.
    fn verifier_rendering(tls_mode: TlsMode) -> String {
        format!(
            "{:?}",
            build_client_config(tls_mode).expect("client config builds")
        )
    }

    #[test]
    fn require_and_verify_full_verify_the_server_certificate() {
        for tls_mode in [TlsMode::Require, TlsMode::VerifyFull] {
            let rendering = verifier_rendering(tls_mode);
            assert!(
                !rendering.contains("NoCertVerification"),
                "{tls_mode:?} must authenticate the server, got: {rendering}"
            );
        }
    }

    #[test]
    fn prefer_is_the_only_mode_that_skips_certificate_verification() {
        assert!(verifier_rendering(TlsMode::Prefer).contains("NoCertVerification"));
    }

    #[test]
    fn disable_refuses_to_build_a_tls_connector() {
        assert!(build_tls_connector(TlsMode::Disable).is_err());
    }
}
