use std::future::IntoFuture;
use std::time::Duration;

use mongodb::Client;
use mongodb::options::{ClientOptions, Tls, TlsOptions};
use qdx_core::{ConnectionProfile, QdxError, Result, SecretString, TlsMode, redact_secrets};

/// Client-side deadline for driver calls that carry no [`qdx_core::ExecutionPolicy`] of
/// their own: health, schema and metadata calls.
pub const METADATA_TIMEOUT: Duration = Duration::from_millis(METADATA_TIMEOUT_MS);
/// [`METADATA_TIMEOUT`] in the unit `QdxError::Timeout` reports.
pub const METADATA_TIMEOUT_MS: u64 = 15_000;

/// Runs `call` under a client-side deadline, so a stalled server fails the operation at
/// `timeout` instead of holding the handler and its pooled connection indefinitely.
///
/// Server-side `maxTimeMS` only helps while the server is healthy enough to enforce it;
/// this deadline holds even when it is not. Dropping the call on expiry also drops any
/// cursor it owns, which releases the pooled connection.
pub async fn bounded<T: Send, F>(timeout: Duration, timeout_ms: u64, call: F) -> Result<T>
where
    F: IntoFuture<Output = Result<T>> + Send,
    F::IntoFuture: Send,
{
    tokio::time::timeout(timeout, call)
        .await
        .map_err(|_| QdxError::Timeout(timeout_ms))?
}

/// [`bounded`] with the deadline shared by every driver call that has no policy.
pub async fn metadata_call<T: Send, F>(call: F) -> Result<T>
where
    F: IntoFuture<Output = Result<T>> + Send,
    F::IntoFuture: Send,
{
    bounded(METADATA_TIMEOUT, METADATA_TIMEOUT_MS, call).await
}

/// TLS setting the driver must end up with for `tls_mode`, given what the URI asked for.
///
/// The URI alone is not trusted to carry the profile's mode:
/// - `Require` turns TLS on even when the URI omitted or disabled it. Certificate material the
///   URI supplied while already asking for TLS is kept.
/// - `VerifyFull` always uses the driver defaults, so URI flags that weaken verification are
///   not inherited.
/// - `Disable` turns TLS off.
/// - `Prefer` keeps whatever the URI specified.
fn enforced_tls(tls_mode: TlsMode, uri_tls: Option<Tls>) -> Option<Tls> {
    match tls_mode {
        TlsMode::Require => match uri_tls {
            Some(tls @ Tls::Enabled(_)) => Some(tls),
            _ => Some(Tls::Enabled(TlsOptions::default())),
        },
        TlsMode::VerifyFull => Some(Tls::Enabled(TlsOptions::default())),
        TlsMode::Disable => Some(Tls::Disabled),
        TlsMode::Prefer => uri_tls,
    }
}

/// Overwrites the TLS setting parsed from the URI with the one `tls_mode` mandates.
fn enforce_tls_mode(options: &mut ClientOptions, tls_mode: TlsMode) {
    options.tls = enforced_tls(tls_mode, options.tls.take());
}

/// Builds a MongoDB `Client` tuned for an interactive local workbench / CLI / MCP tool:
/// - `max_pool_size = 8`: low-concurrency interactive client; avoids excessive server memory (~1 MB/conn).
/// - `min_pool_size = 0`: zero idle connection footprint on clusters.
/// - `max_idle_time = 60s`: prunes unused pooled sockets promptly.
/// - `connect_timeout = 8s`, `server_selection_timeout = 8s`: fail fast on unreachable clusters.
///
/// TLS is enforced from `profile.tls_mode` rather than left to whatever the URI said.
pub async fn build_mongo_client(
    profile: &ConnectionProfile,
    secret_uri: &SecretString,
) -> Result<(Client, String)> {
    let mut options = ClientOptions::parse(secret_uri.expose())
        .await
        .map_err(|err| {
            QdxError::Connection(redact_secrets(&err.to_string(), &[secret_uri.expose()]))
        })?;

    tune_client_options(&mut options, profile.tls_mode);

    let default_db = options
        .default_database
        .clone()
        .or_else(|| profile.database.clone())
        .unwrap_or_else(|| "test".to_string());

    let client = Client::with_options(options).map_err(|err| {
        QdxError::Connection(redact_secrets(&err.to_string(), &[secret_uri.expose()]))
    })?;

    Ok((client, default_db))
}

/// Applies the profile's TLS mode and the pool / timeout tuning documented on
/// [`build_mongo_client`] to options parsed from the URI.
fn tune_client_options(options: &mut ClientOptions, tls_mode: TlsMode) {
    enforce_tls_mode(options, tls_mode);
    options.max_pool_size = Some(8);
    options.min_pool_size = Some(0);
    options.max_idle_time = Some(Duration::from_secs(60));
    options.connect_timeout = Some(Duration::from_secs(8));
    options.server_selection_timeout = Some(Duration::from_secs(8));
    options.app_name = Some("qdx".to_string());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enables_tls(tls: Option<Tls>) -> bool {
        matches!(tls, Some(Tls::Enabled(_)))
    }

    #[test]
    fn require_and_verify_full_turn_tls_on_regardless_of_the_uri() {
        for tls_mode in [TlsMode::Require, TlsMode::VerifyFull] {
            assert!(enables_tls(enforced_tls(tls_mode, None)), "{tls_mode:?}");
            assert!(
                enables_tls(enforced_tls(tls_mode, Some(Tls::Disabled))),
                "{tls_mode:?}"
            );
        }
    }

    #[test]
    fn disable_turns_off_tls_the_uri_asked_for() {
        let uri_tls = Some(Tls::Enabled(TlsOptions::default()));
        assert!(matches!(
            enforced_tls(TlsMode::Disable, uri_tls),
            Some(Tls::Disabled)
        ));
    }

    #[test]
    fn prefer_keeps_whatever_the_uri_specified() {
        assert!(matches!(enforced_tls(TlsMode::Prefer, None), None));
        let disabled = Some(Tls::Disabled);
        assert!(matches!(
            enforced_tls(TlsMode::Prefer, disabled),
            Some(Tls::Disabled)
        ));
        let enabled = Some(Tls::Enabled(TlsOptions::default()));
        assert!(enables_tls(enforced_tls(TlsMode::Prefer, enabled)));
    }

    #[tokio::test]
    async fn profile_tls_mode_overrides_the_uri_on_parsed_client_options() {
        // URI says no TLS, profile says Require.
        let mut options = ClientOptions::parse("mongodb://localhost:27017/?tls=false")
            .await
            .expect("client options parse");
        enforce_tls_mode(&mut options, TlsMode::Require);
        assert!(enables_tls(options.tls.clone()));

        // URI says TLS, profile says Disable.
        let mut options = ClientOptions::parse("mongodb://localhost:27017/?tls=true")
            .await
            .expect("client options parse");
        enforce_tls_mode(&mut options, TlsMode::Disable);
        assert!(matches!(options.tls, Some(Tls::Disabled)));
    }

    #[tokio::test]
    async fn require_keeps_certificate_material_supplied_by_the_uri() {
        let mut options = ClientOptions::parse(
            "mongodb://localhost:27017/?tls=true&tlsCAFile=/etc/ssl/private-ca.pem",
        )
        .await
        .expect("client options parse");
        enforce_tls_mode(&mut options, TlsMode::Require);
        let rendered = format!("{:?}", options.tls);
        assert!(
            rendered.contains("/etc/ssl/private-ca.pem"),
            "URI-supplied CA file was dropped: {rendered}"
        );
    }

    #[tokio::test]
    async fn client_tuning_bounds_every_wait_the_driver_can_perform() {
        // A URI carrying loose values must not win over the tuning.
        let loose = concat!(
            "mongodb://localhost:27017/?connectTimeoutMS=600000",
            "&serverSelectionTimeoutMS=600000&maxPoolSize=99"
        );
        let mut options = ClientOptions::parse(loose)
            .await
            .expect("client options parse");
        tune_client_options(&mut options, TlsMode::Disable);

        assert_eq!(options.connect_timeout, Some(Duration::from_secs(8)));
        assert_eq!(options.server_selection_timeout, Some(Duration::from_secs(8)));
        assert_eq!(options.max_pool_size, Some(8));
        assert_eq!(options.app_name.as_deref(), Some("qdx"));
    }

    #[tokio::test]
    async fn bounded_passes_a_call_result_through() {
        let value = bounded(Duration::from_secs(1), 1_000, async { Ok::<_, QdxError>(42) })
            .await
            .expect("a call that answers in time succeeds");
        assert_eq!(value, 42);

        let inner = QdxError::Query("boom".into());
        let err = bounded(Duration::from_secs(1), 1_000, async { Err::<(), _>(inner) })
            .await
            .expect_err("the call's own error is returned untouched");
        assert!(
            matches!(&err, QdxError::Query(message) if message == "boom"),
            "{err:?}"
        );
    }

    #[tokio::test]
    async fn bounded_fails_a_stalled_call_at_the_deadline() {
        // A server that never answers: no result, only the policy deadline ends the wait.
        let err = bounded(Duration::from_millis(1), 7, std::future::pending::<Result<()>>())
            .await
            .expect_err("a call that never answers must time out");
        assert!(matches!(err, QdxError::Timeout(ms) if ms == 7));
        assert_eq!(
            err.to_string(),
            "query timed out after 7 ms",
            "the reported timeout is the caller's policy value"
        );
    }

    #[tokio::test]
    async fn metadata_calls_share_one_deadline() {
        let err = metadata_call(std::future::pending::<Result<()>>())
            .await
            .expect_err("a stalled metadata call must time out");
        assert!(matches!(err, QdxError::Timeout(ms) if ms == METADATA_TIMEOUT_MS));
        assert_eq!(METADATA_TIMEOUT, Duration::from_secs(15));
    }
}
