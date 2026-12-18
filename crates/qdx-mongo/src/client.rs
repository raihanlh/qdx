use std::time::Duration;

use mongodb::Client;
use mongodb::options::ClientOptions;
use qdx_core::{ConnectionProfile, QdxError, Result, SecretString, redact_secrets};

/// Builds a MongoDB `Client` tuned for an interactive local workbench / CLI / MCP tool:
/// - `max_pool_size = 8`: low-concurrency interactive client; avoids excessive server memory (~1 MB/conn).
/// - `min_pool_size = 0`: zero idle connection footprint on clusters.
/// - `max_idle_time = 60s`: prunes unused pooled sockets promptly.
/// - `connect_timeout = 8s`, `server_selection_timeout = 8s`: fail fast on unreachable clusters.
pub async fn build_mongo_client(
    profile: &ConnectionProfile,
    secret_uri: &SecretString,
) -> Result<(Client, String)> {
    let mut options = ClientOptions::parse(secret_uri.expose())
        .await
        .map_err(|err| {
            QdxError::Connection(redact_secrets(&err.to_string(), &[secret_uri.expose()]))
        })?;

    options.max_pool_size = Some(8);
    options.min_pool_size = Some(0);
    options.max_idle_time = Some(Duration::from_secs(60));
    options.connect_timeout = Some(Duration::from_secs(8));
    options.server_selection_timeout = Some(Duration::from_secs(8));
    options.app_name = Some("qdx".to_string());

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
