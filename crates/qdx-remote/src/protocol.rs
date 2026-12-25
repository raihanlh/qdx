use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use qdx_core::{
    BrowseRequest, DriverKind, ExecutionPolicy, QdxError, RemoteConnectionInfo, StagedEdit,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthzResponse {
    pub status: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfoResponse {
    pub version: String,
    pub key_id: String,
    pub key_label: String,
    pub allow_write: bool,
    pub connections_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListConnectionsResponse {
    pub connections: Vec<RemoteConnectionInfo>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DatabaseTargetRequest {
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DescribeObjectRequest {
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountRowsRequest {
    pub namespace: String,
    pub name: String,
    #[serde(default)]
    pub filter: Option<String>,
    pub policy: ExecutionPolicy,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CountRowsResponse {
    pub count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuggestJoinsRequest {
    #[serde(default)]
    pub namespace: Option<String>,
    #[serde(default)]
    pub object: Option<String>,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecuteQueryRequest {
    pub query: String,
    pub policy: ExecutionPolicy,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowseApiRequest {
    pub request: BrowseRequest,
    pub policy: ExecutionPolicy,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainQueryRequest {
    pub query: String,
    pub analyze: bool,
    pub policy: ExecutionPolicy,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApplyStagedEditsRequest {
    pub edits: Vec<StagedEdit>,
    pub policy: ExecutionPolicy,
    #[serde(default)]
    pub database: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub code: String,
    pub message: String,
}

impl ApiErrorResponse {
    #[must_use]
    pub fn from_qdx_error(err: &QdxError) -> (StatusCode, Self) {
        let (status, code, message) = match err {
            QdxError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "unauthorized", m.clone()),
            QdxError::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m.clone()),
            QdxError::ReadOnlyViolation(m) => {
                (StatusCode::FORBIDDEN, "readonly_violation", m.clone())
            }
            QdxError::ProfileNotFound(m) => (StatusCode::NOT_FOUND, "profile_not_found", m.clone()),
            QdxError::Config(m)
            | QdxError::ProfileAlreadyExists(m)
            | QdxError::InvalidProfileName(m)
            | QdxError::InvalidUri(m)
            | QdxError::UnsupportedDriver(m)
            | QdxError::UnsupportedCapability(m) => {
                (StatusCode::BAD_REQUEST, "invalid_request", m.clone())
            }
            QdxError::Query(m) => (StatusCode::BAD_REQUEST, "query_error", m.clone()),
            QdxError::Timeout(ms) => (
                StatusCode::GATEWAY_TIMEOUT,
                "timeout",
                format!("query timed out after {ms} ms"),
            ),
            QdxError::Connection(m) => (StatusCode::BAD_GATEWAY, "connection_error", m.clone()),
            QdxError::Keychain(m) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "keychain_error",
                m.clone(),
            ),
            QdxError::Serialization(m) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "serialization_error",
                m.clone(),
            ),
            QdxError::Io(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "io_error",
                e.to_string(),
            ),
        };
        (
            status,
            Self {
                code: code.to_string(),
                message,
            },
        )
    }

    #[must_use]
    pub fn into_qdx_error(self, status: StatusCode) -> QdxError {
        match self.code.as_str() {
            "unauthorized" => QdxError::Unauthorized(self.message),
            // Throttled after repeated failed authentications: the server refused the
            // credentials of this address for now, which is an auth problem rather than a
            // transport failure.
            "rate_limited" => QdxError::Unauthorized(self.message),
            "forbidden" => QdxError::Forbidden(self.message),
            "readonly_violation" => QdxError::ReadOnlyViolation(self.message),
            "profile_not_found" => QdxError::ProfileNotFound(self.message),
            "invalid_request" => QdxError::Config(self.message),
            "query_error" => QdxError::Query(self.message),
            "timeout" => QdxError::Connection(self.message),
            "connection_error" => QdxError::Connection(self.message),
            "serialization_error" => QdxError::Serialization(self.message),
            _ if status == StatusCode::UNAUTHORIZED => QdxError::Unauthorized(self.message),
            _ if status == StatusCode::FORBIDDEN => QdxError::ReadOnlyViolation(self.message),
            _ if status == StatusCode::NOT_FOUND => QdxError::ProfileNotFound(self.message),
            _ if status == StatusCode::BAD_REQUEST => QdxError::Query(self.message),
            _ => QdxError::Connection(self.message),
        }
    }
}

pub struct ApiError(pub QdxError);

impl From<QdxError> for ApiError {
    fn from(value: QdxError) -> Self {
        Self(value)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, body) = ApiErrorResponse::from_qdx_error(&self.0);
        (status, Json(body)).into_response()
    }
}

/// Default capabilities reported per dialect when listing exposed connections without opening
/// a live database pool upfront.
#[must_use]
pub fn default_capabilities_for_driver(driver: DriverKind) -> qdx_core::DriverCapabilities {
    use qdx_core::DriverCapabilities;
    match driver {
        // Relational either way: a server, or a single file (SQLite, DuckDB).
        DriverKind::Postgres
        | DriverKind::Sqlite
        | DriverKind::DuckDb
        | DriverKind::Mysql
        | DriverKind::MariaDb => {
            DriverCapabilities::SQL
                | DriverCapabilities::EXPLAIN
                | DriverCapabilities::TRANSACTIONS
                | DriverCapabilities::SCHEMA_STRICT
                | DriverCapabilities::FOREIGN_KEYS
        }
        DriverKind::Mongo => DriverCapabilities::DOCUMENT | DriverCapabilities::EXPLAIN,
        // Tables of an OLAP store: plans to explain and a strict schema, but no
        // transactions over HTTP and no foreign keys.
        DriverKind::ClickHouse => {
            DriverCapabilities::SQL
                | DriverCapabilities::EXPLAIN
                | DriverCapabilities::SCHEMA_STRICT
        }
        // A keyspace: no plans to explain, no transactions, no schema or foreign keys.
        DriverKind::Redis => DriverCapabilities::KEY_VALUE,
    }
}

#[cfg(test)]
mod default_capabilities_tests {
    use super::*;
    use qdx_core::DriverCapabilities;

    /// What the driver of each server reports live; the listing must promise the same
    /// before any connection is opened.
    #[test]
    fn every_driver_is_listed_with_the_capabilities_its_driver_advertises() {
        let relational = DriverCapabilities::SQL
            | DriverCapabilities::EXPLAIN
            | DriverCapabilities::TRANSACTIONS
            | DriverCapabilities::SCHEMA_STRICT
            | DriverCapabilities::FOREIGN_KEYS;
        for driver in [
            qdx_core::DriverKind::Postgres,
            qdx_core::DriverKind::Sqlite,
            qdx_core::DriverKind::DuckDb,
            qdx_core::DriverKind::Mysql,
            qdx_core::DriverKind::MariaDb,
        ] {
            assert_eq!(
                default_capabilities_for_driver(driver),
                relational,
                "{driver}"
            );
        }
        assert_eq!(
            default_capabilities_for_driver(qdx_core::DriverKind::Mysql),
            default_capabilities_for_driver(qdx_core::DriverKind::MariaDb)
        );
    }
}
