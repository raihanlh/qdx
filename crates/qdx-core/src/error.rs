use thiserror::Error;

/// Canonical error type for all `qdx` core, driver, CLI, MCP, and UI operations.
#[derive(Debug, Error)]
pub enum QdxError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("connection profile '{0}' was not found")]
    ProfileNotFound(String),

    #[error("connection profile '{0}' already exists")]
    ProfileAlreadyExists(String),

    #[error("invalid profile name '{0}': use lowercase letters, digits, '-' or '_'")]
    InvalidProfileName(String),

    #[error("invalid connection URI: {0}")]
    InvalidUri(String),

    #[error("OS keychain error: {0}")]
    Keychain(String),

    #[error("operation blocked by readonly policy: {0}")]
    ReadOnlyViolation(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("unsupported driver '{0}'")]
    UnsupportedDriver(String),

    #[error("unsupported capability: {0}")]
    UnsupportedCapability(String),

    #[error("connection error: {0}")]
    Connection(String),

    #[error("query error: {0}")]
    Query(String),

    #[error("query timed out after {0} ms")]
    Timeout(u64),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl QdxError {
    /// Maps errors to predictable CLI exit codes as defined in `docs/DESIGN.md`:
    /// - `1`: query/runtime/connection/keychain error
    /// - `2`: usage/config/profile/URI error
    /// - `3`: blocked by readonly policy
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::ReadOnlyViolation(_) | Self::Forbidden(_) => 3,
            Self::Config(_)
            | Self::ProfileNotFound(_)
            | Self::ProfileAlreadyExists(_)
            | Self::InvalidProfileName(_)
            | Self::InvalidUri(_)
            | Self::UnsupportedDriver(_) => 2,
            Self::Keychain(_)
            | Self::Unauthorized(_)
            | Self::UnsupportedCapability(_)
            | Self::Connection(_)
            | Self::Query(_)
            | Self::Timeout(_)
            | Self::Serialization(_)
            | Self::Io(_) => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, QdxError>;
