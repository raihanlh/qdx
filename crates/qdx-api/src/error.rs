use thiserror::Error;

/// Unified error type for `qdx-api`.
#[derive(Debug, Error)]
pub enum ApiError {
    #[error("storage error: {0}")]
    Storage(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("validation error: {0}")]
    Validation(String),

    #[error("import error: {0}")]
    Import(String),

    #[error("variable error: {0}")]
    Variable(String),

    #[error("auth error: {0}")]
    Auth(String),

    #[error("http error: {0}")]
    Http(String),

    #[error("protocol error: {0}")]
    Protocol(String),

    #[error("script error: {0}")]
    Script(String),

    #[error("script timeout after {0} ms")]
    ScriptTimeout(u64),

    #[error("response exceeded maximum size of {0} bytes")]
    ResponseTooLarge(usize),

    #[error("load test error: {0}")]
    LoadTest(String),

    #[error("confirmation required: {0}")]
    ConfirmationRequired(String),

    #[error("mock server error: {0}")]
    MockServer(String),

    #[error("secret store error: {0}")]
    Secret(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("core error: {0}")]
    Core(#[from] qdx_core::QdxError),
}

pub type Result<T> = std::result::Result<T, ApiError>;

impl From<rusqlite::Error> for ApiError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err.to_string())
    }
}

impl From<serde_json::Error> for ApiError {
    fn from(err: serde_json::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl From<serde_yaml_ng::Error> for ApiError {
    fn from(err: serde_yaml_ng::Error) -> Self {
        Self::Serialization(err.to_string())
    }
}

impl From<reqwest::Error> for ApiError {
    fn from(err: reqwest::Error) -> Self {
        Self::Http(err.to_string())
    }
}

impl ApiError {
    /// Exit code matching `qdx-core` CLI conventions:
    /// `0` ok, `1` runtime, `2` usage/config, `3` policy/confirmation refusal.
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            Self::Validation(_) | Self::NotFound(_) | Self::Conflict(_) | Self::Import(_) => 2,
            Self::ConfirmationRequired(_) => 3,
            _ => 1,
        }
    }
}
