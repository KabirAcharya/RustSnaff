//! Errors returned by the public scanner API.

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("backend: {0}")]
    Backend(String),
    #[error("operation timed out: {0}")]
    Timeout(String),
    #[error("scan cancelled")]
    Cancelled,
    #[error("rule: {0}")]
    Rule(String),
    #[error("limit exceeded: {0}")]
    Limit(String),
    #[error("directory discovery: {0}")]
    Discovery(String),
    /// A defect: an operation panicked. Only that operation is lost.
    #[error("{0}")]
    Panicked(String),
}

pub type Result<T> = std::result::Result<T, Error>;
