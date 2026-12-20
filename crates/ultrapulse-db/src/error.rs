use thiserror::Error;
use ultrapulse_core::{ConfigError, VaultError};

#[derive(Debug, Error)]
pub enum DbError {
    #[error("inline edit rejected: table '{0}' has no Primary Key")]
    NoPrimaryKey(String),

    #[error("invalid SQL identifier: '{0}'")]
    InvalidIdentifier(String),

    #[error("invalid inline update request: {0}")]
    InvalidUpdate(String),

    #[error("query timed out after {timeout_secs}s")]
    QueryTimeout { timeout_secs: u64 },

    #[error("query cancelled by user")]
    QueryCancelled,

    #[error("unsupported operation for engine '{0}'")]
    UnsupportedEngine(String),

    #[error("SQL error: {0}")]
    Sqlx(#[from] sqlx::Error),

    #[error("Redis error: {0}")]
    Redis(#[from] redis::RedisError),

    #[error("I/O export error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Vault(#[from] VaultError),
}
