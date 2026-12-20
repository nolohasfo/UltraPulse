use thiserror::Error;
use ultrapulse_core::{ConfigError, VaultError};

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("environment variable interpolation cycle detected: {chain}")]
    InterpolationCycle { chain: String },

    #[error("environment variable interpolation exceeded max depth ({max_depth})")]
    InterpolationMaxDepth { max_depth: usize },

    #[error("undefined environment variable: '{0}'")]
    UndefinedVariable(String),

    #[error("invalid HTTP method: '{0}'")]
    InvalidMethod(String),

    #[error("invalid URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("WebSocket error: {0}")]
    WebSocket(String),

    #[error("invalid load test configuration: {0}")]
    InvalidLoadConfig(String),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Vault(#[from] VaultError),
}
