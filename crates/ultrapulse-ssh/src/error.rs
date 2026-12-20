use thiserror::Error;
use ultrapulse_core::{ConfigError, VaultError};

#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH connection to '{host}' failed: {reason}")]
    Connect { host: String, reason: String },

    #[error("SSH authentication failed for '{user}@{host}': {reason}")]
    AuthFailed {
        user: String,
        host: String,
        reason: String,
    },

    #[error("HOST KEY MISMATCH for '{host}'! Possible MITM attack. Expected {expected}, got {actual}")]
    HostKeyMismatch {
        host: String,
        expected: String,
        actual: String,
    },

    #[error("unknown host key for '{host}' ({fingerprint}) under Strict policy")]
    UnknownHostKey { host: String, fingerprint: String },

    #[error("operation timed out after {timeout_secs}s on '{host}'")]
    Timeout { host: String, timeout_secs: u64 },

    #[error("SSH channel error: {0}")]
    Channel(String),

    #[error("SFTP error: {0}")]
    Sftp(String),

    #[error("telemetry parse error: {0}")]
    TelemetryParse(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Vault(#[from] VaultError),
}
