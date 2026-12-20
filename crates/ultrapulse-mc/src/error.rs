use std::path::PathBuf;
use thiserror::Error;
use ultrapulse_core::ConfigError;

#[derive(Debug, Error)]
pub enum McError {
    #[error("invalid JVM memory configuration: {0}")]
    InvalidJvmMemory(String),

    #[error("path traversal blocked: '{path}' escapes server directory '{root}'")]
    PathTraversal { path: String, root: PathBuf },

    #[error("Minecraft EULA has not been accepted (set eula=true in eula.txt first)")]
    EulaNotAccepted,

    #[error("server process error: {0}")]
    Process(String),

    #[error("world directory not found: '{0}'")]
    WorldNotFound(PathBuf),

    #[error("ZIP backup error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON parse/serialize error: {0}")]
    Json(#[from] serde_json::Error),

    #[error(transparent)]
    Config(#[from] ConfigError),
}
