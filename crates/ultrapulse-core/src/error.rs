use std::path::PathBuf;
use thiserror::Error;

/// Errors originating from Git-friendly YAML/TOML/JSON configuration storage and atomic I/O.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to create config directory '{path}': {source}")]
    CreateDir {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to read config file '{path}': {source}")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed atomic write to '{path}': {source}")]
    AtomicWrite {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("failed to parse YAML in '{path}': {source}")]
    YamlParse {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },

    #[error("failed to serialize YAML for '{path}': {source}")]
    YamlSerialize {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },

    #[error("failed to parse TOML in '{path}': {source}")]
    TomlParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },

    #[error("failed to serialize TOML for '{path}': {source}")]
    TomlSerialize {
        path: PathBuf,
        #[source]
        source: toml::ser::Error,
    },

    #[error("failed to parse JSON in '{path}': {source}")]
    JsonParse {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("failed to serialize JSON for '{path}': {source}")]
    JsonSerialize {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("invalid workspace name or identifier: '{0}'")]
    InvalidIdentifier(String),
}

/// Errors originating from local encrypted credential vault and secret references.
#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault is locked; unlock with master password first")]
    Locked,

    #[error("invalid master password or corrupted vault ciphertext")]
    DecryptionFailed,

    #[error("key derivation (Argon2id) failed: {0}")]
    KeyDerivation(String),

    #[error("cipher encryption error")]
    EncryptionFailed,

    #[error("invalid vault format or encoding: {0}")]
    InvalidFormat(String),

    #[error("secret not found for reference '{0}'")]
    SecretNotFound(String),

    #[error("invalid secret reference format '{0}' (expected 'secret://<key>')")]
    InvalidSecretRef(String),

    #[error("vault I/O error at '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Unified core error wrapping separated `ConfigError` and `VaultError` domains.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error(transparent)]
    Config(#[from] ConfigError),

    #[error(transparent)]
    Vault(#[from] VaultError),
}
