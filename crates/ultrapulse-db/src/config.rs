use crate::error::DbError;
use serde::{Deserialize, Serialize};
use ultrapulse_core::SecretRef;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DbEngine {
    Postgres,
    MySql,
    Sqlite,
    Redis,
}

impl DbEngine {
    /// Safely quotes a SQL table or column identifier for the target dialect.
    /// Rejects empty identifiers or NUL bytes.
    pub fn quote_ident(&self, ident: &str) -> Result<String, DbError> {
        let trimmed = ident.trim();
        if trimmed.is_empty() || trimmed.contains('\0') {
            return Err(DbError::InvalidIdentifier(ident.to_string()));
        }
        match self {
            DbEngine::MySql => Ok(format!("`{}`", trimmed.replace('`', "``"))),
            DbEngine::Postgres | DbEngine::Sqlite => {
                Ok(format!("\"{}\"", trimmed.replace('"', "\"\"")))
            }
            DbEngine::Redis => Err(DbError::UnsupportedEngine("redis".into())),
        }
    }

    /// Returns the dialect-appropriate parameter placeholder (`$1`, `$2` for Postgres; `?` for SQLite/MySQL).
    pub fn placeholder(&self, one_based_index: usize) -> String {
        match self {
            DbEngine::Postgres => format!("${}", one_based_index),
            DbEngine::MySql | DbEngine::Sqlite => "?".to_string(),
            DbEngine::Redis => "?".to_string(),
        }
    }
}

/// Git-friendly database connection profile stored in `databases.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DbConnectionConfig {
    pub id: String,
    pub name: String,
    pub engine: DbEngine,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub database: String,
    pub username: Option<String>,
    pub password_ref: Option<SecretRef>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct DatabasesFile {
    #[serde(default)]
    pub connections: Vec<DbConnectionConfig>,
}
