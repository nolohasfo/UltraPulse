use crate::error::DbError;
use redis::aio::MultiplexedConnection;
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisScanPage {
    pub next_cursor: u64,
    pub keys: Vec<String>,
}

/// Async Redis client strictly using non-blocking `SCAN` (never `KEYS *`).
pub struct RedisClient {
    conn: MultiplexedConnection,
}

impl RedisClient {
    pub async fn connect(url: &str, timeout_secs: u64) -> Result<Self, DbError> {
        let client = redis::Client::open(url)?;
        let conn = tokio::time::timeout(
            Duration::from_secs(timeout_secs.max(1)),
            client.get_multiplexed_async_connection(),
        )
        .await
        .map_err(|_| DbError::QueryTimeout { timeout_secs })??;
        Ok(Self { conn })
    }

    /// Incrementally scans keys using `SCAN <cursor> MATCH <pattern> COUNT <count>`.
    pub async fn scan_keys(
        &mut self,
        cursor: u64,
        pattern: &str,
        count: usize,
        timeout_secs: u64,
    ) -> Result<RedisScanPage, DbError> {
        let capped_count = count.clamp(10, 500);
        let mut cmd = redis::cmd("SCAN");
        cmd.arg(cursor)
            .arg("MATCH")
            .arg(pattern)
            .arg("COUNT")
            .arg(capped_count);
        let fut = cmd.query_async::<(u64, Vec<String>)>(&mut self.conn);

        let (next_cursor, keys) = tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| DbError::QueryTimeout { timeout_secs })??;

        Ok(RedisScanPage { next_cursor, keys })
    }

    pub async fn get_string(&mut self, key: &str, timeout_secs: u64) -> Result<Option<String>, DbError> {
        let mut cmd = redis::cmd("GET");
        cmd.arg(key);
        let fut = cmd.query_async::<Option<String>>(&mut self.conn);
        tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| DbError::QueryTimeout { timeout_secs })?
            .map_err(DbError::from)
    }

    pub async fn set_string(
        &mut self,
        key: &str,
        value: &str,
        ttl_secs: Option<u64>,
        timeout_secs: u64,
    ) -> Result<(), DbError> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(key).arg(value);
        if let Some(ttl) = ttl_secs {
            cmd.arg("EX").arg(ttl);
        }
        let fut = cmd.query_async::<()>(&mut self.conn);
        tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| DbError::QueryTimeout { timeout_secs })?
            .map_err(DbError::from)
    }
}
