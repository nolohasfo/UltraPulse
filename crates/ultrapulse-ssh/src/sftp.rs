use crate::error::SshError;
use crate::session::SshSession;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Semaphore;

const CHUNK_SIZE: usize = 64 * 1024;
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS_PER_HOST: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteFileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct TransferProgress {
    pub transferred_bytes: u64,
    pub total_bytes: u64,
}

/// Async SFTP manager backed by `russh-sftp = "2.1"` with per-host concurrency semaphore
/// and strict per-operation timeouts.
pub struct SftpManager {
    host_port: String,
    sftp: Arc<SftpSession>,
    concurrency_limit: Arc<Semaphore>,
}

impl SftpManager {
    pub async fn open(
        session: &SshSession,
        max_concurrent_transfers: usize,
        timeout_secs: u64,
    ) -> Result<Self, SshError> {
        let host = session.host_port().to_string();
        let fut = async {
            let channel = session.open_channel().await?;
            channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;
            let sftp = SftpSession::new(channel.into_stream())
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;
            Ok::<SftpSession, SshError>(sftp)
        };

        let sftp = tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| SshError::Timeout {
                host: host.clone(),
                timeout_secs,
            })??;

        Ok(Self {
            host_port: host,
            sftp: Arc::new(sftp),
            concurrency_limit: Arc::new(Semaphore::new(max_concurrent_transfers.clamp(1, 8))),
        })
    }

    pub async fn list_dir(
        &self,
        remote_dir: &str,
        timeout_secs: u64,
    ) -> Result<Vec<RemoteFileEntry>, SshError> {
        let _permit = self
            .concurrency_limit
            .acquire()
            .await
            .map_err(|_| SshError::Sftp("transfer semaphore closed".into()))?;

        let read_dir = tokio::time::timeout(
            Duration::from_secs(timeout_secs.max(1)),
            self.sftp.read_dir(remote_dir),
        )
        .await
        .map_err(|_| SshError::Timeout {
            host: self.host_port.clone(),
            timeout_secs,
        })?
        .map_err(|e| SshError::Sftp(e.to_string()))?;

        let mut entries: Vec<RemoteFileEntry> = read_dir
            .into_iter()
            .map(|entry| {
                let name = entry.file_name();
                let meta = entry.metadata();
                let is_dir = meta.is_dir();
                let size_bytes = meta.size.unwrap_or(0);
                let base = remote_dir.trim_end_matches('/');
                let path = if base.is_empty() {
                    format!("/{}", name)
                } else {
                    format!("{}/{}", base, name)
                };
                RemoteFileEntry {
                    name,
                    path,
                    is_dir,
                    size_bytes,
                }
            })
            .collect();

        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(entries)
    }

    pub async fn upload_file(
        &self,
        local_path: &Path,
        remote_path: &str,
        timeout_secs: u64,
        on_progress: Option<Arc<dyn Fn(TransferProgress) + Send + Sync>>,
    ) -> Result<u64, SshError> {
        let _permit = self
            .concurrency_limit
            .acquire()
            .await
            .map_err(|_| SshError::Sftp("transfer semaphore closed".into()))?;

        let fut = async {
            let mut local = tokio::fs::File::open(local_path).await?;
            let total_bytes = local.metadata().await?.len();

            let mut remote = self
                .sftp
                .open_with_flags(
                    remote_path,
                    OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE,
                )
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;

            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut sent = 0u64;
            loop {
                let n = local.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                remote
                    .write_all(&buf[..n])
                    .await
                    .map_err(|e| SshError::Sftp(e.to_string()))?;
                sent = sent.saturating_add(n as u64);
                if let Some(ref cb) = on_progress {
                    cb(TransferProgress {
                        transferred_bytes: sent,
                        total_bytes,
                    });
                }
            }
            remote
                .flush()
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;
            Ok::<u64, SshError>(sent)
        };

        tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| SshError::Timeout {
                host: self.host_port.clone(),
                timeout_secs,
            })?
    }

    pub async fn download_file(
        &self,
        remote_path: &str,
        local_path: &Path,
        timeout_secs: u64,
        on_progress: Option<Arc<dyn Fn(TransferProgress) + Send + Sync>>,
    ) -> Result<u64, SshError> {
        let _permit = self
            .concurrency_limit
            .acquire()
            .await
            .map_err(|_| SshError::Sftp("transfer semaphore closed".into()))?;

        let fut = async {
            let meta = self
                .sftp
                .metadata(remote_path)
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;
            let total_bytes = meta.size.unwrap_or(0);

            let mut remote = self
                .sftp
                .open_with_flags(remote_path, OpenFlags::READ)
                .await
                .map_err(|e| SshError::Sftp(e.to_string()))?;
            let mut local = tokio::fs::File::create(local_path).await?;

            let mut buf = vec![0u8; CHUNK_SIZE];
            let mut recvd = 0u64;
            loop {
                let n = remote
                    .read(&mut buf)
                    .await
                    .map_err(|e| SshError::Sftp(e.to_string()))?;
                if n == 0 {
                    break;
                }
                local.write_all(&buf[..n]).await?;
                recvd = recvd.saturating_add(n as u64);
                if let Some(ref cb) = on_progress {
                    cb(TransferProgress {
                        transferred_bytes: recvd,
                        total_bytes,
                    });
                }
            }
            local.flush().await?;
            Ok::<u64, SshError>(recvd)
        };

        tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| SshError::Timeout {
                host: self.host_port.clone(),
                timeout_secs,
            })?
    }
}
