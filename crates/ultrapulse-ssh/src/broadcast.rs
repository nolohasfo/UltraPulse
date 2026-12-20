use crate::session::{ExecOutput, SshSession};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::Semaphore;

pub const MAX_BROADCAST_CONCURRENCY: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BroadcastHostResult {
    pub host_id: String,
    pub host_port: String,
    pub output: Option<ExecOutput>,
    pub error: Option<String>,
}

/// Executes a command in parallel across multiple active SSH sessions with bounded concurrency
/// and per-host timeout guardrails.
pub async fn broadcast_command(
    sessions: Vec<(String, Arc<SshSession>)>,
    command: String,
    max_concurrency: usize,
    per_host_timeout_secs: u64,
) -> Vec<BroadcastHostResult> {
    let sem = Arc::new(Semaphore::new(
        max_concurrency.clamp(1, MAX_BROADCAST_CONCURRENCY),
    ));
    let mut handles = Vec::with_capacity(sessions.len());

    for (host_id, session) in sessions {
        let sem_c = sem.clone();
        let cmd = command.clone();
        handles.push(tokio::spawn(async move {
            let host_port = session.host_port().to_string();
            let Ok(_permit) = sem_c.acquire().await else {
                return BroadcastHostResult {
                    host_id,
                    host_port,
                    output: None,
                    error: Some("broadcast semaphore closed".into()),
                };
            };

            match session.exec_command(&cmd, per_host_timeout_secs).await {
                Ok(output) => BroadcastHostResult {
                    host_id,
                    host_port,
                    output: Some(output),
                    error: None,
                },
                Err(err) => BroadcastHostResult {
                    host_id,
                    host_port,
                    output: None,
                    error: Some(err.to_string()),
                },
            }
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(res) = h.await {
            results.push(res);
        }
    }
    results
}
