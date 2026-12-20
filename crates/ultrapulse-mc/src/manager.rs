use crate::config::is_eula_accepted;
use crate::error::McError;
use crate::jvm::{JvmProfile, RestartGuard};
use crate::log_parser::{McConsoleState, DEFAULT_MAX_LOG_LINES};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MinecraftInstanceConfig {
    pub id: String,
    pub name: String,
    pub server_dir: PathBuf,
    pub server_jar: String,
    pub world_name: String,
    pub jvm: JvmProfile,
    pub auto_restart: bool,
    pub graceful_shutdown_secs: u64,
}

/// Supervises a local Minecraft Java child process with live console streaming,
/// strictly separated graceful `stop` shutdown vs force kill fallback (protecting world chunks),
/// and crash-loop protection via `RestartGuard`.
pub struct MinecraftServerSupervisor {
    config: MinecraftInstanceConfig,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    pub console: Arc<Mutex<McConsoleState>>,
    pub restart_guard: RestartGuard,
}

impl MinecraftServerSupervisor {
    pub fn new(config: MinecraftInstanceConfig) -> Self {
        Self {
            config,
            child: None,
            stdin: None,
            console: Arc::new(Mutex::new(McConsoleState::new(DEFAULT_MAX_LOG_LINES))),
            restart_guard: RestartGuard::new(3, 300, 5, 60),
        }
    }

    pub fn is_running(&mut self) -> bool {
        if let Some(ref mut c) = self.child {
            matches!(c.try_wait(), Ok(None))
        } else {
            false
        }
    }

    pub fn start(&mut self, host_total_ram_mb: u64) -> Result<(), McError> {
        if self.is_running() {
            return Err(McError::Process("server is already running".into()));
        }

        if !is_eula_accepted(&self.config.server_dir)? {
            return Err(McError::EulaNotAccepted);
        }

        let args = self
            .config
            .jvm
            .build_args(&self.config.server_jar, host_total_ram_mb)?;

        let mut child = Command::new(&self.config.jvm.java_executable)
            .args(&args)
            .current_dir(&self.config.server_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| McError::Process(format!("failed to spawn java: {}", e)))?;

        self.stdin = child.stdin.take();

        if let Some(stdout) = child.stdout.take() {
            let console = self.console.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if let Ok(mut g) = console.lock() {
                        g.ingest_line(line);
                    }
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let console = self.console.clone();
            tokio::spawn(async move {
                let mut reader = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = reader.next_line().await {
                    if let Ok(mut g) = console.lock() {
                        g.ingest_line(format!("[STDERR] {}", line));
                    }
                }
            });
        }

        self.child = Some(child);
        Ok(())
    }

    /// Sends an interactive command (e.g. `say hello`, `whitelist reload`) to the server's stdin.
    pub async fn send_command(&mut self, cmd: &str) -> Result<(), McError> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or_else(|| McError::Process("server stdin is not available".into()))?;
        let line = format!("{}\n", cmd.trim_end());
        stdin.write_all(line.as_bytes()).await?;
        stdin.flush().await?;
        Ok(())
    }

    /// Gracefully stops the Minecraft server by sending `stop\n` so chunks & player data
    /// flush cleanly to disk. Only falls back to `force_kill()` if the grace timeout expires.
    pub async fn graceful_shutdown(&mut self) -> Result<bool, McError> {
        let grace = Duration::from_secs(self.config.graceful_shutdown_secs.max(5));
        let _ = self.send_command("stop").await;

        if let Some(ref mut child) = self.child {
            match tokio::time::timeout(grace, child.wait()).await {
                Ok(Ok(_status)) => {
                    self.child = None;
                    self.stdin = None;
                    return Ok(true); // Clean shutdown
                }
                _ => {
                    self.force_kill().await?;
                    return Ok(false); // Had to force kill after timeout
                }
            }
        }
        Ok(true)
    }

    /// Immediate process termination — separated from `graceful_shutdown()` to prevent accidental chunk corruption.
    pub async fn force_kill(&mut self) -> Result<(), McError> {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.stdin = None;
        Ok(())
    }
}
