use crate::error::SshError;
use crate::known_hosts::{HostKeyPolicy, KnownHostsStore, SshAuthMethod, SshServerConfig};
use crate::telemetry::{parse_telemetry_output, CpuJiffies, ServerTelemetry, TELEMETRY_PROBE_CMD};
use crate::terminal::DEFAULT_CHANNEL_CAPACITY;
use russh::client::{self, Handle, Msg};
use russh::ChannelMsg;
use russh_keys::PublicKeyBase64;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use ultrapulse_core::LocalVault;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: Option<u32>,
    pub duration_ms: u64,
}

struct VerifiedClientHandler {
    host_port: String,
    policy: HostKeyPolicy,
    known_hosts: KnownHostsStore,
    last_error: Arc<std::sync::Mutex<Option<String>>>,
}

#[async_trait::async_trait]
impl client::Handler for VerifiedClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh_keys::ssh_key::PublicKey,
    ) -> Result<bool, Self::Error> {
        let key_bytes = server_public_key.public_key_bytes();
        let algo = server_public_key.algorithm().as_str().to_string();
        match self
            .known_hosts
            .verify_or_record(&self.host_port, &algo, &key_bytes, self.policy)
        {
            Ok(_fp) => Ok(true),
            Err(e) => {
                if let Ok(mut g) = self.last_error.lock() {
                    *g = Some(e.to_string());
                }
                Ok(false)
            }
        }
    }
}

/// Active authenticated async SSH session backed by pure-Rust `russh`.
pub struct SshSession {
    host_port: String,
    handle: Handle<VerifiedClientHandler>,
}

impl SshSession {
    pub async fn connect(
        server: &SshServerConfig,
        vault: &LocalVault,
        known_hosts: KnownHostsStore,
        connect_timeout_secs: u64,
    ) -> Result<Self, SshError> {
        let host_port = server.host_port_key();
        let last_err = Arc::new(std::sync::Mutex::new(None));

        let config = Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(120)),
            keepalive_interval: Some(Duration::from_secs(20)),
            ..Default::default()
        });

        let handler = VerifiedClientHandler {
            host_port: host_port.clone(),
            policy: server.host_key_policy,
            known_hosts,
            last_error: last_err.clone(),
        };

        let mut handle = tokio::time::timeout(
            Duration::from_secs(connect_timeout_secs.max(1)),
            client::connect(config, (&server.host[..], server.port), handler),
        )
        .await
        .map_err(|_| SshError::Timeout {
            host: host_port.clone(),
            timeout_secs: connect_timeout_secs,
        })?
        .map_err(|e| {
            if let Ok(g) = last_err.lock() {
                if let Some(ref msg) = *g {
                    return SshError::Connect {
                        host: host_port.clone(),
                        reason: msg.clone(),
                    };
                }
            }
            SshError::Connect {
                host: host_port.clone(),
                reason: e.to_string(),
            }
        })?;

        // Authenticate using LocalVault-resolved credentials
        let authenticated = match &server.auth {
            SshAuthMethod::Password { password_ref } => {
                let pass = vault.resolve(password_ref)?;
                handle
                    .authenticate_password(&server.username, pass.expose())
                    .await
                    .map_err(|e| SshError::AuthFailed {
                        user: server.username.clone(),
                        host: host_port.clone(),
                        reason: e.to_string(),
                    })?
            }
            SshAuthMethod::PrivateKey {
                key_path,
                passphrase_ref,
            } => {
                let passphrase = match passphrase_ref {
                    Some(pref) => Some(vault.resolve(pref)?.expose().to_string()),
                    None => None,
                };
                let key_pair = russh_keys::load_secret_key(key_path, passphrase.as_deref())
                    .map_err(|e| SshError::AuthFailed {
                        user: server.username.clone(),
                        host: host_port.clone(),
                        reason: format!("failed to load private key: {}", e),
                    })?;
                let key_with_alg =
                    russh_keys::key::PrivateKeyWithHashAlg::new(Arc::new(key_pair), None).map_err(
                        |e| SshError::AuthFailed {
                            user: server.username.clone(),
                            host: host_port.clone(),
                            reason: format!("failed to prepare key hash algorithm: {}", e),
                        },
                    )?;
                handle
                    .authenticate_publickey(&server.username, key_with_alg)
                    .await
                    .map_err(|e| SshError::AuthFailed {
                        user: server.username.clone(),
                        host: host_port.clone(),
                        reason: e.to_string(),
                    })?
            }
        };

        if !authenticated {
            return Err(SshError::AuthFailed {
                user: server.username.clone(),
                host: host_port,
                reason: "server rejected credentials".into(),
            });
        }

        Ok(Self { host_port, handle })
    }

    pub fn host_port(&self) -> &str {
        &self.host_port
    }

    pub(crate) async fn open_channel(&self) -> Result<russh::Channel<Msg>, SshError> {
        self.handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Channel(e.to_string()))
    }

    /// Runs a single command with strict timeout and collects stdout/stderr/exit code.
    pub async fn exec_command(
        &self,
        command: &str,
        timeout_secs: u64,
    ) -> Result<ExecOutput, SshError> {
        let start = Instant::now();
        let host = self.host_port.clone();
        let fut = async {
            let mut channel = self.open_channel().await?;
            channel
                .exec(true, command)
                .await
                .map_err(|e| SshError::Channel(e.to_string()))?;

            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let mut exit_code = None;

            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
                    ChannelMsg::ExtendedData { data, ext } if ext == 1 => {
                        stderr.extend_from_slice(&data)
                    }
                    ChannelMsg::ExitStatus { exit_status } => exit_code = Some(exit_status),
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }

            Ok::<ExecOutput, SshError>(ExecOutput {
                stdout: String::from_utf8_lossy(&stdout).into_owned(),
                stderr: String::from_utf8_lossy(&stderr).into_owned(),
                exit_code,
                duration_ms: start.elapsed().as_millis() as u64,
            })
        };

        tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), fut)
            .await
            .map_err(|_| SshError::Timeout {
                host,
                timeout_secs,
            })?
    }

    /// Agentless VPS telemetry probe over SSH.
    pub async fn probe_telemetry(
        &self,
        prev_cpu: Option<CpuJiffies>,
        timeout_secs: u64,
    ) -> Result<ServerTelemetry, SshError> {
        let out = self.exec_command(TELEMETRY_PROBE_CMD, timeout_secs).await?;
        parse_telemetry_output(&out.stdout, prev_cpu)
    }

    /// Opens an interactive PTY shell with bounded input/output channels for backpressure.
    pub async fn open_pty_shell(
        &self,
        cols: u32,
        rows: u32,
    ) -> Result<(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>), SshError> {
        let mut channel = self.open_channel().await?;
        channel
            .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
            .await
            .map_err(|e| SshError::Channel(e.to_string()))?;
        channel
            .request_shell(false)
            .await
            .map_err(|e| SshError::Channel(e.to_string()))?;

        // Bounded channels apply backpressure when output outpaces UI rendering
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(DEFAULT_CHANNEL_CAPACITY);
        let (out_tx, out_rx) = mpsc::channel::<Vec<u8>>(DEFAULT_CHANNEL_CAPACITY);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    maybe_in = in_rx.recv() => {
                        match maybe_in {
                            Some(bytes) => {
                                if channel.data(&bytes[..]).await.is_err() {
                                    break;
                                }
                            }
                            None => {
                                let _ = channel.eof().await;
                                break;
                            }
                        }
                    }
                    maybe_msg = channel.wait() => {
                        match maybe_msg {
                            Some(ChannelMsg::Data { data }) => {
                                if out_tx.send(data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if out_tx.send(data.to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::Close) | None => break,
                            _ => {}
                        }
                    }
                }
            }
        });

        Ok((in_tx, out_rx))
    }
}
