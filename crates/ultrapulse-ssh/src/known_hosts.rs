use crate::error::SshError;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use ultrapulse_core::{atomic::write_atomic, SecretRef};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyPolicy {
    /// Trust On First Use: records the first seen fingerprint; rejects any future mismatch.
    Tofu,
    /// Strict: only allows hosts already present in `known_hosts.toml`.
    Strict,
}

impl Default for HostKeyPolicy {
    fn default() -> Self {
        Self::Tofu
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum SshAuthMethod {
    Password {
        password_ref: SecretRef,
    },
    PrivateKey {
        key_path: PathBuf,
        passphrase_ref: Option<SecretRef>,
    },
}

/// Git-friendly SSH server entry stored in `servers.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SshServerConfig {
    pub id: String,
    pub name: String,
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    pub username: String,
    pub auth: SshAuthMethod,
    #[serde(default)]
    pub host_key_policy: HostKeyPolicy,
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_ssh_port() -> u16 {
    22
}

impl SshServerConfig {
    pub fn host_port_key(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServersFile {
    #[serde(default)]
    pub servers: Vec<SshServerConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KnownHostEntry {
    pub algorithm: String,
    pub fingerprint_sha256: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct KnownHostsFile {
    #[serde(default)]
    hosts: BTreeMap<String, KnownHostEntry>,
}

/// Local `known_hosts.toml` store with atomic persistence and TOFU / Strict verification.
#[derive(Clone)]
pub struct KnownHostsStore {
    path: PathBuf,
    inner: Arc<Mutex<KnownHostsFile>>,
}

impl KnownHostsStore {
    pub fn load_or_create(path: impl Into<PathBuf>) -> Result<Self, SshError> {
        let path = path.into();
        let data = if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            toml::from_str::<KnownHostsFile>(&raw).map_err(|source| {
                SshError::Config(ultrapulse_core::ConfigError::TomlParse {
                    path: path.clone(),
                    source,
                })
            })?
        } else {
            KnownHostsFile::default()
        };

        Ok(Self {
            path,
            inner: Arc::new(Mutex::new(data)),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Computes canonical `SHA256:<base64>` fingerprint from raw SSH public key bytes.
    pub fn compute_fingerprint(public_key_bytes: &[u8]) -> String {
        let digest = Sha256::digest(public_key_bytes);
        format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
    }

    /// Verifies a server host key against `known_hosts.toml` according to `policy`.
    /// Never bypasses mismatches!
    pub fn verify_or_record(
        &self,
        host_port: &str,
        algorithm: &str,
        public_key_bytes: &[u8],
        policy: HostKeyPolicy,
    ) -> Result<String, SshError> {
        let fingerprint = Self::compute_fingerprint(public_key_bytes);
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| SshError::Channel("known_hosts lock poisoned".into()))?;

        if let Some(existing) = guard.hosts.get(host_port) {
            if existing.fingerprint_sha256 == fingerprint {
                return Ok(fingerprint);
            }
            return Err(SshError::HostKeyMismatch {
                host: host_port.to_string(),
                expected: existing.fingerprint_sha256.clone(),
                actual: fingerprint,
            });
        }

        match policy {
            HostKeyPolicy::Strict => Err(SshError::UnknownHostKey {
                host: host_port.to_string(),
                fingerprint,
            }),
            HostKeyPolicy::Tofu => {
                guard.hosts.insert(
                    host_port.to_string(),
                    KnownHostEntry {
                        algorithm: algorithm.to_string(),
                        fingerprint_sha256: fingerprint.clone(),
                    },
                );
                let serialized = toml::to_string_pretty(&*guard).map_err(|source| {
                    SshError::Config(ultrapulse_core::ConfigError::TomlSerialize {
                        path: self.path.clone(),
                        source,
                    })
                })?;
                write_atomic(&self.path, serialized.as_bytes()).map_err(|source| {
                    SshError::Config(ultrapulse_core::ConfigError::AtomicWrite {
                        path: self.path.clone(),
                        source,
                    })
                })?;
                Ok(fingerprint)
            }
        }
    }

    pub fn get(&self, host_port: &str) -> Option<KnownHostEntry> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.hosts.get(host_port).cloned())
    }
}
