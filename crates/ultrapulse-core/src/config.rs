use crate::atomic::write_atomic;
use crate::error::ConfigError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Top-level Git-friendly workspace metadata stored in `ultrapulse.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceManifest {
    pub name: String,
    pub schema_version: u32,
}

impl Default for WorkspaceManifest {
    fn default() -> Self {
        Self {
            name: "default".into(),
            schema_version: 1,
        }
    }
}

/// Manages UltraPulse's local-first, Git-friendly workspace directory.
///
/// Layout:
/// - `ultrapulse.toml`        (workspace manifest)
/// - `collections/*.yaml`     (API collections)
/// - `environments/*.yaml`    (API environments)
/// - `servers.toml`           (SSH/VPS hosts with `secret://` refs)
/// - `databases.toml`         (DB connections with `secret://` refs)
/// - `tunnels.toml`           (Tunnel profiles)
/// - `minecraft.toml`         (Minecraft server instances)
/// - `.ultrapulse.vault.json` (Encrypted local vault — auto-added to `.gitignore`)
#[derive(Debug, Clone)]
pub struct WorkspaceStore {
    root: PathBuf,
}

impl WorkspaceStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, ConfigError> {
        let root = root.into();
        let store = Self { root };
        store.ensure_layout()?;
        Ok(store)
    }

    pub fn default_workspace() -> Result<Self, ConfigError> {
        let base = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("UltraPulse")
            .join("workspace");
        Self::new(base)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn collections_dir(&self) -> PathBuf {
        self.root.join("collections")
    }

    pub fn environments_dir(&self) -> PathBuf {
        self.root.join("environments")
    }

    pub fn vault_path(&self) -> PathBuf {
        self.root.join(".ultrapulse.vault.json")
    }

    pub fn servers_path(&self) -> PathBuf {
        self.root.join("servers.toml")
    }

    pub fn databases_path(&self) -> PathBuf {
        self.root.join("databases.toml")
    }

    pub fn tunnels_path(&self) -> PathBuf {
        self.root.join("tunnels.toml")
    }

    pub fn minecraft_path(&self) -> PathBuf {
        self.root.join("minecraft.toml")
    }

    fn ensure_layout(&self) -> Result<(), ConfigError> {
        for dir in [
            self.root.clone(),
            self.collections_dir(),
            self.environments_dir(),
        ] {
            fs::create_dir_all(&dir).map_err(|source| ConfigError::CreateDir {
                path: dir,
                source,
            })?;
        }

        let manifest_path = self.root.join("ultrapulse.toml");
        if !manifest_path.exists() {
            self.save_toml(&manifest_path, &WorkspaceManifest::default())?;
        }

        // Ensure encrypted vault is never accidentally committed to Git
        let gitignore = self.root.join(".gitignore");
        if !gitignore.exists() {
            let content = "# UltraPulse encrypted local vault (never commit)\n.ultrapulse.vault.json\n*.tmp\n*.bak\n";
            write_atomic(&gitignore, content.as_bytes()).map_err(|source| {
                ConfigError::AtomicWrite {
                    path: gitignore,
                    source,
                }
            })?;
        }

        Ok(())
    }

    pub fn load_yaml<T: DeserializeOwned>(&self, path: &Path) -> Result<T, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        serde_yaml::from_str(&raw).map_err(|source| ConfigError::YamlParse {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn save_yaml<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ConfigError> {
        let yaml = serde_yaml::to_string(value).map_err(|source| ConfigError::YamlSerialize {
            path: path.to_path_buf(),
            source,
        })?;
        write_atomic(path, yaml.as_bytes()).map_err(|source| ConfigError::AtomicWrite {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn load_toml<T: DeserializeOwned>(&self, path: &Path) -> Result<T, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&raw).map_err(|source| ConfigError::TomlParse {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn save_toml<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ConfigError> {
        let text = toml::to_string_pretty(value).map_err(|source| ConfigError::TomlSerialize {
            path: path.to_path_buf(),
            source,
        })?;
        write_atomic(path, text.as_bytes()).map_err(|source| ConfigError::AtomicWrite {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn load_json<T: DeserializeOwned>(&self, path: &Path) -> Result<T, ConfigError> {
        let raw = fs::read_to_string(path).map_err(|source| ConfigError::ReadFile {
            path: path.to_path_buf(),
            source,
        })?;
        serde_json::from_str(&raw).map_err(|source| ConfigError::JsonParse {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn save_json<T: Serialize>(&self, path: &Path, value: &T) -> Result<(), ConfigError> {
        let text =
            serde_json::to_string_pretty(value).map_err(|source| ConfigError::JsonSerialize {
                path: path.to_path_buf(),
                source,
            })?;
        write_atomic(path, text.as_bytes()).map_err(|source| ConfigError::AtomicWrite {
            path: path.to_path_buf(),
            source,
        })
    }
}
