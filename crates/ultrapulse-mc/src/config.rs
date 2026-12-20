use crate::error::McError;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use ultrapulse_core::atomic::write_atomic;

pub const MINECRAFT_EULA_URL: &str = "https://aka.ms/MinecraftEULA";

/// Resolves `relative_path` strictly inside `server_dir`, blocking any path traversal
/// (`..`, absolute paths, drive prefixes, or symlink escapes).
pub fn safe_resolve_under_root(server_dir: &Path, relative_path: &str) -> Result<PathBuf, McError> {
    let rel = Path::new(relative_path);
    if relative_path.trim().is_empty() || rel.is_absolute() {
        return Err(McError::PathTraversal {
            path: relative_path.to_string(),
            root: server_dir.to_path_buf(),
        });
    }

    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(McError::PathTraversal {
                    path: relative_path.to_string(),
                    root: server_dir.to_path_buf(),
                });
            }
        }
    }

    let candidate = server_dir.join(rel);
    if server_dir.exists() && candidate.exists() {
        let canon_root = fs::canonicalize(server_dir)?;
        let canon_target = fs::canonicalize(&candidate)?;
        if !canon_target.starts_with(&canon_root) {
            return Err(McError::PathTraversal {
                path: relative_path.to_string(),
                root: server_dir.to_path_buf(),
            });
        }
    }

    Ok(candidate)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerProperties {
    pub entries: BTreeMap<String, String>,
}

impl ServerProperties {
    pub fn load(server_dir: &Path, filename: &str) -> Result<Self, McError> {
        let path = safe_resolve_under_root(server_dir, filename)?;
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)?;
        let mut entries = BTreeMap::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                entries.insert(k.trim().to_string(), v.trim().to_string());
            }
        }
        Ok(Self { entries })
    }

    pub fn save(&self, server_dir: &Path, filename: &str) -> Result<(), McError> {
        let path = safe_resolve_under_root(server_dir, filename)?;
        let mut out = String::from("# Minecraft server properties (managed by UltraPulse)\n");
        for (k, v) in &self.entries {
            out.push_str(&format!("{}={}\n", k, v));
        }
        write_atomic(&path, out.as_bytes())?;
        Ok(())
    }

    pub fn set(&mut self, key: impl Into<String>, value: impl Into<String>) {
        self.entries.insert(key.into(), value.into());
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.entries.get(key).map(String::as_str)
    }

    pub fn server_port(&self) -> u16 {
        self.get("server-port")
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(25565)
    }

    pub fn is_whitelist_enabled(&self) -> bool {
        self.get("white-list")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    }

    pub fn is_online_mode(&self) -> bool {
        self.get("online-mode")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(true)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WhitelistEntry {
    pub uuid: String,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OpEntry {
    pub uuid: String,
    pub name: String,
    pub level: u8,
    #[serde(rename = "bypassesPlayerLimit")]
    pub bypasses_player_limit: bool,
}

pub fn load_whitelist(server_dir: &Path) -> Result<Vec<WhitelistEntry>, McError> {
    let path = safe_resolve_under_root(server_dir, "whitelist.json")?;
    if !path.exists() {
        return Ok(vec![]);
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_whitelist(server_dir: &Path, list: &[WhitelistEntry]) -> Result<(), McError> {
    let path = safe_resolve_under_root(server_dir, "whitelist.json")?;
    let bytes = serde_json::to_vec_pretty(list)?;
    write_atomic(&path, &bytes)?;
    Ok(())
}

pub fn load_ops(server_dir: &Path) -> Result<Vec<OpEntry>, McError> {
    let path = safe_resolve_under_root(server_dir, "ops.json")?;
    if !path.exists() {
        return Ok(vec![]);
    }
    let raw = fs::read_to_string(&path)?;
    Ok(serde_json::from_str(&raw)?)
}

pub fn save_ops(server_dir: &Path, list: &[OpEntry]) -> Result<(), McError> {
    let path = safe_resolve_under_root(server_dir, "ops.json")?;
    let bytes = serde_json::to_vec_pretty(list)?;
    write_atomic(&path, &bytes)?;
    Ok(())
}

pub fn is_eula_accepted(server_dir: &Path) -> Result<bool, McError> {
    let path = safe_resolve_under_root(server_dir, "eula.txt")?;
    if !path.exists() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&path)?;
    Ok(raw
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case("eula=true")))
}

pub fn accept_eula(server_dir: &Path) -> Result<(), McError> {
    let path = safe_resolve_under_root(server_dir, "eula.txt")?;
    let content = format!(
        "# By changing the setting below to TRUE you are indicating your agreement to Minecraft EULA ({}).\neula=true\n",
        MINECRAFT_EULA_URL
    );
    write_atomic(&path, content.as_bytes())?;
    Ok(())
}
