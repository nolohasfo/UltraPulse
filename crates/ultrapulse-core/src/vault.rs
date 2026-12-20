use crate::atomic::write_atomic;
use crate::error::VaultError;
use crate::secret::{RedactedSecret, SecretRef};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::Zeroize;

const VAULT_VERSION: u32 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Debug, Serialize, Deserialize)]
struct EncryptedVaultFile {
    version: u32,
    kdf: String,
    cipher: String,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
}

#[derive(Default, Serialize, Deserialize)]
struct VaultPayload {
    secrets: BTreeMap<String, String>,
}

/// Local encrypted credential vault backed by Argon2id + ChaCha20-Poly1305 AEAD.
/// Stored atomically as `.ultrapulse.vault.json` (git-ignored) while configs hold `SecretRef`s.
pub struct LocalVault {
    path: PathBuf,
    master_key: Option<[u8; KEY_LEN]>,
    salt: Option<[u8; SALT_LEN]>,
    secrets: BTreeMap<String, RedactedSecret>,
}

impl Drop for LocalVault {
    fn drop(&mut self) {
        self.lock();
    }
}

impl LocalVault {
    /// Creates a new locked vault handle pointing to `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            master_key: None,
            salt: None,
            secrets: BTreeMap::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_unlocked(&self) -> bool {
        self.master_key.is_some()
    }

    /// Initializes a brand new vault with `master_password` and persists it atomically.
    pub fn initialize(&mut self, master_password: &str) -> Result<(), VaultError> {
        let mut salt = [0u8; SALT_LEN];
        OsRng.fill_bytes(&mut salt);
        let key = derive_key(master_password, &salt)?;

        self.lock();
        self.salt = Some(salt);
        self.master_key = Some(key);
        self.secrets.clear();
        self.save()
    }

    /// Unlocks an existing vault file on disk (or initializes if the file does not exist yet).
    pub fn unlock(&mut self, master_password: &str) -> Result<(), VaultError> {
        if !self.path.exists() {
            return self.initialize(master_password);
        }

        let raw = fs::read_to_string(&self.path).map_err(|source| VaultError::Io {
            path: self.path.clone(),
            source,
        })?;

        let file: EncryptedVaultFile = serde_json::from_str(&raw)
            .map_err(|e| VaultError::InvalidFormat(format!("invalid vault JSON: {}", e)))?;

        if file.version != VAULT_VERSION {
            return Err(VaultError::InvalidFormat(format!(
                "unsupported vault version {}",
                file.version
            )));
        }

        let salt_bytes = B64
            .decode(&file.salt_b64)
            .map_err(|e| VaultError::InvalidFormat(format!("bad salt base64: {}", e)))?;
        let nonce_bytes = B64
            .decode(&file.nonce_b64)
            .map_err(|e| VaultError::InvalidFormat(format!("bad nonce base64: {}", e)))?;
        let ciphertext = B64
            .decode(&file.ciphertext_b64)
            .map_err(|e| VaultError::InvalidFormat(format!("bad ciphertext base64: {}", e)))?;

        let salt: [u8; SALT_LEN] = salt_bytes
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("invalid salt length".into()))?;
        let nonce_arr: [u8; NONCE_LEN] = nonce_bytes
            .try_into()
            .map_err(|_| VaultError::InvalidFormat("invalid nonce length".into()))?;

        let key = derive_key(master_password, &salt)?;
        let cipher = ChaCha20Poly1305::new((&key).into());
        let mut plaintext = cipher
            .decrypt(Nonce::from_slice(&nonce_arr), ciphertext.as_ref())
            .map_err(|_| VaultError::DecryptionFailed)?;

        let payload: VaultPayload = serde_json::from_slice(&plaintext).map_err(|e| {
            plaintext.zeroize();
            VaultError::InvalidFormat(format!("corrupted payload JSON: {}", e))
        })?;
        plaintext.zeroize();

        self.lock();
        self.salt = Some(salt);
        self.master_key = Some(key);
        self.secrets = payload
            .secrets
            .into_iter()
            .map(|(k, v)| (k, RedactedSecret::new(v)))
            .collect();

        Ok(())
    }

    /// Locks the vault and zeroizes all in-memory key material and secrets.
    pub fn lock(&mut self) {
        if let Some(ref mut key) = self.master_key {
            key.zeroize();
        }
        self.master_key = None;
        if let Some(ref mut salt) = self.salt {
            salt.zeroize();
        }
        self.salt = None;
        self.secrets.clear();
    }

    /// Stores or updates a secret and atomically re-encrypts the vault with a fresh random nonce.
    pub fn set(&mut self, key: impl AsRef<str>, value: impl Into<String>) -> Result<SecretRef, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let secret_ref = SecretRef::new(key)?;
        self.secrets
            .insert(secret_ref.key().to_string(), RedactedSecret::new(value));
        self.save()?;
        Ok(secret_ref)
    }

    /// Retrieves a secret by its `SecretRef`.
    pub fn resolve(&self, secret_ref: &SecretRef) -> Result<&RedactedSecret, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        self.secrets
            .get(secret_ref.key())
            .ok_or_else(|| VaultError::SecretNotFound(secret_ref.as_uri().to_string()))
    }

    /// Removes a secret by key and persists atomically.
    pub fn remove(&mut self, key: impl AsRef<str>) -> Result<bool, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        let secret_ref = SecretRef::new(key)?;
        let removed = self.secrets.remove(secret_ref.key()).is_some();
        if removed {
            self.save()?;
        }
        Ok(removed)
    }

    /// Lists all stored secret keys (never values).
    pub fn keys(&self) -> Result<Vec<String>, VaultError> {
        if !self.is_unlocked() {
            return Err(VaultError::Locked);
        }
        Ok(self.secrets.keys().cloned().collect())
    }

    /// Returns all currently loaded plaintext values strictly for log redaction pipelines.
    pub fn values_for_redaction(&self) -> Vec<&str> {
        self.secrets.values().map(|s| s.expose()).collect()
    }

    fn save(&self) -> Result<(), VaultError> {
        let key = self.master_key.ok_or(VaultError::Locked)?;
        let salt = self.salt.ok_or(VaultError::Locked)?;

        let payload = VaultPayload {
            secrets: self
                .secrets
                .iter()
                .map(|(k, v)| (k.clone(), v.expose().to_string()))
                .collect(),
        };

        let mut plaintext = serde_json::to_vec(&payload)
            .map_err(|e| VaultError::InvalidFormat(e.to_string()))?;

        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);

        let cipher = ChaCha20Poly1305::new((&key).into());
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|_| {
                plaintext.zeroize();
                VaultError::EncryptionFailed
            })?;
        plaintext.zeroize();

        let wrapped = EncryptedVaultFile {
            version: VAULT_VERSION,
            kdf: "argon2id".into(),
            cipher: "chacha20poly1305".into(),
            salt_b64: B64.encode(salt),
            nonce_b64: B64.encode(nonce_bytes),
            ciphertext_b64: B64.encode(ciphertext),
        };

        let serialized = serde_json::to_vec_pretty(&wrapped)
            .map_err(|e| VaultError::InvalidFormat(e.to_string()))?;

        write_atomic(&self.path, &serialized).map_err(|source| VaultError::Io {
            path: self.path.clone(),
            source,
        })
    }
}

fn derive_key(password: &str, salt: &[u8; SALT_LEN]) -> Result<[u8; KEY_LEN], VaultError> {
    // Balanced Argon2id parameters: 16 MiB memory, 2 iterations, 1 lane (fast desktop unlock, strong KDF)
    let params = Params::new(16 * 1024, 2, 1, Some(KEY_LEN))
        .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| VaultError::KeyDerivation(e.to_string()))?;
    Ok(key)
}
