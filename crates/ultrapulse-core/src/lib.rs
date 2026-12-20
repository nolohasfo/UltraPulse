pub mod atomic;
pub mod config;
pub mod error;
pub mod secret;
pub mod vault;

pub use config::{WorkspaceManifest, WorkspaceStore};
pub use error::{ConfigError, CoreError, VaultError};
pub use secret::{redact_text, RedactedSecret, SecretRef, REDACTED_PLACEHOLDER};
pub use vault::LocalVault;

#[cfg(test)]
mod tests {
    use super::*;
    use serde::{Deserialize, Serialize};
    use std::fs;
    use tempfile::TempDir;

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    struct SampleServerConfig {
        host: String,
        port: u16,
        password_ref: SecretRef,
    }

    #[test]
    fn vault_encrypt_decrypt_roundtrip_and_reload() {
        let dir = TempDir::new().expect("tempdir");
        let vault_path = dir.path().join(".ultrapulse.vault.json");

        let mut vault = LocalVault::new(&vault_path);
        vault.unlock("super-strong-master-pass").expect("init vault");

        let db_ref = vault
            .set("db.prod.password", "P@ssw0rd_UltraSecret_99!")
            .expect("set secret");
        let ssh_ref = vault
            .set("secret://ssh.vps1.passphrase", "my-ed25519-key-pass")
            .expect("set ssh secret");

        assert_eq!(db_ref.as_uri(), "secret://db.prod.password");
        assert_eq!(ssh_ref.key(), "ssh.vps1.passphrase");

        // Ensure ciphertext on disk does NOT contain plaintext
        let raw_disk = fs::read_to_string(&vault_path).expect("read vault file");
        assert!(!raw_disk.contains("P@ssw0rd_UltraSecret_99!"));
        assert!(!raw_disk.contains("my-ed25519-key-pass"));

        // Lock and reload from disk in a fresh LocalVault instance
        vault.lock();
        assert!(!vault.is_unlocked());
        assert!(matches!(vault.resolve(&db_ref), Err(VaultError::Locked)));

        let mut reloaded = LocalVault::new(&vault_path);
        reloaded
            .unlock("super-strong-master-pass")
            .expect("unlock reloaded");
        assert_eq!(
            reloaded.resolve(&db_ref).expect("resolve db").expose(),
            "P@ssw0rd_UltraSecret_99!"
        );
        assert_eq!(
            reloaded.resolve(&ssh_ref).expect("resolve ssh").expose(),
            "my-ed25519-key-pass"
        );
    }

    #[test]
    fn vault_rejects_wrong_password_and_tampered_ciphertext() {
        let dir = TempDir::new().expect("tempdir");
        let vault_path = dir.path().join(".ultrapulse.vault.json");

        let mut vault = LocalVault::new(&vault_path);
        vault.unlock("correct-horse-battery").expect("init");
        vault.set("api.token", "tok_live_123456").expect("set");
        vault.lock();

        // Wrong password must return VaultError::DecryptionFailed
        let mut wrong = LocalVault::new(&vault_path);
        let err = wrong.unlock("wrong-password").expect_err("must fail");
        assert!(matches!(err, VaultError::DecryptionFailed));

        // Tamper ciphertext byte -> AEAD Poly1305 tag must reject it
        let mut json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&vault_path).expect("read")).expect("json");
        let mut ct = json["ciphertext_b64"].as_str().expect("ct").to_string();
        let flipped = if ct.starts_with('A') { 'B' } else { 'A' };
        ct.replace_range(0..1, &flipped.to_string());
        json["ciphertext_b64"] = serde_json::Value::String(ct);
        fs::write(&vault_path, serde_json::to_vec_pretty(&json).expect("ser")).expect("write");

        let mut tampered = LocalVault::new(&vault_path);
        let tamper_err = tampered
            .unlock("correct-horse-battery")
            .expect_err("tamper must fail");
        assert!(matches!(tamper_err, VaultError::DecryptionFailed));
    }

    #[test]
    fn secret_ref_and_redacted_secret_never_leak_in_logs() {
        let sref = SecretRef::new("db.prod.password").expect("valid ref");
        let secret = RedactedSecret::new("s3cr3t_val_42");

        // Display & Debug must never print plaintext or raw key name
        let dbg_ref = format!("{:?}", sref);
        let disp_ref = format!("{}", sref);
        let dbg_val = format!("{:?}", secret);
        let disp_val = format!("{}", secret);

        assert!(!dbg_ref.contains("db.prod.password"));
        assert!(!disp_ref.contains("db.prod.password"));
        assert!(disp_ref.contains(REDACTED_PLACEHOLDER));
        assert_eq!(dbg_val, REDACTED_PLACEHOLDER);
        assert_eq!(disp_val, REDACTED_PLACEHOLDER);

        // Log line redaction removes both `secret://...` tokens and raw secret strings
        let log_line = "Connecting with ref=secret://db.prod.password token=s3cr3t_val_42 host=10.0.0.1";
        let sanitized = redact_text(log_line, [secret.expose()]);
        assert!(!sanitized.contains("db.prod.password"));
        assert!(!sanitized.contains("s3cr3t_val_42"));
        assert!(sanitized.contains("host=10.0.0.1"));
        assert_eq!(
            sanitized,
            "Connecting with ref=[REDACTED] token=[REDACTED] host=10.0.0.1"
        );
    }

    #[test]
    fn atomic_config_yaml_and_toml_store_without_leftover_tmp() {
        let dir = TempDir::new().expect("tempdir");
        let store = WorkspaceStore::new(dir.path().join("ws")).expect("workspace");

        let cfg = SampleServerConfig {
            host: "10.0.0.5".into(),
            port: 22,
            password_ref: SecretRef::new("ssh.prod.pass").expect("ref"),
        };

        let yaml_path = store.collections_dir().join("server.yaml");
        store.save_yaml(&yaml_path, &cfg).expect("save yaml v1");

        // Overwrite atomically
        let mut cfg2 = cfg.clone();
        cfg2.port = 2222;
        store.save_yaml(&yaml_path, &cfg2).expect("save yaml v2");

        let loaded: SampleServerConfig = store.load_yaml(&yaml_path).expect("load yaml");
        assert_eq!(loaded, cfg2);

        // Verify no leftover .tmp or .bak files exist
        let leftovers: Vec<_> = fs::read_dir(store.collections_dir())
            .expect("readdir")
            .flatten()
            .filter(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.ends_with(".tmp") || n.ends_with(".bak")
            })
            .collect();
        assert!(leftovers.is_empty(), "found leftover temp files: {:?}", leftovers);

        // Verify .gitignore protects encrypted vault
        let gitignore = fs::read_to_string(store.root().join(".gitignore")).expect("gitignore");
        assert!(gitignore.contains(".ultrapulse.vault.json"));
    }
}
