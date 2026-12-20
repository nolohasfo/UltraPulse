use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Atomically writes `bytes` to `target` using a sibling temporary file,
/// `sync_all()` durability flush, and atomic rename/replace.
///
/// Guarantees that a crash or power loss mid-write never leaves a truncated or
/// corrupted YAML/TOML/JSON/Vault file on disk.
pub fn write_atomic(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = target.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target path has no parent directory",
        )
    })?;

    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path: PathBuf = parent.join(format!(".{}.{}.tmp", file_name, Uuid::new_v4()));

    // Write + flush + fsync temporary file
    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Atomically replace target.
    // On Windows, fs::rename fails if target exists; handle cleanly with backup swap
    // so the target is never missing even if rename fails.
    match fs::rename(&tmp_path, target) {
        Ok(()) => Ok(()),
        Err(first_err) => {
            if cfg!(windows) && target.exists() {
                let backup_path = parent.join(format!(".{}.{}.bak", file_name, Uuid::new_v4()));
                fs::rename(target, &backup_path)?;
                match fs::rename(&tmp_path, target) {
                    Ok(()) => {
                        let _ = fs::remove_file(&backup_path);
                        Ok(())
                    }
                    Err(second_err) => {
                        // Roll back original file if replacement failed
                        let _ = fs::rename(&backup_path, target);
                        let _ = fs::remove_file(&tmp_path);
                        Err(second_err)
                    }
                }
            } else {
                let _ = fs::remove_file(&tmp_path);
                Err(first_err)
            }
        }
    }
}
