use crate::config::safe_resolve_under_root;
use crate::error::McError;
use chrono::Local;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Debug, Clone)]
pub struct BackupSummary {
    pub archive_path: PathBuf,
    pub files_archived: u64,
    pub archive_bytes: u64,
}

/// Atomically creates a Deflate-compressed ZIP backup of `world_folder_name` inside `backups_dir`.
///
/// Writes to a sibling `.zip.tmp` file, syncs to disk, and atomically renames to the final
/// `.zip` filename so a crash mid-backup never leaves a corrupted archive.
pub fn backup_world_zip_atomic(
    server_dir: &Path,
    world_folder_name: &str,
    backups_dir: &Path,
) -> Result<BackupSummary, McError> {
    let world_dir = safe_resolve_under_root(server_dir, world_folder_name)?;
    if !world_dir.exists() || !world_dir.is_dir() {
        return Err(McError::WorldNotFound(world_dir));
    }

    fs::create_dir_all(backups_dir)?;

    let safe_label: String = world_folder_name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
        .collect();
    let stamp = Local::now().format("%Y%m%d-%H%M%S");
    let final_path = backups_dir.join(format!("{}-{}.zip", safe_label, stamp));
    let tmp_path = backups_dir.join(format!(".{}-{}.zip.tmp", safe_label, stamp));

    let write_res = (|| -> Result<u64, McError> {
        let file = File::create(&tmp_path)?;
        let mut zip = ZipWriter::new(file);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .unix_permissions(0o644);

        let mut count = 0u64;
        add_dir_recursive(&world_dir, &world_dir, &mut zip, opts, &mut count)?;
        let finished_file = zip.finish()?;
        finished_file.sync_all()?;
        Ok(count)
    })();

    let files_archived = match write_res {
        Ok(c) => c,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };

    if final_path.exists() {
        let _ = fs::remove_file(&final_path);
    }
    fs::rename(&tmp_path, &final_path)?;

    let archive_bytes = fs::metadata(&final_path)?.len();
    Ok(BackupSummary {
        archive_path: final_path,
        files_archived,
        archive_bytes,
    })
}

fn add_dir_recursive(
    base_dir: &Path,
    current_dir: &Path,
    zip: &mut ZipWriter<File>,
    opts: SimpleFileOptions,
    files_count: &mut u64,
) -> Result<(), McError> {
    for entry in fs::read_dir(current_dir)? {
        let entry = entry?;
        let path = entry.path();
        let rel = path
            .strip_prefix(base_dir)
            .map_err(|e| McError::Process(e.to_string()))?;
        let zip_name = rel.to_string_lossy().replace('\\', "/");

        if path.is_dir() {
            add_dir_recursive(base_dir, &path, zip, opts, files_count)?;
        } else if path.is_file() {
            // Skip Minecraft's active session.lock if locked by running JVM
            if path.file_name().and_then(|n| n.to_str()) == Some("session.lock") {
                continue;
            }
            zip.start_file(&zip_name, opts)?;
            let bytes = fs::read(&path)?;
            zip.write_all(&bytes)?;
            *files_count += 1;
        }
    }
    Ok(())
}
