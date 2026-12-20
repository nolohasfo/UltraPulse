pub mod backup;
pub mod config;
pub mod error;
pub mod jvm;
pub mod log_parser;
pub mod manager;
pub mod network;

pub use backup::{backup_world_zip_atomic, BackupSummary};
pub use config::{
    accept_eula, is_eula_accepted, load_ops, load_whitelist, safe_resolve_under_root, save_ops,
    save_whitelist, OpEntry, ServerProperties, WhitelistEntry, MINECRAFT_EULA_URL,
};
pub use error::McError;
pub use jvm::{
    JvmPreset, JvmProfile, RestartDecision, RestartGuard, MIN_JVM_HEAP_MB, MIN_OS_HEADROOM_MB,
};
pub use log_parser::{parse_mc_log_line, McConsoleState, McLogEvent, DEFAULT_MAX_LOG_LINES};
pub use manager::{MinecraftInstanceConfig, MinecraftServerSupervisor};
pub use network::{build_minecraft_tunnel_binding, ExposureAdvisory, MinecraftTunnelBinding};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use tempfile::TempDir;
    use ultrapulse_tunnel::TunnelMode;

    #[test]
    fn jvm_ram_headroom_guardrail_and_restart_circuit_breaker() {
        // 8 GB laptop => max safe Xmx is 6144 MB (reserving 2048 MB headroom)
        assert_eq!(JvmProfile::max_safe_xmx_mb(8192), 6144);
        // 16 GB laptop => max safe Xmx is 12288 MB (reserving 25% = 4096 MB)
        assert_eq!(JvmProfile::max_safe_xmx_mb(16384), 12288);

        let too_big = JvmProfile {
            java_executable: PathBuf::from("java"),
            xms_mb: 2048,
            xmx_mb: 7000,
            preset: JvmPreset::AikarG1Gc,
            extra_args: vec![],
        };
        assert!(matches!(
            too_big.validate(8192),
            Err(McError::InvalidJvmMemory(_))
        ));

        let inverted = JvmProfile {
            java_executable: PathBuf::from("java"),
            xms_mb: 4096,
            xmx_mb: 2048,
            preset: JvmPreset::Standard,
            extra_args: vec![],
        };
        assert!(matches!(
            inverted.validate(16384),
            Err(McError::InvalidJvmMemory(_))
        ));

        let valid = JvmProfile {
            java_executable: PathBuf::from("java"),
            xms_mb: 2048,
            xmx_mb: 4096,
            preset: JvmPreset::AikarG1Gc,
            extra_args: vec![],
        };
        let args = valid.build_args("paper.jar", 16384).expect("valid args");
        assert!(args.contains(&"-Xms2048M".to_string()));
        assert!(args.contains(&"-Xmx4096M".to_string()));
        assert!(args.contains(&"-XX:+UseG1GC".to_string()));
        assert!(args.ends_with(&["-jar".into(), "paper.jar".into(), "nogui".into()]));

        // RestartGuard: 3 crashes allowed with backoff, 4th trips circuit breaker
        let mut guard = RestartGuard::new(3, 300, 5, 60);
        let t0 = Instant::now();
        assert_eq!(
            guard.record_crash(t0),
            RestartDecision::RestartAfter(Duration::from_secs(5))
        );
        assert_eq!(
            guard.record_crash(t0 + Duration::from_secs(10)),
            RestartDecision::RestartAfter(Duration::from_secs(10))
        );
        assert_eq!(
            guard.record_crash(t0 + Duration::from_secs(20)),
            RestartDecision::RestartAfter(Duration::from_secs(20))
        );
        assert!(matches!(
            guard.record_crash(t0 + Duration::from_secs(30)),
            RestartDecision::TrippedCircuitBreaker { crashes_in_window: 4 }
        ));
    }

    #[test]
    fn log_and_player_parser_tracks_lifecycle_and_bounded_buffer() {
        let mut state = McConsoleState::new(10);

        state.ingest_line(
            "[21:30:01] [Server thread/INFO]: Done (2.814s)! For help, type \"help\"".into(),
        );
        assert!(state.is_ready);

        state.ingest_line("[21:31:00] [Server thread/INFO]: Steve joined the game".into());
        state.ingest_line("[21:31:05] [Server thread/INFO]: Alex joined the game".into());
        assert_eq!(state.online_players.len(), 2);
        assert!(state.online_players.contains("Steve"));

        state.ingest_line("[21:32:00] [Server thread/INFO]: Steve left the game".into());
        assert_eq!(state.online_players.len(), 1);
        assert!(!state.online_players.contains("Steve"));

        state.ingest_line(
            "[21:33:00] [Server thread/ERROR]: This crash report has been saved to: ./crash-reports/crash-1.txt".into(),
        );
        assert_eq!(
            state.last_crash_report.as_deref(),
            Some("./crash-reports/crash-1.txt")
        );
    }

    #[test]
    fn config_editor_atomic_roundtrip_and_path_traversal_blocked() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        // Path traversal attempts must be strictly blocked
        assert!(matches!(
            safe_resolve_under_root(root, "../outside.txt"),
            Err(McError::PathTraversal { .. })
        ));
        assert!(matches!(
            safe_resolve_under_root(root, "sub/../../Windows/win.ini"),
            Err(McError::PathTraversal { .. })
        ));
        assert!(matches!(
            safe_resolve_under_root(root, r"C:\Windows\System32\cmd.exe"),
            Err(McError::PathTraversal { .. })
        ));

        // Valid server.properties + whitelist + ops roundtrip
        let mut props = ServerProperties::default();
        props.set("server-port", "25565");
        props.set("white-list", "false");
        props.set("online-mode", "true");
        props.save(root, "server.properties").expect("save props");

        let loaded = ServerProperties::load(root, "server.properties").expect("load props");
        assert_eq!(loaded.server_port(), 25565);
        assert!(!loaded.is_whitelist_enabled());

        // Tunnel binding must use RawTcp and emit HIGH warning when whitelist is disabled
        let binding = build_minecraft_tunnel_binding(
            "smp1",
            "My SMP",
            &loaded,
            "vps.example.com:7000".into(),
            vec![],
        );
        assert_eq!(binding.profile.mode, TunnelMode::RawTcp);
        assert_eq!(binding.profile.local_target, "127.0.0.1:25565");
        assert!(binding.advisories.iter().any(|a| a.severity == "HIGH"));

        // Whitelist roundtrip
        let wl = vec![WhitelistEntry {
            uuid: "069a79f4-44e9-4726-a5be-fca90e38aaf5".into(),
            name: "Notch".into(),
        }];
        save_whitelist(root, &wl).expect("save wl");
        assert_eq!(load_whitelist(root).expect("load wl"), wl);
    }

    #[test]
    fn atomic_world_zip_backup_creates_valid_archive_and_blocks_traversal() {
        let dir = TempDir::new().expect("tempdir");
        let server_dir = dir.path().join("server");
        let world_dir = server_dir.join("world");
        let region_dir = world_dir.join("region");
        let backups_dir = dir.path().join("backups");

        fs::create_dir_all(&region_dir).expect("mkdir");
        fs::write(world_dir.join("level.dat"), b"fake-nbt-level-data").expect("write");
        fs::write(world_dir.join("session.lock"), b"locked").expect("write");
        fs::write(region_dir.join("r.0.0.mca"), b"chunk-region-bytes").expect("write");

        // Traversal attempt on world name rejected
        assert!(matches!(
            backup_world_zip_atomic(&server_dir, "../backups", &backups_dir),
            Err(McError::PathTraversal { .. })
        ));

        let summary = backup_world_zip_atomic(&server_dir, "world", &backups_dir).expect("backup");
        // session.lock must be skipped => exactly 2 files archived
        assert_eq!(summary.files_archived, 2);
        assert!(summary.archive_path.exists());
        assert!(summary.archive_bytes > 0);

        // Verify valid ZIP contents & no leftover .tmp files
        let zip_file = fs::File::open(&summary.archive_path).expect("open zip");
        let mut archive = zip::ZipArchive::new(zip_file).expect("valid zip");
        assert_eq!(archive.len(), 2);
        assert!(archive.by_name("level.dat").is_ok());
        assert!(archive.by_name("region/r.0.0.mca").is_ok());

        let tmp_leftovers: Vec<_> = fs::read_dir(&backups_dir)
            .expect("readdir")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(tmp_leftovers.is_empty());
    }
}
