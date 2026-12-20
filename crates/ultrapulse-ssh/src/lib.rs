pub mod broadcast;
pub mod error;
pub mod known_hosts;
pub mod session;
pub mod sftp;
pub mod telemetry;
pub mod terminal;

pub use broadcast::{broadcast_command, BroadcastHostResult, MAX_BROADCAST_CONCURRENCY};
pub use error::SshError;
pub use known_hosts::{
    HostKeyPolicy, KnownHostEntry, KnownHostsStore, ServersFile, SshAuthMethod, SshServerConfig,
};
pub use session::{ExecOutput, SshSession};
pub use sftp::{
    RemoteFileEntry, SftpManager, TransferProgress, DEFAULT_MAX_CONCURRENT_TRANSFERS_PER_HOST,
};
pub use telemetry::{
    parse_telemetry_output, CpuJiffies, ServerTelemetry, TELEMETRY_PROBE_CMD,
};
pub use terminal::{
    AnsiColor, AnsiTerminalBuffer, StyledSpan, TerminalLine, TextStyle, DEFAULT_CHANNEL_CAPACITY,
    DEFAULT_MAX_SCROLLBACK,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;
    use ultrapulse_core::SecretRef;

    #[test]
    fn telemetry_parser_extracts_cpu_delta_ram_disk_net_and_load() {
        let sample_1 = r#"
===CPU===
cpu  1000 0 500 8500 0 0 0 0 0 0
===MEM===
MemTotal:       16384000 kB
MemAvailable:    8192000 kB
===DISK===
/dev/sda1 100000000000 40000000000 60000000000 40% /
===NET===
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999 100 0 0 0 0 0 0 9999999 100 0 0 0 0 0 0
  eth0: 12345678 100 0 0 0 0 0 0 87654321 100 0 0 0 0 0 0
===LOAD===
0.42 0.35 0.28 1/240 12345
"#;

        let t1 = parse_telemetry_output(sample_1, None).expect("parse t1");
        assert_eq!(t1.ram_total_bytes, 16384000 * 1024);
        assert!((t1.ram_percent - 50.0).abs() < 0.01);
        assert!((t1.disk_percent - 40.0).abs() < 0.01);
        // Loopback `lo` must be excluded from network totals
        assert_eq!(t1.net_rx_bytes, 12345678);
        assert_eq!(t1.net_tx_bytes, 87654321);
        assert!((t1.load_1m - 0.42).abs() < 0.001);

        // Second sample: total +1000 jiffies, idle +750 jiffies => 25% CPU busy
        let sample_2 = sample_1.replace("1000 0 500 8500", "1200 0 550 9250");
        let t2 = parse_telemetry_output(&sample_2, Some(t1.cpu_jiffies)).expect("parse t2");
        assert!((t2.cpu_percent - 25.0).abs() < 0.01, "cpu was {}", t2.cpu_percent);
    }

    #[test]
    fn ansi_vte_state_handles_colors_cr_and_bounded_scrollback() {
        let mut term = AnsiTerminalBuffer::new(3);
        term.feed(b"\x1b[1;31mERROR:\x1b[0m disk full\n");
        term.feed(b"old progress\rnew progress\n");
        term.feed(b"line 3\n");
        term.feed(b"line 4\n");

        // Scrollback bounded to 3 lines: first line must have been evicted
        assert_eq!(term.lines().len(), 3);
        assert_eq!(term.lines()[0].plain_text(), "new progress");
        assert_eq!(term.lines()[1].plain_text(), "line 3");
        assert_eq!(term.lines()[2].plain_text(), "line 4");

        // Verify SGR color parsing on a fresh buffer
        let mut styled = AnsiTerminalBuffer::new(10);
        styled.feed(b"\x1b[1;31mCRIT\x1b[0m ok\n");
        let line = &styled.lines()[0];
        assert_eq!(line.spans.len(), 2);
        assert_eq!(line.spans[0].text, "CRIT");
        assert_eq!(line.spans[0].style.fg, AnsiColor::Red);
        assert!(line.spans[0].style.bold);
        assert_eq!(line.spans[1].text, " ok");
        assert_eq!(line.spans[1].style.fg, AnsiColor::Default);
        assert!(!line.spans[1].style.bold);
    }

    #[test]
    fn known_hosts_tofu_strict_mismatch_and_config_toml_roundtrip() {
        let dir = TempDir::new().expect("tempdir");
        let kh_path = dir.path().join("known_hosts.toml");

        let store = KnownHostsStore::load_or_create(&kh_path).expect("load");
        let key_a = b"ssh-ed25519-public-key-bytes-A";
        let key_b = b"ssh-ed25519-public-key-bytes-MITM";

        // Strict policy rejects unknown host
        let strict_err = store
            .verify_or_record("10.0.0.1:22", "ssh-ed25519", key_a, HostKeyPolicy::Strict)
            .expect_err("strict must reject unknown");
        assert!(matches!(strict_err, SshError::UnknownHostKey { .. }));

        // TOFU records first seen key atomically
        let fp = store
            .verify_or_record("10.0.0.1:22", "ssh-ed25519", key_a, HostKeyPolicy::Tofu)
            .expect("tofu record");
        assert!(fp.starts_with("SHA256:"));

        // Reload from disk and verify matching key passes, mismatched key fails!
        let reloaded = KnownHostsStore::load_or_create(&kh_path).expect("reload");
        assert!(reloaded
            .verify_or_record("10.0.0.1:22", "ssh-ed25519", key_a, HostKeyPolicy::Strict)
            .is_ok());

        let mismatch = reloaded
            .verify_or_record("10.0.0.1:22", "ssh-ed25519", key_b, HostKeyPolicy::Tofu)
            .expect_err("mismatch must be rejected");
        assert!(matches!(mismatch, SshError::HostKeyMismatch { .. }));

        // Verify Git-friendly TOML serialization of SshServerConfig with SecretRef
        let servers = ServersFile {
            servers: vec![SshServerConfig {
                id: "vps-1".into(),
                name: "Prod SG".into(),
                host: "103.10.20.30".into(),
                port: 22,
                username: "root".into(),
                auth: SshAuthMethod::PrivateKey {
                    key_path: PathBuf::from("~/.ssh/id_ed25519"),
                    passphrase_ref: Some(SecretRef::new("ssh.vps1.pass").expect("ref")),
                },
                host_key_policy: HostKeyPolicy::Tofu,
                tags: vec!["prod".into(), "sg".into()],
            }],
        };

        let toml_text = toml::to_string_pretty(&servers).expect("serialize");
        assert!(toml_text.contains("secret://ssh.vps1.pass"));
        let decoded: ServersFile = toml::from_str(&toml_text).expect("deserialize");
        assert_eq!(decoded, servers);
    }
}
