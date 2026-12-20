use std::collections::VecDeque;
use std::path::PathBuf;
use ultrapulse_api::{ApiResponse, LoadTestSnapshot};
use ultrapulse_db::{CellValue, DatabaseSchema, DbEngine, InlineUpdateRequest, PageSpec, QueryResultPage};
use ultrapulse_mc::{ExposureAdvisory, JvmProfile};
use ultrapulse_ssh::{BroadcastHostResult, HostKeyPolicy, ServerTelemetry, SshServerConfig};
use ultrapulse_tunnel::{HttpCapture, TunnelMode, TunnelProfile};

pub const MAX_TOAST_LOGS: usize = 120;
pub const MAX_RPS_POINTS: usize = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Api,
    Ssh,
    Database,
    Tunnel,
    Minecraft,
}

/// Bounded read-only snapshot shared between background Tokio worker and egui render loop.
/// NEVER contains plaintext secrets.
pub struct AppSnapshot {
    pub workspace_root: String,
    pub vault_unlocked: bool,
    pub vault_keys: Vec<String>,
    pub host_ram_mb: u64,
    pub status_banner: String,
    pub logs: VecDeque<String>,

    // Module 1: API & Load Tester
    pub api_busy: bool,
    pub api_last_response: Option<ApiResponse>,
    pub api_redacted_export: Option<String>,
    pub load_test_running: bool,
    pub load_test_snapshot: Option<LoadTestSnapshot>,
    pub load_test_rps_history: VecDeque<[f64; 2]>,

    // Module 2: SSH & VPS
    pub ssh_connected_host: Option<String>,
    pub ssh_terminal_lines: Vec<String>,
    pub ssh_telemetry: Option<ServerTelemetry>,
    pub ssh_broadcast_results: Vec<BroadcastHostResult>,

    // Module 3: Database Studio
    pub db_connected_label: Option<String>,
    pub db_engine: Option<DbEngine>,
    pub db_schema: DatabaseSchema,
    pub db_active_table: Option<String>,
    pub db_result: Option<QueryResultPage>,
    pub db_page: PageSpec,
    pub db_last_query_ms: f64,
    pub db_error_toast: Option<String>,
    pub db_export_preview: Option<String>,

    // Module 4: Tunnel & Inspector
    pub tunnel_active: bool,
    pub tunnel_label: Option<String>,
    pub tunnel_captures: Vec<HttpCapture>,
    pub tunnel_replay_result: Option<String>,

    // Module 5: Minecraft Java Manager
    pub mc_running: bool,
    pub mc_ready: bool,
    pub mc_online_players: Vec<String>,
    pub mc_console_lines: Vec<String>,
    pub mc_circuit_breaker_tripped: bool,
    pub mc_crashes_in_window: usize,
    pub mc_advisories: Vec<ExposureAdvisory>,
    pub mc_last_backup: Option<String>,
}

impl AppSnapshot {
    pub fn new(workspace_root: String, host_ram_mb: u64) -> Self {
        Self {
            workspace_root,
            vault_unlocked: false,
            vault_keys: vec![],
            host_ram_mb,
            status_banner: "UltraPulse ready. Unlock local vault to use encrypted secrets.".into(),
            logs: VecDeque::with_capacity(MAX_TOAST_LOGS),
            api_busy: false,
            api_last_response: None,
            api_redacted_export: None,
            load_test_running: false,
            load_test_snapshot: None,
            load_test_rps_history: VecDeque::with_capacity(MAX_RPS_POINTS),
            ssh_connected_host: None,
            ssh_terminal_lines: vec!["[UltraPulse SSH] Ready. Configure host & verify via TOFU/Strict known_hosts.".into()],
            ssh_telemetry: None,
            ssh_broadcast_results: vec![],
            db_connected_label: None,
            db_engine: None,
            db_schema: DatabaseSchema::default(),
            db_active_table: None,
            db_result: None,
            db_page: PageSpec::default(),
            db_last_query_ms: 0.0,
            db_error_toast: None,
            db_export_preview: None,
            tunnel_active: false,
            tunnel_label: None,
            tunnel_captures: vec![],
            tunnel_replay_result: None,
            mc_running: false,
            mc_ready: false,
            mc_online_players: vec![],
            mc_console_lines: vec!["[UltraPulse MC] Ready. Validate JVM headroom & accept EULA before start.".into()],
            mc_circuit_breaker_tripped: false,
            mc_crashes_in_window: 0,
            mc_advisories: vec![],
            mc_last_backup: None,
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        let s = msg.into();
        self.status_banner = s.clone();
        if self.logs.len() >= MAX_TOAST_LOGS {
            self.logs.pop_back();
        }
        self.logs.push_front(s);
    }
}

/// Commands dispatched non-blockingly from `egui` to the background Tokio worker via bounded `mpsc`.
pub enum UiCommand {
    // Vault (master_password / secret_value moved into worker and zeroized on drop)
    VaultUnlock { master_password: String },
    VaultLock,
    VaultSetSecret { key: String, value: String },

    // Module 1: API
    ApiSend {
        method: ultrapulse_api::HttpMethod,
        url: String,
        body: String,
    },
    ApiStartLoadTest {
        method: ultrapulse_api::HttpMethod,
        url: String,
        concurrency: usize,
        duration_secs: u64,
    },
    ApiStopLoadTest,
    ApiExportRedacted {
        url: String,
    },

    // Module 2: SSH
    SshConnect {
        host: String,
        port: u16,
        username: String,
        password_secret_key: String,
        policy: HostKeyPolicy,
    },
    SshExec {
        command: String,
    },
    SshProbeTelemetry,
    SshDisconnect,

    // Module 3: Database
    DbConnectSqliteMemoryDemo,
    ConnectSqlitePath(PathBuf),
    DbSelectTable { table: String, page: PageSpec },
    DbExecuteSql { sql: String },
    DbConfirmInlineUpdate(InlineUpdateRequest),
    DbExportCurrent { format: String },

    // Module 4: Tunnel
    TunnelStart {
        profile: TunnelProfile,
        auth_token: String,
    },
    TunnelStop,
    TunnelReplay {
        capture_id: String,
        local_target: String,
    },

    // Module 5: Minecraft
    McPrepareTunnelBinding {
        server_dir: PathBuf,
        server_name: String,
        relay_addr: String,
    },
    McAcceptEula { server_dir: PathBuf },
    McStart {
        server_dir: PathBuf,
        server_jar: String,
        jvm: JvmProfile,
    },
    McSendCommand { cmd: String },
    McGracefulStop,
    McForceKill,
    McBackupWorld {
        server_dir: PathBuf,
        world_name: String,
    },
    McSimulateCrashCheck,
}

#[allow(dead_code)]
fn _keep_imports(_: SshServerConfig, _: TunnelMode, _: CellValue) {}
