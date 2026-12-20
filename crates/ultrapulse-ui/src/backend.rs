use crate::state::{AppSnapshot, UiCommand, MAX_RPS_POINTS};
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Instant;
use tokio::sync::{mpsc, watch};
use ultrapulse_api::{
    ApiCollection, ApiInspectorClient, ApiRequestSpec, LoadTestConfig, LoadTestEngine, RequestBody,
};
use ultrapulse_core::{LocalVault, SecretRef, WorkspaceStore};
use ultrapulse_db::{export_csv, export_json, export_sql_inserts, CellValue, PageSpec, SqlConnection};
use ultrapulse_mc::{
    accept_eula, backup_world_zip_atomic, build_minecraft_tunnel_binding,
    MinecraftInstanceConfig, MinecraftServerSupervisor, RestartDecision, ServerProperties,
};
use ultrapulse_ssh::{
    AnsiTerminalBuffer, KnownHostsStore, SshAuthMethod, SshServerConfig, SshSession,
    DEFAULT_MAX_SCROLLBACK,
};
use ultrapulse_tunnel::{
    run_tunnel_client, TrafficInspector, DEFAULT_INSPECTOR_CAPACITY,
};
use zeroize::Zeroize;

pub const UI_CMD_CHANNEL_CAP: usize = 128;

/// Spawns the dedicated non-blocking Tokio backend loop that processes `UiCommand`s,
/// updates the bounded `AppSnapshot`, and triggers `ctx.request_repaint()`.
pub fn spawn_backend_worker(
    rt: &tokio::runtime::Runtime,
    store: WorkspaceStore,
    snapshot: Arc<RwLock<AppSnapshot>>,
    egui_ctx: egui::Context,
) -> mpsc::Sender<UiCommand> {
    let (tx, mut rx) = mpsc::channel::<UiCommand>(UI_CMD_CHANNEL_CAP);

    rt.spawn(async move {
        let mut vault = LocalVault::new(store.vault_path());
        let known_hosts_path = store.root().join("known_hosts.toml");

        let mut load_cancel_tx: Option<watch::Sender<bool>> = None;
        let mut ssh_session: Option<Arc<SshSession>> = None;
        let mut ssh_term = AnsiTerminalBuffer::new(DEFAULT_MAX_SCROLLBACK);
        let mut ssh_prev_cpu = None;

        let mut db_conn: Option<SqlConnection> = None;

        let tunnel_inspector = Arc::new(StdMutex::new(TrafficInspector::new(
            DEFAULT_INSPECTOR_CAPACITY,
        )));
        let mut tunnel_stop_tx: Option<watch::Sender<bool>> = None;

        let mut mc_supervisor: Option<MinecraftServerSupervisor> = None;

        while let Some(cmd) = rx.recv().await {
            match cmd {
                UiCommand::VaultUnlock { mut master_password } => {
                    let res = vault.unlock(&master_password);
                    master_password.zeroize();
                    let mut snap = snapshot.write();
                    match res {
                        Ok(()) => {
                            snap.vault_unlocked = true;
                            snap.vault_keys = vault.keys().unwrap_or_default();
                            snap.push_log("Vault unlocked (Argon2id + ChaCha20-Poly1305).");
                        }
                        Err(e) => snap.push_log(format!("Vault unlock failed: {}", e)),
                    }
                }
                UiCommand::VaultLock => {
                    vault.lock();
                    let mut snap = snapshot.write();
                    snap.vault_unlocked = false;
                    snap.vault_keys.clear();
                    snap.push_log("Vault locked & key material zeroized.");
                }
                UiCommand::VaultSetSecret { key, mut value } => {
                    let res = vault.set(&key, value.clone());
                    value.zeroize();
                    let mut snap = snapshot.write();
                    match res {
                        Ok(sref) => {
                            snap.vault_keys = vault.keys().unwrap_or_default();
                            snap.push_log(format!("Secret saved as {}", sref.as_uri()));
                        }
                        Err(e) => snap.push_log(format!("Vault error: {}", e)),
                    }
                }

                // ===== MODULE 1: API & LOAD TESTER =====
                UiCommand::ApiSend { method, url, body } => {
                    {
                        let mut snap = snapshot.write();
                        snap.api_busy = true;
                        snap.push_log(format!("Sending {:?} {}...", method, url));
                    }
                    egui_ctx.request_repaint();

                    let snap_c = snapshot.clone();
                    let ctx_c = egui_ctx.clone();
                    tokio::spawn(async move {
                        let req_body = if body.trim().is_empty() {
                            RequestBody::None
                        } else {
                            RequestBody::Raw {
                                content_type: "application/json".into(),
                                content: body,
                            }
                        };
                        let spec = ApiRequestSpec {
                            id: "ad-hoc".into(),
                            name: "Ad-hoc".into(),
                            method,
                            url,
                            headers: BTreeMap::new(),
                            body: req_body,
                            timeout_ms: 15_000,
                        };
                        let outcome = match ApiInspectorClient::new() {
                            Ok(client) => client.send(&spec).await,
                            Err(e) => Err(e),
                        };
                        let mut snap = snap_c.write();
                        snap.api_busy = false;
                        match outcome {
                            Ok(resp) => {
                                snap.push_log(format!(
                                    "HTTP {} in {:.1} ms ({} bytes)",
                                    resp.status, resp.duration_ms, resp.size_bytes
                                ));
                                snap.api_last_response = Some(resp);
                            }
                            Err(e) => snap.push_log(format!("API error: {}", e)),
                        }
                        ctx_c.request_repaint();
                    });
                }
                UiCommand::ApiStartLoadTest {
                    method,
                    url,
                    concurrency,
                    duration_secs,
                } => {
                    if let Some(tx_old) = load_cancel_tx.take() {
                        let _ = tx_old.send(true);
                    }
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    load_cancel_tx = Some(cancel_tx);

                    {
                        let mut snap = snapshot.write();
                        snap.load_test_running = true;
                        snap.load_test_rps_history.clear();
                        snap.push_log(format!(
                            "Starting Load Test ({} workers, {}s) -> {}",
                            concurrency, duration_secs, url
                        ));
                    }
                    egui_ctx.request_repaint();

                    let snap_c = snapshot.clone();
                    let ctx_c = egui_ctx.clone();
                    tokio::spawn(async move {
                        let spec = ApiRequestSpec {
                            id: "loadtest".into(),
                            name: "Load Test".into(),
                            method,
                            url,
                            headers: BTreeMap::new(),
                            body: RequestBody::None,
                            timeout_ms: 5_000,
                        };
                        let cfg = LoadTestConfig {
                            concurrency,
                            duration_secs,
                            max_requests: None,
                        };

                        let progress_snap = snap_c.clone();
                        let progress_ctx = ctx_c.clone();
                        let cb = Arc::new(move |lt: ultrapulse_api::LoadTestSnapshot| {
                            let mut s = progress_snap.write();
                            if s.load_test_rps_history.len() >= MAX_RPS_POINTS {
                                s.load_test_rps_history.pop_front();
                            }
                            s.load_test_rps_history.push_back([lt.elapsed_secs, lt.rps]);
                            s.load_test_snapshot = Some(lt);
                            progress_ctx.request_repaint();
                        });

                        let res = match LoadTestEngine::new(concurrency) {
                            Ok(engine) => engine.run(spec, cfg, cancel_rx, Some(cb)).await,
                            Err(e) => Err(e),
                        };

                        let mut s = snap_c.write();
                        s.load_test_running = false;
                        match res {
                            Ok(final_snap) => {
                                s.push_log(format!(
                                    "Load Test done: {:.0} RPS | p50={:.1}ms p95={:.1}ms p99={:.1}ms | err={:.1}%",
                                    final_snap.rps,
                                    final_snap.latency.p50_ms,
                                    final_snap.latency.p95_ms,
                                    final_snap.latency.p99_ms,
                                    final_snap.error_rate_percent
                                ));
                                s.load_test_snapshot = Some(final_snap);
                            }
                            Err(e) => s.push_log(format!("Load Test error: {}", e)),
                        }
                        ctx_c.request_repaint();
                    });
                }
                UiCommand::ApiStopLoadTest => {
                    if let Some(tx_c) = load_cancel_tx.take() {
                        let _ = tx_c.send(true);
                    }
                    snapshot.write().push_log("Load test cancellation requested.");
                }
                UiCommand::ApiExportRedacted { url } => {
                    let mut headers = BTreeMap::new();
                    headers.insert("Authorization".into(), "Bearer secret://api.token".into());
                    let col = ApiCollection {
                        name: "UltraPulse-Export".into(),
                        description: "Redacted Git-safe collection export".into(),
                        requests: vec![ApiRequestSpec {
                            id: "1".into(),
                            name: "Active Endpoint".into(),
                            method: ultrapulse_api::HttpMethod::Get,
                            url,
                            headers,
                            body: RequestBody::None,
                            timeout_ms: 10_000,
                        }],
                    };
                    let mut snap = snapshot.write();
                    match col.export_redacted_yaml(if vault.is_unlocked() { Some(&vault) } else { None }) {
                        Ok(yaml) => {
                            snap.api_redacted_export = Some(yaml);
                            snap.push_log("Exported redacted YAML (sensitive headers & secrets masked).");
                        }
                        Err(e) => snap.push_log(format!("Export failed: {}", e)),
                    }
                }

                // ===== MODULE 2: SSH & TELEMETRY =====
                UiCommand::SshConnect {
                    host,
                    port,
                    username,
                    password_secret_key,
                    policy,
                } => {
                    let sref = match SecretRef::new(&password_secret_key) {
                        Ok(r) => r,
                        Err(e) => {
                            snapshot.write().push_log(format!("Invalid secret ref: {}", e));
                            egui_ctx.request_repaint();
                            continue;
                        }
                    };
                    let cfg = SshServerConfig {
                        id: "active".into(),
                        name: host.clone(),
                        host,
                        port,
                        username,
                        auth: SshAuthMethod::Password { password_ref: sref },
                        host_key_policy: policy,
                        tags: vec![],
                    };
                    match KnownHostsStore::load_or_create(&known_hosts_path) {
                        Ok(kh) => match SshSession::connect(&cfg, &vault, kh, 12).await {
                            Ok(sess) => {
                                let label = sess.host_port().to_string();
                                ssh_session = Some(Arc::new(sess));
                                ssh_prev_cpu = None;
                                ssh_term.clear();
                                ssh_term.feed(format!("Connected to {} (host key verified)\n", label).as_bytes());
                                let mut snap = snapshot.write();
                                snap.ssh_connected_host = Some(label.clone());
                                snap.ssh_terminal_lines = ssh_term.lines().iter().map(|l| l.plain_text()).collect();
                                snap.push_log(format!("SSH connected to {}", label));
                            }
                            Err(e) => snapshot.write().push_log(format!("SSH connect failed: {}", e)),
                        },
                        Err(e) => snapshot.write().push_log(format!("known_hosts error: {}", e)),
                    }
                }
                UiCommand::SshExec { command } => {
                    if let Some(ref sess) = ssh_session {
                        match sess.exec_command(&command, 15).await {
                            Ok(out) => {
                                ssh_term.feed(format!("$ {}\n{}{}", command, out.stdout, out.stderr).as_bytes());
                                let mut snap = snapshot.write();
                                snap.ssh_terminal_lines = ssh_term.lines().iter().map(|l| l.plain_text()).collect();
                                snap.push_log(format!("SSH exec done ({} ms)", out.duration_ms));
                            }
                            Err(e) => snapshot.write().push_log(format!("SSH exec error: {}", e)),
                        }
                    } else {
                        snapshot.write().push_log("No active SSH session.");
                    }
                }
                UiCommand::SshProbeTelemetry => {
                    if let Some(ref sess) = ssh_session {
                        match sess.probe_telemetry(ssh_prev_cpu, 10).await {
                            Ok(t) => {
                                ssh_prev_cpu = Some(t.cpu_jiffies);
                                let mut snap = snapshot.write();
                                snap.ssh_telemetry = Some(t);
                                snap.push_log("VPS telemetry refreshed.");
                            }
                            Err(e) => snapshot.write().push_log(format!("Telemetry error: {}", e)),
                        }
                    }
                }
                UiCommand::SshDisconnect => {
                    ssh_session = None;
                    ssh_prev_cpu = None;
                    let mut snap = snapshot.write();
                    snap.ssh_connected_host = None;
                    snap.ssh_telemetry = None;
                    snap.push_log("SSH session disconnected.");
                }

                // ===== MODULE 3: DATABASE STUDIO =====
                UiCommand::DbConnectSqliteMemoryDemo => {
                    match SqlConnection::connect_sqlite_memory().await {
                        Ok(conn) => {
                            let _ = conn.execute_sql("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, role TEXT)", 5, None).await;
                            let _ = conn.execute_sql("CREATE TABLE audit_logs (event TEXT NOT NULL, note TEXT)", 5, None).await;
                            let _ = conn.execute_sql("INSERT INTO users (id, username, role) VALUES (1, 'julio', 'admin'), (2, 'rustacean', 'engineer'), (3, 'devops', 'sre')", 5, None).await;
                            let _ = conn.execute_sql("INSERT INTO audit_logs (event, note) VALUES ('boot', 'table without PK to test inline-edit guardrail')", 5, None).await;
                            let schema = conn.introspect_schema().await.unwrap_or_default();
                            let page = conn.query_table_page("users", PageSpec::default(), 5).await.ok();
                            db_conn = Some(conn);
                            let mut snap = snapshot.write();
                            snap.db_connected_label = Some("sqlite::memory: (Demo)".into());
                            snap.db_engine = Some(ultrapulse_db::DbEngine::Sqlite);
                            snap.db_schema = schema;
                            snap.db_active_table = Some("users".into());
                            snap.db_last_query_ms = page.as_ref().map(|p| p.elapsed_ms).unwrap_or(0.0);
                            snap.db_result = page;
                            snap.db_page = PageSpec::default();
                            snap.db_error_toast = None;
                            snap.push_log("Connected to SQLite in-memory demo (tables: users [PK], audit_logs [NO PK]).");
                        }
                        Err(e) => {
                            let mut snap = snapshot.write();
                            snap.db_error_toast = Some(format!("SQLite demo error: {}", e));
                            snap.push_log(format!("DB error: {}", e));
                        }
                    }
                }
                UiCommand::ConnectSqlitePath(path) => {
                    if !path.exists() || !path.is_file() {
                        let msg = format!("SQLite file not found on disk: {}", path.display());
                        let mut snap = snapshot.write();
                        snap.db_error_toast = Some(msg.clone());
                        snap.push_log(msg);
                        egui_ctx.request_repaint();
                        continue;
                    }

                    let path_str = path.to_string_lossy().to_string();
                    let cfg = ultrapulse_db::DbConnectionConfig {
                        id: "local-sqlite".into(),
                        name: path_str.clone(),
                        engine: ultrapulse_db::DbEngine::Sqlite,
                        host: None,
                        port: None,
                        database: path_str.clone(),
                        username: None,
                        password_ref: None,
                    };
                    match SqlConnection::connect(&cfg, None, 10).await {
                        Ok(conn) => {
                            let schema = conn.introspect_schema().await.unwrap_or_default();
                            let first_tbl = schema.tables.first().map(|t| t.name.clone());
                            let page = match &first_tbl {
                                Some(t) => conn.query_table_page(t, PageSpec::default(), 10).await.ok(),
                                None => None,
                            };
                            let file_label = path
                                .file_name()
                                .map(|f| f.to_string_lossy().to_string())
                                .unwrap_or(path_str);
                            db_conn = Some(conn);
                            let tbl_count = schema.tables.len();
                            let mut snap = snapshot.write();
                            snap.db_connected_label = Some(format!("SQLite: {}", file_label));
                            snap.db_engine = Some(ultrapulse_db::DbEngine::Sqlite);
                            snap.db_schema = schema;
                            snap.db_active_table = first_tbl;
                            snap.db_last_query_ms = page.as_ref().map(|p| p.elapsed_ms).unwrap_or(0.0);
                            snap.db_result = page;
                            snap.db_page = PageSpec::default();
                            snap.db_error_toast = None;
                            snap.push_log(format!(
                                "Connected to SQLite '{}' ({} tables loaded).",
                                file_label, tbl_count
                            ));
                        }
                        Err(e) => {
                            let msg = format!("Failed to open SQLite '{}': {}", path.display(), e);
                            let mut snap = snapshot.write();
                            snap.db_error_toast = Some(msg.clone());
                            snap.push_log(msg);
                        }
                    }
                }
                UiCommand::DbSelectTable { table, page } => {
                    if let Some(ref conn) = db_conn {
                        match conn.query_table_page(&table, page, 15).await {
                            Ok(res) => {
                                let mut snap = snapshot.write();
                                snap.db_active_table = Some(table);
                                snap.db_page = page;
                                snap.db_last_query_ms = res.elapsed_ms;
                                snap.db_result = Some(res);
                                snap.db_error_toast = None;
                            }
                            Err(e) => {
                                let mut snap = snapshot.write();
                                snap.db_error_toast = Some(format!("Query error: {}", e));
                                snap.push_log(format!("Query error: {}", e));
                            }
                        }
                    }
                }
                UiCommand::DbExecuteSql { sql } => {
                    if let Some(ref conn) = db_conn {
                        match conn.execute_sql(&sql, 15, None).await {
                            Ok(res) => {
                                // Refresh schema in case DDL (CREATE/DROP TABLE) ran
                                let refreshed_schema = conn.introspect_schema().await.ok();
                                let mut snap = snapshot.write();
                                if let Some(s) = refreshed_schema {
                                    snap.db_schema = s;
                                }
                                snap.db_last_query_ms = res.elapsed_ms;
                                snap.db_error_toast = None;
                                snap.push_log(format!(
                                    "SQL executed in {:.1} ms ({} rows, {} affected)",
                                    res.elapsed_ms,
                                    res.rows.len(),
                                    res.rows_affected
                                ));
                                snap.db_result = Some(res);
                            }
                            Err(e) => {
                                let mut snap = snapshot.write();
                                snap.db_error_toast = Some(format!("SQL error: {}", e));
                                snap.push_log(format!("SQL error: {}", e));
                            }
                        }
                    } else {
                        let mut snap = snapshot.write();
                        snap.db_error_toast = Some("Connect a database first.".into());
                        snap.push_log("Connect a database first.");
                    }
                }
                UiCommand::DbConfirmInlineUpdate(req) => {
                    if let Some(ref conn) = db_conn {
                        let schema = snapshot.read().db_schema.clone();
                        match conn.apply_inline_update(&req, &schema).await {
                            Ok(affected) => {
                                let page = snapshot.read().db_page;
                                let refreshed = conn.query_table_page(&req.table, page, 10).await.ok();
                                let mut snap = snapshot.write();
                                if let Some(r) = refreshed {
                                    snap.db_last_query_ms = r.elapsed_ms;
                                    snap.db_result = Some(r);
                                }
                                snap.db_error_toast = None;
                                snap.push_log(format!(
                                    "Safe parameterized UPDATE succeeded ({} row affected).",
                                    affected
                                ));
                            }
                            Err(e) => {
                                let mut snap = snapshot.write();
                                snap.db_error_toast = Some(format!("Inline update blocked: {}", e));
                                snap.push_log(format!("Inline update blocked: {}", e));
                            }
                        }
                    }
                }
                UiCommand::DbExportCurrent { format } => {
                    let (res_opt, table, engine) = {
                        let s = snapshot.read();
                        (
                            s.db_result.clone(),
                            s.db_active_table.clone().unwrap_or_else(|| "query_result".into()),
                            s.db_engine.unwrap_or(ultrapulse_db::DbEngine::Sqlite),
                        )
                    };
                    if let Some(res) = res_opt {
                        let slices: Vec<&[CellValue]> = res.rows.iter().map(|r| r.as_slice()).collect();
                        let mut buf = Vec::new();
                        let out = match format.as_str() {
                            "csv" => export_csv(&mut buf, &res.columns, slices.iter().copied()),
                            "json" => export_json(&mut buf, &res.columns, slices.iter().copied()),
                            _ => export_sql_inserts(&mut buf, engine, &table, &res.columns, slices.iter().copied()),
                        };
                        let mut snap = snapshot.write();
                        match out {
                            Ok(n) => {
                                snap.db_export_preview = Some(String::from_utf8_lossy(&buf).into_owned());
                                snap.push_log(format!("Streamed {} rows to {} preview.", n, format.to_uppercase()));
                            }
                            Err(e) => snap.push_log(format!("Export error: {}", e)),
                        }
                    }
                }

                // ===== MODULE 4: TUNNEL & INSPECTOR =====
                UiCommand::TunnelStart {
                    profile,
                    mut auth_token,
                } => {
                    if let Some(tx_old) = tunnel_stop_tx.take() {
                        let _ = tx_old.send(true);
                    }
                    let (stop_tx, stop_rx) = watch::channel(false);
                    tunnel_stop_tx = Some(stop_tx);
                    let label = format!("{} ({:?} -> {})", profile.relay_addr, profile.mode, profile.local_target);
                    {
                        let mut snap = snapshot.write();
                        snap.tunnel_active = true;
                        snap.tunnel_label = Some(label.clone());
                        snap.push_log(format!("Tunnel connecting: {}", label));
                    }

                    let insp = tunnel_inspector.clone();
                    let snap_c = snapshot.clone();
                    let ctx_c = egui_ctx.clone();
                    let token_owned = auth_token.clone();
                    auth_token.zeroize();

                    tokio::spawn(async move {
                        let res = run_tunnel_client(profile, token_owned, insp.clone(), stop_rx).await;
                        let mut snap = snap_c.write();
                        snap.tunnel_active = false;
                        if let Ok(g) = insp.lock() {
                            snap.tunnel_captures = g.entries().iter().cloned().collect();
                        }
                        if let Err(e) = res {
                            snap.push_log(format!("Tunnel stopped: {}", e));
                        }
                        ctx_c.request_repaint();
                    });
                }
                UiCommand::TunnelStop => {
                    if let Some(tx_c) = tunnel_stop_tx.take() {
                        let _ = tx_c.send(true);
                    }
                    let mut snap = snapshot.write();
                    snap.tunnel_active = false;
                    snap.tunnel_label = None;
                    if let Ok(g) = tunnel_inspector.lock() {
                        snap.tunnel_captures = g.entries().iter().cloned().collect();
                    }
                    snap.push_log("Tunnel stopped.");
                }
                UiCommand::TunnelReplay {
                    capture_id,
                    local_target,
                } => {
                    let replay_cap = tunnel_inspector
                        .lock()
                        .ok()
                        .and_then(|g| g.find(&capture_id).cloned());
                    if let Some(cap) = replay_cap {
                        let mut temp_insp = TrafficInspector::new(1);
                        temp_insp.record(cap);
                        match temp_insp.replay_request(&capture_id, &local_target).await {
                            Ok(preview) => {
                                let mut snap = snapshot.write();
                                snap.tunnel_replay_result = Some(preview);
                                snap.push_log("Replayed captured HTTP request locally.");
                            }
                            Err(e) => snapshot.write().push_log(format!("Replay failed: {}", e)),
                        }
                    }
                }

                // ===== MODULE 5: MINECRAFT MANAGER =====
                UiCommand::McPrepareTunnelBinding {
                    server_dir,
                    server_name,
                    relay_addr,
                } => {
                    let props = ServerProperties::load(&server_dir, "server.properties").unwrap_or_default();
                    let binding = build_minecraft_tunnel_binding(
                        "local",
                        &server_name,
                        &props,
                        relay_addr,
                        vec![],
                    );
                    let adv_count = binding.advisories.len();
                    let mut snap = snapshot.write();
                    snap.mc_advisories = binding.advisories;
                    snap.push_log(format!(
                        "Prepared RawTcp binding for {} ({} advisories).",
                        binding.profile.local_target, adv_count
                    ));
                }
                UiCommand::McAcceptEula { server_dir } => {
                    match accept_eula(&server_dir) {
                        Ok(()) => snapshot.write().push_log("Accepted Minecraft EULA (eula=true written atomically)."),
                        Err(e) => snapshot.write().push_log(format!("EULA write error: {}", e)),
                    }
                }
                UiCommand::McStart {
                    server_dir,
                    server_jar,
                    jvm,
                } => {
                    let host_ram = snapshot.read().host_ram_mb;
                    let cfg = MinecraftInstanceConfig {
                        id: "mc-1".into(),
                        name: "Local SMP".into(),
                        server_dir,
                        server_jar,
                        world_name: "world".into(),
                        jvm,
                        auto_restart: true,
                        graceful_shutdown_secs: 15,
                    };
                    let mut sup = MinecraftServerSupervisor::new(cfg);
                    match sup.start(host_ram) {
                        Ok(()) => {
                            mc_supervisor = Some(sup);
                            let mut snap = snapshot.write();
                            snap.mc_running = true;
                            snap.mc_circuit_breaker_tripped = false;
                            snap.push_log("Minecraft Java server started.");
                        }
                        Err(e) => snapshot.write().push_log(format!("MC start blocked: {}", e)),
                    }
                }
                UiCommand::McSendCommand { cmd } => {
                    if let Some(ref mut sup) = mc_supervisor {
                        match sup.send_command(&cmd).await {
                            Ok(()) => snapshot.write().push_log(format!("MC cmd sent: {}", cmd)),
                            Err(e) => snapshot.write().push_log(format!("MC cmd error: {}", e)),
                        }
                    }
                }
                UiCommand::McGracefulStop => {
                    if let Some(ref mut sup) = mc_supervisor {
                        match sup.graceful_shutdown().await {
                            Ok(clean) => {
                                let mut snap = snapshot.write();
                                snap.mc_running = false;
                                snap.mc_ready = false;
                                snap.mc_online_players.clear();
                                snap.push_log(if clean {
                                    "MC server stopped cleanly via `stop` (chunks flushed)."
                                } else {
                                    "MC server timed out on `stop` and fell back to force kill."
                                });
                            }
                            Err(e) => snapshot.write().push_log(format!("MC stop error: {}", e)),
                        }
                    }
                }
                UiCommand::McForceKill => {
                    if let Some(ref mut sup) = mc_supervisor {
                        let _ = sup.force_kill().await;
                        let mut snap = snapshot.write();
                        snap.mc_running = false;
                        snap.mc_ready = false;
                        snap.mc_online_players.clear();
                        snap.push_log("MC server force-killed.");
                    }
                }
                UiCommand::McBackupWorld {
                    server_dir,
                    world_name,
                } => {
                    let backups_dir: PathBuf = server_dir.join("backups");
                    match backup_world_zip_atomic(&server_dir, &world_name, &backups_dir) {
                        Ok(sum) => {
                            let mut snap = snapshot.write();
                            snap.mc_last_backup = Some(format!(
                                "{} ({} files, {} KB)",
                                sum.archive_path.display(),
                                sum.files_archived,
                                sum.archive_bytes / 1024
                            ));
                            snap.push_log("Atomic world ZIP backup completed.");
                        }
                        Err(e) => snapshot.write().push_log(format!("Backup error: {}", e)),
                    }
                }
                UiCommand::McSimulateCrashCheck => {
                    if let Some(ref mut sup) = mc_supervisor {
                        match sup.restart_guard.record_crash(Instant::now()) {
                            RestartDecision::RestartAfter(d) => {
                                let mut snap = snapshot.write();
                                snap.mc_crashes_in_window += 1;
                                snap.push_log(format!("Crash recorded; backoff restart in {}s.", d.as_secs()));
                            }
                            RestartDecision::TrippedCircuitBreaker { crashes_in_window } => {
                                let mut snap = snapshot.write();
                                snap.mc_circuit_breaker_tripped = true;
                                snap.mc_crashes_in_window = crashes_in_window;
                                snap.push_log("CIRCUIT BREAKER TRIPPED: Auto-restart paused to prevent crash loop!");
                            }
                        }
                    }
                }
            }

            // Sync live MC console lines & tunnel captures on each event
            if let Some(ref sup) = mc_supervisor {
                if let Ok(g) = sup.console.lock() {
                    let mut snap = snapshot.write();
                    snap.mc_ready = g.is_ready;
                    snap.mc_online_players = g.online_players.iter().cloned().collect();
                    snap.mc_console_lines = g.lines.iter().cloned().collect();
                }
            }
            if let Ok(g) = tunnel_inspector.lock() {
                snapshot.write().tunnel_captures = g.entries().iter().cloned().collect();
            }

            egui_ctx.request_repaint();
        }
    });

    tx
}
