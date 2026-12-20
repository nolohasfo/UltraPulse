use crate::state::{AppSnapshot, UiCommand};
use crate::theme::{
    card_frame, module_top_bar, pill_badge, primary_button, AMBER_BG, AMBER_FG, BG_ELEVATED,
    BORDER_SUBTLE, CRIMSON, EMERALD_BG, EMERALD_FG, RED_SOFT_BG, RED_SOFT_FG, TEXT_MUTED,
    TEXT_PRIMARY,
};
use egui::{Color32, CornerRadius, Margin, RichText, ScrollArea, Stroke};
use egui_extras::{Column, TableBuilder};
use egui_plot::{Line, Plot, PlotPoints};
use std::path::PathBuf;
use tokio::sync::mpsc;
use ultrapulse_api::{HttpMethod, MAX_CONCURRENCY_CAP};
use ultrapulse_db::{CellValue, InlineUpdateRequest, PageSpec};
use ultrapulse_mc::{JvmPreset, JvmProfile};
use ultrapulse_ssh::HostKeyPolicy;
use ultrapulse_tunnel::{TunnelMode, TunnelProfile};
use zeroize::Zeroize;

/// Holds only non-secret UI form inputs and transient zeroized buffers for immediate submission.
pub struct UiForms {
    // Transient secret inputs (zeroized immediately on submit — never persisted!)
    pub vault_master_input: String,
    pub vault_new_key: String,
    pub vault_new_val: String,
    pub tunnel_token_input: String,

    // Module 1: API
    pub api_method: HttpMethod,
    pub api_url: String,
    pub api_body: String,
    pub lt_concurrency: usize,
    pub lt_duration_secs: u64,

    // Module 2: SSH
    pub ssh_host: String,
    pub ssh_port: String,
    pub ssh_user: String,
    pub ssh_secret_ref_key: String,
    pub ssh_policy: HostKeyPolicy,
    pub ssh_cmd: String,

    // Module 3: Database
    pub db_sqlite_path: String,
    pub db_sql_editor: String,
    pub db_selected_row: Option<usize>,
    pub db_edit_pk_val: String,
    pub db_edit_col: String,
    pub db_edit_new_val: String,
    pub db_pending_update: Option<InlineUpdateRequest>,
    pub db_local_notice: Option<String>,

    // Module 4: Tunnel
    pub tunnel_relay: String,
    pub tunnel_local: String,
    pub tunnel_mode: TunnelMode,
    pub tunnel_allowlist: String,
    pub tunnel_trusted_proxies: String,
    pub tunnel_rate_rps: String,

    // Module 5: Minecraft
    pub mc_dir: String,
    pub mc_jar: String,
    pub mc_world: String,
    pub mc_java_bin: String,
    pub mc_xms_mb: u64,
    pub mc_xmx_mb: u64,
    pub mc_preset: JvmPreset,
    pub mc_cmd: String,
    pub mc_relay_addr: String,
    pub mc_confirm_force_kill: bool,
}

impl Default for UiForms {
    fn default() -> Self {
        Self {
            vault_master_input: String::new(),
            vault_new_key: String::new(),
            vault_new_val: String::new(),
            tunnel_token_input: String::new(),

            api_method: HttpMethod::Get,
            api_url: "https://httpbin.org/get".into(),
            api_body: String::new(),
            lt_concurrency: 32,
            lt_duration_secs: 5,

            ssh_host: "127.0.0.1".into(),
            ssh_port: "22".into(),
            ssh_user: "root".into(),
            ssh_secret_ref_key: "ssh.vps1.password".into(),
            ssh_policy: HostKeyPolicy::Tofu,
            ssh_cmd: "uname -a".into(),

            db_sqlite_path: String::new(),
            db_sql_editor: "SELECT * FROM users;".into(),
            db_selected_row: Some(0),
            db_edit_pk_val: "1".into(),
            db_edit_col: "role".into(),
            db_edit_new_val: "principal".into(),
            db_pending_update: None,
            db_local_notice: None,

            tunnel_relay: "vps.example.com:7000".into(),
            tunnel_local: "127.0.0.1:3000".into(),
            tunnel_mode: TunnelMode::Http,
            tunnel_allowlist: "".into(),
            tunnel_trusted_proxies: "127.0.0.1/32".into(),
            tunnel_rate_rps: "20".into(),

            mc_dir: "./mc-server".into(),
            mc_jar: "paper.jar".into(),
            mc_world: "world".into(),
            mc_java_bin: "java".into(),
            mc_xms_mb: 1024,
            mc_xmx_mb: 2048,
            mc_preset: JvmPreset::AikarG1Gc,
            mc_cmd: "list".into(),
            mc_relay_addr: "vps.example.com:7000".into(),
            mc_confirm_force_kill: false,
        }
    }
}

impl Drop for UiForms {
    fn drop(&mut self) {
        self.vault_master_input.zeroize();
        self.vault_new_val.zeroize();
        self.tunnel_token_input.zeroize();
    }
}

pub fn render_api_view(
    ui: &mut egui::Ui,
    snap: &AppSnapshot,
    forms: &mut UiForms,
    tx: &mpsc::Sender<UiCommand>,
) {
    let pill = if snap.load_test_running {
        Some(("LOAD TEST RUNNING", RED_SOFT_BG, RED_SOFT_FG))
    } else if snap.api_busy {
        Some(("SENDING...", AMBER_BG, AMBER_FG))
    } else {
        Some(("READY", EMERALD_BG, EMERALD_FG))
    };
    module_top_bar(
        ui,
        "UltraPulse / Module 1",
        "API Client & Load Tester",
        pill,
    );

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_id_salt("api_method")
                .selected_text(format!("{:?}", forms.api_method).to_uppercase())
                .show_ui(ui, |ui| {
                    for m in [
                        HttpMethod::Get,
                        HttpMethod::Post,
                        HttpMethod::Put,
                        HttpMethod::Patch,
                        HttpMethod::Delete,
                    ] {
                        ui.selectable_value(
                            &mut forms.api_method,
                            m.clone(),
                            format!("{:?}", m).to_uppercase(),
                        );
                    }
                });
            ui.add(
                egui::TextEdit::singleline(&mut forms.api_url)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(440.0),
            );
            if ui
                .add_enabled(!snap.api_busy, primary_button("SEND"))
                .clicked()
            {
                let _ = tx.try_send(UiCommand::ApiSend {
                    method: forms.api_method.clone(),
                    url: forms.api_url.clone(),
                    body: forms.api_body.clone(),
                });
            }
            if ui.button("Export Redacted YAML").clicked() {
                let _ = tx.try_send(UiCommand::ApiExportRedacted {
                    url: forms.api_url.clone(),
                });
            }
        });
    });

    ui.add_space(10.0);
    card_frame().show(ui, |ui| {
        ui.label(
            RichText::new("High-Throughput Load Tester (Bounded O(1) Latency Histogram)")
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Workers:");
            ui.add(egui::DragValue::new(&mut forms.lt_concurrency).range(1..=MAX_CONCURRENCY_CAP));
            ui.label(
                RichText::new(format!("(cap {})", MAX_CONCURRENCY_CAP))
                    .color(TEXT_MUTED)
                    .small(),
            );
            ui.label("Duration (s):");
            ui.add(egui::DragValue::new(&mut forms.lt_duration_secs).range(1..=300));

            if !snap.load_test_running {
                if ui.add(primary_button("START LOAD TEST")).clicked() {
                    let _ = tx.try_send(UiCommand::ApiStartLoadTest {
                        method: forms.api_method.clone(),
                        url: forms.api_url.clone(),
                        concurrency: forms.lt_concurrency,
                        duration_secs: forms.lt_duration_secs,
                    });
                }
            } else if ui.button("STOP").clicked() {
                let _ = tx.try_send(UiCommand::ApiStopLoadTest);
            }
        });

        if let Some(ref lt) = snap.load_test_snapshot {
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                pill_badge(ui, &format!("RPS: {:.1}", lt.rps), RED_SOFT_BG, RED_SOFT_FG);
                pill_badge(ui, &format!("Total: {}", lt.total_requests), BG_ELEVATED, TEXT_PRIMARY);
                pill_badge(ui, &format!("p50: {:.1}ms", lt.latency.p50_ms), BG_ELEVATED, TEXT_PRIMARY);
                pill_badge(ui, &format!("p95: {:.1}ms", lt.latency.p95_ms), BG_ELEVATED, TEXT_PRIMARY);
                pill_badge(ui, &format!("p99: {:.1}ms", lt.latency.p99_ms), AMBER_BG, AMBER_FG);
                pill_badge(ui, &format!("Err: {:.2}%", lt.error_rate_percent), BG_ELEVATED, TEXT_MUTED);
            });
            ui.add_space(6.0);
            let pts: PlotPoints = snap.load_test_rps_history.iter().copied().collect();
            Plot::new("rps_plot")
                .height(130.0)
                .allow_drag(false)
                .allow_zoom(false)
                .show(ui, |plot_ui| {
                    plot_ui.line(Line::new(pts).color(CRIMSON).name("RPS"));
                });
        }
    });

    if let Some(ref resp) = snap.api_last_response {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            ui.horizontal(|ui| {
                pill_badge(ui, &format!("HTTP {}", resp.status), EMERALD_BG, EMERALD_FG);
                ui.label(
                    RichText::new(format!(
                        "{} • {:.1} ms • {} bytes",
                        resp.http_version, resp.duration_ms, resp.size_bytes
                    ))
                    .color(TEXT_MUTED)
                    .small(),
                );
            });
            ui.add_space(6.0);
            ScrollArea::vertical()
                .id_salt("api_resp_body")
                .max_height(180.0)
                .show(ui, |ui| {
                    ui.monospace(&resp.body);
                });
        });
    }

    if let Some(ref yaml) = snap.api_redacted_export {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Redacted YAML Export (Safe for Git)").color(AMBER_FG).strong());
            ScrollArea::vertical()
                .id_salt("api_yaml_export")
                .max_height(120.0)
                .show(ui, |ui| {
                    ui.monospace(yaml);
                });
        });
    }
}

pub fn render_ssh_view(
    ui: &mut egui::Ui,
    snap: &AppSnapshot,
    forms: &mut UiForms,
    tx: &mpsc::Sender<UiCommand>,
) {
    let pill = match &snap.ssh_connected_host {
        Some(h) => Some((h.as_str(), EMERALD_BG, EMERALD_FG)),
        None => Some(("DISCONNECTED", BG_ELEVATED, TEXT_MUTED)),
    };
    module_top_bar(
        ui,
        "UltraPulse / Module 2",
        "SSH, SFTP & Multi-VPS Telemetry",
        pill,
    );

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Host:");
            ui.add(egui::TextEdit::singleline(&mut forms.ssh_host).desired_width(130.0));
            ui.label("Port:");
            ui.add(egui::TextEdit::singleline(&mut forms.ssh_port).desired_width(45.0));
            ui.label("User:");
            ui.add(egui::TextEdit::singleline(&mut forms.ssh_user).desired_width(80.0));
            ui.label("SecretRef:");
            ui.add(egui::TextEdit::singleline(&mut forms.ssh_secret_ref_key).desired_width(140.0));

            egui::ComboBox::from_id_salt("ssh_policy")
                .selected_text(format!("{:?}", forms.ssh_policy))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut forms.ssh_policy, HostKeyPolicy::Tofu, "TOFU (known_hosts)");
                    ui.selectable_value(&mut forms.ssh_policy, HostKeyPolicy::Strict, "Strict (known_hosts)");
                });

            if snap.ssh_connected_host.is_none() {
                if ui.add(primary_button("CONNECT")).clicked() {
                    let _ = tx.try_send(UiCommand::SshConnect {
                        host: forms.ssh_host.clone(),
                        port: forms.ssh_port.parse().unwrap_or(22),
                        username: forms.ssh_user.clone(),
                        password_secret_key: forms.ssh_secret_ref_key.clone(),
                        policy: forms.ssh_policy,
                    });
                }
            } else {
                if ui.button("Probe Telemetry").clicked() {
                    let _ = tx.try_send(UiCommand::SshProbeTelemetry);
                }
                if ui.button("Disconnect").clicked() {
                    let _ = tx.try_send(UiCommand::SshDisconnect);
                }
            }
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new("Host keys verified via local known_hosts.toml (TOFU/Strict). Mismatches are blocked against MITM.")
                .small()
                .color(TEXT_MUTED),
        );
    });

    if let Some(ref t) = snap.ssh_telemetry {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                pill_badge(ui, &format!("CPU {:.1}%", t.cpu_percent), RED_SOFT_BG, RED_SOFT_FG);
                pill_badge(ui, &format!("RAM {:.1}%", t.ram_percent), BG_ELEVATED, TEXT_PRIMARY);
                pill_badge(ui, &format!("Disk {:.1}%", t.disk_percent), BG_ELEVATED, TEXT_PRIMARY);
                pill_badge(ui, &format!("Load {:.2}", t.load_1m), BG_ELEVATED, TEXT_MUTED);
                ui.label(
                    RichText::new(format!("Net RX/TX: {} / {} B", t.net_rx_bytes, t.net_tx_bytes))
                        .small()
                        .color(TEXT_MUTED),
                );
            });
        });
    }

    ui.add_space(10.0);
    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut forms.ssh_cmd)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(440.0),
            );
            if ui.add(primary_button("EXEC")).clicked() {
                let _ = tx.try_send(UiCommand::SshExec {
                    command: forms.ssh_cmd.clone(),
                });
            }
        });
        ui.add_space(6.0);
        ScrollArea::vertical()
            .id_salt("ssh_term")
            .max_height(260.0)
            .show(ui, |ui| {
                for line in &snap.ssh_terminal_lines {
                    ui.monospace(line);
                }
            });
    });
}

pub fn render_db_view(
    ui: &mut egui::Ui,
    snap: &AppSnapshot,
    forms: &mut UiForms,
    tx: &mpsc::Sender<UiCommand>,
) {
    let conn_pill = match &snap.db_connected_label {
        Some(lbl) => Some((lbl.as_str(), EMERALD_BG, EMERALD_FG)),
        None => Some(("NOT CONNECTED", BG_ELEVATED, TEXT_MUTED)),
    };
    module_top_bar(
        ui,
        "UltraPulse / Module 3",
        "Database Studio",
        conn_pill,
    );

    // 2-Row Clean Toolbar Card
    card_frame().show(ui, |ui| {
        // Row 1: Connections + Native Windows rfd OPEN FILE + OPEN .SQL
        ui.horizontal_wrapped(|ui| {
            if ui.add(primary_button("SQLite Demo (In-Memory)")).clicked() {
                forms.db_local_notice = None;
                let _ = tx.try_send(UiCommand::DbConnectSqliteMemoryDemo);
            }

            if ui.button("OPEN FILE...").clicked() {
                if let Some(picked) = rfd::FileDialog::new()
                    .set_title("Open SQLite Database")
                    .add_filter("SQLite Database", &["db", "sqlite", "sqlite3"])
                    .pick_file()
                {
                    forms.db_sqlite_path = picked.display().to_string();
                    forms.db_selected_row = None;
                    forms.db_local_notice = None;
                    let _ = tx.try_send(UiCommand::ConnectSqlitePath(picked));
                }
            }

            ui.add(
                egui::TextEdit::singleline(&mut forms.db_sqlite_path)
                    .font(egui::TextStyle::Monospace)
                    .hint_text("Path to .db / .sqlite / .sqlite3 ...")
                    .desired_width(250.0),
            );

            if ui.button("CONNECT").clicked() {
                let raw = forms.db_sqlite_path.trim();
                if raw.is_empty() {
                    forms.db_local_notice = Some("Enter a SQLite file path or click OPEN FILE.".into());
                } else {
                    forms.db_selected_row = None;
                    forms.db_local_notice = None;
                    let _ = tx.try_send(UiCommand::ConnectSqlitePath(PathBuf::from(raw)));
                }
            }

            ui.separator();

            if ui.button("OPEN .SQL").clicked() {
                if let Some(sql_file) = rfd::FileDialog::new()
                    .set_title("Load SQL Script into Editor")
                    .add_filter("SQL Script", &["sql", "txt"])
                    .pick_file()
                {
                    match std::fs::read_to_string(&sql_file) {
                        Ok(content) => {
                            forms.db_sql_editor = content;
                            forms.db_local_notice = Some(format!(
                                "Loaded SQL script: {}",
                                sql_file.file_name().unwrap_or_default().to_string_lossy()
                            ));
                        }
                        Err(e) => {
                            forms.db_local_notice = Some(format!("Failed to read .sql file: {}", e));
                        }
                    }
                }
            }
        });

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);

        // Row 2: Tables with subtle PK / NO PK pills + Streaming Export actions
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Tables:").color(TEXT_MUTED).small());
            if snap.db_schema.tables.is_empty() {
                ui.label(RichText::new("No tables loaded").color(TEXT_MUTED).small());
            } else {
                for tbl in &snap.db_schema.tables {
                    let selected = snap.db_active_table.as_deref() == Some(&tbl.name);
                    let btn_bg = if selected { CRIMSON } else { BG_ELEVATED };
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(&tbl.name).color(TEXT_PRIMARY).strong(),
                            )
                            .fill(btn_bg),
                        )
                        .clicked()
                    {
                        forms.db_selected_row = None;
                        forms.db_pending_update = None;
                        let _ = tx.try_send(UiCommand::DbSelectTable {
                            table: tbl.name.clone(),
                            page: PageSpec::default(),
                        });
                    }
                    if tbl.has_primary_key() {
                        pill_badge(ui, "PK", EMERALD_BG, EMERALD_FG);
                    } else {
                        pill_badge(ui, "NO PK", AMBER_BG, AMBER_FG);
                    }
                }
            }

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Export SQL").clicked() {
                    let _ = tx.try_send(UiCommand::DbExportCurrent { format: "sql".into() });
                }
                if ui.button("Export JSON").clicked() {
                    let _ = tx.try_send(UiCommand::DbExportCurrent { format: "json".into() });
                }
                if ui.button("Export CSV").clicked() {
                    let _ = tx.try_send(UiCommand::DbExportCurrent { format: "csv".into() });
                }
            });
        });
    });

    // Error / Notice Toast Banner
    if let Some(ref err_msg) = snap.db_error_toast {
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(RED_SOFT_BG)
            .stroke(Stroke::new(1.0_f32, CRIMSON))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.label(RichText::new(format!("Error: {}", err_msg)).color(RED_SOFT_FG).strong());
            });
    } else if let Some(ref note) = forms.db_local_notice {
        ui.add_space(6.0);
        egui::Frame::new()
            .fill(BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.label(RichText::new(note).color(TEXT_MUTED).small());
            });
    }

    // SQL Editor Card (Monospace + Autocomplete Hint)
    ui.add_space(10.0);
    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::multiline(&mut forms.db_sql_editor)
                    .font(egui::TextStyle::Monospace)
                    .desired_rows(2)
                    .desired_width(ui.available_width() - 110.0),
            );
            if ui
                .add_sized([96.0, 44.0], primary_button("RUN SQL"))
                .clicked()
            {
                let _ = tx.try_send(UiCommand::DbExecuteSql {
                    sql: forms.db_sql_editor.clone(),
                });
            }
        });
        let hints = snap
            .db_schema
            .autocomplete("", snap.db_active_table.as_deref());
        if !hints.is_empty() {
            ui.add_space(4.0);
            ui.label(
                RichText::new(format!("Schema hints: {}", hints.join(", ")))
                    .color(TEXT_MUTED)
                    .small(),
            );
        }
    });

    // Main Split Area: Left Virtualized Data Grid + Right Row Inspector & Safe Inline Edit Drawer
    ui.add_space(10.0);
    let total_w = ui.available_width();
    let grid_w = (total_w * 0.64).max(380.0);
    let drawer_w = (total_w - grid_w - 12.0).max(260.0);

    ui.horizontal_top(|ui| {
        // LEFT: Virtualized Data Grid Card
        ui.allocate_ui(egui::vec2(grid_w, 340.0), |ui| {
            card_frame().show(ui, |ui| {
                if let Some(ref res) = snap.db_result {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Result Grid — {} rows ({:.1} ms)",
                                res.rows.len(),
                                res.elapsed_ms
                            ))
                            .strong(),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if res.has_more && ui.small_button("Next >").clicked() {
                                if let Some(ref tbl) = snap.db_active_table {
                                    let next_page = PageSpec {
                                        limit: snap.db_page.limit,
                                        offset: snap.db_page.offset + snap.db_page.limit as u64,
                                    };
                                    let _ = tx.try_send(UiCommand::DbSelectTable {
                                        table: tbl.clone(),
                                        page: next_page,
                                    });
                                }
                            }
                            if snap.db_page.offset > 0 && ui.small_button("< Prev").clicked() {
                                if let Some(ref tbl) = snap.db_active_table {
                                    let prev_page = PageSpec {
                                        limit: snap.db_page.limit,
                                        offset: snap.db_page.offset.saturating_sub(snap.db_page.limit as u64),
                                    };
                                    let _ = tx.try_send(UiCommand::DbSelectTable {
                                        table: tbl.clone(),
                                        page: prev_page,
                                    });
                                }
                            }
                        });
                    });
                    ui.add_space(6.0);

                    let col_count = res.columns.len().max(1);
                    TableBuilder::new(ui)
                        .striped(true)
                        .sense(egui::Sense::click())
                        .max_scroll_height(260.0)
                        .columns(Column::remainder().at_least(95.0).resizable(true), col_count)
                        .header(30.0, |mut header| {
                            for c in &res.columns {
                                header.col(|ui| {
                                    egui::Frame::new()
                                        .fill(BG_ELEVATED)
                                        .inner_margin(Margin::symmetric(6, 4))
                                        .show(ui, |ui| {
                                            ui.label(RichText::new(c).strong().color(TEXT_PRIMARY));
                                        });
                                });
                            }
                        })
                        .body(|body| {
                            body.rows(30.0, res.rows.len(), |mut row| {
                                let row_idx = row.index();
                                let is_selected = forms.db_selected_row == Some(row_idx);
                                row.set_selected(is_selected);

                                let row_data = &res.rows[row_idx];
                                for (col_i, cell) in row_data.iter().enumerate() {
                                    row.col(|ui| {
                                        let txt = cell.to_display_string();
                                        let is_id = res
                                            .columns
                                            .get(col_i)
                                            .map(|c| c.eq_ignore_ascii_case("id"))
                                            .unwrap_or(false);
                                        if is_id {
                                            ui.monospace(RichText::new(txt).color(EMERALD_FG));
                                        } else {
                                            ui.label(txt);
                                        }
                                    });
                                }

                                if row.response().clicked() {
                                    forms.db_selected_row = Some(row_idx);
                                    if let Some(first_val) = row_data.first() {
                                        forms.db_edit_pk_val = first_val.to_display_string();
                                    }
                                    if let Some(second_col) = res.columns.get(1) {
                                        forms.db_edit_col = second_col.clone();
                                    }
                                    if let Some(second_val) = row_data.get(1) {
                                        forms.db_edit_new_val = second_val.to_display_string();
                                    }
                                }
                            });
                        });
                } else {
                    ui.label(
                        RichText::new("Connect a SQLite database (OPEN FILE or SQLite Demo) to inspect tables & run queries.")
                            .color(TEXT_MUTED),
                    );
                }
            });
        });

        // RIGHT: Row Inspector & Safe Inline Edit Drawer
        ui.allocate_ui(egui::vec2(drawer_w, 340.0), |ui| {
            card_frame().show(ui, |ui| {
                ui.label(RichText::new("Row Inspector & Safe Edit").strong().size(14.0));
                ui.separator();

                if let (Some(ref res), Some(idx)) = (&snap.db_result, forms.db_selected_row) {
                    if let Some(row_vals) = res.rows.get(idx) {
                        ScrollArea::vertical()
                            .id_salt("row_inspector_scroll")
                            .max_height(130.0)
                            .show(ui, |ui| {
                                for (col, val) in res.columns.iter().zip(row_vals.iter()) {
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(format!("{}:", col)).color(TEXT_MUTED).small());
                                        ui.monospace(val.to_display_string());
                                    });
                                }
                            });
                    }
                } else {
                    ui.label(RichText::new("Click any row in the grid to inspect its fields.").color(TEXT_MUTED).small());
                }

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);

                if let Some(ref tbl_name) = snap.db_active_table {
                    let tbl_schema = snap.db_schema.find_table(tbl_name);
                    let has_pk = tbl_schema.map(|t| t.has_primary_key()).unwrap_or(false);
                    if !has_pk {
                        pill_badge(ui, "NO PRIMARY KEY — EDIT BLOCKED", AMBER_BG, AMBER_FG);
                        ui.label(
                            RichText::new(format!(
                                "Table '{}' has no Primary Key. Parameterized inline UPDATE is disabled for safety.",
                                tbl_name
                            ))
                            .color(TEXT_MUTED)
                            .small(),
                        );
                    } else if let Some(pk_col) =
                        tbl_schema.and_then(|t| t.primary_key_columns().into_iter().next())
                    {
                        ui.label(RichText::new(format!("Edit '{}' (PK: {})", tbl_name, pk_col)).strong().small());
                        ui.horizontal(|ui| {
                            ui.label("PK =");
                            ui.add(egui::TextEdit::singleline(&mut forms.db_edit_pk_val).font(egui::TextStyle::Monospace).desired_width(60.0));
                            ui.label("Col:");
                            ui.add(egui::TextEdit::singleline(&mut forms.db_edit_col).desired_width(90.0));
                        });
                        ui.horizontal(|ui| {
                            ui.label("Val:");
                            ui.add(egui::TextEdit::singleline(&mut forms.db_edit_new_val).desired_width(140.0));
                            if ui.button("Stage").clicked() {
                                let pk_val = forms
                                    .db_edit_pk_val
                                    .parse::<i64>()
                                    .map(CellValue::Int)
                                    .unwrap_or_else(|_| CellValue::Text(forms.db_edit_pk_val.clone()));
                                forms.db_pending_update = Some(InlineUpdateRequest {
                                    table: tbl_name.clone(),
                                    pk_columns: vec![pk_col],
                                    pk_values: vec![pk_val],
                                    target_column: forms.db_edit_col.clone(),
                                    new_value: CellValue::Text(forms.db_edit_new_val.clone()),
                                });
                            }
                        });
                    }
                }

                if let Some(pending) = forms.db_pending_update.clone() {
                    ui.add_space(6.0);
                    egui::Frame::new()
                        .fill(RED_SOFT_BG)
                        .stroke(Stroke::new(1.0_f32, CRIMSON))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Confirm UPDATE '{}' SET {} = '{}'",
                                    pending.table,
                                    pending.target_column,
                                    pending.new_value.to_display_string()
                                ))
                                .color(TEXT_PRIMARY)
                                .small()
                                .strong(),
                            );
                            ui.horizontal(|ui| {
                                if ui.add(primary_button("CONFIRM")).clicked() {
                                    let _ = tx.try_send(UiCommand::DbConfirmInlineUpdate(pending));
                                    forms.db_pending_update = None;
                                }
                                if ui.button("Cancel").clicked() {
                                    forms.db_pending_update = None;
                                }
                            });
                        });
                }
            });
        });
    });

    if let Some(ref preview) = snap.db_export_preview {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Streaming Export Preview").strong().small().color(TEXT_MUTED));
            ScrollArea::vertical()
                .id_salt("db_export_prev")
                .max_height(100.0)
                .show(ui, |ui| {
                    ui.monospace(preview);
                });
        });
    }
}

pub fn render_tunnel_view(
    ui: &mut egui::Ui,
    snap: &AppSnapshot,
    forms: &mut UiForms,
    tx: &mpsc::Sender<UiCommand>,
) {
    let pill = if snap.tunnel_active {
        Some(("TUNNEL ACTIVE", EMERALD_BG, EMERALD_FG))
    } else {
        Some(("IDLE", BG_ELEVATED, TEXT_MUTED))
    };
    module_top_bar(
        ui,
        "UltraPulse / Module 4",
        "Self-Hosted Web & TCP Tunnel",
        pill,
    );

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label("Relay:");
            ui.add(egui::TextEdit::singleline(&mut forms.tunnel_relay).desired_width(160.0));
            ui.label("Local:");
            ui.add(egui::TextEdit::singleline(&mut forms.tunnel_local).desired_width(130.0));
            egui::ComboBox::from_id_salt("tunnel_mode")
                .selected_text(format!("{:?}", forms.tunnel_mode))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut forms.tunnel_mode, TunnelMode::Http, "HTTP (Inspector + Guardrails)");
                    ui.selectable_value(&mut forms.tunnel_mode, TunnelMode::RawTcp, "RawTCP (Minecraft 25565)");
                });
        });
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("CIDR Allowlist:");
            ui.add(egui::TextEdit::singleline(&mut forms.tunnel_allowlist).desired_width(150.0));
            ui.label("Trusted Proxies:");
            ui.add(egui::TextEdit::singleline(&mut forms.tunnel_trusted_proxies).desired_width(130.0));
            ui.label("Rate RPS:");
            ui.add(egui::TextEdit::singleline(&mut forms.tunnel_rate_rps).desired_width(45.0));
            ui.label("Token:");
            ui.add(
                egui::TextEdit::singleline(&mut forms.tunnel_token_input)
                    .password(true)
                    .desired_width(130.0),
            );

            if !snap.tunnel_active {
                if ui.add(primary_button("START TUNNEL")).clicked() {
                    let allowlist: Vec<String> = forms
                        .tunnel_allowlist
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let trusted: Vec<String> = forms
                        .tunnel_trusted_proxies
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    let token = std::mem::take(&mut forms.tunnel_token_input);
                    let _ = tx.try_send(UiCommand::TunnelStart {
                        profile: TunnelProfile {
                            id: "tunnel-1".into(),
                            name: "UltraPulse Tunnel".into(),
                            relay_addr: forms.tunnel_relay.clone(),
                            local_target: forms.tunnel_local.clone(),
                            mode: forms.tunnel_mode,
                            allowlist_cidrs: allowlist,
                            trusted_proxy_cidrs: trusted,
                            basic_auth: None,
                            rate_limit_rps: forms.tunnel_rate_rps.parse().ok(),
                        },
                        auth_token: token,
                    });
                }
            } else if ui.button("Stop Tunnel").clicked() {
                let _ = tx.try_send(UiCommand::TunnelStop);
            }
        });
    });

    ui.add_space(10.0);
    card_frame().show(ui, |ui| {
        ui.label(
            RichText::new(format!(
                "Live HTTP Inspector ({} captured — sensitive headers redacted)",
                snap.tunnel_captures.len()
            ))
            .strong(),
        );
        ui.add_space(6.0);
        ScrollArea::vertical()
            .id_salt("tunnel_cap")
            .max_height(240.0)
            .show(ui, |ui| {
                if snap.tunnel_captures.is_empty() {
                    ui.label(
                        RichText::new("No HTTP traffic captured yet. Authorization, Cookie, and X-Api-Key headers are masked automatically.")
                            .color(TEXT_MUTED),
                    );
                }
                for cap in &snap.tunnel_captures {
                    ui.horizontal(|ui| {
                        ui.monospace(format!(
                            "[{}] {} {} -> {} ({}ms) ip={}",
                            cap.timestamp, cap.method, cap.path, cap.status, cap.duration_ms, cap.client_ip
                        ));
                        if ui.small_button("Replay").clicked() {
                            let _ = tx.try_send(UiCommand::TunnelReplay {
                                capture_id: cap.id.clone(),
                                local_target: forms.tunnel_local.clone(),
                            });
                        }
                    });
                }
            });
    });
}

pub fn render_mc_view(
    ui: &mut egui::Ui,
    snap: &AppSnapshot,
    forms: &mut UiForms,
    tx: &mpsc::Sender<UiCommand>,
) {
    let pill = if snap.mc_running {
        Some(("RUNNING", EMERALD_BG, EMERALD_FG))
    } else {
        Some(("STOPPED", BG_ELEVATED, TEXT_MUTED))
    };
    module_top_bar(
        ui,
        "UltraPulse / Module 5",
        "Minecraft Java Server Manager",
        pill,
    );

    let max_safe = JvmProfile::max_safe_xmx_mb(snap.host_ram_mb);
    let ram_ok = forms.mc_xmx_mb <= max_safe && forms.mc_xmx_mb >= forms.mc_xms_mb;

    card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(format!(
                "Host RAM: {} MB • Safe -Xmx Cap: {} MB",
                snap.host_ram_mb, max_safe
            ));
            if ram_ok {
                pill_badge(ui, "HEADROOM OK", EMERALD_BG, EMERALD_FG);
            } else {
                pill_badge(ui, "EXCEEDS HEADROOM", RED_SOFT_BG, RED_SOFT_FG);
            }
            if snap.mc_circuit_breaker_tripped {
                pill_badge(
                    ui,
                    &format!("CIRCUIT BREAKER TRIPPED ({} crashes)", snap.mc_crashes_in_window),
                    RED_SOFT_BG,
                    RED_SOFT_FG,
                );
            } else {
                pill_badge(ui, "AUTO-RESTART GUARD: ARMED", EMERALD_BG, EMERALD_FG);
            }
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Server Dir:");
            ui.add(egui::TextEdit::singleline(&mut forms.mc_dir).desired_width(160.0));
            ui.label("JAR:");
            ui.add(egui::TextEdit::singleline(&mut forms.mc_jar).desired_width(100.0));
            ui.label("-Xms:");
            ui.add(egui::DragValue::new(&mut forms.mc_xms_mb).range(512..=32768));
            ui.label("-Xmx:");
            ui.add(egui::DragValue::new(&mut forms.mc_xmx_mb).range(512..=32768));
            egui::ComboBox::from_id_salt("mc_preset")
                .selected_text(format!("{:?}", forms.mc_preset))
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut forms.mc_preset, JvmPreset::AikarG1Gc, "Aikar G1GC");
                    ui.selectable_value(&mut forms.mc_preset, JvmPreset::Zgc, "Generational ZGC");
                    ui.selectable_value(&mut forms.mc_preset, JvmPreset::Standard, "Standard");
                });
        });

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button("Accept EULA").clicked() {
                let _ = tx.try_send(UiCommand::McAcceptEula {
                    server_dir: PathBuf::from(&forms.mc_dir),
                });
            }
            if !snap.mc_running {
                if ui
                    .add_enabled(ram_ok, primary_button("START SERVER"))
                    .clicked()
                {
                    let _ = tx.try_send(UiCommand::McStart {
                        server_dir: PathBuf::from(&forms.mc_dir),
                        server_jar: forms.mc_jar.clone(),
                        jvm: JvmProfile {
                            java_executable: PathBuf::from(&forms.mc_java_bin),
                            xms_mb: forms.mc_xms_mb,
                            xmx_mb: forms.mc_xmx_mb,
                            preset: forms.mc_preset,
                            extra_args: vec![],
                        },
                    });
                }
            } else {
                if ui
                    .add(egui::Button::new(RichText::new("Graceful Stop (`stop`)").color(Color32::WHITE).strong()).fill(EMERALD_BG))
                    .clicked()
                {
                    let _ = tx.try_send(UiCommand::McGracefulStop);
                }
                if ui.button("Force Kill...").clicked() {
                    forms.mc_confirm_force_kill = true;
                }
            }
            if ui.button("Backup World ZIP").clicked() {
                let _ = tx.try_send(UiCommand::McBackupWorld {
                    server_dir: PathBuf::from(&forms.mc_dir),
                    world_name: forms.mc_world.clone(),
                });
            }
            if ui.button("1-Click RawTcp Tunnel (25565)").clicked() {
                let _ = tx.try_send(UiCommand::McPrepareTunnelBinding {
                    server_dir: PathBuf::from(&forms.mc_dir),
                    server_name: "Local SMP".into(),
                    relay_addr: forms.mc_relay_addr.clone(),
                });
            }
        });
    });

    if forms.mc_confirm_force_kill {
        ui.add_space(8.0);
        egui::Frame::new()
            .fill(RED_SOFT_BG)
            .stroke(Stroke::new(1.5_f32, CRIMSON))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(12.0)
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("WARNING: Force Kill skips world flush and may corrupt chunks! Prefer Graceful Stop.")
                            .color(TEXT_PRIMARY)
                            .strong(),
                    );
                    if ui.add(primary_button("CONFIRM FORCE KILL")).clicked() {
                        let _ = tx.try_send(UiCommand::McForceKill);
                        forms.mc_confirm_force_kill = false;
                    }
                    if ui.button("Cancel").clicked() {
                        forms.mc_confirm_force_kill = false;
                    }
                });
            });
    }

    if !snap.mc_advisories.is_empty() {
        ui.add_space(10.0);
        card_frame().show(ui, |ui| {
            ui.label(RichText::new("Exposure Advisories (RawTcp Port 25565)").strong());
            ui.add_space(4.0);
            for adv in &snap.mc_advisories {
                let (bg, fg) = match adv.severity.as_str() {
                    "HIGH" => (RED_SOFT_BG, RED_SOFT_FG),
                    "WARN" => (AMBER_BG, AMBER_FG),
                    _ => (BG_ELEVATED, TEXT_MUTED),
                };
                ui.horizontal_wrapped(|ui| {
                    pill_badge(ui, &adv.severity, bg, fg);
                    ui.label(RichText::new(&adv.title).strong().small());
                    ui.label(RichText::new(&adv.detail).color(TEXT_MUTED).small());
                });
            }
        });
    }

    ui.add_space(10.0);
    card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut forms.mc_cmd)
                    .font(egui::TextStyle::Monospace)
                    .desired_width(360.0),
            );
            if ui.button("Send Command").clicked() {
                let _ = tx.try_send(UiCommand::McSendCommand {
                    cmd: forms.mc_cmd.clone(),
                });
            }
            ui.label(
                RichText::new(format!(
                    "Online ({}): {}",
                    snap.mc_online_players.len(),
                    snap.mc_online_players.join(", ")
                ))
                .small()
                .color(TEXT_MUTED),
            );
        });
        ui.add_space(6.0);
        ScrollArea::vertical()
            .id_salt("mc_console")
            .max_height(180.0)
            .show(ui, |ui| {
                for line in &snap.mc_console_lines {
                    ui.monospace(line);
                }
            });
    });
}
