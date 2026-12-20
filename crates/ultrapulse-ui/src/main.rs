#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod state;
mod theme;
mod views;

use anyhow::Result;
use backend::spawn_backend_worker;
use eframe::egui;
use parking_lot::RwLock;
use state::{ActiveTab, AppSnapshot, UiCommand};
use std::sync::Arc;
use theme::{
    apply_tactical_theme, pill_badge, primary_button, BG_CANVAS, BG_CARD, BORDER_SUBTLE, CRIMSON,
    EMERALD_BG, EMERALD_FG, RED_SOFT_BG, RED_SOFT_FG, TEXT_MUTED, TEXT_PRIMARY,
};
use tokio::sync::mpsc;
use ultrapulse_core::WorkspaceStore;
use ultrapulse_mc::JvmProfile;
use views::{
    render_api_view, render_db_view, render_mc_view, render_ssh_view, render_tunnel_view, UiForms,
};

struct UltraPulseApp {
    _runtime: tokio::runtime::Runtime,
    cmd_tx: mpsc::Sender<UiCommand>,
    snapshot: Arc<RwLock<AppSnapshot>>,
    active_tab: ActiveTab,
    forms: UiForms,
}

impl UltraPulseApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Result<Self> {
        apply_tactical_theme(&cc.egui_ctx);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(4)
            .build()?;

        let store = WorkspaceStore::default_workspace()?;
        let host_ram_mb = JvmProfile::detect_host_ram_mb();
        let snapshot = Arc::new(RwLock::new(AppSnapshot::new(
            store.root().display().to_string(),
            host_ram_mb,
        )));

        let cmd_tx = spawn_backend_worker(&rt, store, snapshot.clone(), cc.egui_ctx.clone());

        Ok(Self {
            _runtime: rt,
            cmd_tx,
            snapshot,
            active_tab: ActiveTab::Database,
            forms: UiForms::default(),
        })
    }
}

impl eframe::App for UltraPulseApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        let snap = self.snapshot.read();

        // Left Tactical Slate Sidebar
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(230.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_CARD)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(14.0),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    egui::Frame::new()
                        .fill(CRIMSON)
                        .corner_radius(egui::CornerRadius::same(6))
                        .inner_margin(egui::Margin::symmetric(9, 5))
                        .show(ui, |ui| {
                            ui.label(
                                egui::RichText::new("UP")
                                    .strong()
                                    .size(15.0)
                                    .color(egui::Color32::WHITE),
                            );
                        });
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new("UltraPulse")
                                .strong()
                                .size(17.0)
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(
                            egui::RichText::new("Native Rust Developer Suite")
                                .small()
                                .color(TEXT_MUTED),
                        );
                    });
                });

                ui.add_space(14.0);
                ui.label(egui::RichText::new("MODULES").small().color(TEXT_MUTED));
                ui.add_space(4.0);

                for (tab, label) in [
                    (ActiveTab::Api, "API & Load Tester"),
                    (ActiveTab::Ssh, "SSH / SFTP / VPS"),
                    (ActiveTab::Database, "Database Studio"),
                    (ActiveTab::Tunnel, "Web & TCP Tunnel"),
                    (ActiveTab::Minecraft, "Minecraft Manager"),
                ] {
                    let active = self.active_tab == tab;
                    let btn = egui::Button::new(
                        egui::RichText::new(label)
                            .strong()
                            .color(if active { egui::Color32::WHITE } else { TEXT_PRIMARY }),
                    )
                    .min_size(egui::vec2(200.0, 34.0))
                    .corner_radius(egui::CornerRadius::same(6))
                    .fill(if active {
                        CRIMSON
                    } else {
                        egui::Color32::TRANSPARENT
                    });
                    if ui.add(btn).clicked() {
                        self.active_tab = tab;
                    }
                }

                ui.add_space(16.0);
                ui.separator();
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("LOCAL VAULT").small().color(TEXT_MUTED));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if snap.vault_unlocked {
                            pill_badge(
                                ui,
                                &format!("UNLOCKED ({})", snap.vault_keys.len()),
                                EMERALD_BG,
                                EMERALD_FG,
                            );
                        } else {
                            pill_badge(ui, "LOCKED", RED_SOFT_BG, RED_SOFT_FG);
                        }
                    });
                });

                ui.add_space(6.0);
                if snap.vault_unlocked {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.forms.vault_new_key)
                            .hint_text("secret key (e.g. ssh.vps1.pass)"),
                    );
                    ui.add(
                        egui::TextEdit::singleline(&mut self.forms.vault_new_val)
                            .password(true)
                            .hint_text("value (zeroized on save)"),
                    );
                    ui.horizontal(|ui| {
                        if ui.add(primary_button("Save")).clicked()
                            && !self.forms.vault_new_key.trim().is_empty()
                        {
                            let key = std::mem::take(&mut self.forms.vault_new_key);
                            let val = std::mem::take(&mut self.forms.vault_new_val);
                            let _ = self.cmd_tx.try_send(UiCommand::VaultSetSecret { key, value: val });
                        }
                        if ui.button("Lock").clicked() {
                            let _ = self.cmd_tx.try_send(UiCommand::VaultLock);
                        }
                    });
                } else {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.forms.vault_master_input)
                            .password(true)
                            .hint_text("Master password"),
                    );
                    if ui
                        .add_sized([200.0, 30.0], primary_button("Unlock Vault"))
                        .clicked()
                        && !self.forms.vault_master_input.is_empty()
                    {
                        let pass = std::mem::take(&mut self.forms.vault_master_input);
                        let _ = self
                            .cmd_tx
                            .try_send(UiCommand::VaultUnlock { master_password: pass });
                    }
                }
            });

        // Footer Status Bar with thin top divider
        egui::TopBottomPanel::bottom("status_bar")
            .exact_height(30.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_CARD)
                    .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .inner_margin(egui::Margin::symmetric(14, 4)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    let conn_text = snap
                        .db_connected_label
                        .as_deref()
                        .or(snap.ssh_connected_host.as_deref())
                        .unwrap_or("Idle");
                    ui.label(egui::RichText::new(conn_text).small().strong().color(TEXT_PRIMARY));
                    ui.separator();
                    if let Some(ref res) = snap.db_result {
                        ui.label(
                            egui::RichText::new(format!(
                                "{} rows • {:.1} ms",
                                res.rows.len(),
                                snap.db_last_query_ms
                            ))
                            .small()
                            .color(TEXT_MUTED),
                        );
                        ui.separator();
                    }
                    ui.label(egui::RichText::new(&snap.status_banner).small().color(TEXT_MUTED));

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("RAM: {} MB", snap.host_ram_mb))
                                .small()
                                .color(TEXT_MUTED),
                        );
                        ui.separator();
                        if snap.vault_unlocked {
                            pill_badge(ui, "VAULT OPEN", EMERALD_BG, EMERALD_FG);
                        } else {
                            pill_badge(ui, "VAULT LOCKED", RED_SOFT_BG, RED_SOFT_FG);
                        }
                    });
                });
            });

        // Main Canvas Panel (#0E1117)
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_CANVAS).inner_margin(16.0))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match self.active_tab {
                    ActiveTab::Api => render_api_view(ui, &snap, &mut self.forms, &self.cmd_tx),
                    ActiveTab::Ssh => render_ssh_view(ui, &snap, &mut self.forms, &self.cmd_tx),
                    ActiveTab::Database => render_db_view(ui, &snap, &mut self.forms, &self.cmd_tx),
                    ActiveTab::Tunnel => render_tunnel_view(ui, &snap, &mut self.forms, &self.cmd_tx),
                    ActiveTab::Minecraft => render_mc_view(ui, &snap, &mut self.forms, &self.cmd_tx),
                });
            });
    }
}

fn main() -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1280.0, 780.0])
            .with_min_inner_size([1000.0, 640.0])
            .with_title("UltraPulse — Native Rust Developer Super App"),
        ..Default::default()
    };

    eframe::run_native(
        "UltraPulse",
        options,
        Box::new(|cc| match UltraPulseApp::new(cc) {
            Ok(app) => Ok(Box::new(app)),
            Err(err) => Err(err.into()),
        }),
    )
    .map_err(|e| anyhow::anyhow!("eframe error: {}", e))
}
