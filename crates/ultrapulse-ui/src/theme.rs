use egui::{Color32, CornerRadius, Margin, RichText, Stroke, Style, Visuals};

// Tactical Slate & Crimson Color Hierarchy
pub const BG_CANVAS: Color32 = Color32::from_rgb(14, 17, 23); // #0E1117
pub const BG_CARD: Color32 = Color32::from_rgb(21, 26, 35); // #151A23
pub const BG_ELEVATED: Color32 = Color32::from_rgb(27, 34, 48); // #1B2230
pub const BORDER_SUBTLE: Color32 = Color32::from_rgb(38, 47, 61); // #262F3D

pub const CRIMSON: Color32 = Color32::from_rgb(225, 29, 72); // #E11D48
pub const CRIMSON_HOVER: Color32 = Color32::from_rgb(244, 63, 94); // #F43F5E
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(248, 250, 252); // #F8FAFC
pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184); // #94A3B8

// Subtle Pill Colors
pub const EMERALD_BG: Color32 = Color32::from_rgb(12, 54, 43);
pub const EMERALD_FG: Color32 = Color32::from_rgb(52, 211, 153);
pub const AMBER_BG: Color32 = Color32::from_rgb(66, 39, 10);
pub const AMBER_FG: Color32 = Color32::from_rgb(251, 191, 36);
pub const RED_SOFT_BG: Color32 = Color32::from_rgb(68, 15, 30);
pub const RED_SOFT_FG: Color32 = Color32::from_rgb(251, 113, 133);

pub fn apply_tactical_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_CANVAS;
    visuals.panel_fill = BG_CANVAS;
    visuals.faint_bg_color = Color32::from_rgb(18, 22, 30); // subtle zebra stripe
    visuals.extreme_bg_color = BG_ELEVATED;
    visuals.selection.bg_fill = Color32::from_rgb(110, 22, 46);
    visuals.selection.stroke = Stroke::new(1.0_f32, CRIMSON_HOVER);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);

    visuals.widgets.hovered.bg_fill = Color32::from_rgb(35, 44, 62);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, CRIMSON_HOVER);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);

    visuals.widgets.active.bg_fill = CRIMSON;
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, CRIMSON_HOVER);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);

    let mut style = Style::default();
    style.visuals = visuals;
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    style.spacing.window_margin = Margin::same(14);
    ctx.set_style(style);
}

pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .corner_radius(CornerRadius::same(8))
        .inner_margin(Margin::same(14))
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, bg: Color32, fg: Color32) {
    egui::Frame::new()
        .fill(bg)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::symmetric(8, 2))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).strong().size(11.0));
        });
}

/// Thin modern top bar replacing heavy solid red banner headers.
pub fn module_top_bar(
    ui: &mut egui::Ui,
    breadcrumb: &str,
    title: &str,
    status_pill: Option<(&str, Color32, Color32)>,
) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new(breadcrumb).color(TEXT_MUTED).size(11.0));
            ui.label(RichText::new(title).color(TEXT_PRIMARY).strong().size(19.0));
        });
        if let Some((label, bg, fg)) = status_pill {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                pill_badge(ui, label, bg, fg);
            });
        }
    });
    ui.add_space(4.0);
    ui.separator();
    ui.add_space(6.0);
}

pub fn primary_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).color(TEXT_PRIMARY).strong())
        .fill(CRIMSON)
        .corner_radius(CornerRadius::same(6))
}
