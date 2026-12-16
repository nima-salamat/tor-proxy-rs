use eframe::egui::{self, Color32};
use torproxy_core::ThemeMode;

pub fn apply(ctx: &egui::Context, mode: ThemeMode) {
    let mut visuals = match mode {
        ThemeMode::Light => egui::Visuals::light(),
        ThemeMode::Dark | ThemeMode::System => egui::Visuals::dark(),
    };

    match mode {
        ThemeMode::Light => {
            visuals.panel_fill = Color32::from_rgb(244, 247, 252);
            visuals.window_fill = Color32::from_rgb(255, 255, 255);
            visuals.extreme_bg_color = Color32::from_rgb(250, 251, 254);
            visuals.faint_bg_color = Color32::from_rgb(237, 241, 248);
            visuals.code_bg_color = Color32::from_rgb(238, 242, 249);
            visuals.selection.bg_fill = Color32::from_rgb(220, 231, 250);
            visuals.selection.stroke = egui::Stroke::new(1.0, Color32::from_rgb(68, 112, 202));
            visuals.hyperlink_color = Color32::from_rgb(45, 98, 184);
            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(249, 250, 253);
            visuals.widgets.inactive.bg_fill = Color32::from_rgb(242, 245, 250);
            visuals.widgets.hovered.bg_fill = Color32::from_rgb(231, 238, 250);
            visuals.widgets.active.bg_fill = Color32::from_rgb(216, 228, 249);
        }
        ThemeMode::Dark | ThemeMode::System => {
            visuals.panel_fill = Color32::from_rgb(21, 23, 28);
            visuals.window_fill = Color32::from_rgb(29, 32, 39);
            visuals.extreme_bg_color = Color32::from_rgb(15, 17, 21);
            visuals.faint_bg_color = Color32::from_rgb(34, 38, 47);
            visuals.code_bg_color = Color32::from_rgb(24, 27, 34);
            visuals.selection.bg_fill = Color32::from_rgb(57, 73, 126);
            visuals.selection.stroke = egui::Stroke::new(1.0, Color32::from_rgb(128, 157, 240));
            visuals.hyperlink_color = Color32::from_rgb(157, 177, 255);
            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(29, 32, 39);
            visuals.widgets.inactive.bg_fill = Color32::from_rgb(38, 42, 52);
            visuals.widgets.hovered.bg_fill = Color32::from_rgb(50, 57, 72);
            visuals.widgets.active.bg_fill = Color32::from_rgb(65, 80, 132);
        }
    }

    let border = match mode {
        ThemeMode::Light => Color32::from_rgb(220, 226, 237),
        ThemeMode::Dark | ThemeMode::System => Color32::from_rgb(52, 58, 72),
    };
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0, border);
    visuals.widgets.inactive.bg_stroke = egui::Stroke::new(1.0, border);
    visuals.widgets.hovered.bg_stroke = egui::Stroke::new(1.0, Color32::from_rgb(111, 143, 220));
    visuals.widgets.active.bg_stroke = egui::Stroke::new(1.0, Color32::from_rgb(132, 160, 235));
    visuals.warn_fg_color = Color32::from_rgb(236, 181, 91);
    visuals.error_fg_color = Color32::from_rgb(238, 106, 112);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 9.0);
    style.spacing.button_padding = egui::vec2(12.0, 8.0);
    style.spacing.interact_size = egui::vec2(40.0, 34.0);
    style.spacing.indent = 18.0;
    ctx.set_style(style);
    ctx.set_visuals(visuals);
}
