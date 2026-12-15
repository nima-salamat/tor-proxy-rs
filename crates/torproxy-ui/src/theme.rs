use eframe::egui::{self, Color32};
use torproxy_core::ThemeMode;

pub fn apply(ctx: &egui::Context, mode: ThemeMode) {
    let mut visuals = match mode {
        ThemeMode::Light => egui::Visuals::light(),
        ThemeMode::Dark | ThemeMode::System => egui::Visuals::dark(),
    };

    match mode {
        ThemeMode::Light => {
            visuals.panel_fill = Color32::from_rgb(246, 248, 251);
            visuals.window_fill = Color32::from_rgb(255, 255, 255);
            visuals.extreme_bg_color = Color32::from_rgb(255, 255, 255);
            visuals.faint_bg_color = Color32::from_rgb(239, 242, 247);
            visuals.selection.bg_fill = Color32::from_rgb(216, 228, 249);
            visuals.hyperlink_color = Color32::from_rgb(45, 98, 184);
        }
        ThemeMode::Dark | ThemeMode::System => {
            visuals.panel_fill = Color32::from_rgb(25, 26, 28);
            visuals.window_fill = Color32::from_rgb(32, 33, 35);
            visuals.extreme_bg_color = Color32::from_rgb(19, 20, 22);
            visuals.faint_bg_color = Color32::from_rgb(39, 41, 44);
            visuals.selection.bg_fill = Color32::from_rgb(69, 82, 158);
            visuals.hyperlink_color = Color32::from_rgb(148, 157, 255);
            visuals.widgets.noninteractive.bg_fill = Color32::from_rgb(36, 38, 41);
            visuals.widgets.noninteractive.bg_stroke.color = Color32::from_rgb(50, 52, 56);
            visuals.widgets.inactive.bg_fill = Color32::from_rgb(43, 45, 49);
            visuals.widgets.hovered.bg_fill = Color32::from_rgb(58, 61, 68);
            visuals.widgets.active.bg_fill = Color32::from_rgb(67, 78, 145);
        }
    }

    visuals.warn_fg_color = Color32::from_rgb(236, 181, 91);
    visuals.error_fg_color = Color32::from_rgb(238, 106, 112);
    ctx.set_visuals(visuals);
}
