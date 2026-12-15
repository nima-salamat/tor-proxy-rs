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
            visuals.panel_fill = Color32::from_rgb(15, 19, 27);
            visuals.window_fill = Color32::from_rgb(22, 28, 39);
            visuals.extreme_bg_color = Color32::from_rgb(10, 13, 19);
            visuals.faint_bg_color = Color32::from_rgb(27, 34, 47);
            visuals.selection.bg_fill = Color32::from_rgb(43, 62, 91);
            visuals.hyperlink_color = Color32::from_rgb(133, 178, 255);
        }
    }

    visuals.warn_fg_color = Color32::from_rgb(236, 181, 91);
    visuals.error_fg_color = Color32::from_rgb(238, 106, 112);
    ctx.set_visuals(visuals);
}
