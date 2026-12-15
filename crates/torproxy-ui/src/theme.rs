use eframe::egui;
use torproxy_core::ThemeMode;

pub fn apply(ctx: &egui::Context, mode: ThemeMode) {
    match mode {
        ThemeMode::Light => ctx.set_visuals(egui::Visuals::light()),
        ThemeMode::Dark | ThemeMode::System => ctx.set_visuals(egui::Visuals::dark()),
    }
}
