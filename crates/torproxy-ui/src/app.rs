use eframe::egui::{self, Align, Color32, Layout, RichText, Vec2};
use torproxy_core::{AppConfig, AppSnapshot, ConnectionState, ThemeMode};

use crate::theme;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
    CustomTor,
    DeveloperTor,
    Bridges,
    OnionServices,
    Privacy,
    Bundles,
    Tunnel,
    Settings,
}

impl Page {
    const ALL: [Self; 9] = [
        Self::Home,
        Self::CustomTor,
        Self::DeveloperTor,
        Self::Bridges,
        Self::OnionServices,
        Self::Privacy,
        Self::Bundles,
        Self::Tunnel,
        Self::Settings,
    ];

    fn title(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::CustomTor => "Custom Tor",
            Self::DeveloperTor => "Developer Tor",
            Self::Bridges => "Bridges",
            Self::OnionServices => "Onion Services",
            Self::Privacy => "Privacy",
            Self::Bundles => "Tor Bundles",
            Self::Tunnel => "System Tunnel",
            Self::Settings => "Settings",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Home => "Connection overview and local proxy endpoints.",
            Self::CustomTor => "Independent Tor profiles with isolated data directories.",
            Self::DeveloperTor => "A separate Tor runtime for Onion Service hosting.",
            Self::Bridges => "Configure obfs4, Snowflake, WebTunnel, and meek bridges.",
            Self::OnionServices => "Publish loopback TCP services as v3 Onion Services.",
            Self::Privacy => "Blocked hosts, direct exclusions, and application policies.",
            Self::Bundles => "Install and verify Tor Expert Bundles.",
            Self::Tunnel => "Manage the optional sing-box TCP-only system tunnel.",
            Self::Settings => "Application, Tor, proxy, appearance, and platform settings.",
        }
    }
}

pub struct TorProxyApp {
    config: AppConfig,
    snapshot: AppSnapshot,
    page: Page,
}

impl TorProxyApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let config = AppConfig::default();
        theme::apply(&cc.egui_ctx, config.theme);

        Self {
            config,
            snapshot: AppSnapshot {
                connection: ConnectionState::Stopped,
                ..AppSnapshot::default()
            },
            page: Page::Home,
        }
    }

    fn render_navigation(&mut self, ui: &mut egui::Ui) {
        ui.heading(RichText::new("TorProxy").size(24.0).strong());
        ui.label(
            RichText::new("NATIVE RUST EDITION")
                .small()
                .color(Color32::from_rgb(115, 155, 205)),
        );
        ui.add_space(18.0);

        for page in Page::ALL {
            if ui
                .selectable_label(self.page == page, page.title())
                .clicked()
            {
                self.page = page;
            }
        }

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.separator();
            ui.label(
                RichText::new("Version 0.1.0 · early development")
                    .small()
                    .weak(),
            );
            ui.label(RichText::new("English-only interface").small().weak());
        });
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.heading(self.page.title());
                ui.label(
                    RichText::new(self.page.description()).color(ui.visuals().weak_text_color()),
                );
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let theme_label = match self.config.theme {
                    ThemeMode::Dark => "Dark",
                    ThemeMode::Light => "Light",
                    ThemeMode::System => "System",
                };

                if ui.button(format!("Theme: {theme_label}")).clicked() {
                    self.config.theme = match self.config.theme {
                        ThemeMode::Dark | ThemeMode::System => ThemeMode::Light,
                        ThemeMode::Light => ThemeMode::Dark,
                    };
                    theme::apply(ui.ctx(), self.config.theme);
                }

                ui.label(
                    RichText::new("RUST REWRITE")
                        .small()
                        .strong()
                        .color(Color32::from_rgb(115, 155, 205)),
                );
            });
        });
        ui.add_space(10.0);
        ui.separator();
    }

    fn render_home(&self, ui: &mut egui::Ui) {
        ui.add_space(8.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("MAIN TOR CONNECTION").small().weak().strong());
                    ui.add_space(4.0);
                    ui.heading(self.snapshot.connection.label());
                    ui.label(
                        RichText::new(
                            "Runtime integration is not implemented. This is not a live Tor status.",
                        )
                        .color(Color32::from_rgb(220, 170, 90)),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled(false, egui::Button::new("Connect"));
                    ui.add_enabled(false, egui::Button::new("Disconnect"));
                });
            });

            ui.add_space(8.0);
            ui.label(
                RichText::new(
                    "Controls stay disabled until process ownership, ControlPort authentication, readiness verification, and safe shutdown are implemented.",
                )
                .small()
                .weak(),
            );
        });

        ui.add_space(12.0);
        ui.columns(3, |columns| {
            metric_card(&mut columns[0], "SOCKS5 ENDPOINT", "Not assigned");
            metric_card(&mut columns[1], "HTTP PROXY", "Not running");
            metric_card(&mut columns[2], "ACTIVE CONNECTIONS", "—");
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Runtime readiness");
            readiness_row(ui, "Tor process supervisor");
            readiness_row(ui, "Authenticated ControlPort");
            readiness_row(ui, "SOCKS gateway and health checks");
            readiness_row(ui, "HTTP CONNECT proxy");
            readiness_row(ui, "Safe disconnect and process reconciliation");
        });
    }

    fn render_settings(&self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Implementation status");
            ui.label("The UI is intentionally not connected to a simulated backend.");
            ui.label(
                "System integration will be enabled only after its runtime and safety tests exist.",
            );
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Configuration defaults");
            ui.label(format!(
                "Primary Tor instances: {}",
                self.config.primary_tor_instances
            ));
            ui.label(format!(
                "Automatic system proxy management: {}",
                yes_no(self.config.manage_system_proxy_automatically)
            ));
            ui.label(format!(
                "HTTP proxy enabled: {}",
                yes_no(self.config.http_proxy_enabled)
            ));
            ui.label(format!(
                "Default listener bind address: {}",
                self.snapshot.endpoints.bind_address
            ));
        });
    }

    fn render_placeholder(&self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Not implemented yet");
            ui.label(
                "This page is part of the target feature set. Its controls will be enabled only after the corresponding Rust service and acceptance tests exist.",
            );
        });
    }
}

impl eframe::App for TorProxyApp {
    fn ui(&mut self, root_ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        root_ui.spacing_mut().item_spacing = Vec2::new(10.0, 10.0);

        egui::CentralPanel::default().show(root_ui.ctx(), |ui| {
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    Vec2::new(205.0, ui.available_height()),
                    Layout::top_down(Align::Min),
                    |ui| self.render_navigation(ui),
                );

                ui.separator();

                ui.vertical(|ui| {
                    self.render_header(ui);

                    egui::ScrollArea::vertical().show(ui, |ui| match self.page {
                        Page::Home => self.render_home(ui),
                        Page::Settings => self.render_settings(ui),
                        _ => self.render_placeholder(ui),
                    });
                });
            });
        });
    }
}

fn metric_card(ui: &mut egui::Ui, title: &str, value: &str) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_height(76.0);
        ui.label(RichText::new(title).small().weak().strong());
        ui.add_space(6.0);
        ui.heading(value);
    });
}

fn readiness_row(ui: &mut egui::Ui, title: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("○").color(ui.visuals().weak_text_color()));
        ui.label(title);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new("NOT IMPLEMENTED")
                    .small()
                    .color(ui.visuals().weak_text_color()),
            );
        });
    });
}

fn yes_no(value: bool) -> &'static str {
    if value { "Yes" } else { "No" }
}
