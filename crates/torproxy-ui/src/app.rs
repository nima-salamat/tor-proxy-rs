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
    const SERVICES: [Self; 4] = [
        Self::CustomTor,
        Self::DeveloperTor,
        Self::Bridges,
        Self::OnionServices,
    ];

    const NETWORK: [Self; 2] = [Self::Privacy, Self::Tunnel];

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
            Self::Home => "Overview",
            Self::CustomTor => "Custom Tor",
            Self::DeveloperTor => "Developer Tor",
            Self::Bridges => "Bridges",
            Self::OnionServices => "Onion Services",
            Self::Privacy => "Privacy & Rules",
            Self::Bundles => "Tor Bundles",
            Self::Tunnel => "System Tunnel",
            Self::Settings => "Settings",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Self::Home => "Your Tor connection, proxy endpoints, and runtime health.",
            Self::CustomTor => {
                "Manage isolated Tor instances for separate applications and profiles."
            },
            Self::DeveloperTor => "A dedicated Tor runtime for development and onion hosting.",
            Self::Bridges => "Configure transports and bridge lines for restricted networks.",
            Self::OnionServices => "Publish local TCP services through v3 Onion Services.",
            Self::Privacy => "Control destination policies and application routing exceptions.",
            Self::Bundles => "Install and verify the Tor runtime used by TorProxy.",
            Self::Tunnel => "Route supported system TCP traffic through the Tor SOCKS gateway.",
            Self::Settings => {
                "Configure application behavior, Tor, proxy listeners, and appearance."
            },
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
            snapshot: AppSnapshot::default(),
            page: Page::Home,
        }
    }

    fn nav_item(&mut self, ui: &mut egui::Ui, page: Page) {
        let selected = self.page == page;
        let label = if selected {
            RichText::new(format!("▰  {}", page.title())).strong()
        } else {
            RichText::new(format!("   {}", page.title()))
        };

        if ui
            .add_sized(
                [ui.available_width(), 34.0],
                egui::Button::selectable(selected, label),
            )
            .clicked()
        {
            self.page = page;
        }
    }

    fn nav_section(ui: &mut egui::Ui, title: &str) {
        ui.add_space(14.0);
        ui.label(
            RichText::new(title.to_ascii_uppercase())
                .size(10.0)
                .strong()
                .color(ui.visuals().weak_text_color()),
        );
        ui.add_space(5.0);
    }

    fn render_navigation(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("◉")
                    .size(30.0)
                    .strong()
                    .color(Color32::from_rgb(116, 164, 242)),
            );
            ui.vertical(|ui| {
                ui.label(RichText::new("TorProxy").size(21.0).strong());
                ui.label(
                    RichText::new("NATIVE DESKTOP")
                        .size(9.0)
                        .strong()
                        .color(ui.visuals().weak_text_color()),
                );
            });
        });

        ui.add_space(22.0);
        Self::nav_section(ui, "Workspace");
        self.nav_item(ui, Page::Home);

        Self::nav_section(ui, "Tor services");
        for page in Page::SERVICES {
            self.nav_item(ui, page);
        }

        Self::nav_section(ui, "Network");
        for page in Page::NETWORK {
            self.nav_item(ui, page);
        }

        Self::nav_section(ui, "Application");
        self.nav_item(ui, Page::Bundles);
        self.nav_item(ui, Page::Settings);

        ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
            ui.separator();
            ui.label(
                RichText::new("Rust rewrite · early development")
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
            );
            ui.label(
                RichText::new("v0.1.0")
                    .size(10.0)
                    .strong()
                    .color(ui.visuals().weak_text_color()),
            );
        });
    }

    fn render_header(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.heading(RichText::new(self.page.title()).size(25.0).strong());
                ui.label(
                    RichText::new(self.page.subtitle())
                        .size(12.0)
                        .color(ui.visuals().weak_text_color()),
                );
            });

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let theme_label = match self.config.theme {
                    ThemeMode::Dark => "☀  Light",
                    ThemeMode::Light => "◐  Dark",
                    ThemeMode::System => "◐  Dark",
                };

                if ui.button(theme_label).clicked() {
                    self.config.theme = match self.config.theme {
                        ThemeMode::Dark | ThemeMode::System => ThemeMode::Light,
                        ThemeMode::Light => ThemeMode::Dark,
                    };
                    theme::apply(ui.ctx(), self.config.theme);
                }

                ui.separator();
                ui.label(
                    RichText::new("●  RUNTIME OFFLINE")
                        .size(10.0)
                        .strong()
                        .color(Color32::from_rgb(224, 169, 83)),
                );
            });
        });
        ui.add_space(13.0);
        ui.separator();
        ui.add_space(7.0);
    }

    fn render_home(&self, ui: &mut egui::Ui) {
        self.render_connection_card(ui);
        ui.add_space(12.0);

        ui.columns(3, |columns| {
            metric_card(
                &mut columns[0],
                "SOCKS5 ENDPOINT",
                "Not assigned",
                "Local Tor gateway",
            );
            metric_card(
                &mut columns[1],
                "HTTP PROXY",
                "Not running",
                "HTTP and HTTPS CONNECT",
            );
            metric_card(
                &mut columns[2],
                "ACTIVE CONNECTIONS",
                "—",
                "No proxy sessions",
            );
        });

        ui.add_space(12.0);
        ui.columns(2, |columns| {
            readiness_card(&mut columns[0]);
            traffic_card(&mut columns[1], &self.snapshot);
        });

        ui.add_space(12.0);
        self.render_activity_card(ui);
    }

    fn render_connection_card(&self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_height(162.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("MAIN TOR CONNECTION")
                            .size(10.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("●")
                                .size(18.0)
                                .color(Color32::from_rgb(224, 169, 83)),
                        );
                        ui.heading(RichText::new(self.snapshot.connection.label()).size(25.0));
                    });
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(
                            "The native runtime is not connected yet. No Tor process or proxy is running.",
                        )
                        .size(12.0)
                        .color(ui.visuals().weak_text_color()),
                    );
                    ui.add_space(12.0);
                    ui.label(
                        RichText::new("Connection controls will be enabled after the runtime is implemented.")
                            .size(11.0)
                            .color(Color32::from_rgb(224, 169, 83)),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled(
                        false,
                        egui::Button::new(RichText::new("Connect").strong()).min_size(Vec2::new(108.0, 38.0)),
                    );
                    ui.add_enabled(
                        false,
                        egui::Button::new("Disconnect").min_size(Vec2::new(108.0, 38.0)),
                    );
                });
            });
        });
    }

    fn render_activity_card(&self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Recent activity");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new("LIVE EVENT STREAM")
                            .size(9.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                });
            });
            ui.separator();
            ui.add_space(8.0);
            ui.vertical_centered(|ui| {
                ui.add_space(6.0);
                ui.label(
                    RichText::new("☷")
                        .size(28.0)
                        .color(ui.visuals().weak_text_color()),
                );
                ui.label(RichText::new("No runtime events yet").strong());
                ui.label(
                    RichText::new(
                        "Tor and proxy events will appear here once the runtime is available.",
                    )
                    .size(11.0)
                    .color(ui.visuals().weak_text_color()),
                );
                ui.add_space(8.0);
            });
        });
    }

    fn render_page(&self, ui: &mut egui::Ui) {
        match self.page {
            Page::Home => self.render_home(ui),
            Page::Settings => self.render_settings(ui),
            Page::CustomTor => self.render_feature_page(
                ui,
                "Isolated Tor profiles",
                "Run independent Tor instances with their own listeners, data directories, bridge settings, and logs.",
                &["Independent process lifecycle", "Per-profile SOCKS and ControlPort", "Dedicated logs and network policy"],
            ),
            Page::DeveloperTor => self.render_feature_page(
                ui,
                "Developer Tor runtime",
                "A separate Tor process for publishing development services without sharing the main connection lifecycle.",
                &["Independent Tor configuration", "Custom bridge and upstream proxy support", "Isolated Onion Service identity"],
            ),
            Page::Bridges => self.render_feature_page(
                ui,
                "Bridge configuration",
                "Manage direct connections and pluggable transports for networks where direct Tor access is unavailable.",
                &["obfs4", "Snowflake", "WebTunnel and meek_lite"],
            ),
            Page::OnionServices => self.render_feature_page(
                ui,
                "Onion Service hosting",
                "Expose local TCP applications through v3 Onion addresses while keeping forwarding targets on loopback.",
                &["Multi-port service mappings", "Persistent and ephemeral identities", "Private client authorization"],
            ),
            Page::Privacy => self.render_feature_page(
                ui,
                "Traffic policy",
                "Define blocked destinations, explicit direct exclusions, and per-application routing behavior.",
                &["Blocked host rules", "Direct exclusions", "Application proxy and tunnel policies"],
            ),
            Page::Bundles => self.render_feature_page(
                ui,
                "Tor Expert Bundles",
                "Install and manage platform-compatible Tor runtimes with explicit integrity and trust information.",
                &["Release inventory", "SHA-256 verification", "Optional OpenPGP signature verification"],
            ),
            Page::Tunnel => self.render_feature_page(
                ui,
                "System-wide TCP tunnel",
                "Use sing-box TUN to route supported system TCP traffic through the local Tor SOCKS endpoint.",
                &["Pinned sing-box releases", "Privileged helper isolation", "DNS handling and UDP rejection"],
            ),
        }
    }

    fn render_feature_page(
        &self,
        ui: &mut egui::Ui,
        heading: &str,
        description: &str,
        capabilities: &[&str],
    ) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.label(
                RichText::new("FEATURE MODULE")
                    .size(10.0)
                    .strong()
                    .color(ui.visuals().weak_text_color()),
            );
            ui.add_space(6.0);
            ui.heading(RichText::new(heading).size(21.0));
            ui.add_space(4.0);
            ui.label(description);
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new("PLANNED")
                        .size(9.0)
                        .strong()
                        .color(Color32::from_rgb(224, 169, 83)),
                );
                ui.label(
                    RichText::new("Runtime implementation and acceptance tests are pending.")
                        .size(11.0)
                        .color(ui.visuals().weak_text_color()),
                );
            });
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Target capabilities");
            ui.add_space(8.0);
            for item in capabilities {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("○").color(ui.visuals().weak_text_color()));
                    ui.label(*item);
                });
                ui.add_space(5.0);
            }
        });
    }

    fn render_settings(&self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Appearance");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Theme");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let theme = match self.config.theme {
                        ThemeMode::Dark => "Dark",
                        ThemeMode::Light => "Light",
                        ThemeMode::System => "System (dark fallback)",
                    };
                    ui.label(RichText::new(theme).strong());
                });
            });
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Runtime defaults");
            ui.add_space(8.0);
            setting_row(
                ui,
                "Primary Tor instances",
                &self.config.primary_tor_instances.to_string(),
            );
            setting_row(
                ui,
                "Automatic system proxy management",
                yes_no(self.config.manage_system_proxy_automatically),
            );
            setting_row(
                ui,
                "HTTP proxy",
                if self.config.http_proxy_enabled {
                    "Enabled by default"
                } else {
                    "Disabled by default"
                },
            );
            setting_row(
                ui,
                "Default listener bind",
                &self.snapshot.endpoints.bind_address,
            );
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Implementation status");
            ui.add_space(6.0);
            ui.label("Settings are currently in-memory defaults only.");
            ui.label("Persistent storage, schema migration, and platform-specific settings adapters are not implemented yet.");
        });
    }
}

impl eframe::App for TorProxyApp {
    fn ui(&mut self, root_ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = root_ui.ctx().clone();

        egui::SidePanel::left("primary_navigation")
            .resizable(false)
            .exact_width(226.0)
            .show(&ctx, |ui| self.render_navigation(ui));

        egui::CentralPanel::default().show(&ctx, |ui| {
            ui.set_min_width(560.0);
            ui.add_space(12.0);
            self.render_header(ui);
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(4.0);
                    self.render_page(ui);
                    ui.add_space(20.0);
                });
        });
    }
}

fn metric_card(ui: &mut egui::Ui, title: &str, value: &str, subtitle: &str) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_height(92.0);
        ui.label(
            RichText::new(title)
                .size(9.0)
                .strong()
                .color(ui.visuals().weak_text_color()),
        );
        ui.add_space(7.0);
        ui.heading(RichText::new(value).size(18.0).strong());
        ui.label(
            RichText::new(subtitle)
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

fn readiness_card(ui: &mut egui::Ui) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.heading("Runtime readiness");
        ui.add_space(8.0);
        readiness_row(ui, "Tor process supervisor");
        readiness_row(ui, "Authenticated ControlPort");
        readiness_row(ui, "SOCKS5 gateway and health checks");
        readiness_row(ui, "HTTP CONNECT proxy");
        readiness_row(ui, "Safe disconnect and process reconciliation");
    });
}

fn traffic_card(ui: &mut egui::Ui, snapshot: &AppSnapshot) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.heading("Traffic overview");
        ui.add_space(9.0);
        setting_row(
            ui,
            "Uploaded",
            &format_bytes(snapshot.traffic.uploaded_bytes),
        );
        setting_row(
            ui,
            "Downloaded",
            &format_bytes(snapshot.traffic.downloaded_bytes),
        );
        setting_row(
            ui,
            "Active sessions",
            &snapshot.traffic.active_proxy_connections.to_string(),
        );
        ui.add_space(3.0);
        ui.label(
            RichText::new("Traffic metrics become available after proxy services start.")
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

fn readiness_row(ui: &mut egui::Ui, title: &str) {
    ui.horizontal(|ui| {
        ui.label(RichText::new("○").color(ui.visuals().weak_text_color()));
        ui.label(title);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(
                RichText::new("PENDING")
                    .size(9.0)
                    .strong()
                    .color(ui.visuals().weak_text_color()),
            );
        });
    });
    ui.add_space(5.0);
}

fn setting_row(ui: &mut egui::Ui, label: &str, value: &str) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(RichText::new(value).strong());
        });
    });
    ui.separator();
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;

    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }

    if unit == 0 {
        format!("{} {}", bytes, UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn yes_no(value: bool) -> &'static str {
    if value { "On" } else { "Off" }
}
