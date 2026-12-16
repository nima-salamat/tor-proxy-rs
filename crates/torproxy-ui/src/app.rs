use eframe::egui::{self, Align, Color32, Layout, RichText, Vec2};
use torproxy_core::{AppConfig, AppSnapshot, ConnectionState, LogLevel, ThemeMode};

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

    fn icon(self) -> &'static str {
        match self {
            Self::Home => "▦",
            Self::CustomTor => "◈",
            Self::DeveloperTor => "⌘",
            Self::Bridges => "⛓",
            Self::OnionServices => "◎",
            Self::Privacy => "◇",
            Self::Bundles => "▣",
            Self::Tunnel => "⇄",
            Self::Settings => "⚙",
        }
    }

    fn subtitle(self) -> &'static str {
        match self {
            Self::Home => "Your Tor connection, proxy endpoints, and runtime health.",
            Self::CustomTor => {
                "Manage isolated Tor instances for separate applications and profiles."
            }
            Self::DeveloperTor => "A dedicated Tor runtime for development and onion hosting.",
            Self::Bridges => "Configure transports and bridge lines for restricted networks.",
            Self::OnionServices => "Publish local TCP services through v3 Onion Services.",
            Self::Privacy => "Control destination policies and application routing exceptions.",
            Self::Bundles => "Install and verify the Tor runtime used by TorProxy.",
            Self::Tunnel => "Route supported system TCP traffic through the Tor SOCKS gateway.",
            Self::Settings => {
                "Configure application behavior, Tor, proxy listeners, and appearance."
            }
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
        let text = RichText::new(format!("{}   {}", page.icon(), page.title()));
        let label = if selected { text.strong() } else { text };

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
                    RichText::new(format!(
                        "●  {}",
                        self.snapshot.connection.label().to_ascii_uppercase()
                    ))
                    .size(10.0)
                    .strong()
                    .color(connection_state_color(&self.snapshot.connection)),
                );
            });
        });
        ui.add_space(13.0);
        ui.separator();
        ui.add_space(7.0);
    }

    fn render_home(&self, ui: &mut egui::Ui) {
        self.render_connection_card(ui);
        ui.add_space(10.0);

        let download = if self.snapshot.traffic.downloaded_bytes > 0 {
            format_bytes(self.snapshot.traffic.downloaded_bytes)
        } else {
            "—".to_owned()
        };
        let upload = if self.snapshot.traffic.uploaded_bytes > 0 {
            format_bytes(self.snapshot.traffic.uploaded_bytes)
        } else {
            "—".to_owned()
        };
        let connections = if self.snapshot.connection.is_ready() {
            self.snapshot.traffic.active_proxy_connections.to_string()
        } else {
            "—".to_owned()
        };

        ui.columns(4, |columns| {
            stat_card(
                &mut columns[0],
                "DOWNLOAD",
                &download,
                "Total received",
                Color32::from_rgb(91, 166, 244),
            );
            stat_card(
                &mut columns[1],
                "UPLOAD",
                &upload,
                "Total sent",
                Color32::from_rgb(236, 111, 121),
            );
            stat_card(
                &mut columns[2],
                "CONNECTIONS",
                &connections,
                "Active proxy sessions",
                Color32::from_rgb(105, 204, 207),
            );
            stat_card(
                &mut columns[3],
                "DESTINATIONS",
                "—",
                "Awaiting proxy telemetry",
                Color32::from_rgb(180, 122, 224),
            );
        });

        ui.add_space(10.0);
        ui.columns(2, |columns| {
            traffic_trend_card(&mut columns[0]);
            columns[1].vertical(|ui| {
                runtime_metric_card(
                    ui,
                    "ACTIVE CONNECTIONS",
                    &connections,
                    "Proxy gateway telemetry",
                );
                ui.add_space(8.0);
                runtime_metric_card(
                    ui,
                    "TOR PROCESS",
                    self.snapshot.connection.label(),
                    "Process and ControlPort status",
                );
                ui.add_space(8.0);
                runtime_metric_card(
                    ui,
                    "NETWORK VERIFICATION",
                    "Not verified",
                    "Independent Tor egress check is pending",
                );
            });
        });

        ui.add_space(10.0);
        ui.columns(2, |columns| {
            traffic_direction_card(&mut columns[0], &self.snapshot);
            policy_groups_card(&mut columns[1]);
        });

        ui.add_space(10.0);
        traffic_timeline_card(ui);

        ui.add_space(10.0);
        ui.columns(3, |columns| {
            empty_insight_card(
                &mut columns[0],
                "TOP RULES",
                "No rule activity yet",
                "Rule counters appear when the routing policy engine is active.",
            );
            empty_insight_card(
                &mut columns[1],
                "TOP DOMAINS",
                "No destination data yet",
                "Domain statistics require live proxy request telemetry.",
            );
            empty_insight_card(
                &mut columns[2],
                "TOR CIRCUIT RELAYS",
                "No circuit data yet",
                "Guard, middle, and exit relay details are not collected yet.",
            );
        });

        ui.add_space(10.0);
        self.render_activity_card(ui);
    }

    fn render_connection_card(&self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_height(94.0);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("MAIN TOR CONNECTION")
                            .size(9.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("●")
                                .size(15.0)
                                .color(connection_state_color(&self.snapshot.connection)),
                        );
                        ui.heading(
                            RichText::new(self.snapshot.connection.label()).size(21.0),
                        );
                    });
                    ui.label(
                        RichText::new(
                            "Tor process supervision is available; proxy routing and egress verification are still being built.",
                        )
                        .size(10.0)
                        .color(ui.visuals().weak_text_color()),
                    );
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled(
                        false,
                        egui::Button::new(RichText::new("Connect").strong())
                            .min_size(Vec2::new(96.0, 34.0)),
                    );
                    ui.add_enabled(
                        false,
                        egui::Button::new("Disconnect").min_size(Vec2::new(96.0, 34.0)),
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
                        RichText::new("RUNTIME LOG")
                            .size(9.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                });
            });
            ui.separator();

            if self.snapshot.recent_logs.is_empty() {
                ui.add_space(9.0);
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new("No runtime events yet").strong());
                    ui.label(
                        RichText::new(
                            "Tor process and proxy events will appear here as they are collected.",
                        )
                        .size(10.0)
                        .color(ui.visuals().weak_text_color()),
                    );
                });
                ui.add_space(9.0);
            } else {
                for entry in self.snapshot.recent_logs.iter().rev().take(6) {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(log_level_label(&entry.level))
                                .size(9.0)
                                .strong()
                                .color(log_level_color(&entry.level)),
                        );
                        ui.label(
                            RichText::new(&entry.component)
                                .size(10.0)
                                .strong()
                                .color(ui.visuals().weak_text_color()),
                        );
                        ui.label(RichText::new(&entry.message).size(10.0));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(&entry.timestamp)
                                    .size(9.0)
                                    .color(ui.visuals().weak_text_color()),
                            );
                        });
                    });
                    ui.separator();
                }
            }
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
        egui::Panel::left("primary_navigation")
            .resizable(false)
            .exact_size(190.0)
            .show(root_ui, |ui| self.render_navigation(ui));

        egui::CentralPanel::default().show(root_ui, |ui| {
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

fn stat_card(ui: &mut egui::Ui, title: &str, value: &str, subtitle: &str, accent: Color32) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_height(88.0);
        ui.horizontal(|ui| {
            ui.label(RichText::new("●").size(9.0).color(accent));
            ui.label(
                RichText::new(title)
                    .size(9.0)
                    .strong()
                    .color(ui.visuals().weak_text_color()),
            );
        });
        ui.add_space(5.0);
        ui.heading(RichText::new(value).size(19.0).strong());
        ui.label(
            RichText::new(subtitle)
                .size(9.0)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

fn runtime_metric_card(ui: &mut egui::Ui, title: &str, value: &str, subtitle: &str) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_height(63.0);
        ui.label(
            RichText::new(title)
                .size(9.0)
                .strong()
                .color(ui.visuals().weak_text_color()),
        );
        ui.horizontal(|ui| {
            ui.heading(RichText::new(value).size(17.0).strong());
        });
        ui.label(
            RichText::new(subtitle)
                .size(9.0)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

fn traffic_trend_card(ui: &mut egui::Ui) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Traffic Trend");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("LIVE TELEMETRY")
                        .size(9.0)
                        .strong()
                        .color(ui.visuals().weak_text_color()),
                );
            });
        });
        ui.add_space(5.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("↓  Download")
                    .size(10.0)
                    .color(Color32::from_rgb(91, 166, 244)),
            );
            ui.label(
                RichText::new("↑  Upload")
                    .size(10.0)
                    .color(Color32::from_rgb(236, 111, 121)),
            );
        });
        draw_empty_chart(ui, 166.0, "Waiting for proxy traffic samples");
    });
}

fn traffic_direction_card(ui: &mut egui::Ui, snapshot: &AppSnapshot) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.heading("Traffic by Direction");
        ui.add_space(7.0);

        let downloaded = snapshot.traffic.downloaded_bytes;
        let uploaded = snapshot.traffic.uploaded_bytes;
        let total = downloaded.saturating_add(uploaded);
        if total == 0 {
            ui.label(
                RichText::new("No traffic samples collected yet.")
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
            );
        } else {
            let download_share = downloaded as f32 / total as f32;
            let upload_share = uploaded as f32 / total as f32;

            ui.horizontal(|ui| {
                ui.label(RichText::new("Download").strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(format_bytes(downloaded));
                });
            });
            ui.add(
                egui::ProgressBar::new(download_share)
                    .fill(Color32::from_rgb(91, 166, 244))
                    .desired_height(8.0),
            );
            ui.add_space(5.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Upload").strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(format_bytes(uploaded));
                });
            });
            ui.add(
                egui::ProgressBar::new(upload_share)
                    .fill(Color32::from_rgb(236, 111, 121))
                    .desired_height(8.0),
            );
        }

        ui.add_space(6.0);
        ui.label(
            RichText::new("Counters are directional totals, not a direct-versus-proxy split.")
                .size(9.0)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

fn policy_groups_card(ui: &mut egui::Ui) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.heading("Policy Groups");
        ui.add_space(7.0);
        ui.label(
            RichText::new("Routing policy telemetry is not available yet.")
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
        );
        ui.separator();
        for (name, description) in [
            ("Global", "Default routing policy"),
            ("Direct", "Explicit user exclusions"),
            ("Blocked", "Denied destinations"),
        ] {
            ui.horizontal(|ui| {
                ui.label(RichText::new(name).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(description)
                            .size(9.0)
                            .color(ui.visuals().weak_text_color()),
                    );
                });
            });
            ui.separator();
        }
    });
}

fn traffic_timeline_card(ui: &mut egui::Ui) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.heading("Traffic Timeline");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(
                    RichText::new("HISTORY NOT COLLECTED")
                        .size(9.0)
                        .strong()
                        .color(ui.visuals().weak_text_color()),
                );
            });
        });
        draw_empty_chart(
            ui,
            92.0,
            "Traffic history will appear when accounting is enabled",
        );
    });
}

fn empty_insight_card(ui: &mut egui::Ui, title: &str, empty: &str, description: &str) {
    egui::Frame::group(ui.style()).show(ui, |ui| {
        ui.set_min_height(112.0);
        ui.label(
            RichText::new(title)
                .size(9.0)
                .strong()
                .color(ui.visuals().weak_text_color()),
        );
        ui.add_space(8.0);
        ui.label(RichText::new(empty).strong().size(11.0));
        ui.add_space(3.0);
        ui.label(
            RichText::new(description)
                .size(9.0)
                .color(ui.visuals().weak_text_color()),
        );
    });
}

fn draw_empty_chart(ui: &mut egui::Ui, height: f32, message: &str) {
    let desired = Vec2::new(ui.available_width(), height);
    let (rect, _) = ui.allocate_exact_size(desired, egui::Sense::hover());
    let plot = rect.shrink2(Vec2::new(8.0, 10.0));
    let painter = ui.painter_at(rect);
    let grid = Color32::from_rgb(51, 53, 57);

    for step in 0..4 {
        let y = plot.top() + plot.height() * step as f32 / 3.0;
        painter.line_segment(
            [egui::pos2(plot.left(), y), egui::pos2(plot.right(), y)],
            egui::Stroke::new(1.0, grid),
        );
    }

    painter.text(
        plot.center(),
        egui::Align2::CENTER_CENTER,
        message,
        egui::FontId::proportional(10.0),
        ui.visuals().weak_text_color(),
    );
}

fn connection_state_color(state: &ConnectionState) -> Color32 {
    match state {
        ConnectionState::Ready { tor_verified: true } => Color32::from_rgb(86, 190, 132),
        ConnectionState::Ready {
            tor_verified: false,
        } => Color32::from_rgb(91, 166, 244),
        ConnectionState::Failed { .. } => Color32::from_rgb(238, 106, 112),
        ConnectionState::Stopped
        | ConnectionState::Starting
        | ConnectionState::Bootstrapping { .. }
        | ConnectionState::Stopping => Color32::from_rgb(224, 169, 83),
    }
}

fn log_level_label(level: &LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "TRACE",
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
    }
}

fn log_level_color(level: &LogLevel) -> Color32 {
    match level {
        LogLevel::Trace | LogLevel::Debug => Color32::from_rgb(145, 151, 164),
        LogLevel::Info => Color32::from_rgb(91, 166, 244),
        LogLevel::Warn => Color32::from_rgb(224, 169, 83),
        LogLevel::Error => Color32::from_rgb(238, 106, 112),
    }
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
