use std::future::Future;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Align, Color32, Layout, RichText, Vec2};
use tokio::runtime::Runtime;
use torproxy_core::{
    AppConfig, AppSnapshot, ConnectionState, LogEntry, LogLevel, ProxyEndpoints, ThemeMode,
};
use torproxy_runtime::{RuntimeSnapshot, RuntimeState, TorRuntimeHandle, spawn_tor_runtime};
use torproxy_tor::{TorLaunchConfig, TorLogStream};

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
    async_runtime: Runtime,
    runtime_handle: TorRuntimeHandle,
    runtime_snapshot: RuntimeSnapshot,
    action_sender: Sender<Result<(), String>>,
    action_receiver: Receiver<Result<(), String>>,
    action_pending: bool,
    action_label: String,
    action_error: Option<String>,
    tor_executable: Option<PathBuf>,
    tor_executable_error: Option<String>,
}

impl TorProxyApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let config = AppConfig::default();
        theme::apply(&cc.egui_ctx, config.theme);

        let async_runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("torproxy-runtime")
            .build()
            .expect("Tokio runtime must initialize before the desktop interface");
        let runtime_handle = {
            let _runtime_guard = async_runtime.enter();
            spawn_tor_runtime()
        };
        let (action_sender, action_receiver) = mpsc::channel();
        let tor_executable_result = detect_tor_executable();

        Self {
            config,
            snapshot: AppSnapshot::default(),
            page: Page::Home,
            async_runtime,
            runtime_handle,
            runtime_snapshot: RuntimeSnapshot::default(),
            action_sender,
            action_receiver,
            action_pending: false,
            action_label: String::new(),
            action_error: None,
            tor_executable: tor_executable_result.as_ref().ok().cloned(),
            tor_executable_error: tor_executable_result.err(),
        }
    }

    fn spawn_action(
        &mut self,
        label: &str,
        action: impl Future<Output = Result<(), String>> + Send + 'static,
    ) {
        self.action_pending = true;
        self.action_label = label.to_owned();
        self.action_error = None;
        let sender = self.action_sender.clone();
        self.async_runtime.spawn(async move {
            let _ = sender.send(action.await);
        });
    }

    fn start_connection(&mut self) {
        let Some(executable) = self.tor_executable.clone() else {
            self.action_error = Some(
                self.tor_executable_error
                    .clone()
                    .unwrap_or_else(|| "Tor executable was not found.".to_owned()),
            );
            return;
        };

        let Some(data_root) = application_data_directory() else {
            self.action_error =
                Some("Could not determine a per-user application data directory.".to_owned());
            return;
        };

        let worker_count = self.config.primary_tor_instances.clamp(1, 4);
        let mut configs = Vec::with_capacity(worker_count as usize);
        for index in 0..worker_count {
            let worker_index = u16::from(index);
            let Some(socks_port) = 19_155_u16.checked_add(worker_index * 3) else {
                self.action_error = Some("Tor worker SOCKS port allocation overflowed.".to_owned());
                return;
            };
            let Some(control_port) = 54_123_u16.checked_add(worker_index) else {
                self.action_error =
                    Some("Tor worker ControlPort allocation overflowed.".to_owned());
                return;
            };
            let data_directory = data_root
                .join("TorProxy")
                .join("tor")
                .join("primary")
                .join(format!("worker-{}", index + 1));
            configs.push(TorLaunchConfig::new(
                executable.clone(),
                data_directory,
                socks_port,
                control_port,
            ));
        }

        let handle = self.runtime_handle.clone();
        self.spawn_action("Starting Tor workers", async move {
            handle
                .connect_workers(configs)
                .await
                .map_err(|error| error.to_string())
        });
    }

    fn disconnect(&mut self) {
        let handle = self.runtime_handle.clone();
        self.spawn_action("Stopping Tor workers", async move {
            handle
                .disconnect()
                .await
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
    }

    fn request_new_identity(&mut self) {
        let handle = self.runtime_handle.clone();
        self.spawn_action("Requesting a new identity", async move {
            handle
                .new_identity()
                .await
                .map_err(|error| error.to_string())
        });
    }

    fn retry_egress_verification(&mut self) {
        let handle = self.runtime_handle.clone();
        self.spawn_action("Verifying Tor egress", async move {
            handle
                .verify_egress()
                .await
                .map(|_| ())
                .map_err(|error| error.to_string())
        });
    }

    fn sync_runtime_snapshot(&mut self) {
        while let Ok(result) = self.action_receiver.try_recv() {
            self.action_pending = false;
            self.action_label.clear();
            self.action_error = result.err();
        }

        self.runtime_snapshot = self.runtime_handle.snapshot();
        self.snapshot.connection = match &self.runtime_snapshot.state {
            RuntimeState::Stopped => ConnectionState::Stopped,
            RuntimeState::Starting => ConnectionState::Starting,
            RuntimeState::Stopping => ConnectionState::Stopping,
            RuntimeState::BootstrappedUnverified { .. } => ConnectionState::Ready {
                tor_verified: false,
            },
            RuntimeState::Ready { .. } => ConnectionState::Ready { tor_verified: true },
            RuntimeState::Failed { reason } => ConnectionState::Failed {
                message: reason.clone(),
            },
        };

        let mut endpoints = ProxyEndpoints::default();
        match &self.runtime_snapshot.state {
            RuntimeState::BootstrappedUnverified {
                socks_address,
                control_address,
                gateway_address: _,
                http_address,
                ..
            }
            | RuntimeState::Ready {
                socks_address,
                control_address,
                gateway_address: _,
                http_address,
                ..
            } => {
                endpoints.socks_port = socket_port(socks_address);
                endpoints.http_port = socket_port(http_address);
                endpoints.control_port = socket_port(control_address);
            }
            _ => {}
        }
        endpoints.socks_port = match &self.runtime_snapshot.state {
            RuntimeState::BootstrappedUnverified {
                gateway_address, ..
            }
            | RuntimeState::Ready {
                gateway_address, ..
            } => socket_port(gateway_address),
            _ => endpoints.socks_port,
        };
        self.snapshot.endpoints = endpoints;

        if let Some(metrics) = self.runtime_snapshot.gateway_metrics {
            self.snapshot.traffic.uploaded_bytes = metrics.uploaded_bytes;
            self.snapshot.traffic.downloaded_bytes = metrics.downloaded_bytes;
            self.snapshot.traffic.active_proxy_connections =
                metrics.active_connections.min(u32::MAX as usize) as u32;
        } else if !self.snapshot.connection.is_ready() {
            self.snapshot.traffic = Default::default();
        }

        self.snapshot.recent_logs = self
            .runtime_snapshot
            .recent_logs
            .iter()
            .map(|entry| {
                let seconds = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or_default();
                LogEntry {
                    timestamp: format!("{seconds}s"),
                    level: match entry.stream {
                        TorLogStream::Stdout => LogLevel::Info,
                        TorLogStream::Stderr => LogLevel::Warn,
                    },
                    component: "Tor worker".to_owned(),
                    message: entry.line.clone(),
                }
            })
            .collect();
    }

    fn connection_description(&self) -> String {
        match &self.runtime_snapshot.state {
            RuntimeState::Stopped => self.tor_executable_error.clone().unwrap_or_else(|| {
                "Tor is stopped. Connect starts the configured worker pool.".to_owned()
            }),
            RuntimeState::Starting => {
                "Starting the owned Tor worker pool and checking ControlPort readiness.".to_owned()
            }
            RuntimeState::Stopping => {
                "Closing dependent proxy listeners before Tor workers.".to_owned()
            }
            RuntimeState::BootstrappedUnverified { worker_count, .. } => {
                match self.runtime_snapshot.verification_error.as_deref() {
                    Some(error) => format!(
                        "{worker_count} Tor worker(s) bootstrapped, but Tor egress verification failed: {error}"
                    ),
                    None => format!(
                        "{worker_count} Tor worker(s) bootstrapped. Independent Tor egress verification is running."
                    ),
                }
            }
            RuntimeState::Ready {
                worker_count,
                exit_ip,
                ..
            } => format!(
                "{worker_count} Tor worker(s) are active. Verified exit address: {exit_ip}."
            ),
            RuntimeState::Failed { reason } => reason.clone(),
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

    fn render_home(&mut self, ui: &mut egui::Ui) {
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
                let (verification_status, verification_detail) = match &self.runtime_snapshot.state
                {
                    RuntimeState::Ready { exit_ip, .. } => {
                        ("Verified", format!("Tor exit address: {exit_ip}"))
                    }
                    RuntimeState::BootstrappedUnverified { .. } => {
                        match self.runtime_snapshot.verification_error.as_deref() {
                            Some(error) => {
                                ("Failed", format!("Egress verification failed: {error}"))
                            }
                            None => (
                                "Checking",
                                "Independent Tor egress check is in progress".to_owned(),
                            ),
                        }
                    }
                    RuntimeState::Failed { reason } => ("Failed", reason.clone()),
                    _ => (
                        "Inactive",
                        "No Tor egress verification is active".to_owned(),
                    ),
                };
                runtime_metric_card(
                    ui,
                    "NETWORK VERIFICATION",
                    verification_status,
                    &verification_detail,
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

    fn render_connection_card(&mut self, ui: &mut egui::Ui) {
        let can_connect = matches!(
            &self.runtime_snapshot.state,
            RuntimeState::Stopped | RuntimeState::Failed { .. }
        ) && self.tor_executable.is_some()
            && !self.action_pending;
        let can_disconnect = matches!(
            &self.runtime_snapshot.state,
            RuntimeState::Starting
                | RuntimeState::Stopping
                | RuntimeState::BootstrappedUnverified { .. }
                | RuntimeState::Ready { .. }
        ) && !self.action_pending;
        let is_connected = matches!(
            &self.runtime_snapshot.state,
            RuntimeState::BootstrappedUnverified { .. } | RuntimeState::Ready { .. }
        );
        let mut connect_clicked = false;
        let mut disconnect_clicked = false;
        let mut identity_clicked = false;
        let mut verify_clicked = false;

        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_min_height(112.0);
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
                        ui.heading(RichText::new(self.snapshot.connection.label()).size(21.0));
                    });
                    ui.label(
                        RichText::new(self.connection_description())
                            .size(10.0)
                            .color(ui.visuals().weak_text_color()),
                    );
                    if let Some(error) = &self.action_error {
                        ui.label(
                            RichText::new(error)
                                .size(10.0)
                                .color(Color32::from_rgb(238, 106, 112)),
                        );
                    }
                    if self.action_pending {
                        ui.label(
                            RichText::new(&self.action_label)
                                .size(10.0)
                                .color(Color32::from_rgb(224, 169, 83)),
                        );
                    }
                    if let Some(metrics) = self.runtime_snapshot.gateway_metrics {
                        ui.label(
                            RichText::new(format!(
                                "Accepted: {}   Rejected: {}",
                                metrics.accepted_connections, metrics.rejected_connections
                            ))
                            .size(9.0)
                            .color(ui.visuals().weak_text_color()),
                        );
                    }
                });

                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    identity_clicked = ui
                        .add_enabled(
                            is_connected && !self.action_pending,
                            egui::Button::new("New identity").min_size(Vec2::new(104.0, 34.0)),
                        )
                        .clicked();
                    verify_clicked = ui
                        .add_enabled(
                            is_connected && !self.action_pending,
                            egui::Button::new("Verify exit").min_size(Vec2::new(96.0, 34.0)),
                        )
                        .clicked();
                    disconnect_clicked = ui
                        .add_enabled(
                            can_disconnect,
                            egui::Button::new("Disconnect").min_size(Vec2::new(96.0, 34.0)),
                        )
                        .clicked();
                    connect_clicked = ui
                        .add_enabled(
                            can_connect,
                            egui::Button::new(RichText::new("Connect").strong())
                                .min_size(Vec2::new(96.0, 34.0)),
                        )
                        .clicked();
                });
            });
        });

        if connect_clicked {
            self.start_connection();
        } else if disconnect_clicked {
            self.disconnect();
        } else if identity_clicked {
            self.request_new_identity();
        } else if verify_clicked {
            self.retry_egress_verification();
        }

        if self.tor_executable.is_none() {
            ui.add_space(4.0);
            ui.label(
                RichText::new(
                    "Install Tor Expert Bundle or set TORPROXY_TOR_EXECUTABLE to the Tor binary path.",
                )
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
            );
        }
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

    fn render_page(&mut self, ui: &mut egui::Ui) {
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

    fn render_settings(&mut self, ui: &mut egui::Ui) {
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
            ui.heading("Primary Tor runtime");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ui.label("Managed Tor workers");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.add(
                        egui::DragValue::new(&mut self.config.primary_tor_instances)
                            .range(1..=4)
                            .speed(0.1),
                    );
                });
            });
            ui.label(
                RichText::new(
                    "Each worker uses a separate DataDirectory, SOCKS listener and authenticated ControlPort.",
                )
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
            );
            setting_row(
                ui,
                "SOCKS5 gateway",
                &self.snapshot.endpoints.socks_port
                    .map(|port| format!("127.0.0.1:{port}"))
                    .unwrap_or_else(|| "127.0.0.1:9155 (stopped)".to_owned()),
            );
            setting_row(
                ui,
                "HTTP forward proxy",
                &self.snapshot.endpoints.http_port
                    .map(|port| format!("127.0.0.1:{port}"))
                    .unwrap_or_else(|| "127.0.0.1:10818 (stopped)".to_owned()),
            );
            setting_row(
                ui,
                "Tor executable",
                self.tor_executable
                    .as_deref()
                    .and_then(|path| path.to_str())
                    .unwrap_or("Not found"),
            );
        });

        ui.add_space(12.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("Platform integration");
            ui.add_space(6.0);
            setting_row(
                ui,
                "System proxy management",
                "Not implemented — OS settings are unchanged",
            );
            setting_row(ui, "System TUN", "Not implemented");
            setting_row(
                ui,
                "Persistent configuration",
                "Not implemented — settings reset on restart",
            );
        });
    }
}

impl eframe::App for TorProxyApp {
    fn ui(&mut self, root_ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.sync_runtime_snapshot();
        root_ui
            .ctx()
            .request_repaint_after(Duration::from_millis(250));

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

fn socket_port(address: &str) -> Option<u16> {
    address.rsplit(':').next()?.parse().ok()
}

fn detect_tor_executable() -> Result<PathBuf, String> {
    if let Some(path) = std::env::var_os("TORPROXY_TOR_EXECUTABLE") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return path.canonicalize().map_err(|error| error.to_string());
        }
        return Err(format!(
            "TORPROXY_TOR_EXECUTABLE does not reference a regular file: {}",
            path.display()
        ));
    }

    let name = if cfg!(windows) { "tor.exe" } else { "tor" };
    let path_value = std::env::var_os("PATH").ok_or_else(|| {
        "Tor was not found. Set TORPROXY_TOR_EXECUTABLE or add tor to PATH.".to_owned()
    })?;
    for directory in std::env::split_paths(&path_value) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return candidate.canonicalize().map_err(|error| error.to_string());
        }
    }
    Err("Tor was not found. Set TORPROXY_TOR_EXECUTABLE or add tor to PATH.".to_owned())
}

fn application_data_directory() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("LOCALAPPDATA").map(PathBuf::from))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|home| home.join(".local").join("share"))
            })
    }
}

impl Drop for TorProxyApp {
    fn drop(&mut self) {
        let _ = self.async_runtime.block_on(self.runtime_handle.shutdown());
    }
}
