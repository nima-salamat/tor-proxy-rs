use std::future::Future;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Align, Color32, Layout, RichText, Vec2};
use tokio::runtime::Runtime;
use torproxy_core::bridges::{
    SUPPORTED_BRIDGE_TRANSPORTS, infer_bridge_transport, parse_bridge_text,
};
use torproxy_core::{
    AppConfig, AppSnapshot, ConnectionState, LogEntry, LogLevel, ProxyEndpoints, SharedConfigStore,
    ThemeMode, user_data_directory,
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
    config_store: Option<SharedConfigStore>,
    config_storage_error: Option<String>,
    bridge_input: String,
    bridge_editing: Option<usize>,
    bridge_error: Option<String>,
}

impl TorProxyApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let (config_store, config, config_storage_error) = match SharedConfigStore::open_default() {
            Ok(store) => match store.load() {
                Ok(config) => (Some(store), config, None),
                Err(error) => (Some(store), AppConfig::default(), Some(error.to_string())),
            },
            Err(error) => (None, AppConfig::default(), Some(error.to_string())),
        };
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
        let tor_executable_result = detect_tor_executable(config.tor_path.as_deref());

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
            config_store,
            config_storage_error,
            bridge_input: String::new(),
            bridge_editing: None,
            bridge_error: None,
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

        let data_root = match user_data_directory() {
            Ok(path) => path,
            Err(error) => {
                self.action_error = Some(error.to_string());
                return;
            }
        };

        let (bridge_records, builtin_preset) = match self.config.bridge_mode.as_str() {
            "direct" => (Vec::new(), None),
            "custom" => match parse_bridge_text(&self.config.bridges) {
                Ok(records) if !records.is_empty() => (records, None),
                Ok(_) => {
                    self.action_error = Some(
                        "Custom bridge mode is enabled, but the bridge list is empty.".to_owned(),
                    );
                    return;
                }
                Err(error) => {
                    self.action_error = Some(format!(
                        "Fix the saved bridge records before connecting: {error}"
                    ));
                    return;
                }
            },
            "builtin" if matches!(self.config.builtin_bridge.as_str(), "snowflake" | "meek") => {
                (Vec::new(), Some(self.config.builtin_bridge.clone()))
            }
            "builtin" => {
                self.action_error = Some("The saved built-in bridge preset is invalid.".to_owned());
                return;
            }
            mode => {
                self.action_error = Some(format!("Unsupported bridge mode: {mode}"));
                return;
            }
        };

        // Built-in presets resolve the exact transport executable and plugin
        // declaration from the hash-verified bundle inside TorProcess::start.
        let needs_transport = builtin_preset.is_none()
            && bridge_records.iter().any(|record| {
                record.split_whitespace().next().is_some_and(|name| {
                    SUPPORTED_BRIDGE_TRANSPORTS.contains(&name.to_ascii_lowercase().as_str())
                })
            });
        let transport_executable = if needs_transport {
            let Some(tor_directory) = executable.parent() else {
                self.action_error =
                    Some("The selected Tor executable has no parent directory.".to_owned());
                return;
            };
            let transport_directory = tor_directory.join("pluggable_transports");
            let candidates = [
                transport_directory.join(if cfg!(windows) {
                    "lyrebird.exe"
                } else {
                    "lyrebird"
                }),
                transport_directory.join("lyrebird"),
                transport_directory.join("lyrebird.exe"),
            ];
            match candidates.into_iter().find(|path| path.is_file()) {
                Some(path) => Some(path),
                None => {
                    self.action_error = Some(format!(
                        "The selected bridge type requires Lyrebird, but no pluggable_transports/lyrebird executable was found beside {}.",
                        executable.display()
                    ));
                    return;
                }
            }
        } else {
            None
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
            // Share the exact Tor DataDirectory layout used by the Python app:
            // worker 1: data/tor; additional workers: data/tor-workers/instance-N.
            let data_directory = if index == 0 {
                data_root.join("tor")
            } else {
                data_root
                    .join("tor-workers")
                    .join(format!("instance-{}", index + 1))
            };
            let mut launch =
                TorLaunchConfig::new(executable.clone(), data_directory, socks_port, control_port);
            launch.bridges = bridge_records.clone();
            launch.builtin_bridge_preset = builtin_preset.clone();
            launch.transport_executable = transport_executable.clone();
            launch.webtunnel_sni_imitation = self.config.webtunnel_sni_imitation.clone();
            launch.webtunnel_use_default_tls = self.config.webtunnel_use_default_tls;
            configs.push(launch);
        }

        let handle = self.runtime_handle.clone();
        self.spawn_action("Starting Tor workers", async move {
            handle
                .connect_workers(configs)
                .await
                .map_err(|error| error.to_string())
        });
    }

    fn persist_config(&mut self) -> bool {
        let previous_profiles = self.config.bridge_profiles.clone();
        self.config.sync_active_bridge_profile();
        let Some(store) = self.config_store.as_ref() else {
            self.config_storage_error = Some(
                "The shared Python TorProxy configuration directory is unavailable.".to_owned(),
            );
            return false;
        };
        match store.save(&self.config) {
            Ok(()) => {
                self.config_storage_error = None;
                true
            }
            Err(error) => {
                self.config.bridge_profiles = previous_profiles;
                self.config_storage_error = Some(error.to_string());
                false
            }
        }
    }

    fn select_bridge_transport(&mut self, transport: &str) {
        let previous = self.config.clone();
        match self.config.set_bridge_transport(transport) {
            Ok(()) => {
                if self.persist_config() {
                    self.bridge_error = None;
                } else {
                    self.config = previous;
                    self.bridge_error = self.config_storage_error.clone();
                }
            }
            Err(error) => self.bridge_error = Some(error.to_string()),
        }
    }

    fn save_bridge_editor(&mut self) {
        let parsed = match parse_bridge_text(&self.bridge_input) {
            Ok(records) if !records.is_empty() => records,
            Ok(_) => {
                self.bridge_error =
                    Some("Enter at least one complete Tor bridge record.".to_owned());
                return;
            }
            Err(error) => {
                self.bridge_error = Some(error.to_string());
                return;
            }
        };
        if self.bridge_editing.is_some() && parsed.len() != 1 {
            self.bridge_error = Some("Edit one bridge record at a time.".to_owned());
            return;
        }

        let mut existing: Vec<String> = self
            .config
            .bridges
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        if let Some(index) = self.bridge_editing {
            if index >= existing.len() {
                self.bridge_error = Some(
                    "The selected bridge no longer exists. Refresh the list and try again."
                        .to_owned(),
                );
                self.bridge_editing = None;
                return;
            }
            existing[index] = parsed[0].clone();
        } else {
            for record in parsed {
                if !existing.iter().any(|old| old.eq_ignore_ascii_case(&record)) {
                    existing.push(record);
                }
            }
        }

        let previous_config = self.config.clone();
        let previous_input = self.bridge_input.clone();
        let previous_editing = self.bridge_editing;
        let inferred = parse_bridge_text(&existing.join("\n"))
            .map(|records| infer_bridge_transport(&records))
            .unwrap_or_else(|_| self.config.bridge_transport.clone());
        self.config
            .bridge_profiles
            .insert(inferred.clone(), existing.join("\n"));
        self.config.bridge_transport = inferred;
        self.config.bridges = existing.join("\n");
        self.config.bridge_mode = "custom".to_owned();
        if self.persist_config() {
            self.bridge_input.clear();
            self.bridge_editing = None;
            self.bridge_error = None;
        } else {
            self.config = previous_config;
            self.bridge_input = previous_input;
            self.bridge_editing = previous_editing;
            self.bridge_error = self.config_storage_error.clone();
        }
    }

    fn remove_bridge(&mut self, index: usize) {
        let mut records: Vec<String> = self
            .config
            .bridges
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        if index >= records.len() {
            return;
        }
        let previous_config = self.config.clone();
        let previous_input = self.bridge_input.clone();
        let previous_editing = self.bridge_editing;
        records.remove(index);
        self.config.bridges = records.join("\n");
        self.config.sync_active_bridge_profile();
        match self.bridge_editing {
            Some(editing) if editing == index => {
                self.bridge_editing = None;
                self.bridge_input.clear();
            }
            Some(editing) if editing > index => {
                self.bridge_editing = Some(editing - 1);
            }
            _ => {}
        }
        if !self.persist_config() {
            self.config = previous_config;
            self.bridge_input = previous_input;
            self.bridge_editing = previous_editing;
            self.bridge_error = self.config_storage_error.clone();
        }
    }

    fn render_bridges(&mut self, ui: &mut egui::Ui) {
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("BRIDGE ROUTING")
                            .size(9.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.heading("Connection mode");
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let label = match self.config.bridge_mode.as_str() {
                        "direct" => "Direct connection",
                        "custom" => "Custom bridges enabled",
                        "builtin" if self.config.builtin_bridge == "meek" => "Built-in Meek",
                        "builtin" => "Built-in Snowflake",
                        _ => "Unknown mode",
                    };
                    ui.label(RichText::new(label).strong());
                });
            });
            ui.add_space(8.0);
            let current = if self.config.bridge_mode == "builtin" {
                format!("builtin:{}", self.config.builtin_bridge)
            } else {
                self.config.bridge_mode.clone()
            };
            let mut selected = current.clone();
            egui::ComboBox::from_id_salt("bridge_mode")
                .selected_text(match selected.as_str() {
                    "direct" => "Direct connection",
                    "custom" => "Custom bridge records",
                    "builtin:snowflake" => "Built-in Snowflake",
                    "builtin:meek" => "Built-in Meek",
                    _ => "Select bridge mode",
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut selected, "direct".to_owned(), "Direct connection");
                    ui.selectable_value(&mut selected, "custom".to_owned(), "Custom bridge records");
                    ui.selectable_value(&mut selected, "builtin:snowflake".to_owned(), "Built-in Snowflake");
                    ui.selectable_value(&mut selected, "builtin:meek".to_owned(), "Built-in Meek");
                });
            if selected != current {
                let previous = self.config.clone();
                if let Some(preset) = selected.strip_prefix("builtin:") {
                    self.config.bridge_mode = "builtin".to_owned();
                    self.config.builtin_bridge = preset.to_owned();
                } else {
                    self.config.bridge_mode = selected;
                }
                if self.persist_config() {
                    self.bridge_error = None;
                } else {
                    self.config = previous;
                    self.bridge_error = self.config_storage_error.clone();
                }
            }
            ui.add_space(5.0);
            ui.label(
                RichText::new("Bridge settings use the shared Python config.json and are applied when Tor starts.")
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
            );
        });

        if self.config.bridge_mode == "builtin" {
            ui.add_space(10.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                let preset = if self.config.builtin_bridge == "meek" { "Meek" } else { "Snowflake" };
                ui.label(
                    RichText::new("VERIFIED BUILT-IN PRESET")
                        .size(9.0)
                        .strong()
                        .color(Color32::from_rgb(105, 190, 160)),
                );
                ui.heading(preset);
                ui.label("The preset and its transport command are read from the selected Tor Expert Bundle. Before launch, TorProxy checks the bundle provenance marker, the complete archive SHA-256, the preset records and the installed transport binary.");
                ui.label(
                    RichText::new(format!(
                        "Tor executable: {}",
                        self.tor_executable.as_deref().map(|path| path.display().to_string()).unwrap_or_else(|| "Not found".to_owned())
                    ))
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
                );
                ui.label("Only bundles installed through an official HTTPS download or an OpenPGP-verified import are accepted for built-in presets. Local unverified imports are rejected.");
                if self.snapshot.connection.is_ready() {
                    ui.label(RichText::new("Changes apply after disconnecting and starting Tor again.").size(10.0).color(ui.visuals().weak_text_color()));
                }
                if let Some(error) = &self.bridge_error {
                    ui.label(RichText::new(error).size(10.0).color(Color32::from_rgb(238, 106, 112)));
                }
            });
            return;
        }

        if self.config.bridge_mode != "custom" {
            ui.add_space(10.0);
            egui::Frame::group(ui.style()).show(ui, |ui| {
                ui.heading("Saved bridge profiles");
                ui.label("Your Python bridge lists remain stored for each transport. Direct mode does not pass them to Tor.");
                ui.label(
                    RichText::new(format!(
                        "{} bridge profile(s) are available in config.json.",
                        self.config.bridge_profiles.len()
                    ))
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
                );
            });
            return;
        }

        ui.add_space(10.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(RichText::new("TRANSPORT PROFILE").size(9.0).strong().color(ui.visuals().weak_text_color()));
                    ui.heading("Bridge type");
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let count = self.config.bridges.lines().filter(|line| !line.trim().is_empty()).count();
                    ui.label(RichText::new(format!("{count} saved")).strong());
                });
            });
            let current = self.config.bridge_transport.clone();
            let mut selected = current.clone();
            egui::ComboBox::from_id_salt("bridge_transport")
                .selected_text(match selected.as_str() {
                    "direct" => "Standard bridge",
                    "obfs4" => "obfs4",
                    "snowflake" => "Snowflake",
                    "webtunnel" => "WebTunnel",
                    "meek_lite" => "meek_lite",
                    "mixed" => "Mixed transports",
                    _ => "Select transport",
                })
                .show_ui(ui, |ui| {
                    for (value, title) in [
                        ("direct", "Standard bridge"),
                        ("obfs4", "obfs4"),
                        ("snowflake", "Snowflake"),
                        ("webtunnel", "WebTunnel"),
                        ("meek_lite", "meek_lite"),
                        ("mixed", "Mixed transports"),
                    ] {
                        ui.selectable_value(&mut selected, value.to_owned(), title);
                    }
                });
            if selected != current {
                if self.bridge_input.trim().is_empty() {
                    self.select_bridge_transport(&selected);
                    self.bridge_editing = None;
                } else {
                    self.bridge_error = Some("Save or clear the pending editor text before switching transport profiles.".to_owned());
                }
            }
            ui.label(
                RichText::new("Each transport keeps its own saved list, as in the Python Settings → Bridges page.")
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
            );
        });

        ui.add_space(10.0);
        egui::Frame::group(ui.style()).show(ui, |ui| {
            let editor_title = if self.bridge_editing.is_some() {
                "EDIT BRIDGE RECORD"
            } else {
                "ADD BRIDGE RECORDS"
            };
            ui.label(RichText::new(editor_title).size(9.0).strong().color(ui.visuals().weak_text_color()));
            ui.add_space(4.0);
            ui.add(
                egui::TextEdit::multiline(&mut self.bridge_input)
                    .desired_rows(4)
                    .hint_text("Paste complete Tor bridge records here. Multiple records can be pasted together.")
                    .code_editor()
                    .desired_width(f32::INFINITY),
            );
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let save_label = if self.bridge_editing.is_some() { "Save changes" } else { "Add bridge(s)" };
                if ui.button(RichText::new(save_label).strong()).clicked() {
                    self.save_bridge_editor();
                }
                if ui.button("Clear").clicked() {
                    self.bridge_input.clear();
                    self.bridge_editing = None;
                    self.bridge_error = None;
                }
                if self.bridge_editing.is_some() && ui.button("Cancel edit").clicked() {
                    self.bridge_editing = None;
                    self.bridge_input.clear();
                    self.bridge_error = None;
                }
            });
            if let Some(error) = &self.bridge_error {
                ui.label(RichText::new(error).size(10.0).color(Color32::from_rgb(238, 106, 112)));
            }
            if let Some(error) = &self.config_storage_error {
                ui.label(RichText::new(format!("Configuration storage: {error}")).size(10.0).color(Color32::from_rgb(238, 106, 112)));
            }
        });

        ui.add_space(10.0);
        let records: Vec<String> = self
            .config
            .bridges
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(str::to_owned)
            .collect();
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("Saved bridges");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{} RECORDS", records.len()))
                            .size(9.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                });
            });
            ui.separator();
            if records.is_empty() {
                ui.vertical_centered(|ui| {
                    ui.add_space(14.0);
                    ui.label(RichText::new("No bridges in this profile").strong());
                    ui.label(
                        RichText::new("Paste one or more complete records above.")
                            .size(10.0)
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.add_space(14.0);
                });
            }
            let mut edit = None;
            let mut remove = None;
            for (index, record) in records.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("{:02}", index + 1))
                            .size(10.0)
                            .strong()
                            .color(ui.visuals().weak_text_color()),
                    );
                    ui.add(egui::Label::new(RichText::new(record).monospace().size(10.0)).wrap());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Remove").clicked() {
                            remove = Some(index);
                        }
                        if ui.small_button("Edit").clicked() {
                            edit = Some(index);
                        }
                    });
                });
                if index + 1 < records.len() {
                    ui.separator();
                }
            }
            if let Some(index) = edit {
                self.bridge_editing = Some(index);
                self.bridge_input = records[index].clone();
                self.bridge_error = None;
            }
            if let Some(index) = remove {
                self.remove_bridge(index);
            }
        });

        ui.add_space(10.0);
        let mut sni = self.config.webtunnel_sni_imitation.clone();
        let mut default_tls = self.config.webtunnel_use_default_tls;
        let mut webtunnel_changed = false;
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.heading("WebTunnel compatibility");
            webtunnel_changed |= ui
                .checkbox(
                    &mut default_tls,
                    "Use Go-native TLS (utls=none) for WebTunnel",
                )
                .changed();
            ui.label(
                RichText::new(
                    "This mirrors the Python application's WebTunnel compatibility option.",
                )
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
            );
            ui.horizontal(|ui| {
                ui.label("SNI imitation hostname");
                webtunnel_changed |= ui
                    .add(
                        egui::TextEdit::singleline(&mut sni)
                            .desired_width(220.0)
                            .hint_text("www.example.com"),
                    )
                    .changed();
            });
            if ui.button("Save WebTunnel options").clicked() {
                webtunnel_changed = true;
            }
        });
        if webtunnel_changed {
            match torproxy_core::bridges::normalize_sni_hostname(&sni) {
                Ok(normalized) => {
                    let previous = self.config.clone();
                    self.config.webtunnel_sni_imitation = normalized;
                    self.config.webtunnel_use_default_tls = default_tls;
                    if !self.persist_config() {
                        self.config = previous;
                        self.bridge_error = self.config_storage_error.clone();
                    }
                }
                Err(error) => self.bridge_error = Some(error),
            }
        }

        ui.add_space(8.0);
        if self.snapshot.connection.is_ready() {
            ui.label(RichText::new("Bridge edits are saved now and will be used the next time Tor starts. The active Tor processes are not modified in-place.").size(10.0).color(ui.visuals().weak_text_color()));
        } else {
            ui.label(
                RichText::new(
                    "Saved custom bridges are applied to each Tor worker when you press Connect.",
                )
                .size(10.0)
                .color(ui.visuals().weak_text_color()),
            );
        }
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
        ui.add_space(2.0);
        if ui
            .add_sized(
                [ui.available_width(), 38.0],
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
        ui.add_space(14.0);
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

        ui.add_space(28.0);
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
                RichText::new("NATIVE TOR WORKSPACE")
                    .size(10.0)
                    .color(ui.visuals().weak_text_color()),
            );
            ui.label(
                RichText::new("v0.2.0")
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
                    self.persist_config();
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
            Page::Bridges => self.render_bridges(ui),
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
        let config_path = self
            .config_store
            .as_ref()
            .map(|store| store.path().display().to_string())
            .unwrap_or_else(|| "Unavailable".to_owned());
        let data_path = user_data_directory()
            .map(|path| path.display().to_string())
            .unwrap_or_else(|error| error.to_string());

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
                    if ui.add(
                        egui::DragValue::new(&mut self.config.primary_tor_instances)
                            .range(1..=4)
                            .speed(0.1),
                    ).changed() {
                        self.persist_config();
                    }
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
                if self.config_store.is_some() {
                    "Shared Python config.json · active"
                } else {
                    "Unavailable · settings cannot be saved"
                },
            );
            setting_row(ui, "Config file", &config_path);
            setting_row(ui, "Data directory", &data_path);
            if let Some(error) = &self.config_storage_error {
                ui.label(
                    RichText::new(error)
                        .size(10.0)
                        .color(Color32::from_rgb(238, 106, 112)),
                );
            }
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
            .exact_size(216.0)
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

fn detect_tor_executable(saved_path: Option<&str>) -> Result<PathBuf, String> {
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
    if let Some(saved) = saved_path.filter(|value| !value.trim().is_empty()) {
        let saved = PathBuf::from(saved);
        let candidates = if saved.is_dir() {
            vec![
                saved.join("tor").join(name),
                saved.join(name),
                saved.join("tor").join("tor"),
                saved.join("tor").join("tor.exe"),
            ]
        } else {
            vec![saved.clone()]
        };
        if let Some(candidate) = candidates.into_iter().find(|path| path.is_file()) {
            return candidate.canonicalize().map_err(|error| error.to_string());
        }
        return Err(format!(
            "The saved Tor path does not contain a usable {name}: {}",
            saved.display()
        ));
    }

    // Python TorProxy stores installed Expert Bundles in <data>/bundles.
    // Reuse that inventory before falling back to PATH.
    if let Ok(data_root) = user_data_directory() {
        let bundles = data_root.join("bundles");
        if let Ok(entries) = std::fs::read_dir(&bundles) {
            let mut candidates: Vec<PathBuf> = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path())
                .filter(|path| {
                    path.is_dir()
                        && path
                            .file_name()
                            .and_then(|value| value.to_str())
                            .is_some_and(|value| value.starts_with("tor-expert-bundle-"))
                        && path.join(".torproxy-verified.json").is_file()
                })
                .collect();
            candidates.sort_by_key(|path| {
                std::cmp::Reverse(path.file_name().map(|name| name.to_os_string()))
            });
            for bundle in candidates {
                let executable = bundle.join("tor").join(name);
                if executable.is_file() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if std::fs::metadata(&executable)
                            .map(|metadata| metadata.permissions().mode() & 0o111 != 0)
                            .unwrap_or(false)
                        {
                            return executable.canonicalize().map_err(|error| error.to_string());
                        }
                    }
                    #[cfg(windows)]
                    {
                        return executable.canonicalize().map_err(|error| error.to_string());
                    }
                }
            }
        }
    }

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

impl Drop for TorProxyApp {
    fn drop(&mut self) {
        let _ = self.async_runtime.block_on(self.runtime_handle.shutdown());
    }
}
