use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::bridges::{infer_bridge_transport, parse_bridge_text};

const CURRENT_SCHEMA_VERSION: u32 = 10;
const BRIDGE_PROFILES: [&str; 6] = [
    "direct",
    "obfs4",
    "snowflake",
    "webtunnel",
    "meek_lite",
    "mixed",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    Light,
    #[default]
    Dark,
    System,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ListenerOverrides {
    pub socks: Option<u16>,
    pub http: Option<u16>,
    pub control: Option<u16>,
    pub dns: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub schema_version: u32,
    pub theme: ThemeMode,
    pub manage_system_proxy_automatically: bool,
    pub http_proxy_enabled: bool,
    pub primary_tor_instances: u8,
    pub tor_path: Option<String>,
    pub listener_overrides: ListenerOverrides,
    pub bridge_mode: String,
    pub builtin_bridge: String,
    pub bridge_transport: String,
    pub bridges: String,
    pub bridge_profiles: BTreeMap<String, String>,
    pub webtunnel_sni_imitation: String,
    pub webtunnel_use_default_tls: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        let bridge_profiles = BRIDGE_PROFILES
            .iter()
            .map(|transport| ((*transport).to_owned(), String::new()))
            .collect();
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            theme: ThemeMode::Dark,
            manage_system_proxy_automatically: true,
            http_proxy_enabled: true,
            primary_tor_instances: 1,
            tor_path: None,
            listener_overrides: ListenerOverrides::default(),
            bridge_mode: "direct".to_owned(),
            builtin_bridge: "snowflake".to_owned(),
            bridge_transport: "direct".to_owned(),
            bridges: String::new(),
            bridge_profiles,
            webtunnel_sni_imitation: String::new(),
            webtunnel_use_default_tls: true,
        }
    }
}

impl AppConfig {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if !(1..=4).contains(&self.primary_tor_instances) {
            return Err(ConfigError::InvalidPrimaryInstanceCount(
                self.primary_tor_instances,
            ));
        }
        let ports = [
            ("SOCKS", self.listener_overrides.socks),
            ("HTTP", self.listener_overrides.http),
            ("ControlPort", self.listener_overrides.control),
            ("DNSPort", self.listener_overrides.dns),
        ];
        for (name, port) in ports {
            if port == Some(0) {
                return Err(ConfigError::InvalidPort(name));
            }
        }
        for (index, (left_name, left_port)) in ports.iter().enumerate() {
            let Some(left_port) = *left_port else {
                continue;
            };
            for (right_name, right_port) in ports.iter().skip(index + 1) {
                if *right_port == Some(left_port) {
                    return Err(ConfigError::DuplicatePort(left_port, left_name, right_name));
                }
            }
        }
        if !matches!(self.bridge_mode.as_str(), "direct" | "custom" | "builtin") {
            return Err(ConfigError::InvalidBridgeMode(self.bridge_mode.clone()));
        }
        if !matches!(self.builtin_bridge.as_str(), "snowflake" | "meek") {
            return Err(ConfigError::InvalidBuiltinBridge(
                self.builtin_bridge.clone(),
            ));
        }
        if !BRIDGE_PROFILES.contains(&self.bridge_transport.as_str()) {
            return Err(ConfigError::InvalidBridgeTransport(
                self.bridge_transport.clone(),
            ));
        }
        if self.bridges.len() > 65_536 {
            return Err(ConfigError::BridgeTextTooLarge);
        }
        for (transport, profile) in &self.bridge_profiles {
            if !BRIDGE_PROFILES.contains(&transport.as_str()) {
                return Err(ConfigError::InvalidBridgeTransport(transport.clone()));
            }
            if profile.len() > 65_536 {
                return Err(ConfigError::BridgeTextTooLarge);
            }
        }
        if self.webtunnel_sni_imitation.len() > 253 {
            return Err(ConfigError::InvalidSni);
        }
        Ok(())
    }

    pub fn set_bridge_transport(&mut self, transport: &str) -> Result<(), ConfigError> {
        if !BRIDGE_PROFILES.contains(&transport) {
            return Err(ConfigError::InvalidBridgeTransport(transport.to_owned()));
        }
        self.bridge_profiles
            .insert(self.bridge_transport.clone(), self.bridges.clone());
        self.bridge_transport = transport.to_owned();
        self.bridges = self
            .bridge_profiles
            .get(transport)
            .cloned()
            .unwrap_or_default();
        Ok(())
    }

    pub fn sync_active_bridge_profile(&mut self) {
        self.bridge_profiles
            .insert(self.bridge_transport.clone(), self.bridges.clone());
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("primary Tor instance count must be between 1 and 4 (received {0})")]
    InvalidPrimaryInstanceCount(u8),
    #[error("{0} port cannot be zero")]
    InvalidPort(&'static str),
    #[error("port {0} is assigned to both {1} and {2}")]
    DuplicatePort(u16, &'static str, &'static str),
    #[error("unsupported bridge mode '{0}'")]
    InvalidBridgeMode(String),
    #[error("unsupported bridge transport profile '{0}'")]
    InvalidBridgeTransport(String),
    #[error("unsupported built-in bridge preset '{0}'")]
    InvalidBuiltinBridge(String),
    #[error("bridge list is larger than 65,536 characters")]
    BridgeTextTooLarge,
    #[error("invalid bridge records: {0}")]
    InvalidBridges(String),
    #[error("WebTunnel SNI hostname is too long or invalid")]
    InvalidSni,
}

#[derive(Debug, Error)]
pub enum ConfigStoreError {
    #[error("could not locate the per-user {0} directory")]
    MissingUserDirectory(&'static str),
    #[error("could not read shared TorProxy configuration at {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("shared TorProxy configuration at {path} is not valid JSON: {source}")]
    Json {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
    #[error("shared TorProxy configuration at {path} is invalid: {reason}")]
    Invalid { path: PathBuf, reason: String },
    #[error("could not persist shared TorProxy configuration at {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

pub fn user_config_directory() -> Result<PathBuf, ConfigStoreError> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .or_else(|| home_directory().map(|home| home.join("AppData").join("Roaming")))
            .ok_or(ConfigStoreError::MissingUserDirectory("configuration"))?;
        Ok(root.join("TorProxy"))
    }
    #[cfg(target_os = "macos")]
    {
        let root =
            home_directory().ok_or(ConfigStoreError::MissingUserDirectory("configuration"))?;
        Ok(root
            .join("Library")
            .join("Application Support")
            .join("TorProxy")
            .join("Config"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let root = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| home_directory().map(|home| home.join(".config")))
            .ok_or(ConfigStoreError::MissingUserDirectory("configuration"))?;
        Ok(root.join("torproxy"))
    }
}

pub fn user_data_directory() -> Result<PathBuf, ConfigStoreError> {
    #[cfg(windows)]
    {
        let root = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .or_else(|| home_directory().map(|home| home.join("AppData").join("Local")))
            .ok_or(ConfigStoreError::MissingUserDirectory("data"))?;
        Ok(root.join("TorProxy"))
    }
    #[cfg(target_os = "macos")]
    {
        let root = home_directory().ok_or(ConfigStoreError::MissingUserDirectory("data"))?;
        Ok(root
            .join("Library")
            .join("Application Support")
            .join("TorProxy"))
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let root = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .or_else(|| home_directory().map(|home| home.join(".local").join("share")))
            .ok_or(ConfigStoreError::MissingUserDirectory("data"))?;
        Ok(root.join("torproxy"))
    }
}

fn home_directory() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("USERPROFILE")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("HOME").map(PathBuf::from)
    }
}

#[cfg(windows)]
fn atomic_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;
    unsafe extern "system" {
        fn MoveFileExW(
            existing_file_name: *const u16,
            new_file_name: *const u16,
            flags: u32,
        ) -> i32;
    }
    let source_wide: Vec<u16> = source
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let destination_wide: Vec<u16> = destination
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let result = unsafe {
        MoveFileExW(
            source_wide.as_ptr(),
            destination_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn atomic_replace(source: &Path, destination: &Path) -> std::io::Result<()> {
    fs::rename(source, destination)
}

/// Lossless adapter for the Python TorProxy config.json schema. Saving only
/// updates fields understood by the Rust UI and retains every other Python key.
#[derive(Debug, Clone)]
pub struct SharedConfigStore {
    path: PathBuf,
}

impl SharedConfigStore {
    pub fn open_default() -> Result<Self, ConfigStoreError> {
        Ok(Self {
            path: user_config_directory()?.join("config.json"),
        })
    }

    pub fn at(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[allow(clippy::field_reassign_with_default)]
    pub fn load(&self) -> Result<AppConfig, ConfigStoreError> {
        if !self.path.exists() {
            let config = AppConfig::default();
            self.save(&config)?;
            return Ok(config);
        }
        let raw = self.read_object()?;
        // Loading a legacy JSON object intentionally maps individual persisted keys.
        let mut config = AppConfig::default();
        config.schema_version = raw
            .get("schema_version")
            .and_then(Value::as_u64)
            .and_then(|value| u32::try_from(value).ok())
            .unwrap_or(CURRENT_SCHEMA_VERSION)
            .max(CURRENT_SCHEMA_VERSION);
        config.theme = match raw
            .get("theme_preference")
            .and_then(Value::as_str)
            .or_else(|| raw.get("mode").and_then(Value::as_str))
        {
            Some("light") => ThemeMode::Light,
            Some("system") => ThemeMode::System,
            _ => ThemeMode::Dark,
        };
        config.manage_system_proxy_automatically = raw
            .get("system_proxy_auto")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        config.http_proxy_enabled = raw
            .get("http_proxy_enabled")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        config.primary_tor_instances = match raw.get("primary_tor_instances") {
            Some(Value::Number(value)) => value
                .as_u64()
                .and_then(|value| u8::try_from(value).ok())
                .filter(|value| (1..=4).contains(value))
                .ok_or_else(|| ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "primary_tor_instances must be an integer between 1 and 4".to_owned(),
                })?,
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "primary_tor_instances must be an integer between 1 and 4".to_owned(),
                });
            }
            None => 1,
        };
        config.tor_path = raw
            .get("tor_path")
            .and_then(Value::as_str)
            .filter(|path| !path.trim().is_empty())
            .map(str::to_owned);

        let saved_bridges = match raw.get("bridges") {
            Some(Value::String(value)) if value.len() <= 65_536 => value.as_str(),
            None => "",
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "bridges must be a string no longer than 65,536 characters".to_owned(),
                });
            }
        };
        let legacy_bridge = match raw.get("bridge") {
            Some(Value::Bool(value)) => *value,
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "bridge must be a boolean".to_owned(),
                });
            }
            None => false,
        };
        config.bridge_mode = match raw.get("bridge_mode") {
            Some(Value::String(mode)) => mode.clone(),
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "bridge_mode must be a string".to_owned(),
                });
            }
            None => if legacy_bridge { "custom" } else { "direct" }.to_owned(),
        };
        config.builtin_bridge = match raw.get("builtin_bridge") {
            Some(Value::String(preset)) => preset.clone(),
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "builtin_bridge must be a string".to_owned(),
                });
            }
            None => "snowflake".to_owned(),
        };

        config.bridge_transport = match raw.get("bridge_transport") {
            Some(Value::String(transport)) if BRIDGE_PROFILES.contains(&transport.as_str()) => {
                transport.clone()
            }
            Some(Value::String(transport)) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: format!("unsupported bridge transport profile '{transport}'"),
                });
            }
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "bridge_transport must be a string".to_owned(),
                });
            }
            None => parse_bridge_text(saved_bridges)
                .map(|records| infer_bridge_transport(&records))
                .unwrap_or_else(|_| "mixed".to_owned()),
        };

        if raw.contains_key("bridge_profiles")
            && !raw.get("bridge_profiles").is_some_and(Value::is_object)
        {
            return Err(ConfigStoreError::Invalid {
                path: self.path.clone(),
                reason: "bridge_profiles must be a JSON object".to_owned(),
            });
        }
        if let Some(profiles) = raw.get("bridge_profiles").and_then(Value::as_object) {
            for (transport, value) in profiles {
                if !BRIDGE_PROFILES.contains(&transport.as_str()) {
                    return Err(ConfigStoreError::Invalid {
                        path: self.path.clone(),
                        reason: format!("unsupported bridge profile '{transport}'"),
                    });
                }
                let text = value.as_str().ok_or_else(|| ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: format!("bridge_profiles.{transport} must be a string"),
                })?;
                if text.len() > 65_536 {
                    return Err(ConfigStoreError::Invalid {
                        path: self.path.clone(),
                        reason: format!("bridge_profiles.{transport} is too large"),
                    });
                }
                config
                    .bridge_profiles
                    .insert(transport.clone(), text.to_owned());
            }
        }

        // Match Python Config._prepare_bridge_profiles: the legacy bridges field
        // is the live startup list. Only migrate from a profile if the bridges
        // key itself was absent in the source JSON.
        config.bridges = saved_bridges.to_owned();
        if !raw.contains_key("bridges") {
            config.bridges = config
                .bridge_profiles
                .get(&config.bridge_transport)
                .cloned()
                .unwrap_or_default();
        }
        if !raw.contains_key("bridge_profiles") || !saved_bridges.is_empty() {
            config
                .bridge_profiles
                .insert(config.bridge_transport.clone(), config.bridges.clone());
        }

        // Older Python config files stored an enabled Snowflake/Meek selection
        // as an empty custom profile. Migrate that state to the actual verified
        // bundle preset instead of leaving the user with an unusable empty list.
        if config.bridge_mode == "custom"
            && legacy_bridge
            && config.bridges.trim().is_empty()
            && config
                .bridge_profiles
                .get(&config.bridge_transport)
                .is_none_or(|profile| profile.trim().is_empty())
        {
            match config.bridge_transport.as_str() {
                "snowflake" => {
                    config.bridge_mode = "builtin".to_owned();
                    config.builtin_bridge = "snowflake".to_owned();
                }
                "meek_lite" => {
                    config.bridge_mode = "builtin".to_owned();
                    config.builtin_bridge = "meek".to_owned();
                }
                _ => {}
            }
        }
        // Python Settings normalizes active and saved bridge records before
        // presenting per-transport cards. Normalize valid profiles here too,
        // but preserve malformed legacy text so the user can repair it.
        for profile in config.bridge_profiles.values_mut() {
            if let Ok(records) = parse_bridge_text(profile) {
                *profile = records.join("\n");
            }
        }
        if let Ok(records) = parse_bridge_text(&config.bridges) {
            config.bridges = records.join("\n");
            config.bridge_profiles.insert(
                config.bridge_transport.clone(),
                config.bridges.clone(),
            );
        }

        config.webtunnel_sni_imitation = match raw.get("webtunnel_sni_imitation") {
            Some(Value::String(value)) => value.clone(),
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "webtunnel_sni_imitation must be a string".to_owned(),
                });
            }
            None => String::new(),
        };
        config.webtunnel_use_default_tls = match raw.get("webtunnel_use_default_tls") {
            Some(Value::Bool(value)) => *value,
            Some(_) => {
                return Err(ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: "webtunnel_use_default_tls must be a boolean".to_owned(),
                });
            }
            None => true,
        };
        config.webtunnel_sni_imitation =
            crate::bridges::normalize_sni_hostname(&config.webtunnel_sni_imitation).map_err(
                |reason| ConfigStoreError::Invalid {
                    path: self.path.clone(),
                    reason: format!("webtunnel_sni_imitation is invalid: {reason}"),
                },
            )?;
        config
            .validate()
            .map_err(|error| ConfigStoreError::Invalid {
                path: self.path.clone(),
                reason: error.to_string(),
            })?;
        Ok(config)
    }

    pub fn save(&self, config: &AppConfig) -> Result<(), ConfigStoreError> {
        config
            .validate()
            .map_err(|error| ConfigStoreError::Invalid {
                path: self.path.clone(),
                reason: error.to_string(),
            })?;
        let mut raw = if self.path.exists() {
            self.read_object()?
        } else {
            Map::new()
        };
        let previous_schema = raw
            .get("schema_version")
            .and_then(Value::as_u64)
            .unwrap_or(CURRENT_SCHEMA_VERSION as u64);
        raw.insert(
            "schema_version".to_owned(),
            Value::from(previous_schema.max(CURRENT_SCHEMA_VERSION as u64)),
        );
        raw.insert(
            "mode".to_owned(),
            Value::from(if config.theme == ThemeMode::Light {
                "light"
            } else {
                "dark"
            }),
        );
        raw.insert(
            "theme_preference".to_owned(),
            Value::from(match config.theme {
                ThemeMode::Light => "light",
                ThemeMode::Dark => "dark",
                ThemeMode::System => "system",
            }),
        );
        raw.insert(
            "system_proxy_auto".to_owned(),
            Value::from(config.manage_system_proxy_automatically),
        );
        raw.insert(
            "http_proxy_enabled".to_owned(),
            Value::from(config.http_proxy_enabled),
        );
        raw.insert(
            "primary_tor_instances".to_owned(),
            Value::from(config.primary_tor_instances),
        );
        if let Some(path) = &config.tor_path {
            raw.insert("tor_path".to_owned(), Value::from(path.as_str()));
        }
        raw.insert(
            "bridge_mode".to_owned(),
            Value::from(config.bridge_mode.as_str()),
        );
        raw.insert(
            "builtin_bridge".to_owned(),
            Value::from(config.builtin_bridge.as_str()),
        );
        raw.insert(
            "bridge".to_owned(),
            Value::from(config.bridge_mode != "direct"),
        );
        raw.insert(
            "bridge_transport".to_owned(),
            Value::from(config.bridge_transport.as_str()),
        );
        raw.insert("bridges".to_owned(), Value::from(config.bridges.as_str()));
        raw.insert(
            "bridge_profiles".to_owned(),
            Value::Object(
                config
                    .bridge_profiles
                    .iter()
                    .map(|(key, value)| (key.clone(), Value::from(value.as_str())))
                    .collect(),
            ),
        );
        raw.insert(
            "webtunnel_sni_imitation".to_owned(),
            Value::from(config.webtunnel_sni_imitation.as_str()),
        );
        raw.insert(
            "webtunnel_use_default_tls".to_owned(),
            Value::from(config.webtunnel_use_default_tls),
        );
        self.write_object(&raw)
    }

    fn read_object(&self) -> Result<Map<String, Value>, ConfigStoreError> {
        let content = fs::read_to_string(&self.path).map_err(|source| ConfigStoreError::Read {
            path: self.path.clone(),
            source,
        })?;
        let value: Value =
            serde_json::from_str(&content).map_err(|source| ConfigStoreError::Json {
                path: self.path.clone(),
                source,
            })?;
        value
            .as_object()
            .cloned()
            .ok_or_else(|| ConfigStoreError::Invalid {
                path: self.path.clone(),
                reason: "configuration root must be a JSON object".to_owned(),
            })
    }

    fn write_object(&self, raw: &Map<String, Value>) -> Result<(), ConfigStoreError> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| ConfigStoreError::Invalid {
                path: self.path.clone(),
                reason: "configuration path has no parent directory".to_owned(),
            })?;
        fs::create_dir_all(parent).map_err(|source| ConfigStoreError::Write {
            path: self.path.clone(),
            source,
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|source| {
                ConfigStoreError::Write {
                    path: self.path.clone(),
                    source,
                }
            })?;
        }
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let temp_path = parent.join(format!(".config.json.{}.{}.tmp", std::process::id(), nonce));
        let result = (|| -> std::io::Result<()> {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&temp_path)?;
            serde_json::to_writer_pretty(&mut file, raw).map_err(std::io::Error::other)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            atomic_replace(&temp_path, &self.path)?;
            #[cfg(unix)]
            OpenOptions::new().read(true).open(parent)?.sync_all()?;
            Ok(())
        })();
        if let Err(source) = result {
            let _ = fs::remove_file(&temp_path);
            return Err(ConfigStoreError::Write {
                path: self.path.clone(),
                source,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, ConfigError, SharedConfigStore, ThemeMode};
    use std::fs;

    #[test]
    fn defaults_match_safe_single_instance_baseline() {
        let config = AppConfig::default();
        assert_eq!(config.schema_version, 10);
        assert_eq!(config.primary_tor_instances, 1);
        assert!(config.manage_system_proxy_automatically);
        assert!(config.http_proxy_enabled);
        assert!(config.validate().is_ok());
    }

    #[test]
    fn invalid_instance_count_is_rejected() {
        let config = AppConfig {
            primary_tor_instances: 0,
            ..AppConfig::default()
        };
        assert_eq!(
            config.validate(),
            Err(ConfigError::InvalidPrimaryInstanceCount(0))
        );
    }

    #[test]
    fn duplicate_listener_ports_are_rejected() {
        let mut config = AppConfig::default();
        config.listener_overrides.socks = Some(9155);
        config.listener_overrides.http = Some(9155);
        assert!(matches!(
            config.validate(),
            Err(ConfigError::DuplicatePort(9155, "SOCKS", "HTTP"))
        ));
    }

    #[test]
    fn older_partial_json_uses_defaults_for_new_fields() {
        let config: AppConfig =
            serde_json::from_str(r#"{"schema_version":1,"primary_tor_instances":2}"#)
                .expect("legacy-compatible config should deserialize");
        assert_eq!(config.primary_tor_instances, 2);
        assert!(config.http_proxy_enabled);
        assert!(config.listener_overrides.socks.is_none());
    }

    #[test]
    fn loads_python_bridge_profiles_and_preserves_unknown_settings() {
        let directory =
            std::env::temp_dir().join(format!("torproxy-config-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.json");
        fs::write(
            &path,
            r#"{
            "schema_version": 10, "mode": "light", "theme_preference": "light",
            "bridge": true, "bridge_mode": "custom", "bridge_transport": "obfs4",
            "bridges": "obfs4 198.51.100.8:443",
            "bridge_profiles": {"direct": "", "obfs4": "obfs4 198.51.100.8:443"},
            "python_only_setting": {"kept": true}
        }"#,
        )
        .unwrap();
        let store = SharedConfigStore::at(&path);
        let mut config = store.load().unwrap();
        assert_eq!(config.theme, ThemeMode::Light);
        assert_eq!(config.bridge_mode, "custom");
        assert_eq!(config.bridge_transport, "obfs4");
        config.primary_tor_instances = 2;
        store.save(&config).unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved["python_only_setting"]["kept"], true);
        assert_eq!(saved["bridge_profiles"]["obfs4"], config.bridges);
        assert_eq!(saved["primary_tor_instances"], 2);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn switching_transport_keeps_separate_manual_lists() {
        let mut config = AppConfig {
            bridge_transport: "obfs4".to_owned(),
            bridges: "obfs4 198.51.100.8:443".to_owned(),
            ..AppConfig::default()
        };
        config.set_bridge_transport("snowflake").unwrap();
        assert_eq!(config.bridges, "");
        config.bridges = "snowflake 198.51.100.9:443".to_owned();
        config.set_bridge_transport("obfs4").unwrap();
        assert_eq!(config.bridges, "obfs4 198.51.100.8:443");
    }

    #[test]
    fn migrates_legacy_empty_snowflake_and_meek_profiles_to_builtin_modes() {
        for (transport, preset) in [("snowflake", "snowflake"), ("meek_lite", "meek")] {
            let directory = std::env::temp_dir().join(format!(
                "torproxy-config-builtin-{}-{}",
                std::process::id(),
                preset
            ));
            let _ = fs::remove_dir_all(&directory);
            fs::create_dir_all(&directory).unwrap();
            let path = directory.join("config.json");
            fs::write(
                &path,
                format!(
                    r#"{{"bridge":true,"bridge_mode":"custom","bridge_transport":"{transport}","bridges":""}}"#
                ),
            ).unwrap();

            let config = SharedConfigStore::at(&path).load().unwrap();
            assert_eq!(config.bridge_mode, "builtin");
            assert_eq!(config.builtin_bridge, preset);
            assert!(config.bridges.is_empty());
            let _ = fs::remove_dir_all(directory);
        }
    }

    #[test]
    fn explicit_empty_active_list_does_not_replace_a_saved_python_profile() {
        let directory = std::env::temp_dir().join(format!(
            "torproxy-config-empty-profile-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.json");
        fs::write(
            &path,
            r#"{
                "bridge": true,
                "bridge_mode": "custom",
                "bridge_transport": "obfs4",
                "bridges": "",
                "bridge_profiles": {"direct":"","obfs4":"obfs4 198.51.100.8:443"}
            }"#,
        )
        .unwrap();

        let config = SharedConfigStore::at(&path).load().unwrap();
        assert_eq!(config.bridges, "");
        assert_eq!(config.bridge_profiles["obfs4"], "obfs4 198.51.100.8:443");
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn loads_and_persists_python_selected_tor_path_and_builtin_meek_preset() {
        let directory =
            std::env::temp_dir().join(format!("torproxy-config-tor-path-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.json");
        fs::write(
            &path,
            r#"{
                "tor_path": "C:\\TorProxy\\bundles\\tor-expert-bundle-windows-x86_64-test",
                "bridge": true,
                "bridge_mode": "builtin",
                "builtin_bridge": "meek",
                "bridge_transport": "meek_lite",
                "bridges": "",
                "bridge_profiles": {"direct":"","meek_lite":""}
            }"#,
        )
        .unwrap();

        let store = SharedConfigStore::at(&path);
        let mut config = store.load().unwrap();
        assert_eq!(
            config.tor_path.as_deref(),
            Some("C:\\TorProxy\\bundles\\tor-expert-bundle-windows-x86_64-test")
        );
        assert_eq!(config.bridge_mode, "builtin");
        assert_eq!(config.builtin_bridge, "meek");
        config.theme = ThemeMode::Light;
        store.save(&config).unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(saved["tor_path"], config.tor_path.as_deref().unwrap());
        assert_eq!(saved["builtin_bridge"], "meek");
        let _ = fs::remove_dir_all(directory);
    }
    #[test]
    fn normalizes_python_bridge_records_without_discarding_invalid_text() {
        let directory = std::env::temp_dir().join(format!(
            "torproxy-config-bridge-normalize-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let path = directory.join("config.json");
        fs::write(
            &path,
            r#"{
                "bridge":true,
                "bridge_mode":"custom",
                "bridge_transport":"obfs4",
                "bridges":"Bridge OBFS4 198.51.100.8:443 0123456789ABCDEF0123456789ABCDEF01234567",
                "bridge_profiles":{"direct":"","obfs4":"Bridge OBFS4 198.51.100.8:443 0123456789ABCDEF0123456789ABCDEF01234567","snowflake":"legacy invalid text"},
                "webtunnel_sni_imitation":"WWW.Example.COM."
            }"#,
        ).unwrap();

        let config = SharedConfigStore::at(&path).load().unwrap();
        assert_eq!(
            config.bridges,
            "obfs4 198.51.100.8:443 0123456789ABCDEF0123456789ABCDEF01234567"
        );
        assert_eq!(
            config.bridge_profiles["obfs4"],
            "obfs4 198.51.100.8:443 0123456789ABCDEF0123456789ABCDEF01234567"
        );
        assert_eq!(config.bridge_profiles["snowflake"], "legacy invalid text");
        assert_eq!(config.webtunnel_sni_imitation, "www.example.com");
        let _ = fs::remove_dir_all(directory);
    }


}
