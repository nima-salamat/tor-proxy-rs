use serde::{Deserialize, Serialize};
use thiserror::Error;

const CURRENT_SCHEMA_VERSION: u32 = 1;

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
    pub listener_overrides: ListenerOverrides,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            theme: ThemeMode::Dark,
            manage_system_proxy_automatically: true,
            http_proxy_enabled: true,
            primary_tor_instances: 1,
            listener_overrides: ListenerOverrides::default(),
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
                    return Err(ConfigError::DuplicatePort(
                        left_port,
                        left_name,
                        right_name,
                    ));
                }
            }
        }

        Ok(())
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
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, ConfigError};

    #[test]
    fn defaults_match_safe_single_instance_baseline() {
        let config = AppConfig::default();

        assert_eq!(config.schema_version, 1);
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
}
