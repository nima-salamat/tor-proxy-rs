use std::path::PathBuf;
use std::time::Duration;

use thiserror::Error;

use crate::BuiltinBridge;

/// A fully isolated Tor client process configuration.
///
/// The SOCKS and ControlPort listeners are always bound to IPv4 loopback.
/// Bridge entries are raw bridge records (without a leading "Bridge ").
#[derive(Debug, Clone)]
pub struct TorLaunchConfig {
    pub executable: PathBuf,
    pub data_directory: PathBuf,
    pub socks_port: u16,
    pub control_port: u16,
    pub dns_port: Option<u16>,
    pub bridges: Vec<String>,
    /// Optional Python-compatible built-in Expert Bundle bridge preset.
    pub builtin_bridge_preset: Option<String>,
    /// Resolved bundle-owned preset; populated by TorProcess before validation.
    pub builtin_bridge_config: Option<BuiltinBridge>,
    /// Path to the bundle-owned pluggable transport executable (Lyrebird).
    pub transport_executable: Option<PathBuf>,
    pub webtunnel_sni_imitation: String,
    pub webtunnel_use_default_tls: bool,
    pub startup_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl TorLaunchConfig {
    pub fn new(
        executable: impl Into<PathBuf>,
        data_directory: impl Into<PathBuf>,
        socks_port: u16,
        control_port: u16,
    ) -> Self {
        Self {
            executable: executable.into(),
            data_directory: data_directory.into(),
            socks_port,
            control_port,
            dns_port: None,
            bridges: Vec::new(),
            builtin_bridge_preset: None,
            builtin_bridge_config: None,
            transport_executable: None,
            webtunnel_sni_imitation: String::new(),
            webtunnel_use_default_tls: true,
            startup_timeout: Duration::from_secs(180),
            shutdown_timeout: Duration::from_secs(5),
        }
    }

    pub fn validate(&self) -> Result<(), TorConfigError> {
        if self.socks_port == 0 || self.control_port == 0 {
            return Err(TorConfigError::InvalidPort);
        }

        let mut ports = vec![self.socks_port, self.control_port];
        if let Some(port) = self.dns_port {
            if port == 0 {
                return Err(TorConfigError::InvalidPort);
            }
            ports.push(port);
        }

        ports.sort_unstable();
        if ports.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(TorConfigError::DuplicatePorts);
        }

        if !(Duration::from_secs(5)..=Duration::from_secs(600)).contains(&self.startup_timeout) {
            return Err(TorConfigError::InvalidStartupTimeout);
        }

        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.shutdown_timeout) {
            return Err(TorConfigError::InvalidShutdownTimeout);
        }

        if let Some(preset) = self.builtin_bridge_preset.as_deref() {
            if !matches!(preset, "snowflake" | "meek") {
                return Err(TorConfigError::InvalidBuiltinBridgePreset);
            }
            let resolved = self
                .builtin_bridge_config
                .as_ref()
                .ok_or(TorConfigError::MissingBuiltinBridgeConfig)?;
            let expected_transport = if preset == "snowflake" {
                "snowflake"
            } else {
                "meek_lite"
            };
            if resolved.transport != expected_transport
                || resolved.records.is_empty()
                || resolved.records != self.bridges
                || Some(&resolved.executable) != self.transport_executable.as_ref()
            {
                return Err(TorConfigError::InvalidBuiltinBridgeConfig);
            }
        } else if self.builtin_bridge_config.is_some() {
            return Err(TorConfigError::UnexpectedBuiltinBridgeConfig);
        }

        if self.bridges.len() > 256 {
            return Err(TorConfigError::TooManyBridges);
        }

        for bridge in &self.bridges {
            let value = bridge.trim();
            if value.is_empty()
                || value.len() > 2_048
                || value.bytes().any(|byte| !(0x20..=0x7e).contains(&byte))
                || value.starts_with('#')
            {
                return Err(TorConfigError::InvalidBridgeRecord);
            }
        }
        if !self.webtunnel_sni_imitation.is_empty() {
            validate_sni_hostname(&self.webtunnel_sni_imitation)?;
        }

        let uses_pluggable_transport = self.bridges.iter().any(|bridge| {
            bridge.split_whitespace().next().is_some_and(|transport| {
                matches!(
                    transport.to_ascii_lowercase().as_str(),
                    "obfs4" | "snowflake" | "webtunnel" | "meek_lite"
                )
            })
        });
        if uses_pluggable_transport {
            let executable = self
                .transport_executable
                .as_ref()
                .ok_or(TorConfigError::MissingTransportExecutable)?;
            if !executable.is_file() {
                return Err(TorConfigError::MissingTransportExecutable);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if executable
                    .metadata()
                    .map_err(|_| TorConfigError::MissingTransportExecutable)?
                    .permissions()
                    .mode()
                    & 0o111
                    == 0
                {
                    return Err(TorConfigError::MissingTransportExecutable);
                }
            }
        }

        if self.executable.as_os_str().is_empty() || self.data_directory.as_os_str().is_empty() {
            return Err(TorConfigError::MissingPath);
        }

        Ok(())
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TorConfigError {
    #[error("SOCKS, ControlPort, and DNSPort values must be valid non-zero ports")]
    InvalidPort,
    #[error("SOCKS, ControlPort, and DNSPort must use distinct ports")]
    DuplicatePorts,
    #[error("Tor startup timeout must be between 5 and 600 seconds")]
    InvalidStartupTimeout,
    #[error("Tor shutdown timeout must be between 1 and 60 seconds")]
    InvalidShutdownTimeout,
    #[error("At most 256 bridge records can be configured for one Tor process")]
    TooManyBridges,
    #[error("The selected bridge transport requires the Lyrebird executable beside Tor")]
    MissingTransportExecutable,
    #[error("the selected built-in bridge preset is invalid")]
    InvalidBuiltinBridgePreset,
    #[error("the built-in bridge preset has not been resolved from a verified Expert Bundle")]
    MissingBuiltinBridgeConfig,
    #[error("the supplied built-in bridge configuration is inconsistent")]
    InvalidBuiltinBridgeConfig,
    #[error("a built-in bridge configuration was supplied without selecting a preset")]
    UnexpectedBuiltinBridgeConfig,
    #[error("WebTunnel SNI must be a valid DNS hostname")]
    InvalidSniHostname,
    #[error("A bridge record is empty, too long, or contains unsafe characters")]
    InvalidBridgeRecord,
    #[error("Tor executable and data directory paths are required")]
    MissingPath,
}

fn validate_sni_hostname(value: &str) -> Result<(), TorConfigError> {
    if value.len() > 253 || value.parse::<std::net::IpAddr>().is_ok() {
        return Err(TorConfigError::InvalidSniHostname);
    }
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(TorConfigError::InvalidSniHostname);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{TorConfigError, TorLaunchConfig};
    use std::time::Duration;

    fn config() -> TorLaunchConfig {
        TorLaunchConfig::new("tor", "tor-data", 19_155, 19_156)
    }

    #[test]
    fn valid_loopback_listener_configuration_is_accepted() {
        assert!(config().validate().is_ok());
    }

    #[test]
    fn duplicate_ports_are_rejected() {
        let mut value = config();
        value.control_port = value.socks_port;
        assert_eq!(value.validate(), Err(TorConfigError::DuplicatePorts));
    }

    #[test]
    fn zero_dns_port_is_rejected() {
        let mut value = config();
        value.dns_port = Some(0);
        assert_eq!(value.validate(), Err(TorConfigError::InvalidPort));
    }

    #[test]
    fn bridge_newline_injection_is_rejected() {
        let mut value = config();
        value
            .bridges
            .push("obfs4 127.0.0.1:1\nControlPort 0".to_owned());
        assert_eq!(value.validate(), Err(TorConfigError::InvalidBridgeRecord));
    }

    #[test]
    fn timeouts_are_bounded() {
        let mut value = config();
        value.startup_timeout = Duration::from_secs(1);
        assert_eq!(value.validate(), Err(TorConfigError::InvalidStartupTimeout));
    }
}
