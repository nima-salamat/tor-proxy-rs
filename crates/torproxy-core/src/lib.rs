//! Shared domain contracts for the native TorProxy application.
//!
//! This crate intentionally contains no GUI or operating-system side effects.

pub mod bridges;
pub mod config;
pub mod model;

pub use config::{
    AppConfig, ConfigError, ConfigStoreError, ListenerOverrides, SharedConfigStore, ThemeMode,
    user_config_directory, user_data_directory,
};
pub use model::{
    AppSnapshot, ConnectionState, LogEntry, LogLevel, ProxyEndpoints, TrafficCounters,
};
