//! Shared domain contracts for the native TorProxy application.
//!
//! This crate intentionally contains no GUI or operating-system side effects.

pub mod config;
pub mod model;

pub use config::{AppConfig, ConfigError, ListenerOverrides, ThemeMode};
pub use model::{
    AppSnapshot, ConnectionState, LogEntry, LogLevel, ProxyEndpoints, TrafficCounters,
};
