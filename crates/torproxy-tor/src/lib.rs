//! Supervised Tor process management and authenticated ControlPort access.
//!
//! The crate owns only processes it spawned itself. It never adopts or kills
//! processes discovered by PID, and every network listener is loopback-only.

mod config;
mod control;
mod process;

pub use config::{TorConfigError, TorLaunchConfig};
pub use process::{
    TorError, TorLogLine, TorLogStream, TorProcess, TorStartReport, TorStopReport,
};
