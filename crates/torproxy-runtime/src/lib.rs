//! Single-owner application runtime for the primary Tor process.
//!
//! The actor serializes lifecycle commands and remains responsive to a
//! disconnect request while Tor is bootstrapping. Startup cancellation is
//! propagated into the process manager, which reaps its child before releasing
//! the exclusive DataDirectory lock.

use std::collections::VecDeque;

use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot, watch};

use torproxy_tor::{
    TorLaunchConfig, TorLogLine, TorLogStream, TorProcess, TorStartReport, TorStopReport,
};

const COMMAND_CAPACITY: usize = 32;
const MAX_RECENT_LOG_LINES: usize = 200;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeState {
    Stopped,
    Starting,
    Stopping,
    /// Tor bootstrap and the local SOCKS5 handshake completed. This state is
    /// deliberately not called "Verified": an independent Tor egress check is
    /// still required before system proxy integration may be enabled.
    BootstrappedUnverified {
        pid: u32,
        socks_address: String,
        control_address: String,
        bootstrap_ms: u128,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSnapshot {
    pub state: RuntimeState,
    pub recent_logs: VecDeque<TorLogLine>,
}

impl Default for RuntimeSnapshot {
    fn default() -> Self {
        Self {
            state: RuntimeState::Stopped,
            recent_logs: VecDeque::new(),
        }
    }
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("The Tor runtime actor is no longer available")]
    Closed,
    #[error("A Tor lifecycle operation is already in progress")]
    Busy,
    #[error("Tor is not running")]
    NotRunning,
    #[error("Tor startup was cancelled")]
    Cancelled,
    #[error("Tor runtime operation failed: {0}")]
    Tor(String),
}

enum RuntimeCommand {
    Connect {
        config: TorLaunchConfig,
        response: oneshot::Sender<Result<(), RuntimeError>>,
    },
    Disconnect {
        response: oneshot::Sender<Result<Option<TorStopReport>, RuntimeError>>,
    },
    NewIdentity {
        response: oneshot::Sender<Result<(), RuntimeError>>,
    },
    Shutdown {
        response: oneshot::Sender<Result<(), RuntimeError>>,
    },
}

/// Cloneable, asynchronous handle to the single-owner Tor runtime actor.
#[derive(Clone)]
pub struct TorRuntimeHandle {
    commands: mpsc::Sender<RuntimeCommand>,
    snapshot: watch::Receiver<RuntimeSnapshot>,
}

impl TorRuntimeHandle {
    /// Queue a Tor connection. Success means Tor bootstrapped and its local
    /// SOCKS5 listener passed a protocol handshake; it does not mean egress
    /// verification or system proxy changes have completed.
    pub async fn connect(&self, config: TorLaunchConfig) -> Result<(), RuntimeError> {
        let (response, receive) = oneshot::channel();
        self.commands
            .send(RuntimeCommand::Connect { config, response })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        receive.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Cancel an in-progress startup or gracefully stop the managed Tor child.
    pub async fn disconnect(&self) -> Result<Option<TorStopReport>, RuntimeError> {
        let (response, receive) = oneshot::channel();
        self.commands
            .send(RuntimeCommand::Disconnect { response })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        receive.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Request Tor's rate-limited NEWNYM signal for subsequent circuits.
    pub async fn new_identity(&self) -> Result<(), RuntimeError> {
        let (response, receive) = oneshot::channel();
        self.commands
            .send(RuntimeCommand::NewIdentity { response })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        receive.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Stop the actor and reap its Tor child before returning.
    pub async fn shutdown(&self) -> Result<(), RuntimeError> {
        let (response, receive) = oneshot::channel();
        self.commands
            .send(RuntimeCommand::Shutdown { response })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        receive.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Get a consistent, non-blocking snapshot for UI rendering.
    pub fn snapshot(&self) -> RuntimeSnapshot {
        self.snapshot.borrow().clone()
    }

    /// Subscribe to state and bounded recent-log updates.
    pub fn subscribe(&self) -> watch::Receiver<RuntimeSnapshot> {
        self.snapshot.clone()
    }
}

/// Spawn a Tor runtime actor on the current Tokio runtime.
pub fn spawn_tor_runtime() -> TorRuntimeHandle {
    let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
    let (snapshot_sender, snapshot) = watch::channel(RuntimeSnapshot::default());

    tokio::spawn(run_actor(receiver, snapshot_sender));

    TorRuntimeHandle { commands, snapshot }
}

async fn run_actor(
    mut commands: mpsc::Receiver<RuntimeCommand>,
    snapshot: watch::Sender<RuntimeSnapshot>,
) {
    let mut process: Option<TorProcess> = None;
    let mut log_receiver: Option<broadcast::Receiver<TorLogLine>> = None;

    loop {
        let event = tokio::select! {
            command = commands.recv() => ActorEvent::Command(command),
            log = next_log(&mut log_receiver) => ActorEvent::Log(log),
        };

        match event {
            ActorEvent::Command(Some(RuntimeCommand::Connect { config, response })) => {
                if process.is_some() {
                    let _ = response.send(Err(RuntimeError::Busy));
                    continue;
                }

                set_state(&snapshot, RuntimeState::Starting);
                let outcome = start_interruptibly(config, &mut commands, &snapshot).await;

                let StartOutcome {
                    result,
                    cancel_requested,
                    channel_closed,
                    disconnect_response,
                    shutdown_response,
                } = outcome;
                let shutdown_requested = shutdown_response.is_some();

                match result {
                    Ok(started) if cancel_requested => {
                        let stop_result = started
                            .stop()
                            .await
                            .map(Some)
                            .map_err(runtime_tor_error);
                        if let Some(disconnect_response) = disconnect_response {
                            let _ = disconnect_response.send(stop_result.clone());
                        }
                        if let Some(shutdown_response) = shutdown_response {
                            let _ = shutdown_response.send(stop_result.clone().map(|_| ()));
                        }
                        set_state_from_stop(&snapshot, stop_result);
                        if channel_closed || shutdown_requested {
                            return;
                        }
                        let _ = response.send(Err(RuntimeError::Cancelled));
                    }
                    Ok(started) => {
                        let report = started.start_report().clone();
                        log_receiver = Some(started.subscribe_logs());
                        process = Some(started);
                        set_state(
                            &snapshot,
                            RuntimeState::BootstrappedUnverified {
                                pid: report.pid,
                                socks_address: report.socks_address,
                                control_address: report.control_address,
                                bootstrap_ms: report.bootstrap_duration.as_millis(),
                            },
                        );
                        let _ = response.send(Ok(()));
                    }
                    Err(error) => {
                        let cancelled = matches!(&error, torproxy_tor::TorError::Cancelled);
                        let message = error.to_string();
                        if cancelled {
                            set_state(&snapshot, RuntimeState::Stopped);
                        } else {
                            set_state(
                                &snapshot,
                                RuntimeState::Failed {
                                    reason: message.clone(),
                                },
                            );
                        }

                        let connect_result = if cancelled {
                            Err(RuntimeError::Cancelled)
                        } else {
                            Err(RuntimeError::Tor(message.clone()))
                        };
                        let _ = response.send(connect_result);

                        if let Some(disconnect_response) = disconnect_response {
                            let result = if cancelled {
                                Ok(None)
                            } else {
                                Err(RuntimeError::Tor(message.clone()))
                            };
                            let _ = disconnect_response.send(result);
                        }
                        if let Some(shutdown_response) = shutdown_response {
                            let result = if cancelled {
                                Ok(())
                            } else {
                                Err(RuntimeError::Tor(message))
                            };
                            let _ = shutdown_response.send(result);
                        }
                        if channel_closed || shutdown_requested {
                            return;
                        }
                    }
                }
            }
            ActorEvent::Command(Some(RuntimeCommand::Disconnect { response })) => {
                let Some(running) = process.take() else {
                    set_state(&snapshot, RuntimeState::Stopped);
                    let _ = response.send(Err(RuntimeError::NotRunning));
                    continue;
                };

                log_receiver = None;
                set_state(&snapshot, RuntimeState::Stopping);
                let result = running.stop().await.map(Some).map_err(runtime_tor_error);
                set_state_from_stop(&snapshot, result.clone());
                let _ = response.send(result);
            }
            ActorEvent::Command(Some(RuntimeCommand::NewIdentity { response })) => {
                let Some(running) = process.as_mut() else {
                    let _ = response.send(Err(RuntimeError::NotRunning));
                    continue;
                };
                let result = running.new_identity().await.map_err(runtime_tor_error);
                let _ = response.send(result);
            }
            ActorEvent::Command(Some(RuntimeCommand::Shutdown { response })) => {
                log_receiver = None;
                let result = match process.take() {
                    Some(running) => {
                        set_state(&snapshot, RuntimeState::Stopping);
                        running.stop().await.map(|_| ()).map_err(runtime_tor_error)
                    }
                    None => Ok(()),
                };
                set_state_from_stop(&snapshot, result.clone());
                let _ = response.send(result);
                return;
            }
            ActorEvent::Command(Some(RuntimeCommand::Connect { response, .. })) => {
                let _ = response.send(Err(RuntimeError::Busy));
            }
            ActorEvent::Command(None) => {
                log_receiver = None;
                if let Some(running) = process.take() {
                    set_state(&snapshot, RuntimeState::Stopping);
                    let result = running.stop().await.map(|_| ()).map_err(runtime_tor_error);
                    set_state_from_stop(&snapshot, result);
                }
                return;
            }
            ActorEvent::Log(Some(Ok(log))) => push_log(&snapshot, log),
            ActorEvent::Log(Some(Err(broadcast::error::RecvError::Lagged(count)))) => {
                push_log(
                    &snapshot,
                    TorLogLine {
                        stream: TorLogStream::Stderr,
                        line: format!(
                            "The UI log stream skipped {count} buffered Tor log messages."
                        ),
                    },
                );
            }
            ActorEvent::Log(Some(Err(broadcast::error::RecvError::Closed))) => {
                log_receiver = None;
            }
            ActorEvent::Log(None) => {}
        }
    }
}

enum ActorEvent {
    Command(Option<RuntimeCommand>),
    Log(Option<Result<TorLogLine, broadcast::error::RecvError>>),
}

struct StartOutcome {
    result: Result<TorProcess, torproxy_tor::TorError>,
    cancel_requested: bool,
    channel_closed: bool,
    disconnect_response: Option<oneshot::Sender<Result<Option<TorStopReport>, RuntimeError>>>,
    shutdown_response: Option<oneshot::Sender<Result<(), RuntimeError>>>,
}

async fn start_interruptibly(
    config: TorLaunchConfig,
    commands: &mut mpsc::Receiver<RuntimeCommand>,
    snapshot: &watch::Sender<RuntimeSnapshot>,
) -> StartOutcome {
    let (cancel_sender, cancel_receiver) = watch::channel(false);
    let start = TorProcess::start_with_cancel(config, cancel_receiver);
    tokio::pin!(start);

    let mut cancel_requested = false;
    let mut channel_closed = false;
    let mut disconnect_response = None;
    let mut shutdown_response = None;

    let result = loop {
        tokio::select! {
            result = &mut start => break result,
            command = commands.recv() => {
                match command {
                    Some(RuntimeCommand::Disconnect { response }) => {
                        cancel_requested = true;
                        disconnect_response = Some(response);
                        let _ = cancel_sender.send(true);
                        set_state(snapshot, RuntimeState::Stopping);
                        break start.await;
                    }
                    Some(RuntimeCommand::Shutdown { response }) => {
                        cancel_requested = true;
                        shutdown_response = Some(response);
                        let _ = cancel_sender.send(true);
                        set_state(snapshot, RuntimeState::Stopping);
                        break start.await;
                    }
                    Some(RuntimeCommand::Connect { response, .. }) => {
                        let _ = response.send(Err(RuntimeError::Busy));
                    }
                    Some(RuntimeCommand::NewIdentity { response }) => {
                        let _ = response.send(Err(RuntimeError::NotRunning));
                    }
                    None => {
                        cancel_requested = true;
                        channel_closed = true;
                        let _ = cancel_sender.send(true);
                        break start.await;
                    }
                }
            }
        }
    };

    StartOutcome {
        result,
        cancel_requested,
        channel_closed,
        disconnect_response,
        shutdown_response,
    }
}

async fn next_log(
    receiver: &mut Option<broadcast::Receiver<TorLogLine>>,
) -> Option<Result<TorLogLine, broadcast::error::RecvError>> {
    match receiver {
        Some(receiver) => Some(receiver.recv().await),
        None => std::future::pending().await,
    }
}

fn set_state(sender: &watch::Sender<RuntimeSnapshot>, state: RuntimeState) {
    sender.send_modify(|snapshot| snapshot.state = state);
}

fn push_log(sender: &watch::Sender<RuntimeSnapshot>, log: TorLogLine) {
    sender.send_modify(|snapshot| {
        snapshot.recent_logs.push_back(log);
        while snapshot.recent_logs.len() > MAX_RECENT_LOG_LINES {
            snapshot.recent_logs.pop_front();
        }
    });
}

fn set_state_from_stop<T>(sender: &watch::Sender<RuntimeSnapshot>, result: Result<T, RuntimeError>) {
    match result {
        Ok(_) => set_state(sender, RuntimeState::Stopped),
        Err(error) => set_state(
            sender,
            RuntimeState::Failed {
                reason: error.to_string(),
            },
        ),
    }
}

fn runtime_tor_error(error: torproxy_tor::TorError) -> RuntimeError {
    RuntimeError::Tor(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{RuntimeError, RuntimeState, spawn_tor_runtime};
    use torproxy_tor::TorLaunchConfig;
    use std::path::PathBuf;
    use std::time::Duration;

    fn invalid_config() -> TorLaunchConfig {
        let mut config =
            TorLaunchConfig::new(PathBuf::from("missing-tor"), PathBuf::from("test-data"), 19_155, 19_156);
        config.startup_timeout = Duration::from_secs(1);
        config
    }

    #[tokio::test]
    async fn runtime_starts_in_stopped_state() {
        let runtime = spawn_tor_runtime();
        assert_eq!(runtime.snapshot().state, RuntimeState::Stopped);
        runtime.shutdown().await.expect("runtime should shut down");
    }

    #[tokio::test]
    async fn invalid_configuration_is_reported_without_starting_tor() {
        let runtime = spawn_tor_runtime();
        let mut config = invalid_config();
        config.socks_port = config.control_port;

        assert!(matches!(
            runtime.connect(config).await,
            Err(RuntimeError::Tor(_))
        ));
        assert!(matches!(
            runtime.snapshot().state,
            RuntimeState::Failed { .. }
        ));

        runtime.shutdown().await.expect("runtime should shut down");
    }

    #[tokio::test]
    async fn invalid_tor_setup_is_reported_without_spawning_a_process() {
        let runtime = spawn_tor_runtime();
        let result = runtime.connect(invalid_config()).await;
        assert!(matches!(result, Err(RuntimeError::Tor(_))));
        runtime.shutdown().await.expect("runtime should shut down");
    }
}
