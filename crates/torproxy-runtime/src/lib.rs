//! Single-owner application runtime for the primary Tor process.
//!
//! The actor serializes lifecycle commands and remains responsive to a
//! disconnect request while Tor is bootstrapping. Startup cancellation is
//! propagated into the process manager, which reaps its child before releasing
//! the exclusive DataDirectory lock.

mod egress;
pub use egress::{EgressVerification, EgressVerificationError, verify_tor_egress};

use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use thiserror::Error;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::time::{MissedTickBehavior, interval};

use torproxy_proxy::{
    GatewayMetricsSnapshot, HttpProxy, HttpProxyConfig, HttpProxyMetricsSnapshot, SocksGateway,
    SocksGatewayConfig,
};
use torproxy_tor::{
    TorLaunchConfig, TorLogLine, TorLogStream, TorPoolError, TorPoolStopReport, TorProcessPool,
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
        worker_pids: Vec<u32>,
        worker_count: usize,
        worker_socks_addresses: Vec<String>,
        socks_address: String,
        control_address: String,
        gateway_address: String,
        http_address: String,
        bootstrap_ms: u128,
    },
    Ready {
        pid: u32,
        worker_pids: Vec<u32>,
        worker_count: usize,
        worker_socks_addresses: Vec<String>,
        socks_address: String,
        control_address: String,
        gateway_address: String,
        http_address: String,
        bootstrap_ms: u128,
        exit_ip: String,
    },
    Failed {
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeSnapshot {
    pub state: RuntimeState,
    pub gateway_metrics: Option<GatewayMetricsSnapshot>,
    pub http_metrics: Option<HttpProxyMetricsSnapshot>,
    pub verification_error: Option<String>,
    pub recent_logs: VecDeque<TorLogLine>,
}

impl Default for RuntimeSnapshot {
    fn default() -> Self {
        Self {
            state: RuntimeState::Stopped,
            gateway_metrics: None,
            http_metrics: None,
            verification_error: None,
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
    #[error("Local SOCKS gateway operation failed: {0}")]
    Proxy(String),
    #[error("Local HTTP proxy operation failed: {0}")]
    HttpProxy(String),
    #[error("Tor egress verification failed: {0}")]
    Verification(String),
}

enum RuntimeCommand {
    Connect {
        configs: Vec<TorLaunchConfig>,
        response: oneshot::Sender<Result<(), RuntimeError>>,
    },
    Disconnect {
        response: oneshot::Sender<Result<Option<TorPoolStopReport>, RuntimeError>>,
    },
    NewIdentity {
        response: oneshot::Sender<Result<(), RuntimeError>>,
    },
    VerifyEgress {
        response: oneshot::Sender<Result<EgressVerification, RuntimeError>>,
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
        self.connect_workers(vec![config]).await
    }

    /// Start one to four independently owned Tor workers as a single transaction.
    pub async fn connect_workers(&self, configs: Vec<TorLaunchConfig>) -> Result<(), RuntimeError> {
        let (response, receive) = oneshot::channel();
        self.commands
            .send(RuntimeCommand::Connect { configs, response })
            .await
            .map_err(|_| RuntimeError::Closed)?;
        receive.await.map_err(|_| RuntimeError::Closed)?
    }

    /// Cancel an in-progress startup or gracefully stop the managed Tor child.
    pub async fn disconnect(&self) -> Result<Option<TorPoolStopReport>, RuntimeError> {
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

    /// Retry the independent Tor exit verification through the managed SOCKS gateway.
    pub async fn verify_egress(&self) -> Result<EgressVerification, RuntimeError> {
        let (response, receive) = oneshot::channel();
        self.commands
            .send(RuntimeCommand::VerifyEgress { response })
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

/// Runtime-owned local gateway configuration.
#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub gateway_listen_address: SocketAddr,
    pub http_listen_address: SocketAddr,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            gateway_listen_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9_155),
            http_listen_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10_818),
        }
    }
}

/// Spawn a Tor runtime actor with the default loopback SOCKS gateway on port 9155.
pub fn spawn_tor_runtime() -> TorRuntimeHandle {
    spawn_tor_runtime_with_config(RuntimeConfig::default())
}

/// Spawn a Tor runtime actor with an explicit gateway bind address.
pub fn spawn_tor_runtime_with_config(config: RuntimeConfig) -> TorRuntimeHandle {
    let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
    let (snapshot_sender, snapshot) = watch::channel(RuntimeSnapshot::default());

    tokio::spawn(run_actor(receiver, snapshot_sender, config));

    TorRuntimeHandle { commands, snapshot }
}

async fn run_actor(
    mut commands: mpsc::Receiver<RuntimeCommand>,
    snapshot: watch::Sender<RuntimeSnapshot>,
    config: RuntimeConfig,
) {
    let mut process: Option<TorProcessPool> = None;
    let mut gateway: Option<SocksGateway> = None;
    let mut http_proxy: Option<HttpProxy> = None;
    let mut verification_task: Option<
        tokio::task::JoinHandle<Result<EgressVerification, EgressVerificationError>>,
    > = None;
    let mut pending_verification_response: Option<
        oneshot::Sender<Result<EgressVerification, RuntimeError>>,
    > = None;
    let (log_sender, mut log_receiver) = mpsc::channel::<TorLogLine>(512);
    let mut log_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut metrics_tick = interval(Duration::from_secs(1));
    metrics_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        let event = tokio::select! {
            command = commands.recv() => ActorEvent::Command(command),
            log = log_receiver.recv() => ActorEvent::Log(log),
            verification = next_verification(&mut verification_task), if verification_task.is_some() => {
                ActorEvent::Verification(verification)
            }
            _ = metrics_tick.tick() => ActorEvent::Metrics,
        };

        match event {
            ActorEvent::Command(Some(RuntimeCommand::Connect {
                configs: tor_configs,
                response,
            })) => {
                if process.is_some() {
                    let _ = response.send(Err(RuntimeError::Busy));
                    continue;
                }

                set_state(&snapshot, RuntimeState::Starting);
                let outcome = start_interruptibly(tor_configs, &mut commands, &snapshot).await;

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
                        let stop_result = started.stop().await.map(Some).map_err(runtime_tor_error);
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
                        let reports = started.start_report().workers.clone();
                        let first_report = reports
                            .first()
                            .expect("validated Tor worker pool is non-empty")
                            .clone();
                        let worker_pids = reports.iter().map(|worker| worker.pid).collect();
                        let worker_socks_addresses = started.socks_addresses();
                        let worker_count = reports.len();
                        match start_gateway_for_tor(&started, config.gateway_listen_address).await {
                            Ok(running_gateway) => {
                                let gateway_address = running_gateway.local_address().to_string();
                                let http_result = HttpProxy::start(HttpProxyConfig::new(
                                    config.http_listen_address,
                                    running_gateway.local_address(),
                                ))
                                .await;
                                match http_result {
                                    Ok(running_http) => {
                                        let http_address = running_http.local_address().to_string();
                                        set_gateway_metrics(
                                            &snapshot,
                                            Some(running_gateway.metrics()),
                                        );
                                        set_http_metrics(&snapshot, Some(running_http.metrics()));
                                        set_verification_error(&snapshot, None);
                                        verification_task = Some(tokio::spawn(verify_tor_egress(
                                            running_gateway.local_address(),
                                        )));
                                        stop_log_forwarders(&mut log_tasks);
                                        for (worker_index, mut worker_logs) in
                                            started.subscribe_logs()
                                        {
                                            let sender = log_sender.clone();
                                            log_tasks.push(tokio::spawn(async move {
                                                loop {
                                                    match worker_logs.recv().await {
                                                        Ok(mut entry) => {
                                                            entry.line = format!(
                                                                "[worker {worker_index}] {}",
                                                                entry.line
                                                            );
                                                            match sender.try_send(entry) {
                                                                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                                                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                                                            }
                                                        }
                                                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                                            let _ = sender.try_send(TorLogLine {
                                                                stream: TorLogStream::Stderr,
                                                                line: format!(
                                                                    "[worker {worker_index}] Log stream skipped {skipped} messages."
                                                                ),
                                                            });
                                                        }
                                                        Err(broadcast::error::RecvError::Closed) => break,
                                                    }
                                                }
                                            }));
                                        }
                                        process = Some(started);
                                        gateway = Some(running_gateway);
                                        http_proxy = Some(running_http);
                                        set_state(
                                            &snapshot,
                                            RuntimeState::BootstrappedUnverified {
                                                pid: first_report.pid,
                                                worker_pids,
                                                worker_count,
                                                worker_socks_addresses,
                                                socks_address: first_report.socks_address,
                                                control_address: first_report.control_address,
                                                gateway_address,
                                                http_address,
                                                bootstrap_ms: first_report
                                                    .bootstrap_duration
                                                    .as_millis(),
                                            },
                                        );
                                        let _ = response.send(Ok(()));
                                    }
                                    Err(http_error) => {
                                        let gateway_cleanup =
                                            running_gateway.shutdown().await.map(|_| ()).map_err(
                                                |error| RuntimeError::Proxy(error.to_string()),
                                            );
                                        let tor_cleanup = started
                                            .stop()
                                            .await
                                            .map(|_| ())
                                            .map_err(runtime_tor_error);
                                        let error = combine_shutdown_results(gateway_cleanup, tor_cleanup)
                                            .err()
                                            .map_or_else(
                                                || RuntimeError::HttpProxy(http_error.to_string()),
                                                |cleanup| RuntimeError::HttpProxy(format!(
                                                    "{http_error}; startup rollback failed: {cleanup}"
                                                )),
                                            );
                                        set_gateway_metrics(&snapshot, None);
                                        set_http_metrics(&snapshot, None);
                                        set_state(
                                            &snapshot,
                                            RuntimeState::Failed {
                                                reason: error.to_string(),
                                            },
                                        );
                                        let _ = response.send(Err(error));
                                    }
                                }
                            }
                            Err(error) => {
                                let cleanup = started.stop().await.map_err(runtime_tor_error);
                                let error = match cleanup {
                                    Ok(_) => error,
                                    Err(cleanup_error) => RuntimeError::Proxy(format!(
                                        "{error}; Tor cleanup also failed: {cleanup_error}"
                                    )),
                                };
                                set_gateway_metrics(&snapshot, None);
                                set_http_metrics(&snapshot, None);
                                set_state(
                                    &snapshot,
                                    RuntimeState::Failed {
                                        reason: error.to_string(),
                                    },
                                );
                                let _ = response.send(Err(error));
                            }
                        }
                    }
                    Err(error) => {
                        let cancelled = error.is_cancelled();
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
                if process.is_none() {
                    stop_log_forwarders(&mut log_tasks);
                    cancel_verification(&mut verification_task, &mut pending_verification_response);
                    let proxy_result = stop_proxy_stack(http_proxy.take(), gateway.take()).await;
                    set_gateway_metrics(&snapshot, None);
                    set_http_metrics(&snapshot, None);
                    if let Err(error) = proxy_result {
                        set_state(
                            &snapshot,
                            RuntimeState::Failed {
                                reason: error.to_string(),
                            },
                        );
                        let _ = response.send(Err(error));
                    } else {
                        set_state(&snapshot, RuntimeState::Stopped);
                        let _ = response.send(Err(RuntimeError::NotRunning));
                    }
                    continue;
                }

                stop_log_forwarders(&mut log_tasks);
                cancel_verification(&mut verification_task, &mut pending_verification_response);
                set_state(&snapshot, RuntimeState::Stopping);
                let proxy_result = stop_proxy_stack(http_proxy.take(), gateway.take()).await;
                set_gateway_metrics(&snapshot, None);
                set_http_metrics(&snapshot, None);
                let tor_result = process
                    .take()
                    .expect("checked above")
                    .stop()
                    .await
                    .map(Some)
                    .map_err(runtime_tor_error);
                let result = combine_disconnect_results(proxy_result, tor_result);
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
            ActorEvent::Command(Some(RuntimeCommand::VerifyEgress { response })) => {
                let Some(_running_process) = process.as_ref() else {
                    let _ = response.send(Err(RuntimeError::NotRunning));
                    continue;
                };
                let Some(running_gateway) = gateway.as_ref() else {
                    let _ = response.send(Err(RuntimeError::NotRunning));
                    continue;
                };
                if verification_task.is_some() {
                    let _ = response.send(Err(RuntimeError::Busy));
                    continue;
                }

                set_bootstrapped_unverified(&snapshot);
                pending_verification_response = Some(response);
                verification_task = Some(tokio::spawn(verify_tor_egress(
                    running_gateway.local_address(),
                )));
            }
            ActorEvent::Command(Some(RuntimeCommand::Shutdown { response })) => {
                stop_log_forwarders(&mut log_tasks);
                cancel_verification(&mut verification_task, &mut pending_verification_response);
                set_state(&snapshot, RuntimeState::Stopping);
                let proxy_result = stop_proxy_stack(http_proxy.take(), gateway.take()).await;
                set_gateway_metrics(&snapshot, None);
                set_http_metrics(&snapshot, None);
                let tor_result = match process.take() {
                    Some(running) => running.stop().await.map(|_| ()).map_err(runtime_tor_error),
                    None => Ok(()),
                };
                let result = combine_shutdown_results(proxy_result, tor_result);
                set_state_from_stop(&snapshot, result.clone());
                let _ = response.send(result);
                return;
            }
            ActorEvent::Command(None) => {
                stop_log_forwarders(&mut log_tasks);
                cancel_verification(&mut verification_task, &mut pending_verification_response);
                let proxy_result = stop_proxy_stack(http_proxy.take(), gateway.take()).await;
                set_gateway_metrics(&snapshot, None);
                set_http_metrics(&snapshot, None);
                let tor_result = match process.take() {
                    Some(running) => running.stop().await.map(|_| ()).map_err(runtime_tor_error),
                    None => Ok(()),
                };
                let result = combine_shutdown_results(proxy_result, tor_result);
                set_state_from_stop(&snapshot, result);
                return;
            }
            ActorEvent::Log(Some(log)) => push_log(&snapshot, log),
            ActorEvent::Log(None) => {}
            ActorEvent::Verification(result) => {
                verification_task = None;
                let result = match result {
                    Some(Ok(result)) => result,
                    Some(Err(error)) => Err(EgressVerificationError::Network(error.to_string())),
                    None => Err(EgressVerificationError::Network(
                        "The verification task ended unexpectedly".to_owned(),
                    )),
                };

                match result {
                    Ok(verification) => {
                        let process_running = match process.as_mut() {
                            Some(process) => process.is_running().await,
                            None => Ok(false),
                        };
                        match process_running {
                            Ok(true) => {
                                set_verified_state(&snapshot, &verification);
                                set_verification_error(&snapshot, None);
                                push_log(
                                    &snapshot,
                                    TorLogLine {
                                        stream: TorLogStream::Stdout,
                                        line: format!(
                                            "Tor egress verified through exit {}",
                                            verification.exit_ip
                                        ),
                                    },
                                );
                                if let Some(response) = pending_verification_response.take() {
                                    let _ = response.send(Ok(verification));
                                }
                            }
                            Ok(false) => {
                                let error = RuntimeError::Verification(
                                    "The Tor process stopped during egress verification".to_owned(),
                                );
                                set_verification_error(&snapshot, Some(error.to_string()));
                                if let Some(response) = pending_verification_response.take() {
                                    let _ = response.send(Err(error));
                                }
                            }
                            Err(process_error) => {
                                let error = RuntimeError::Verification(format!(
                                    "Could not confirm Tor process ownership during egress verification: {process_error}"
                                ));
                                set_verification_error(&snapshot, Some(error.to_string()));
                                if let Some(response) = pending_verification_response.take() {
                                    let _ = response.send(Err(error));
                                }
                            }
                        }
                    }
                    Err(error) => {
                        let message = error.to_string();
                        set_verification_error(&snapshot, Some(message.clone()));
                        push_log(
                            &snapshot,
                            TorLogLine {
                                stream: TorLogStream::Stderr,
                                line: format!("Tor egress verification did not pass: {message}"),
                            },
                        );
                        if let Some(response) = pending_verification_response.take() {
                            let _ = response.send(Err(RuntimeError::Verification(message)));
                        }
                    }
                }
            }
            ActorEvent::Metrics => {
                let metrics = gateway.as_ref().map(SocksGateway::metrics);
                let http_metrics = http_proxy.as_ref().map(HttpProxy::metrics);
                set_gateway_metrics(&snapshot, metrics);
                set_http_metrics(&snapshot, http_metrics);
            }
        }
    }
}

async fn start_gateway_for_tor(
    tor: &TorProcessPool,
    listen_address: SocketAddr,
) -> Result<SocksGateway, RuntimeError> {
    let upstreams = tor
        .socks_addresses()
        .into_iter()
        .map(|address| {
            address.parse::<SocketAddr>().map_err(|error| {
                RuntimeError::Proxy(format!("Managed Tor SOCKS address is invalid: {error}"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    SocksGateway::start(SocksGatewayConfig::new(listen_address, upstreams))
        .await
        .map_err(|error| RuntimeError::Proxy(error.to_string()))
}

async fn stop_gateway(gateway: Option<SocksGateway>) -> Result<(), RuntimeError> {
    match gateway {
        Some(gateway) => gateway
            .shutdown()
            .await
            .map(|_| ())
            .map_err(|error| RuntimeError::Proxy(error.to_string())),
        None => Ok(()),
    }
}

async fn stop_http_proxy(proxy: Option<HttpProxy>) -> Result<(), RuntimeError> {
    match proxy {
        Some(proxy) => proxy
            .shutdown()
            .await
            .map(|_| ())
            .map_err(|error| RuntimeError::HttpProxy(error.to_string())),
        None => Ok(()),
    }
}

async fn stop_proxy_stack(
    http_proxy: Option<HttpProxy>,
    gateway: Option<SocksGateway>,
) -> Result<(), RuntimeError> {
    let http_result = stop_http_proxy(http_proxy).await;
    let gateway_result = stop_gateway(gateway).await;
    match (http_result, gateway_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(error), Ok(())) | (Ok(()), Err(error)) => Err(error),
        (Err(http_error), Err(gateway_error)) => Err(RuntimeError::HttpProxy(format!(
            "{http_error}; SOCKS gateway shutdown also failed: {gateway_error}"
        ))),
    }
}

fn combine_disconnect_results(
    gateway_result: Result<(), RuntimeError>,
    tor_result: Result<Option<TorPoolStopReport>, RuntimeError>,
) -> Result<Option<TorPoolStopReport>, RuntimeError> {
    match (gateway_result, tor_result) {
        (Ok(()), Ok(report)) => Ok(report),
        (Err(proxy_error), Ok(_)) => Err(proxy_error),
        (Ok(()), Err(tor_error)) => Err(tor_error),
        (Err(proxy_error), Err(tor_error)) => Err(RuntimeError::Proxy(format!(
            "{proxy_error}; Tor shutdown also failed: {tor_error}"
        ))),
    }
}

fn combine_shutdown_results(
    gateway_result: Result<(), RuntimeError>,
    tor_result: Result<(), RuntimeError>,
) -> Result<(), RuntimeError> {
    match (gateway_result, tor_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(proxy_error), Ok(())) => Err(proxy_error),
        (Ok(()), Err(tor_error)) => Err(tor_error),
        (Err(proxy_error), Err(tor_error)) => Err(RuntimeError::Proxy(format!(
            "{proxy_error}; Tor shutdown also failed: {tor_error}"
        ))),
    }
}

enum ActorEvent {
    Command(Option<RuntimeCommand>),
    Log(Option<TorLogLine>),
    Verification(
        Option<Result<Result<EgressVerification, EgressVerificationError>, tokio::task::JoinError>>,
    ),
    Metrics,
}

struct StartOutcome {
    result: Result<TorProcessPool, TorPoolError>,
    cancel_requested: bool,
    channel_closed: bool,
    disconnect_response: Option<oneshot::Sender<Result<Option<TorPoolStopReport>, RuntimeError>>>,
    shutdown_response: Option<oneshot::Sender<Result<(), RuntimeError>>>,
}

async fn start_interruptibly(
    configs: Vec<TorLaunchConfig>,
    commands: &mut mpsc::Receiver<RuntimeCommand>,
    snapshot: &watch::Sender<RuntimeSnapshot>,
) -> StartOutcome {
    let (cancel_sender, cancel_receiver) = watch::channel(false);
    let start = TorProcessPool::start_with_cancel(configs, cancel_receiver);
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
                    Some(RuntimeCommand::VerifyEgress { response }) => {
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

fn stop_log_forwarders(tasks: &mut Vec<tokio::task::JoinHandle<()>>) {
    for task in tasks.drain(..) {
        task.abort();
    }
}

async fn next_verification(
    task: &mut Option<tokio::task::JoinHandle<Result<EgressVerification, EgressVerificationError>>>,
) -> Option<Result<Result<EgressVerification, EgressVerificationError>, tokio::task::JoinError>> {
    match task {
        Some(task) => Some(task.await),
        None => std::future::pending().await,
    }
}

fn cancel_verification(
    task: &mut Option<tokio::task::JoinHandle<Result<EgressVerification, EgressVerificationError>>>,
    response: &mut Option<oneshot::Sender<Result<EgressVerification, RuntimeError>>>,
) {
    if let Some(task) = task.take() {
        task.abort();
    }
    if let Some(response) = response.take() {
        let _ = response.send(Err(RuntimeError::Cancelled));
    }
}

fn set_verification_error(sender: &watch::Sender<RuntimeSnapshot>, error: Option<String>) {
    sender.send_modify(|snapshot| snapshot.verification_error = error);
}

fn set_verified_state(sender: &watch::Sender<RuntimeSnapshot>, verification: &EgressVerification) {
    sender.send_modify(|snapshot| {
        if let RuntimeState::BootstrappedUnverified {
            pid,
            worker_pids,
            worker_count,
            worker_socks_addresses,
            socks_address,
            control_address,
            gateway_address,
            http_address,
            bootstrap_ms,
        } = snapshot.state.clone()
        {
            snapshot.state = RuntimeState::Ready {
                pid,
                worker_pids,
                worker_count,
                worker_socks_addresses,
                socks_address,
                control_address,
                gateway_address,
                http_address,
                bootstrap_ms,
                exit_ip: verification.exit_ip.to_string(),
            };
        }
    });
}

fn set_bootstrapped_unverified(sender: &watch::Sender<RuntimeSnapshot>) {
    sender.send_modify(|snapshot| {
        if let RuntimeState::Ready {
            pid,
            worker_pids,
            worker_count,
            worker_socks_addresses,
            socks_address,
            control_address,
            gateway_address,
            http_address,
            bootstrap_ms,
            ..
        } = snapshot.state.clone()
        {
            snapshot.state = RuntimeState::BootstrappedUnverified {
                pid,
                worker_pids,
                worker_count,
                worker_socks_addresses,
                socks_address,
                control_address,
                gateway_address,
                http_address,
                bootstrap_ms,
            };
        }
    });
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

fn set_gateway_metrics(
    sender: &watch::Sender<RuntimeSnapshot>,
    metrics: Option<GatewayMetricsSnapshot>,
) {
    sender.send_modify(|snapshot| snapshot.gateway_metrics = metrics);
}

fn set_http_metrics(
    sender: &watch::Sender<RuntimeSnapshot>,
    metrics: Option<HttpProxyMetricsSnapshot>,
) {
    sender.send_modify(|snapshot| snapshot.http_metrics = metrics);
}

fn set_state_from_stop<T>(
    sender: &watch::Sender<RuntimeSnapshot>,
    result: Result<T, RuntimeError>,
) {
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

fn runtime_tor_error(error: TorPoolError) -> RuntimeError {
    RuntimeError::Tor(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{RuntimeConfig, RuntimeError, RuntimeState, spawn_tor_runtime};
    use std::path::PathBuf;
    use std::time::Duration;
    use torproxy_tor::TorLaunchConfig;

    fn invalid_config() -> TorLaunchConfig {
        let mut config = TorLaunchConfig::new(
            PathBuf::from("missing-tor"),
            PathBuf::from("test-data"),
            19_155,
            19_156,
        );
        config.startup_timeout = Duration::from_secs(1);
        config
    }

    #[test]
    fn default_proxy_endpoints_are_loopback_and_distinct() {
        let config = RuntimeConfig::default();
        assert!(config.gateway_listen_address.ip().is_loopback());
        assert!(config.http_listen_address.ip().is_loopback());
        assert_ne!(config.gateway_listen_address, config.http_listen_address);
        assert_eq!(config.gateway_listen_address.port(), 9_155);
        assert_eq!(config.http_listen_address.port(), 10_818);
    }

    #[test]
    fn verification_error_is_empty_before_the_first_attempt() {
        assert_eq!(super::RuntimeSnapshot::default().verification_error, None);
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
