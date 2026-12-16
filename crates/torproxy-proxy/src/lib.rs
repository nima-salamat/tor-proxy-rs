//! Stable loopback SOCKS5 gateway in front of one or more managed Tor workers.
//!
//! The gateway only connects to configured loopback Tor SOCKS endpoints. It
//! has no direct-network fallback path. The SOCKS negotiation is relayed to
//! Tor unchanged so hostname resolution remains on the Tor side.

use std::net::SocketAddr;
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;

use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tracing::{debug, warn};

const MAX_WORKERS: usize = 4;
const MAX_CONNECTIONS: usize = 4_096;
const GREETING_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone)]
pub struct SocksGatewayConfig {
    pub listen_address: SocketAddr,
    pub tor_workers: Vec<SocketAddr>,
    pub max_connections: usize,
    pub connect_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl SocksGatewayConfig {
    pub fn new(listen_address: SocketAddr, tor_workers: Vec<SocketAddr>) -> Self {
        Self {
            listen_address,
            tor_workers,
            max_connections: 256,
            connect_timeout: Duration::from_secs(2),
            shutdown_timeout: Duration::from_secs(5),
        }
    }

    pub fn validate(&self) -> Result<(), GatewayError> {
        if !self.listen_address.ip().is_loopback() {
            return Err(GatewayError::NonLoopbackListener);
        }
        if self.tor_workers.is_empty() || self.tor_workers.len() > MAX_WORKERS {
            return Err(GatewayError::InvalidWorkerCount);
        }
        if self.tor_workers.iter().any(|worker| {
            !worker.ip().is_loopback() || worker.port() == 0 || *worker == self.listen_address
        }) {
            return Err(GatewayError::InvalidWorkerAddress);
        }
        if !(1..=MAX_CONNECTIONS).contains(&self.max_connections) {
            return Err(GatewayError::InvalidConnectionLimit);
        }
        if !(Duration::from_millis(100)..=Duration::from_secs(15)).contains(&self.connect_timeout) {
            return Err(GatewayError::InvalidConnectTimeout);
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.shutdown_timeout) {
            return Err(GatewayError::InvalidShutdownTimeout);
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("The SOCKS gateway must bind to a loopback address")]
    NonLoopbackListener,
    #[error("The primary Tor worker count must be between 1 and 4")]
    InvalidWorkerCount,
    #[error("Every upstream must be a non-zero loopback Tor SOCKS endpoint")]
    InvalidWorkerAddress,
    #[error("The connection limit must be between 1 and 4096")]
    InvalidConnectionLimit,
    #[error("The upstream connection timeout must be between 100 ms and 15 seconds")]
    InvalidConnectTimeout,
    #[error("The gateway shutdown timeout must be between 1 and 60 seconds")]
    InvalidShutdownTimeout,
    #[error("SOCKS gateway task failed: {0}")]
    Task(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GatewayMetricsSnapshot {
    pub active_connections: usize,
    pub accepted_connections: u64,
    pub rejected_connections: u64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

#[derive(Default)]
struct GatewayMetrics {
    active_connections: AtomicUsize,
    accepted_connections: AtomicU64,
    rejected_connections: AtomicU64,
    uploaded_bytes: AtomicU64,
    downloaded_bytes: AtomicU64,
}

impl GatewayMetrics {
    fn snapshot(&self) -> GatewayMetricsSnapshot {
        GatewayMetricsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            accepted_connections: self.accepted_connections.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            uploaded_bytes: self.uploaded_bytes.load(Ordering::Relaxed),
            downloaded_bytes: self.downloaded_bytes.load(Ordering::Relaxed),
        }
    }
}

struct ActiveConnection(Arc<GatewayMetrics>);

impl ActiveConnection {
    fn new(metrics: Arc<GatewayMetrics>) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        Self(metrics)
    }
}

impl Drop for ActiveConnection {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatewayShutdownReport {
    pub drained_connections: usize,
    pub aborted_connections: usize,
}

pub struct SocksGateway {
    local_address: SocketAddr,
    cancel: watch::Sender<bool>,
    task: Option<JoinHandle<Result<GatewayShutdownReport, GatewayError>>>,
    metrics: Arc<GatewayMetrics>,
}

impl SocksGateway {
    /// Bind a stable local SOCKS5 endpoint and start bounded relay workers.
    pub async fn start(config: SocksGatewayConfig) -> Result<Self, GatewayError> {
        config.validate()?;
        let listener = TcpListener::bind(config.listen_address).await?;
        let local_address = listener.local_addr()?;
        if !local_address.ip().is_loopback() {
            return Err(GatewayError::NonLoopbackListener);
        }

        let (cancel, receiver) = watch::channel(false);
        let metrics = Arc::new(GatewayMetrics::default());
        let task_metrics = Arc::clone(&metrics);
        let task = tokio::spawn(run_gateway(listener, config, receiver, task_metrics));

        Ok(Self {
            local_address,
            cancel,
            task: Some(task),
            metrics,
        })
    }

    pub fn local_address(&self) -> SocketAddr {
        self.local_address
    }

    pub fn metrics(&self) -> GatewayMetricsSnapshot {
        self.metrics.snapshot()
    }

    /// Stop accepting work, drain active relays, then abort any sessions that
    /// exceed the configured shutdown deadline.
    pub async fn shutdown(mut self) -> Result<GatewayShutdownReport, GatewayError> {
        let _ = self.cancel.send(true);
        let task = self
            .task
            .take()
            .ok_or_else(|| GatewayError::Task("gateway task was already consumed".to_owned()))?;

        task.await
            .map_err(|error| GatewayError::Task(error.to_string()))?
    }
}

impl Drop for SocksGateway {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = self.cancel.send(true);
            // Dropping the JoinSet inside the task aborts its owned sessions.
            task.abort();
        }
    }
}

async fn run_gateway(
    listener: TcpListener,
    config: SocksGatewayConfig,
    mut cancel: watch::Receiver<bool>,
    metrics: Arc<GatewayMetrics>,
) -> Result<GatewayShutdownReport, GatewayError> {
    let semaphore = Arc::new(Semaphore::new(config.max_connections));
    let cursor = Arc::new(AtomicUsize::new(0));
    let mut sessions = JoinSet::new();

    loop {
        tokio::select! {
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    break;
                }
            }
            completed = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = completed {
                    warn!(error = %error, "A SOCKS relay task terminated unexpectedly");
                }
            }
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                metrics.accepted_connections.fetch_add(1, Ordering::Relaxed);

                match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => {
                        sessions.spawn(serve_client(
                            client,
                            peer,
                            config.tor_workers.clone(),
                            Arc::clone(&cursor),
                            Arc::clone(&metrics),
                            permit,
                            config.connect_timeout,
                        ));
                    }
                    Err(_) => {
                        metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        debug!(peer = %peer, "Rejected SOCKS client because the relay capacity is full");
                        drop(client);
                    }
                }
            }
        }
    }

    let drained = timeout(config.shutdown_timeout, async {
        let mut count = 0;
        while sessions.join_next().await.is_some() {
            count += 1;
        }
        count
    })
    .await;

    match drained {
        Ok(drained_connections) => Ok(GatewayShutdownReport {
            drained_connections,
            aborted_connections: 0,
        }),
        Err(_) => {
            let active = metrics.active_connections.load(Ordering::Relaxed);
            sessions.abort_all();
            while sessions.join_next().await.is_some() {}
            Ok(GatewayShutdownReport {
                drained_connections: 0,
                aborted_connections: active,
            })
        }
    }
}

async fn serve_client(
    mut client: TcpStream,
    peer: SocketAddr,
    tor_workers: Vec<SocketAddr>,
    cursor: Arc<AtomicUsize>,
    metrics: Arc<GatewayMetrics>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    connect_timeout: Duration,
) {
    let _active = ActiveConnection::new(Arc::clone(&metrics));

    let greeting = match read_socks_greeting(&mut client).await {
        Ok(greeting) => greeting,
        Err(error) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            debug!(peer = %peer, error = %error, "Rejected malformed or stalled SOCKS greeting");
            return;
        }
    };

    let mut upstream = match connect_tor_worker(&tor_workers, &cursor, connect_timeout).await {
        Some(upstream) => upstream,
        None => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(&[0x05, 0xff]).await;
            debug!(peer = %peer, "No managed Tor SOCKS worker is reachable; direct fallback is disabled");
            return;
        }
    };

    if upstream.write_all(&greeting).await.is_err() {
        metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
        let _ = client.write_all(&[0x05, 0xff]).await;
        return;
    }

    match copy_bidirectional(&mut client, &mut upstream).await {
        Ok((uploaded, downloaded)) => {
            metrics
                .uploaded_bytes
                .fetch_add(uploaded, Ordering::Relaxed);
            metrics
                .downloaded_bytes
                .fetch_add(downloaded, Ordering::Relaxed);
        }
        Err(error) => {
            debug!(peer = %peer, error = %error, "SOCKS relay ended with an I/O error");
        }
    }
}

async fn read_socks_greeting(client: &mut TcpStream) -> Result<Vec<u8>, std::io::Error> {
    let result = timeout(GREETING_TIMEOUT, async {
        let mut header = [0_u8; 2];
        client.read_exact(&mut header).await?;
        if header[0] != 0x05 || header[1] == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid SOCKS5 greeting",
            ));
        }

        let mut greeting = Vec::with_capacity(2 + usize::from(header[1]));
        greeting.extend_from_slice(&header);
        let mut methods = vec![0_u8; usize::from(header[1])];
        client.read_exact(&mut methods).await?;
        greeting.extend_from_slice(&methods);
        Ok(greeting)
    })
    .await;

    result.map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "SOCKS5 greeting timed out")
    })?
}

async fn connect_tor_worker(
    workers: &[SocketAddr],
    cursor: &AtomicUsize,
    connect_timeout: Duration,
) -> Option<TcpStream> {
    let start = cursor.fetch_add(1, Ordering::Relaxed) % workers.len();

    for attempt in 0..workers.len() {
        let index = (start + attempt) % workers.len();
        if let Ok(Ok(stream)) = timeout(connect_timeout, TcpStream::connect(workers[index])).await {
            return Some(stream);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::{GatewayError, SocksGateway, SocksGatewayConfig};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    #[test]
    fn gateway_requires_loopback_listener_and_upstreams() {
        let mut config = SocksGatewayConfig::new(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 9155),
            vec![SocketAddr::new(loopback(), 19155)],
        );
        assert!(matches!(
            config.validate(),
            Err(GatewayError::NonLoopbackListener)
        ));

        config.listen_address = SocketAddr::new(loopback(), 9155);
        config.tor_workers.clear();
        assert!(matches!(
            config.validate(),
            Err(GatewayError::InvalidWorkerCount)
        ));
    }

    #[tokio::test]
    async fn gateway_relays_the_socks5_handshake_to_the_managed_tor_endpoint() {
        let upstream_listener = TcpListener::bind(SocketAddr::new(loopback(), 0))
            .await
            .expect("mock Tor listener should bind");
        let upstream_address = upstream_listener.local_addr().expect("local address");

        let upstream_task = tokio::spawn(async move {
            let (mut stream, _) = upstream_listener.accept().await.expect("client accepted");
            let mut header = [0_u8; 2];
            stream
                .read_exact(&mut header)
                .await
                .expect("greeting header");
            assert_eq!(header, [0x05, 0x01]);
            let mut method = [0_u8; 1];
            stream
                .read_exact(&mut method)
                .await
                .expect("greeting method");
            assert_eq!(method, [0x00]);
            stream
                .write_all(&[0x05, 0x00])
                .await
                .expect("method selected");

            let mut request = [0_u8; 10];
            stream
                .read_exact(&mut request)
                .await
                .expect("CONNECT request");
            assert_eq!(request[0..4], [0x05, 0x01, 0x00, 0x01]);
            stream
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50])
                .await
                .expect("CONNECT success");

            let mut payload = [0_u8; 4];
            stream
                .read_exact(&mut payload)
                .await
                .expect("client payload");
            assert_eq!(&payload, b"ping");
            stream.write_all(b"pong").await.expect("server payload");
        });

        let config =
            SocksGatewayConfig::new(SocketAddr::new(loopback(), 0), vec![upstream_address]);
        let gateway = SocksGateway::start(config)
            .await
            .expect("gateway should bind");
        let mut client = TcpStream::connect(gateway.local_address())
            .await
            .expect("gateway should accept a client");

        client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("client greeting");
        let mut method_response = [0_u8; 2];
        client
            .read_exact(&mut method_response)
            .await
            .expect("method response");
        assert_eq!(method_response, [0x05, 0x00]);

        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 8, 8, 8, 8, 0x00, 0x50])
            .await
            .expect("CONNECT request");
        let mut connect_response = [0_u8; 10];
        client
            .read_exact(&mut connect_response)
            .await
            .expect("CONNECT response");
        assert_eq!(connect_response[0..2], [0x05, 0x00]);

        client.write_all(b"ping").await.expect("payload");
        let mut payload = [0_u8; 4];
        client
            .read_exact(&mut payload)
            .await
            .expect("response payload");
        assert_eq!(&payload, b"pong");

        drop(client);
        upstream_task.await.expect("mock Tor server should finish");
        let report = gateway.shutdown().await.expect("gateway should stop");
        assert_eq!(report.aborted_connections, 0);
    }

    #[tokio::test]
    async fn unavailable_tor_workers_fail_closed_without_direct_fallback() {
        let temporary = TcpListener::bind(SocketAddr::new(loopback(), 0))
            .await
            .expect("temporary listener");
        let unavailable = temporary.local_addr().expect("temporary address");
        drop(temporary);

        let config = SocksGatewayConfig::new(SocketAddr::new(loopback(), 0), vec![unavailable]);
        let gateway = SocksGateway::start(config)
            .await
            .expect("gateway should bind");
        let mut client = TcpStream::connect(gateway.local_address())
            .await
            .expect("client should connect");

        client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("greeting");
        let mut response = [0_u8; 2];
        client
            .read_exact(&mut response)
            .await
            .expect("method rejection");
        assert_eq!(response, [0x05, 0xff]);

        drop(client);
        let metrics = gateway.metrics();
        let report = gateway.shutdown().await.expect("gateway should stop");
        assert_eq!(report.aborted_connections, 0);
        assert_eq!(metrics.rejected_connections, 1);
    }
}

mod http;
pub use http::{
    HttpProxy, HttpProxyConfig, HttpProxyError, HttpProxyMetricsSnapshot, HttpProxyShutdownReport,
};
