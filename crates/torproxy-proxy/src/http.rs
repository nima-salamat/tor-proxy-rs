//! HTTP/1.x forward proxy that sends all destinations through the local SOCKS5
//! gateway. Hostnames are sent as SOCKS5 domain targets and are not resolved
//! by this process. There is deliberately no direct-network fallback.
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use tracing::debug;
use url::Url;

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_CONNECTIONS: usize = 2_048;

#[derive(Debug, Clone)]
pub struct HttpProxyConfig {
    pub listen_address: SocketAddr,
    pub socks_gateway: SocketAddr,
    pub max_connections: usize,
    pub connect_timeout: Duration,
    pub shutdown_timeout: Duration,
}

impl HttpProxyConfig {
    pub fn new(listen_address: SocketAddr, socks_gateway: SocketAddr) -> Self {
        Self {
            listen_address,
            socks_gateway,
            max_connections: 256,
            connect_timeout: Duration::from_secs(8),
            shutdown_timeout: Duration::from_secs(5),
        }
    }

    pub fn validate(&self) -> Result<(), HttpProxyError> {
        if !self.listen_address.ip().is_loopback()
            || !self.socks_gateway.ip().is_loopback()
            || self.listen_address == self.socks_gateway
        {
            return Err(HttpProxyError::LoopbackOnly);
        }
        if !(1..=MAX_CONNECTIONS).contains(&self.max_connections) {
            return Err(HttpProxyError::InvalidConnectionLimit);
        }
        if !(Duration::from_millis(100)..=Duration::from_secs(30)).contains(&self.connect_timeout) {
            return Err(HttpProxyError::InvalidConnectTimeout);
        }
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&self.shutdown_timeout) {
            return Err(HttpProxyError::InvalidShutdownTimeout);
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HttpProxyError {
    #[error("The HTTP proxy and SOCKS gateway must use distinct loopback addresses")]
    LoopbackOnly,
    #[error("The HTTP proxy connection limit must be between 1 and 2048")]
    InvalidConnectionLimit,
    #[error("The upstream connection timeout must be between 100 ms and 30 seconds")]
    InvalidConnectTimeout,
    #[error("The HTTP proxy shutdown timeout must be between 1 and 60 seconds")]
    InvalidShutdownTimeout,
    #[error("HTTP proxy task failed: {0}")]
    Task(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpProxyMetricsSnapshot {
    pub active_connections: usize,
    pub accepted_connections: u64,
    pub rejected_connections: u64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
}

#[derive(Default)]
struct HttpProxyMetrics {
    active_connections: AtomicUsize,
    accepted_connections: AtomicU64,
    rejected_connections: AtomicU64,
    uploaded_bytes: AtomicU64,
    downloaded_bytes: AtomicU64,
}

impl HttpProxyMetrics {
    fn snapshot(&self) -> HttpProxyMetricsSnapshot {
        HttpProxyMetricsSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            accepted_connections: self.accepted_connections.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            uploaded_bytes: self.uploaded_bytes.load(Ordering::Relaxed),
            downloaded_bytes: self.downloaded_bytes.load(Ordering::Relaxed),
        }
    }
}

struct ActiveHttpConnection(Arc<HttpProxyMetrics>);

impl ActiveHttpConnection {
    fn new(metrics: Arc<HttpProxyMetrics>) -> Self {
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        Self(metrics)
    }
}

impl Drop for ActiveHttpConnection {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpProxyShutdownReport {
    pub drained_connections: usize,
    pub aborted_connections: usize,
}

pub struct HttpProxy {
    local_address: SocketAddr,
    cancel: watch::Sender<bool>,
    task: Option<JoinHandle<Result<HttpProxyShutdownReport, HttpProxyError>>>,
    metrics: Arc<HttpProxyMetrics>,
}

impl HttpProxy {
    pub async fn start(config: HttpProxyConfig) -> Result<Self, HttpProxyError> {
        config.validate()?;
        let listener = TcpListener::bind(config.listen_address).await?;
        let local_address = listener.local_addr()?;
        if !local_address.ip().is_loopback() {
            return Err(HttpProxyError::LoopbackOnly);
        }

        let (cancel, receiver) = watch::channel(false);
        let metrics = Arc::new(HttpProxyMetrics::default());
        let task_metrics = Arc::clone(&metrics);
        let task = tokio::spawn(run_http_proxy(listener, config, receiver, task_metrics));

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

    pub fn metrics(&self) -> HttpProxyMetricsSnapshot {
        self.metrics.snapshot()
    }

    pub async fn shutdown(mut self) -> Result<HttpProxyShutdownReport, HttpProxyError> {
        let _ = self.cancel.send(true);
        let task = self.task.take().ok_or_else(|| {
            HttpProxyError::Task("HTTP proxy task was already consumed".to_owned())
        })?;
        task.await
            .map_err(|error| HttpProxyError::Task(error.to_string()))?
    }
}

impl Drop for HttpProxy {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = self.cancel.send(true);
            task.abort();
        }
    }
}

async fn run_http_proxy(
    listener: TcpListener,
    config: HttpProxyConfig,
    mut cancel: watch::Receiver<bool>,
    metrics: Arc<HttpProxyMetrics>,
) -> Result<HttpProxyShutdownReport, HttpProxyError> {
    let semaphore = Arc::new(Semaphore::new(config.max_connections));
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
                    debug!(error = %error, "HTTP proxy session task failed");
                }
            }
            accepted = listener.accept() => {
                let (client, peer) = accepted?;
                metrics.accepted_connections.fetch_add(1, Ordering::Relaxed);

                match Arc::clone(&semaphore).try_acquire_owned() {
                    Ok(permit) => {
                        sessions.spawn(serve_http_client(
                            client,
                            peer,
                            config.socks_gateway,
                            Arc::clone(&metrics),
                            permit,
                            config.connect_timeout,
                        ));
                    }
                    Err(_) => {
                        metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        drop(client);
                    }
                }
            }
        }
    }

    match timeout(config.shutdown_timeout, async {
        let mut drained = 0;
        while sessions.join_next().await.is_some() {
            drained += 1;
        }
        drained
    })
    .await
    {
        Ok(drained_connections) => Ok(HttpProxyShutdownReport {
            drained_connections,
            aborted_connections: 0,
        }),
        Err(_) => {
            let active = metrics.active_connections.load(Ordering::Relaxed);
            sessions.abort_all();
            while sessions.join_next().await.is_some() {}
            Ok(HttpProxyShutdownReport {
                drained_connections: 0,
                aborted_connections: active,
            })
        }
    }
}

async fn serve_http_client(
    mut client: TcpStream,
    peer: SocketAddr,
    socks_gateway: SocketAddr,
    metrics: Arc<HttpProxyMetrics>,
    _permit: tokio::sync::OwnedSemaphorePermit,
    connect_timeout: Duration,
) {
    let _active = ActiveHttpConnection::new(Arc::clone(&metrics));

    let raw_header = match timeout(connect_timeout, read_header(&mut client)).await {
        Ok(Ok(header)) => header,
        Ok(Err(error)) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(&mut client, 400, "Bad Request", &error.to_string()).await;
            return;
        }
        Err(_) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(
                &mut client,
                408,
                "Request Timeout",
                "Request headers timed out",
            )
            .await;
            return;
        }
    };

    let client_header_bytes = raw_header.len() as u64;
    let request = match parse_request(&raw_header) {
        Ok(request) => request,
        Err(error) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(&mut client, 400, "Bad Request", &error).await;
            return;
        }
    };

    let mut upstream = match timeout(connect_timeout, TcpStream::connect(socks_gateway)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(error)) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(&mut client, 502, "Bad Gateway", &error.to_string()).await;
            debug!(peer = %peer, error = %error, "Could not connect to local SOCKS gateway");
            return;
        }
        Err(_) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(
                &mut client,
                502,
                "Bad Gateway",
                "Local SOCKS gateway connection timed out",
            )
            .await;
            return;
        }
    };

    let socks_result = timeout(
        connect_timeout,
        socks_connect(
            &mut upstream,
            &request.destination_host,
            request.destination_port,
        ),
    )
    .await;
    match socks_result {
        Err(_) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(
                &mut client,
                502,
                "Bad Gateway",
                "Tor SOCKS connection timed out",
            )
            .await;
            return;
        }
        Ok(Err(error)) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            write_http_error(&mut client, 502, "Bad Gateway", &error).await;
            debug!(peer = %peer, error = %error, "Tor SOCKS rejected HTTP destination");
            return;
        }
        Ok(Ok(())) => {}
    }

    if request.is_connect {
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }

        match copy_bidirectional(&mut client, &mut upstream).await {
            Ok((uploaded, downloaded)) => {
                metrics
                    .uploaded_bytes
                    .fetch_add(client_header_bytes + uploaded, Ordering::Relaxed);
                metrics
                    .downloaded_bytes
                    .fetch_add(downloaded, Ordering::Relaxed);
            }
            Err(error) => {
                debug!(peer = %peer, error = %error, "HTTP CONNECT tunnel ended with an I/O error");
            }
        }
        return;
    }

    if let Err(error) = upstream.write_all(&request.forwarded_header).await {
        metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
        write_http_error(
            &mut client,
            502,
            "Bad Gateway",
            "Could not forward the HTTP request",
        )
        .await;
        debug!(peer = %peer, error = %error, "Could not write the forwarded HTTP headers");
        return;
    }

    let body_bytes = match request.body_framing {
        RequestBodyFraming::None => Ok(0),
        RequestBodyFraming::ContentLength(length) => {
            copy_exact_body(&mut client, &mut upstream, length).await
        }
        RequestBodyFraming::Chunked => copy_chunked_body(&mut client, &mut upstream).await,
    };
    let body_bytes = match body_bytes {
        Ok(bytes) => bytes,
        Err(error) => {
            metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
            debug!(peer = %peer, error = %error, "HTTP request body was incomplete or malformed");
            return;
        }
    };

    if let Err(error) = upstream.shutdown().await {
        metrics.rejected_connections.fetch_add(1, Ordering::Relaxed);
        debug!(peer = %peer, error = %error, "Could not finish the upstream HTTP request");
        return;
    }

    match tokio::io::copy(&mut upstream, &mut client).await {
        Ok(downloaded) => {
            let _ = client.shutdown().await;
            metrics
                .uploaded_bytes
                .fetch_add(client_header_bytes + body_bytes, Ordering::Relaxed);
            metrics
                .downloaded_bytes
                .fetch_add(downloaded, Ordering::Relaxed);
        }
        Err(error) => {
            debug!(peer = %peer, error = %error, "HTTP response relay ended with an I/O error");
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestBodyFraming {
    None,
    ContentLength(u64),
    Chunked,
}

struct ParsedRequest {
    destination_host: SocksDestination,
    destination_port: u16,
    is_connect: bool,
    forwarded_header: Vec<u8>,
    body_framing: RequestBodyFraming,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SocksDestination {
    Domain(String),
    Ip(IpAddr),
}

fn parse_request(raw: &[u8]) -> Result<ParsedRequest, String> {
    let text = std::str::from_utf8(raw)
        .map_err(|_| "HTTP request headers must be valid ASCII".to_owned())?;
    let header_text = text
        .strip_suffix("\r\n\r\n")
        .ok_or_else(|| "HTTP request header terminator is missing".to_owned())?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| "HTTP request line is missing".to_owned())?;
    let mut request_parts = request_line.split(' ');
    let method = request_parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "HTTP method is missing".to_owned())?;
    let target = request_parts
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "HTTP request target is missing".to_owned())?;
    let version = request_parts
        .next()
        .filter(|value| *value == "HTTP/1.0" || *value == "HTTP/1.1")
        .ok_or_else(|| "Only HTTP/1.0 and HTTP/1.1 are supported".to_owned())?;
    if request_parts.next().is_some() || !method.bytes().all(is_http_token) {
        return Err("Malformed HTTP request line".to_owned());
    }

    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    let mut headers = Vec::new();
    let mut host_header = None::<String>;
    let mut content_length = None::<u64>;
    let mut transfer_encoding = None::<String>;
    let mut connection_tokens = HashSet::new();

    for line in lines {
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err("Obsolete folded HTTP headers are not supported".to_owned());
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| "Malformed HTTP header field".to_owned())?;
        if name.is_empty() || !name.bytes().all(is_http_token) {
            return Err("Invalid HTTP header name".to_owned());
        }
        let value = value.trim_matches(|character| character == ' ' || character == '\t');
        if value
            .bytes()
            .any(|byte| (byte < 0x20 && byte != 0x09) || byte == 0x7f)
        {
            return Err("HTTP header contains an invalid control character".to_owned());
        }

        match name.to_ascii_lowercase().as_str() {
            "host" => {
                if host_header.replace(value.to_owned()).is_some() {
                    return Err("Duplicate Host headers are not allowed".to_owned());
                }
            }
            "content-length" => {
                if content_length.is_some() {
                    return Err("Duplicate Content-Length headers are not allowed".to_owned());
                }
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err("Content-Length must be a non-negative integer".to_owned());
                }
                content_length = Some(
                    value
                        .parse::<u64>()
                        .map_err(|_| "Content-Length exceeds the supported size".to_owned())?,
                );
            }
            "transfer-encoding" => {
                if transfer_encoding.replace(value.to_owned()).is_some() {
                    return Err("Duplicate Transfer-Encoding headers are not allowed".to_owned());
                }
            }
            "connection" => {
                connection_tokens.extend(
                    value
                        .split(',')
                        .map(str::trim)
                        .filter(|token| !token.is_empty())
                        .map(str::to_ascii_lowercase),
                );
            }
            _ => {}
        }
        headers.push((name.to_owned(), value.to_owned()));
    }

    if transfer_encoding.is_some() && content_length.is_some() {
        return Err("Transfer-Encoding and Content-Length cannot be used together".to_owned());
    }
    let body_framing = match transfer_encoding.as_deref() {
        Some(value) if value.eq_ignore_ascii_case("chunked") => RequestBodyFraming::Chunked,
        Some(_) => return Err("Only Transfer-Encoding: chunked is supported".to_owned()),
        None => match content_length {
            Some(length) if length > 0 => RequestBodyFraming::ContentLength(length),
            _ => RequestBodyFraming::None,
        },
    };

    if is_connect {
        let url = Url::parse(&format!("https://{target}"))
            .map_err(|_| "CONNECT target must be a valid host:port authority".to_owned())?;
        if !has_explicit_port(target)
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
        {
            return Err("CONNECT target must contain only a host and port".to_owned());
        }
        let destination_port = url
            .port_or_known_default()
            .ok_or_else(|| "CONNECT target must specify a port".to_owned())?;
        if body_framing != RequestBodyFraming::None {
            return Err("CONNECT requests cannot include an HTTP message body".to_owned());
        }
        return Ok(ParsedRequest {
            destination_host: destination_from_url(&url)?,
            destination_port,
            is_connect: true,
            forwarded_header: Vec::new(),
            body_framing: RequestBodyFraming::None,
        });
    }

    let (url, request_target) = if target == "*" {
        let host = host_header
            .as_deref()
            .ok_or_else(|| "An HTTP Host header is required".to_owned())?;
        let url = Url::parse(&format!("http://{host}/"))
            .map_err(|_| "HTTP Host header is invalid".to_owned())?;
        (url, "*".to_owned())
    } else if target.starts_with("http://") {
        let url =
            Url::parse(target).map_err(|_| "Absolute HTTP request target is invalid".to_owned())?;
        if url.scheme() != "http" || url.host_str().is_none() {
            return Err("Only absolute http:// request targets are supported".to_owned());
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err("HTTP request target cannot contain credentials or a fragment".to_owned());
        }
        let mut path = url.path().to_owned();
        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }
        (url, path)
    } else if target.starts_with('/') {
        let host = host_header
            .as_deref()
            .ok_or_else(|| "An origin-form HTTP request requires a Host header".to_owned())?;
        let url = Url::parse(&format!("http://{host}{target}"))
            .map_err(|_| "HTTP Host header or request path is invalid".to_owned())?;
        (url, target.to_owned())
    } else {
        return Err(
            "HTTP proxy expects absolute-form requests or origin-form with Host".to_owned(),
        );
    };

    let host = url
        .host_str()
        .ok_or_else(|| "HTTP destination host is missing".to_owned())?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("HTTP destination credentials are not allowed".to_owned());
    }
    let destination_port = url
        .port_or_known_default()
        .ok_or_else(|| "HTTP destination port is invalid".to_owned())?;
    let host_header = format_host_header(host, url.port());
    let mut forwarded_header = format!("{method} {request_target} {version}\r\n").into_bytes();

    for (name, value) in headers {
        let lower_name = name.to_ascii_lowercase();
        if matches!(
            lower_name.as_str(),
            "host"
                | "connection"
                | "proxy-connection"
                | "proxy-authorization"
                | "keep-alive"
                | "upgrade"
        ) || connection_tokens.contains(&lower_name)
        {
            continue;
        }
        forwarded_header.extend_from_slice(name.as_bytes());
        forwarded_header.extend_from_slice(b": ");
        forwarded_header.extend_from_slice(value.as_bytes());
        forwarded_header.extend_from_slice(b"\r\n");
    }
    forwarded_header.extend_from_slice(format!("Host: {host_header}\r\n").as_bytes());
    forwarded_header.extend_from_slice(b"Connection: close\r\n\r\n");

    Ok(ParsedRequest {
        destination_host: destination_from_url(&url)?,
        destination_port,
        is_connect: false,
        forwarded_header,
        body_framing,
    })
}

fn has_explicit_port(authority: &str) -> bool {
    let port = if authority.starts_with("[") {
        authority.split_once("]:").map(|(_, port)| port)
    } else {
        authority.rsplit_once(':').map(|(_, port)| port)
    };
    port.is_some_and(|value| value.parse::<u16>().is_ok_and(|port| port != 0))
}

fn destination_from_url(url: &Url) -> Result<SocksDestination, String> {
    let host = url
        .host_str()
        .ok_or_else(|| "Destination host is missing".to_owned())?;
    match host.parse::<IpAddr>() {
        Ok(ip) => Ok(SocksDestination::Ip(ip)),
        Err(_) if !host.is_empty() && host.len() <= 253 => {
            Ok(SocksDestination::Domain(host.to_owned()))
        }
        Err(_) => Err("Destination hostname is invalid".to_owned()),
    }
}

fn format_host_header(host: &str, port: Option<u16>) -> String {
    let host = match host.parse::<IpAddr>() {
        Ok(IpAddr::V6(address)) => format!("[{address}]"),
        _ => host.to_owned(),
    };
    match port {
        Some(port) => format!("{host}:{port}"),
        None => host,
    }
}

fn is_http_token(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            33 | 35 | 36 | 37 | 38 | 39 | 42 | 43 | 45 | 46 | 94 | 95 | 96 | 124 | 126
        )
}

async fn copy_exact_body(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
    length: u64,
) -> Result<u64, std::io::Error> {
    let mut remaining = length;
    let mut buffer = [0_u8; 8 * 1024];
    while remaining > 0 {
        let chunk_len = remaining.min(buffer.len() as u64) as usize;
        client.read_exact(&mut buffer[..chunk_len]).await?;
        upstream.write_all(&buffer[..chunk_len]).await?;
        remaining -= chunk_len as u64;
    }
    Ok(length)
}

async fn read_crlf_line(
    client: &mut TcpStream,
    maximum_bytes: usize,
) -> Result<Vec<u8>, std::io::Error> {
    let mut line = Vec::with_capacity(128);
    loop {
        let mut byte = [0_u8; 1];
        client.read_exact(&mut byte).await?;
        line.push(byte[0]);
        if line.len() > maximum_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP chunk line exceeded the size limit",
            ));
        }
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
        if byte[0] == b'\n' {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP chunk line did not use CRLF framing",
            ));
        }
    }
}

async fn copy_chunked_body(
    client: &mut TcpStream,
    upstream: &mut TcpStream,
) -> Result<u64, std::io::Error> {
    let mut forwarded_bytes = 0_u64;
    loop {
        let size_line = read_crlf_line(client, 8 * 1024).await?;
        let size_text = &size_line[..size_line.len() - 2];
        let size_token = size_text
            .split(|byte| *byte == b';')
            .next()
            .unwrap_or_default();
        if size_token.is_empty() || !size_token.iter().all(u8::is_ascii_hexdigit) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP chunk size is invalid",
            ));
        }
        let size_text = std::str::from_utf8(size_token)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let chunk_size = u64::from_str_radix(size_text, 16)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;

        upstream.write_all(&size_line).await?;
        forwarded_bytes = forwarded_bytes.saturating_add(size_line.len() as u64);

        if chunk_size == 0 {
            let mut trailer_bytes = 0_usize;
            loop {
                let trailer = read_crlf_line(client, 8 * 1024).await?;
                trailer_bytes = trailer_bytes.saturating_add(trailer.len());
                if trailer_bytes > MAX_HEADER_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "HTTP chunk trailers exceeded the size limit",
                    ));
                }
                upstream.write_all(&trailer).await?;
                forwarded_bytes = forwarded_bytes.saturating_add(trailer.len() as u64);
                if trailer == b"\r\n" {
                    return Ok(forwarded_bytes);
                }
            }
        }

        forwarded_bytes =
            forwarded_bytes.saturating_add(copy_exact_body(client, upstream, chunk_size).await?);

        let mut chunk_terminator = [0_u8; 2];
        client.read_exact(&mut chunk_terminator).await?;
        if chunk_terminator != *b"\r\n" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP chunk data was not followed by CRLF",
            ));
        }
        upstream.write_all(&chunk_terminator).await?;
        forwarded_bytes += 2;
    }
}

async fn read_header(client: &mut TcpStream) -> Result<Vec<u8>, std::io::Error> {
    let mut header = Vec::with_capacity(2_048);
    loop {
        let mut byte = [0_u8; 1];
        client.read_exact(&mut byte).await?;
        header.push(byte[0]);

        if header.len() > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP request headers exceed the size limit",
            ));
        }
        if header.ends_with(b"\r\n\r\n") {
            return Ok(header);
        }
    }
}

async fn socks_connect(
    upstream: &mut TcpStream,
    destination_host: &SocksDestination,
    destination_port: u16,
) -> Result<(), String> {
    upstream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|error| error.to_string())?;
    let mut method_response = [0_u8; 2];
    upstream
        .read_exact(&mut method_response)
        .await
        .map_err(|error| error.to_string())?;
    if method_response != [0x05, 0x00] {
        return Err("Local SOCKS gateway did not accept no-authentication mode".to_owned());
    }

    let mut request = vec![0x05, 0x01, 0x00];
    match destination_host {
        SocksDestination::Ip(IpAddr::V4(address)) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        SocksDestination::Ip(IpAddr::V6(address)) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
        SocksDestination::Domain(domain) => {
            let bytes = domain.as_bytes();
            if bytes.is_empty() || bytes.len() > 255 {
                return Err("Destination hostname is too long for SOCKS5".to_owned());
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.extend_from_slice(&destination_port.to_be_bytes());
    upstream
        .write_all(&request)
        .await
        .map_err(|error| error.to_string())?;

    let mut reply = [0_u8; 4];
    upstream
        .read_exact(&mut reply)
        .await
        .map_err(|error| error.to_string())?;
    if reply[0] != 0x05 || reply[2] != 0x00 {
        return Err("Local SOCKS gateway returned a malformed CONNECT reply".to_owned());
    }
    if reply[1] != 0x00 {
        return Err(format!(
            "Tor SOCKS CONNECT request failed with code {}",
            reply[1]
        ));
    }

    match reply[3] {
        0x01 => {
            let mut bind_address = [0_u8; 6];
            upstream
                .read_exact(&mut bind_address)
                .await
                .map_err(|error| error.to_string())?;
        }
        0x04 => {
            let mut bind_address = [0_u8; 18];
            upstream
                .read_exact(&mut bind_address)
                .await
                .map_err(|error| error.to_string())?;
        }
        0x03 => {
            let mut length = [0_u8; 1];
            upstream
                .read_exact(&mut length)
                .await
                .map_err(|error| error.to_string())?;
            let mut bind_address = vec![0_u8; usize::from(length[0]) + 2];
            upstream
                .read_exact(&mut bind_address)
                .await
                .map_err(|error| error.to_string())?;
        }
        _ => return Err("Local SOCKS gateway returned an unknown address type".to_owned()),
    }
    Ok(())
}

async fn write_http_error(client: &mut TcpStream, status: u16, title: &str, message: &str) {
    let body = format!("{message}\n");
    let header = format!(
        "HTTP/1.1 {status} {title}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = client.write_all(header.as_bytes()).await;
    let _ = client.write_all(body.as_bytes()).await;
}

#[cfg(test)]
mod tests {
    use super::{HttpProxy, HttpProxyConfig, RequestBodyFraming, parse_request};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::{Duration, timeout};

    fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    async fn read_until_end(stream: &mut TcpStream, terminator: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        loop {
            let mut byte = [0_u8; 1];
            stream
                .read_exact(&mut byte)
                .await
                .expect("expected stream data");
            result.push(byte[0]);
            if result.ends_with(terminator) {
                return result;
            }
        }
    }

    async fn socks_connect_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut greeting = [0_u8; 3];
        stream
            .read_exact(&mut greeting)
            .await
            .expect("SOCKS greeting");
        assert_eq!(greeting, [0x05, 0x01, 0x00]);
        stream
            .write_all(&[0x05, 0x00])
            .await
            .expect("method response");

        let mut header = [0_u8; 4];
        stream
            .read_exact(&mut header)
            .await
            .expect("request header");
        assert_eq!(header[0..3], [0x05, 0x01, 0x00]);
        let target = match header[3] {
            0x03 => {
                let mut length = [0_u8; 1];
                stream.read_exact(&mut length).await.expect("domain length");
                let mut domain = vec![0_u8; usize::from(length[0])];
                stream.read_exact(&mut domain).await.expect("domain");
                domain
            }
            0x01 => {
                let mut ip = [0_u8; 4];
                stream.read_exact(&mut ip).await.expect("IPv4");
                ip.to_vec()
            }
            0x04 => {
                let mut ip = [0_u8; 16];
                stream.read_exact(&mut ip).await.expect("IPv6");
                ip.to_vec()
            }
            other => panic!("unexpected SOCKS address type: {other}"),
        };
        let mut port = [0_u8; 2];
        stream.read_exact(&mut port).await.expect("port");

        stream
            .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x50])
            .await
            .expect("SOCKS connect success");

        [target, port.to_vec()].concat()
    }

    #[test]
    fn parses_content_length_request_body_framing() {
        let request = b"POST http://example.com/upload HTTP/1.1\r\nContent-Length: 4\r\n\r\n";
        let parsed = parse_request(request).expect("valid Content-Length request");
        assert_eq!(parsed.body_framing, RequestBodyFraming::ContentLength(4));
    }

    #[test]
    fn parses_chunked_request_body_framing() {
        let request =
            b"POST http://example.com/upload HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        let parsed = parse_request(request).expect("valid chunked request");
        assert_eq!(parsed.body_framing, RequestBodyFraming::Chunked);
    }

    #[test]
    fn rejects_unsupported_transfer_encoding() {
        let request = b"POST http://example.com/upload HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n";
        assert!(parse_request(request).is_err());
    }

    #[test]
    fn rejects_connect_requests_without_an_explicit_port() {
        let request = b"CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert!(parse_request(request).is_err());
    }

    #[test]
    fn rejects_ambiguous_transfer_encoding_and_content_length() {
        let request = b"POST http://example.com/upload HTTP/1.1\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(parse_request(request).is_err());
    }

    #[test]
    fn rejects_conflicting_content_length_headers() {
        let request = b"POST http://example.com/upload HTTP/1.1\r\nContent-Length: 4\r\nContent-Length: 5\r\n\r\n";
        assert!(parse_request(request).is_err());
    }

    #[tokio::test]
    async fn absolute_http_request_is_rewritten_and_routed_via_socks() {
        let socks_listener = TcpListener::bind(SocketAddr::new(loopback(), 0))
            .await
            .expect("mock SOCKS listener");
        let socks_address = socks_listener.local_addr().expect("SOCKS address");
        let socks_task = tokio::spawn(async move {
            let (mut upstream, _) = socks_listener.accept().await.expect("HTTP proxy accepted");
            let destination = socks_connect_request(&mut upstream).await;
            assert_eq!(destination, [b"example.com".to_vec(), vec![0, 80]].concat());

            let header = read_until_end(&mut upstream, b"\r\n\r\n").await;
            let header = String::from_utf8(header).expect("HTTP header should be ASCII");
            assert!(header.starts_with("GET /hello?q=1 HTTP/1.1\r\n"));
            assert!(header.contains("Host: example.com\r\n"));
            assert!(header.contains("Connection: close\r\n"));
            assert!(!header.to_ascii_lowercase().contains("proxy-connection:"));

            upstream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .expect("HTTP response");
        });

        let proxy = HttpProxy::start(HttpProxyConfig::new(
            SocketAddr::new(loopback(), 0),
            socks_address,
        ))
        .await
        .expect("HTTP proxy should bind");
        let mut client = TcpStream::connect(proxy.local_address())
            .await
            .expect("HTTP client should connect");
        client
            .write_all(
                b"GET http://example.com/hello?q=1 HTTP/1.1\r\nHost: wrong.example\r\nProxy-Connection: keep-alive\r\n\r\n",
            )
            .await
            .expect("HTTP request");

        let response = timeout(Duration::from_secs(2), async {
            let mut bytes = Vec::new();
            client.read_to_end(&mut bytes).await.expect("HTTP response");
            bytes
        })
        .await
        .expect("HTTP response should arrive");
        assert!(response.starts_with(b"HTTP/1.1 200 OK"));
        assert!(response.ends_with(b"ok"));

        socks_task.await.expect("mock SOCKS server should finish");
        let report = proxy.shutdown().await.expect("HTTP proxy should stop");
        assert_eq!(report.aborted_connections, 0);
    }

    #[tokio::test]
    async fn connect_tunnel_relays_payload_after_tor_socks_connect() {
        let socks_listener = TcpListener::bind(SocketAddr::new(loopback(), 0))
            .await
            .expect("mock SOCKS listener");
        let socks_address = socks_listener.local_addr().expect("SOCKS address");
        let socks_task = tokio::spawn(async move {
            let (mut upstream, _) = socks_listener.accept().await.expect("HTTP proxy accepted");
            let destination = socks_connect_request(&mut upstream).await;
            assert_eq!(
                destination,
                [b"example.com".to_vec(), vec![1, 187]].concat()
            );

            let mut payload = [0_u8; 4];
            upstream
                .read_exact(&mut payload)
                .await
                .expect("client tunnel payload");
            assert_eq!(&payload, b"ping");
            upstream
                .write_all(b"pong")
                .await
                .expect("server tunnel payload");
        });

        let proxy = HttpProxy::start(HttpProxyConfig::new(
            SocketAddr::new(loopback(), 0),
            socks_address,
        ))
        .await
        .expect("HTTP proxy should bind");
        let mut client = TcpStream::connect(proxy.local_address())
            .await
            .expect("HTTP client should connect");
        client
            .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
            .await
            .expect("CONNECT request");

        let response = read_until_end(&mut client, b"\r\n\r\n").await;
        assert!(response.starts_with(b"HTTP/1.1 200 Connection Established"));

        client.write_all(b"ping").await.expect("tunnel payload");
        let mut payload = [0_u8; 4];
        client
            .read_exact(&mut payload)
            .await
            .expect("tunnel response");
        assert_eq!(&payload, b"pong");

        drop(client);
        socks_task.await.expect("mock SOCKS server should finish");
        let report = proxy.shutdown().await.expect("HTTP proxy should stop");
        assert_eq!(report.aborted_connections, 0);
    }
}
