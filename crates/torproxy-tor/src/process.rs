use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fs2::FileExt;
use tokio::io::AsyncRead;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};
use tracing::{info, warn};

use crate::config::TorLaunchConfig;
use crate::control::TorControl;

const LOG_CHANNEL_CAPACITY: usize = 512;
const MAX_LOG_LINE_BYTES: usize = 8 * 1024;
const CONTROL_RETRY_INTERVAL: Duration = Duration::from_millis(150);
const CONTROL_CONNECT_TIMEOUT: Duration = Duration::from_millis(350);
const SOCKS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TorLogStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorLogLine {
    pub stream: TorLogStream,
    pub line: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorStartReport {
    pub pid: u32,
    pub socks_address: String,
    pub control_address: String,
    pub bootstrap_duration: Duration,
    /// Bootstrap and SOCKS protocol checks are not a positive Tor egress check.
    pub egress_verified: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorStopReport {
    pub pid: u32,
    pub graceful: bool,
    pub forced: bool,
    pub exit_code: Option<i32>,
}

#[derive(Debug, thiserror::Error)]
pub enum TorError {
    #[error("Tor launch configuration is invalid: {0}")]
    InvalidConfig(#[from] crate::config::TorConfigError),
    #[error("Tor executable does not exist or is not a regular file: {0}")]
    InvalidExecutable(PathBuf),
    #[error("Tor data directory must not be a symbolic link: {0}")]
    DataDirectorySymlink(PathBuf),
    #[error("Tor data directory is not a directory: {0}")]
    DataDirectoryNotDirectory(PathBuf),
    #[error("Tor data directory is already owned by another TorProxy instance: {0}")]
    DataDirectoryInUse(PathBuf),
    #[error("Tor startup was cancelled")]
    Cancelled,
    #[error("Tor exited before becoming ready (process status: {0})")]
    ExitedBeforeReady(String),
    #[error("Timed out waiting for Tor ControlPort to become available")]
    ControlPortTimeout,
    #[error("Timed out waiting for Tor bootstrap to complete")]
    BootstrapTimeout,
    #[error("Tor ControlPort error: {0}")]
    ControlPort(String),
    #[error("Tor SOCKS listener did not complete its protocol handshake: {0}")]
    SocksHandshake(String),
    #[error("Tor process did not exit after forced termination")]
    ProcessCouldNotBeReaped,
    #[error("Tor process has no operating-system process identifier")]
    MissingProcessId,
    #[error("Tor filesystem path cannot be represented safely in torrc: {0}")]
    InvalidTorrcPath(PathBuf),
    #[error("The pluggable transport path cannot be passed safely to Tor: {0}")]
    InvalidTransportPath(PathBuf),
    #[error("Built-in bridge resolution failed: {0}")]
    BuiltinBridge(String),
    #[error("Managed Tor bundle verification failed: {0}")]
    ManagedBundle(String),
    #[error("The blocking bridge verification task failed: {0}")]
    BridgeVerificationTask(String),
    #[error("Could not create a unique Tor configuration file")]
    TorrcNameExhausted,
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Owns one child Tor process, its ControlPort connection, and its exclusive
/// DataDirectory lock. Dropping this object requests child termination through
/// Tokio's kill-on-drop guard; normal application shutdown should call stop.
pub struct TorProcess {
    child: Child,
    control: TorControl,
    config: TorLaunchConfig,
    pid: u32,
    start_report: TorStartReport,
    logs: broadcast::Sender<TorLogLine>,
    log_tasks: Vec<JoinHandle<()>>,
    torrc_path: PathBuf,
    _data_directory_lock: File,
}

impl TorProcess {
    /// Spawn and supervise a Tor client until bootstrap and local SOCKS
    /// protocol readiness have both been observed.
    ///
    /// The method never launches a shell command, never adopts an existing PID,
    /// and never binds a Tor listener beyond 127.0.0.1.
    pub async fn start(config: TorLaunchConfig) -> Result<Self, TorError> {
        let (_cancel_sender, cancel_receiver) = watch::channel(false);
        Self::start_with_cancel(config, cancel_receiver).await
    }

    /// Start Tor with an explicit cancellation channel. Cancelling startup
    /// terminates and reaps only the child spawned by this call before the
    /// DataDirectory lock is released.
    pub async fn start_with_cancel(
        mut config: TorLaunchConfig,
        mut cancel: watch::Receiver<bool>,
    ) -> Result<Self, TorError> {
        if *cancel.borrow() {
            return Err(TorError::Cancelled);
        }
        let executable_for_verification = config.executable.clone();
        if let Some(preset) = config.builtin_bridge_preset.clone() {
            let executable = executable_for_verification;
            let resolved = tokio::task::spawn_blocking(move || {
                crate::load_builtin_bridge(&executable, &preset)
            })
            .await
            .map_err(|error| TorError::BridgeVerificationTask(error.to_string()))?
            .map_err(|error| TorError::BuiltinBridge(error.to_string()))?;
            config.bridges = resolved.records.clone();
            config.transport_executable = Some(resolved.executable.clone());
            config.builtin_bridge_config = Some(resolved);
        } else {
            tokio::task::spawn_blocking(move || {
                crate::verify_managed_bundle(&executable_for_verification)
            })
            .await
            .map_err(|error| TorError::BridgeVerificationTask(error.to_string()))?
            .map_err(|error| TorError::ManagedBundle(error.to_string()))?;
        }
        config.validate()?;

        let executable = config.executable.canonicalize()?;
        if !executable.is_file() {
            return Err(TorError::InvalidExecutable(executable));
        }

        let data_directory = prepare_data_directory(&config.data_directory)?;
        let data_directory_lock = acquire_data_directory_lock(&data_directory)?;
        let torrc_path = write_torrc(&config, &data_directory)?;

        let mut command = Command::new(&executable);
        if let Some(godebug) =
            webtunnel_godebug_override(&config.bridges, std::env::var("GODEBUG").ok().as_deref())
        {
            command.env("GODEBUG", godebug);
        }
        command
            .arg("-f")
            .arg(&torrc_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        #[cfg(windows)]
        command.creation_flags(0x0800_0000);

        info!(
            executable = %executable.display(),
            socks_port = config.socks_port,
            control_port = config.control_port,
            data_directory = %data_directory.display(),
            "Starting an isolated Tor client process"
        );

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let _ = fs::remove_file(&torrc_path);
                return Err(TorError::Io(error));
            }
        };
        let pid = match child.id() {
            Some(pid) => pid,
            None => {
                let _ = child.kill().await;
                let _ = fs::remove_file(&torrc_path);
                return Err(TorError::MissingProcessId);
            }
        };

        let (logs, _) = broadcast::channel(LOG_CHANNEL_CAPACITY);
        let mut log_tasks = Vec::with_capacity(2);
        if let Some(stdout) = child.stdout.take() {
            log_tasks.push(spawn_log_reader(stdout, TorLogStream::Stdout, logs.clone()));
        }
        if let Some(stderr) = child.stderr.take() {
            log_tasks.push(spawn_log_reader(stderr, TorLogStream::Stderr, logs.clone()));
        }

        let cookie_path = data_directory.join("control_auth_cookie");
        let control_result = async {
            let stream = wait_for_control_port(
                &mut child,
                config.control_port,
                config.startup_timeout,
                &mut cancel,
            )
            .await?;

            let mut control = tokio::select! {
                result = TorControl::authenticate(stream, &cookie_path) => {
                    result.map_err(TorError::ControlPort)?
                }
                _ = wait_for_cancellation(&mut cancel) => return Err(TorError::Cancelled),
            };

            let bootstrap_started = Instant::now();
            let deadline = bootstrap_started + config.startup_timeout;
            loop {
                if let Some(status) = child.try_wait()? {
                    return Err(TorError::ExitedBeforeReady(status.to_string()));
                }
                if Instant::now() >= deadline {
                    return Err(TorError::BootstrapTimeout);
                }

                let (progress, summary) = tokio::select! {
                    result = timeout_at_control_deadline(&mut control, deadline) => result?,
                    _ = wait_for_cancellation(&mut cancel) => return Err(TorError::Cancelled),
                };
                info!(pid, progress, summary = %summary, "Tor bootstrap progress");

                if progress >= 100 {
                    tokio::select! {
                        result = verify_socks_listener(config.socks_port) => result?,
                        _ = wait_for_cancellation(&mut cancel) => return Err(TorError::Cancelled),
                    }
                    if let Some(status) = child.try_wait()? {
                        return Err(TorError::ExitedBeforeReady(status.to_string()));
                    }
                    return Ok((control, bootstrap_started.elapsed()));
                }

                tokio::select! {
                    _ = sleep(CONTROL_RETRY_INTERVAL) => {}
                    _ = wait_for_cancellation(&mut cancel) => return Err(TorError::Cancelled),
                }
            }
        }
        .await;

        match control_result {
            Ok((control, bootstrap_duration)) => {
                let start_report = TorStartReport {
                    pid,
                    socks_address: format!("127.0.0.1:{}", config.socks_port),
                    control_address: format!("127.0.0.1:{}", config.control_port),
                    bootstrap_duration,
                    egress_verified: false,
                };

                info!(
                    pid,
                    bootstrap_ms = bootstrap_duration.as_millis(),
                    "Tor bootstrapped and its local SOCKS listener passed protocol verification"
                );

                Ok(Self {
                    child,
                    control,
                    config,
                    pid,
                    start_report,
                    logs,
                    log_tasks,
                    torrc_path,
                    _data_directory_lock: data_directory_lock,
                })
            }
            Err(error) => {
                warn!(pid, error = %error, "Tor failed to become ready; terminating only the child owned by this manager");
                let _ = child.kill().await;
                for task in &log_tasks {
                    task.abort();
                }
                let _ = fs::remove_file(&torrc_path);
                Err(error)
            }
        }
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn start_report(&self) -> &TorStartReport {
        &self.start_report
    }

    pub fn subscribe_logs(&self) -> broadcast::Receiver<TorLogLine> {
        self.logs.subscribe()
    }

    /// Ask Tor to rotate circuits for subsequent streams. Tor itself applies
    /// its NEWNYM rate limit; callers must surface a rejected response.
    pub async fn new_identity(&mut self) -> Result<(), TorError> {
        self.control
            .new_identity()
            .await
            .map_err(TorError::ControlPort)
    }

    pub async fn is_running(&mut self) -> Result<bool, TorError> {
        Ok(self.child.try_wait()?.is_none())
    }

    /// Stop the owned Tor child gracefully, escalating to a direct child kill
    /// only after the configured timeout, and reap it before releasing locks.
    pub async fn stop(mut self) -> Result<TorStopReport, TorError> {
        let graceful_request = self.control.signal_shutdown().await.is_ok();
        let wait_result = timeout(self.config.shutdown_timeout, self.child.wait()).await;

        let (forced, status) = match wait_result {
            Ok(Ok(status)) => (false, status),
            Ok(Err(error)) => {
                if self.child.try_wait()?.is_none() {
                    self.child.kill().await?;
                }
                return Err(TorError::Io(error));
            }
            Err(_) => {
                let status = if let Some(status) = self.child.try_wait()? {
                    status
                } else {
                    // Child::kill also waits for and reaps the process. Do not
                    // release the DataDirectory lock while the owned Tor child
                    // could still be alive.
                    self.child.kill().await?;
                    self.child
                        .try_wait()?
                        .ok_or(TorError::ProcessCouldNotBeReaped)?
                };
                (true, status)
            }
        };

        for task in &self.log_tasks {
            task.abort();
        }
        let _ = fs::remove_file(&self.torrc_path);

        Ok(TorStopReport {
            pid: self.pid,
            graceful: graceful_request && !forced,
            forced,
            exit_code: status.code(),
        })
    }
}

impl Drop for TorProcess {
    fn drop(&mut self) {
        for task in &self.log_tasks {
            task.abort();
        }
        let _ = fs::remove_file(&self.torrc_path);
    }
}

fn prepare_data_directory(path: &Path) -> Result<PathBuf, TorError> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && metadata.file_type().is_symlink()
    {
        return Err(TorError::DataDirectorySymlink(path.to_path_buf()));
    }

    fs::create_dir_all(path)?;
    let canonical = path.canonicalize()?;
    if !canonical.is_dir() {
        return Err(TorError::DataDirectoryNotDirectory(canonical));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&canonical, fs::Permissions::from_mode(0o700))?;
    }

    Ok(canonical)
}

fn acquire_data_directory_lock(data_directory: &Path) -> Result<File, TorError> {
    let path = data_directory.join(".torproxy.lock");
    let mut lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(&path)?;

    FileExt::try_lock_exclusive(&lock).map_err(|error| {
        if error.kind() == std::io::ErrorKind::WouldBlock {
            TorError::DataDirectoryInUse(data_directory.to_path_buf())
        } else {
            TorError::Io(error)
        }
    })?;

    lock.set_len(0)?;
    writeln!(lock, "owner_pid={}", std::process::id())?;
    lock.sync_all()?;
    Ok(lock)
}

fn webtunnel_godebug_override(bridges: &[String], inherited: Option<&str>) -> Option<String> {
    let uses_webtunnel = bridges.iter().any(|record| {
        let fields: Vec<&str> = record.split_whitespace().collect();
        if fields
            .first()
            .is_some_and(|name| name.eq_ignore_ascii_case("webtunnel"))
        {
            return true;
        }
        let option_names: Vec<&str> = fields
            .iter()
            .filter_map(|field| field.split_once('=').map(|(key, _)| key))
            .collect();
        option_names
            .iter()
            .any(|key| key.eq_ignore_ascii_case("url"))
            && option_names
                .iter()
                .any(|key| key.eq_ignore_ascii_case("ver"))
    });
    if !uses_webtunnel {
        return None;
    }

    let mut entries: Vec<String> = inherited
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .filter(|entry| {
            !entry
                .split_once('=')
                .is_some_and(|(key, _)| key.trim().eq_ignore_ascii_case("tlssecpmlkem"))
        })
        .map(str::to_owned)
        .collect();
    entries.push("tlssecpmlkem=0".to_owned());
    Some(entries.join(","))
}

fn write_torrc(config: &TorLaunchConfig, data_directory: &Path) -> Result<PathBuf, TorError> {
    let data_value = torrc_quote(data_directory)?;
    let cookie_path = data_directory.join("control_auth_cookie");
    let cookie_value = torrc_quote(&cookie_path)?;

    let mut contents = format!(
        "DataDirectory {data_value}\n\
         ClientOnly 1\n\
         SafeLogging 1\n\
         Log notice stdout\n\
         SocksPort 127.0.0.1:{}\n\
         ControlPort 127.0.0.1:{}\n\
         CookieAuthentication 1\n\
         CookieAuthFile {cookie_value}\n",
        config.socks_port, config.control_port
    );

    if let Some(port) = config.dns_port {
        contents.push_str(&format!("DNSPort 127.0.0.1:{port}\n"));
    }

    if !config.bridges.is_empty() {
        contents.push_str("UseBridges 1\n");
        let needs_transport = config.bridges.iter().any(|bridge| {
            bridge.split_whitespace().next().is_some_and(|name| {
                matches!(
                    name.to_ascii_lowercase().as_str(),
                    "obfs4" | "snowflake" | "webtunnel" | "meek_lite"
                )
            })
        });
        if needs_transport {
            let executable = config
                .transport_executable
                .as_deref()
                .ok_or(crate::TorConfigError::MissingTransportExecutable)?;
            if let Some(builtin) = config.builtin_bridge_config.as_ref() {
                contents.push_str("ClientTransportPlugin ");
                contents.push_str(&builtin.protocols);
                contents.push_str(" exec ");
                contents.push_str(&transport_exec_path(executable)?);
                for argument in &builtin.arguments {
                    contents.push(' ');
                    contents.push_str(argument);
                }
                contents.push('\n');
            } else {
                contents
                    .push_str("ClientTransportPlugin meek_lite,obfs4,snowflake,webtunnel exec ");
                contents.push_str(&transport_exec_path(executable)?);
                contents.push('\n');
            }
        }
        for bridge in &config.bridges {
            let mut fields: Vec<String> = bridge.split_whitespace().map(str::to_owned).collect();
            let is_webtunnel = fields
                .first()
                .is_some_and(|name| name.eq_ignore_ascii_case("webtunnel"));
            if is_webtunnel && config.webtunnel_use_default_tls {
                fields.retain(|field| !field.to_ascii_lowercase().starts_with("utls="));
                fields.push("utls=none".to_owned());
            }
            if is_webtunnel
                && !config.webtunnel_sni_imitation.is_empty()
                && !fields
                    .iter()
                    .any(|field| field.to_ascii_lowercase().starts_with("sni-imitation="))
            {
                fields.push(format!("sni-imitation={}", config.webtunnel_sni_imitation));
            }
            contents.push_str("Bridge ");
            contents.push_str(&fields.join(" "));
            contents.push('\n');
        }
    }

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();

    for attempt in 0..8_u8 {
        let path = data_directory.join(format!(
            "torrc.generated.{}.{}.{}.conf",
            std::process::id(),
            nonce,
            attempt
        ));

        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }

        match options.open(&path) {
            Ok(mut file) => {
                if let Err(error) = file
                    .write_all(contents.as_bytes())
                    .and_then(|()| file.sync_all())
                {
                    let _ = fs::remove_file(&path);
                    return Err(TorError::Io(error));
                }
                return Ok(path);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(TorError::Io(error)),
        }
    }

    Err(TorError::TorrcNameExhausted)
}

fn transport_exec_path(path: &Path) -> Result<String, TorError> {
    #[allow(unused_mut)]
    let mut value = path
        .to_str()
        .ok_or_else(|| TorError::InvalidTransportPath(path.to_path_buf()))?
        .to_owned();
    if value.chars().any(char::is_whitespace) {
        #[cfg(windows)]
        {
            use std::ffi::OsString;
            use std::os::windows::ffi::{OsStrExt, OsStringExt};
            unsafe extern "system" {
                fn GetShortPathNameW(
                    long_path: *const u16,
                    short_path: *mut u16,
                    buffer_length: u32,
                ) -> u32;
            }
            let input: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let mut buffer = vec![0_u16; 32_768];
            let length = unsafe {
                GetShortPathNameW(input.as_ptr(), buffer.as_mut_ptr(), buffer.len() as u32)
            };
            if length == 0 || length >= buffer.len() as u32 {
                return Err(TorError::InvalidTransportPath(path.to_path_buf()));
            }
            buffer.truncate(length as usize);
            value = PathBuf::from(OsString::from_wide(&buffer))
                .to_str()
                .ok_or_else(|| TorError::InvalidTransportPath(path.to_path_buf()))?
                .to_owned();
        }
        #[cfg(not(windows))]
        {
            return Err(TorError::InvalidTransportPath(path.to_path_buf()));
        }
    }
    if value.contains('"') || value.contains('\n') || value.contains('\r') {
        return Err(TorError::InvalidTransportPath(path.to_path_buf()));
    }
    Ok(value)
}

fn torrc_quote(path: &Path) -> Result<String, TorError> {
    let value = path
        .to_str()
        .ok_or_else(|| TorError::InvalidTorrcPath(path.to_path_buf()))?;

    if value
        .chars()
        .any(|character| character == '\n' || character == '\r' || character == '\0')
    {
        return Err(TorError::InvalidTorrcPath(path.to_path_buf()));
    }

    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    Ok(format!("\"{escaped}\""))
}

async fn wait_for_control_port(
    child: &mut Child,
    control_port: u16,
    startup_timeout: Duration,
    cancel: &mut watch::Receiver<bool>,
) -> Result<TcpStream, TorError> {
    let deadline = Instant::now() + startup_timeout;
    loop {
        if *cancel.borrow() {
            return Err(TorError::Cancelled);
        }
        if let Some(status) = child.try_wait()? {
            return Err(TorError::ExitedBeforeReady(status.to_string()));
        }

        let connect_attempt = timeout(
            CONTROL_CONNECT_TIMEOUT,
            TcpStream::connect(("127.0.0.1", control_port)),
        );
        let connection = tokio::select! {
            result = connect_attempt => result,
            _ = wait_for_cancellation(cancel) => return Err(TorError::Cancelled),
        };

        if let Ok(Ok(stream)) = connection {
            stream.set_nodelay(true)?;
            return Ok(stream);
        }

        if Instant::now() >= deadline {
            return Err(TorError::ControlPortTimeout);
        }

        tokio::select! {
            _ = sleep(CONTROL_RETRY_INTERVAL) => {}
            _ = wait_for_cancellation(cancel) => return Err(TorError::Cancelled),
        }
    }
}

async fn wait_for_cancellation(cancel: &mut watch::Receiver<bool>) {
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

async fn timeout_at_control_deadline(
    control: &mut TorControl,
    deadline: Instant,
) -> Result<(u8, String), TorError> {
    timeout(
        deadline.saturating_duration_since(Instant::now()),
        control.bootstrap_status(),
    )
    .await
    .map_err(|_| TorError::BootstrapTimeout)?
    .map_err(TorError::ControlPort)
}

async fn verify_socks_listener(port: u16) -> Result<(), TorError> {
    let result = timeout(SOCKS_HANDSHAKE_TIMEOUT, async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        stream.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut response = [0_u8; 2];
        stream.read_exact(&mut response).await?;
        Ok::<[u8; 2], std::io::Error>(response)
    })
    .await
    .map_err(|_| TorError::SocksHandshake("SOCKS handshake timed out".to_owned()))?
    .map_err(|error| TorError::SocksHandshake(error.to_string()))?;

    if result != [0x05, 0x00] {
        return Err(TorError::SocksHandshake(
            "Tor did not accept the no-authentication method".to_owned(),
        ));
    }
    Ok(())
}

fn spawn_log_reader<R>(
    stream: R,
    source: TorLogStream,
    sender: broadcast::Sender<TorLogLine>,
) -> JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        use tokio::io::AsyncReadExt;

        let mut reader = stream;
        let mut chunk = [0_u8; 4 * 1024];
        let mut line = Vec::with_capacity(512);
        let mut truncated = false;

        loop {
            let count = match reader.read(&mut chunk).await {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) => {
                    let _ = sender.send(TorLogLine {
                        stream: source,
                        line: format!("Log pipe read failed: {error}"),
                    });
                    return;
                }
            };

            for byte in &chunk[..count] {
                if *byte == b'\n' {
                    emit_log_line(&sender, source, &line, truncated);
                    line.clear();
                    truncated = false;
                } else if line.len() < MAX_LOG_LINE_BYTES {
                    line.push(*byte);
                } else {
                    truncated = true;
                }
            }
        }

        if !line.is_empty() || truncated {
            emit_log_line(&sender, source, &line, truncated);
        }
    })
}

fn emit_log_line(
    sender: &broadcast::Sender<TorLogLine>,
    source: TorLogStream,
    bytes: &[u8],
    truncated: bool,
) {
    let mut line = String::from_utf8_lossy(bytes)
        .trim_end_matches('\r')
        .to_owned();
    if truncated {
        line.push_str(" …[line truncated]");
    }
    let _ = sender.send(TorLogLine {
        stream: source,
        line,
    });
}

#[cfg(test)]
mod tests {
    use super::{emit_log_line, torrc_quote, transport_exec_path, write_torrc};
    use crate::{BuiltinBridge, TorLaunchConfig, TorLogStream};
    use std::fs;
    use std::path::Path;
    use tokio::sync::broadcast;

    #[test]
    fn torrc_path_escaping_protects_quotes_and_backslashes() {
        let quoted =
            torrc_quote(Path::new(r#"C:\Tor "Stable"\Data"#)).expect("valid path should be quoted");
        assert_eq!(quoted, r#""C:\\Tor \"Stable\"\\Data""#);
    }

    #[test]
    fn torrc_paths_cannot_inject_additional_options() {
        #[cfg(unix)]
        {
            let path = Path::new("/tmp/tor-data\nControlPort 0");
            assert!(torrc_quote(path).is_err());
        }
    }

    #[test]
    fn tor_logs_are_truncated_to_a_safe_bounded_line() {
        let (sender, mut receiver) = broadcast::channel(1);
        emit_log_line(&sender, TorLogStream::Stdout, b"notice", true);
        let line = receiver.try_recv().expect("log line should be delivered");
        assert!(line.line.ends_with("…[line truncated]"));
    }
    #[test]
    fn webtunnel_child_environment_matches_python_without_mutating_parent() {
        let bridges = vec![
            "webtunnel 198.51.100.8:443 fingerprint=0123456789ABCDEF0123456789ABCDEF01234567 url=https://front.example/tunnel ver=0.0.1".to_owned(),
        ];
        let result = super::webtunnel_godebug_override(
            &bridges,
            Some("netdns=go,tlssecpmlkem=1,tracebacklabels=1"),
        )
        .unwrap();
        assert_eq!(result, "netdns=go,tracebacklabels=1,tlssecpmlkem=0");

        let non_webtunnel =
            vec!["obfs4 198.51.100.8:443 0123456789ABCDEF0123456789ABCDEF01234567".to_owned()];
        assert!(
            super::webtunnel_godebug_override(&non_webtunnel, Some("tlssecpmlkem=1")).is_none()
        );
    }

    #[test]
    fn builtin_torrc_uses_exact_bundle_protocol_and_arguments() {
        let root =
            std::env::temp_dir().join(format!("torproxy-builtin-torrc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let plugin_directory = root.join("pluggable_transports");
        fs::create_dir_all(&plugin_directory).unwrap();
        fs::create_dir_all(root.join("data")).unwrap();
        let executable = plugin_directory.join(if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        });
        fs::write(&executable, b"verified test transport").unwrap();

        let record = "snowflake 192.0.2.3:80 fingerprint=0123456789ABCDEF0123456789ABCDEF01234567 url=https://front.example/";
        let mut config = TorLaunchConfig::new("tor", root.join("data"), 19_165, 19_166);
        config.bridges = vec![record.to_owned()];
        config.builtin_bridge_preset = Some("snowflake".to_owned());
        config.transport_executable = Some(executable.clone());
        config.builtin_bridge_config = Some(BuiltinBridge {
            transport: "snowflake".to_owned(),
            records: vec![record.to_owned()],
            executable: executable.clone(),
            protocols: "snowflake".to_owned(),
            arguments: vec!["--log-file".to_owned(), "transport.log".to_owned()],
        });

        let torrc = write_torrc(&config, &root.join("data"))
            .expect("built-in Tor configuration should be written");
        let contents = fs::read_to_string(&torrc).unwrap();
        assert!(contents.contains(&format!(
            "ClientTransportPlugin snowflake exec {} --log-file transport.log",
            transport_exec_path(&executable).unwrap()
        )));
        assert!(contents.contains(&format!("Bridge {record}")));
        assert!(!contents.contains("ClientTransportPlugin meek_lite,obfs4,snowflake,webtunnel"));

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn webtunnel_bridge_torrc_uses_lyrebird_and_python_tls_compatibility() {
        let root =
            std::env::temp_dir().join(format!("torproxy-bridge-torrc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("pluggable_transports")).unwrap();
        let lyrebird = root.join("pluggable_transports").join(if cfg!(windows) {
            "lyrebird.exe"
        } else {
            "lyrebird"
        });
        fs::write(&lyrebird, b"transport placeholder").unwrap();

        let mut config = TorLaunchConfig::new("tor", root.join("data"), 19_155, 19_156);
        config.bridges.push(
            "webtunnel 198.51.100.20:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://front.example/tunnel ver=0.0.1 utls=chrome".to_owned()
        );
        config.transport_executable = Some(lyrebird.clone());
        config.webtunnel_sni_imitation = "front.example".to_owned();

        let torrc = write_torrc(&config, &root).expect("Tor configuration should be generated");
        let contents = fs::read_to_string(&torrc).unwrap();
        assert!(contents.contains("UseBridges 1"));
        assert!(
            contents.contains("ClientTransportPlugin meek_lite,obfs4,snowflake,webtunnel exec ")
        );
        assert!(contents.contains(
            "Bridge webtunnel 198.51.100.20:443 0123456789ABCDEF0123456789ABCDEF01234567"
        ));
        assert!(contents.contains("utls=none"));
        assert!(contents.contains("sni-imitation=front.example"));

        let _ = fs::remove_dir_all(root);
    }
}
