//! Ownership-safe pool of one to four independent Tor client processes.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use thiserror::Error;
use tokio::sync::{broadcast, watch};

use crate::{TorLaunchConfig, TorLogLine, TorProcess, TorStartReport, TorStopReport};

const MAX_TOR_WORKERS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorPoolStartReport {
    pub workers: Vec<TorStartReport>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TorPoolStopReport {
    pub workers: Vec<TorStopReport>,
}

#[derive(Debug, Error)]
pub enum TorPoolError {
    #[error("A Tor worker pool must contain between 1 and 4 workers")]
    InvalidWorkerCount,
    #[error("Tor worker {index} has an invalid launch configuration: {reason}")]
    InvalidWorkerConfiguration { index: usize, reason: String },
    #[error("Tor workers must use distinct non-zero SOCKS, ControlPort and DNSPort values")]
    DuplicateListenerPort,
    #[error("Every Tor worker must have a distinct DataDirectory")]
    DuplicateDataDirectory,
    #[error("A Tor worker DataDirectory cannot be a symbolic link: {0}")]
    DataDirectorySymlink(PathBuf),
    #[error("Tor worker {index} startup was cancelled; rollback errors: {rollback_errors:?}")]
    StartupCancelled {
        index: usize,
        rollback_errors: Vec<String>,
    },
    #[error("Tor worker {index} failed to start: {reason}; rollback errors: {rollback_errors:?}")]
    WorkerStart {
        index: usize,
        reason: String,
        rollback_errors: Vec<String>,
    },
    #[error("Could not query a managed Tor worker: {0}")]
    ProcessStatus(String),
    #[error("Could not stop every owned Tor worker: {0:?}")]
    ShutdownFailures(Vec<String>),
    #[error("Could not rotate identity on every Tor worker: {0:?}")]
    IdentityFailures(Vec<String>),
}

impl TorPoolError {
    pub fn is_cancelled(&self) -> bool {
        matches!(self, Self::StartupCancelled { .. })
    }
}

/// Owns a set of independent Tor processes. Startup is transactional: if one
/// worker cannot start, previously started workers are stopped in reverse
/// order before the error is returned.
pub struct TorProcessPool {
    workers: Vec<TorProcess>,
    start_report: TorPoolStartReport,
}

impl TorProcessPool {
    pub async fn start(configs: Vec<TorLaunchConfig>) -> Result<Self, TorPoolError> {
        let (_cancel_sender, cancel_receiver) = watch::channel(false);
        Self::start_with_cancel(configs, cancel_receiver).await
    }

    pub async fn start_with_cancel(
        configs: Vec<TorLaunchConfig>,
        cancel: watch::Receiver<bool>,
    ) -> Result<Self, TorPoolError> {
        validate_pool_configs(&configs)?;
        let mut workers = Vec::with_capacity(configs.len());

        for (index, config) in configs.into_iter().enumerate() {
            if *cancel.borrow() {
                let rollback_errors = rollback_workers(&mut workers).await;
                return Err(TorPoolError::StartupCancelled {
                    index: index + 1,
                    rollback_errors,
                });
            }

            match TorProcess::start_with_cancel(config, cancel.clone()).await {
                Ok(worker) => workers.push(worker),
                Err(crate::TorError::Cancelled) => {
                    let rollback_errors = rollback_workers(&mut workers).await;
                    return Err(TorPoolError::StartupCancelled {
                        index: index + 1,
                        rollback_errors,
                    });
                }
                Err(error) => {
                    let rollback_errors = rollback_workers(&mut workers).await;
                    return Err(TorPoolError::WorkerStart {
                        index: index + 1,
                        reason: error.to_string(),
                        rollback_errors,
                    });
                }
            }
        }

        let start_report = TorPoolStartReport {
            workers: workers
                .iter()
                .map(|worker| worker.start_report().clone())
                .collect(),
        };
        Ok(Self {
            workers,
            start_report,
        })
    }

    pub fn len(&self) -> usize {
        self.workers.len()
    }
    pub fn is_empty(&self) -> bool {
        self.workers.is_empty()
    }
    pub fn start_report(&self) -> &TorPoolStartReport {
        &self.start_report
    }

    pub fn socks_addresses(&self) -> Vec<String> {
        self.start_report
            .workers
            .iter()
            .map(|worker| worker.socks_address.clone())
            .collect()
    }

    pub fn subscribe_logs(&self) -> Vec<(usize, broadcast::Receiver<TorLogLine>)> {
        self.workers
            .iter()
            .enumerate()
            .map(|(index, worker)| (index + 1, worker.subscribe_logs()))
            .collect()
    }

    pub async fn is_running(&mut self) -> Result<bool, TorPoolError> {
        for worker in &mut self.workers {
            if !worker
                .is_running()
                .await
                .map_err(|error| TorPoolError::ProcessStatus(error.to_string()))?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn new_identity(&mut self) -> Result<(), TorPoolError> {
        let mut failures = Vec::new();
        for (index, worker) in self.workers.iter_mut().enumerate() {
            if let Err(error) = worker.new_identity().await {
                failures.push(format!("worker {}: {error}", index + 1));
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(TorPoolError::IdentityFailures(failures))
        }
    }

    /// Stop every owned process in reverse startup order, continuing after a
    /// failure so one error cannot strand the remaining workers.
    pub async fn stop(mut self) -> Result<TorPoolStopReport, TorPoolError> {
        let mut reports = Vec::with_capacity(self.workers.len());
        let mut errors = Vec::new();
        while let Some(worker) = self.workers.pop() {
            match worker.stop().await {
                Ok(report) => reports.push(report),
                Err(error) => errors.push(error.to_string()),
            }
        }
        if errors.is_empty() {
            reports.reverse();
            Ok(TorPoolStopReport { workers: reports })
        } else {
            Err(TorPoolError::ShutdownFailures(errors))
        }
    }
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    normalized
}

fn data_directory_key(path: &Path) -> Result<String, String> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| error.to_string())?
            .join(path)
    };
    let normalized = normalize_path(&absolute);
    #[cfg(windows)]
    let key = normalized.to_string_lossy().to_ascii_lowercase();
    #[cfg(not(windows))]
    let key = normalized.to_string_lossy().into_owned();
    Ok(key)
}

fn validate_pool_configs(configs: &[TorLaunchConfig]) -> Result<(), TorPoolError> {
    if configs.is_empty() || configs.len() > MAX_TOR_WORKERS {
        return Err(TorPoolError::InvalidWorkerCount);
    }
    let mut listener_ports = HashSet::new();
    let mut data_directories = HashSet::new();

    for (index, config) in configs.iter().enumerate() {
        config
            .validate()
            .map_err(|error| TorPoolError::InvalidWorkerConfiguration {
                index: index + 1,
                reason: error.to_string(),
            })?;
        if !listener_ports.insert(config.socks_port)
            || !listener_ports.insert(config.control_port)
            || config
                .dns_port
                .is_some_and(|port| !listener_ports.insert(port))
        {
            return Err(TorPoolError::DuplicateListenerPort);
        }
        if let Ok(metadata) = std::fs::symlink_metadata(&config.data_directory)
            && metadata.file_type().is_symlink()
        {
            return Err(TorPoolError::DataDirectorySymlink(
                config.data_directory.clone(),
            ));
        }
        let key = data_directory_key(&config.data_directory).map_err(|reason| {
            TorPoolError::InvalidWorkerConfiguration {
                index: index + 1,
                reason,
            }
        })?;
        if !data_directories.insert(key) {
            return Err(TorPoolError::DuplicateDataDirectory);
        }
    }
    Ok(())
}

async fn rollback_workers(workers: &mut Vec<TorProcess>) -> Vec<String> {
    let mut errors = Vec::new();
    while let Some(worker) = workers.pop() {
        if let Err(error) = worker.stop().await {
            errors.push(error.to_string());
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::{TorPoolError, normalize_path, validate_pool_configs};
    use crate::TorLaunchConfig;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn config(index: u16) -> TorLaunchConfig {
        let mut value = TorLaunchConfig::new(
            PathBuf::from("missing-tor"),
            PathBuf::from(format!("pool-test-data-{index}")),
            19_000 + index * 3,
            19_001 + index * 3,
        );
        value.dns_port = Some(19_002 + index * 3);
        value.startup_timeout = Duration::from_secs(10);
        value
    }

    #[test]
    fn pool_rejects_zero_or_more_than_four_workers() {
        assert!(matches!(
            validate_pool_configs(&[]),
            Err(TorPoolError::InvalidWorkerCount)
        ));
        assert!(matches!(
            validate_pool_configs(&[config(0), config(1), config(2), config(3), config(4)]),
            Err(TorPoolError::InvalidWorkerCount)
        ));
    }

    #[test]
    fn pool_rejects_duplicate_listener_ports() {
        let first = config(0);
        let mut second = config(1);
        second.control_port = first.socks_port;
        assert!(matches!(
            validate_pool_configs(&[first, second]),
            Err(TorPoolError::DuplicateListenerPort)
        ));
    }

    #[test]
    fn pool_rejects_the_same_data_directory() {
        let first = config(0);
        let mut second = config(1);
        second.data_directory = first.data_directory.clone();
        assert!(matches!(
            validate_pool_configs(&[first, second]),
            Err(TorPoolError::DuplicateDataDirectory)
        ));
    }

    #[test]
    fn path_normalization_collapses_dot_segments() {
        assert_eq!(
            normalize_path(Path::new("/var/lib/tor/./worker/../worker")),
            PathBuf::from("/var/lib/tor/worker")
        );
    }

    #[test]
    fn cancellation_is_reported_as_a_distinct_error() {
        assert!(
            TorPoolError::StartupCancelled {
                index: 1,
                rollback_errors: vec![]
            }
            .is_cancelled()
        );
    }
}
