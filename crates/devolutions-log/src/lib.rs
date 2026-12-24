#[macro_use]
extern crate tracing;

use std::io;
use std::time::SystemTime;

use anyhow::Context as _;
use async_trait::async_trait;
use camino::{Utf8Path, Utf8PathBuf};
use devolutions_gateway_task::{ShutdownSignal, Task};
use tokio::fs;
use tokio::time::{Duration, sleep};
use tracing::{Level, Metadata};
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::prelude::*;
use tracing_subscriber::{EnvFilter, fmt};

pub trait StaticLogConfig {
    const MAX_BYTES_PER_LOG_FILE: u64;
    const MAX_LOG_FILES: usize;
    const LOG_FILE_PREFIX: &'static str;
}

/// Metadata for a retained log file in the configured log directory.
pub struct LogFile {
    pub path: std::path::PathBuf,
    pub name: String,
    pub size: u64,
    pub modified: SystemTime,
}

pub struct LoggerGuard {
    _file_guard: WorkerGuard,
    _stdio_guard: WorkerGuard,
}

struct LogPathCfg<'a, C: StaticLogConfig> {
    folder: &'a Utf8Path,
    prefix: &'a str,
    _phantom: std::marker::PhantomData<C>,
}

impl<'a, C: StaticLogConfig> LogPathCfg<'a, C> {
    pub(crate) fn from_path(path: &'a Utf8Path) -> anyhow::Result<Self> {
        if path.is_dir() {
            Ok(Self {
                folder: path,
                prefix: C::LOG_FILE_PREFIX,
                _phantom: std::marker::PhantomData,
            })
        } else {
            Ok(Self {
                folder: path.parent().context("invalid log path (parent)")?,
                prefix: path.file_name().context("invalid log path (file_name)")?,
                _phantom: std::marker::PhantomData,
            })
        }
    }
}

/// Whether the records of `metadata` never hold login data, such as passwords, tokens and login messages.
///
/// It applies whatever the filtering directives are: they come from support instructions, and a log leaves the
/// machine with the support request.
fn may_log(metadata: &Metadata<'_>) -> bool {
    let is_in = |module: &str| {
        metadata
            .target()
            .strip_prefix(module)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
    };
    let level = *metadata.level();

    if is_in("sspi") {
        // The spans hold arguments, and the `return` events hold results.
        let is_message = metadata.is_event() && metadata.fields().field("return").is_none();
        level <= Level::INFO || (level == Level::DEBUG && is_message)
    } else if is_in("ironrdp_connector::credssp") || is_in("ironrdp_acceptor::credssp") || is_in("ngrok") {
        level <= Level::INFO
    } else if is_in("tungstenite") {
        // Whole messages, and the headers of requests.
        level <= Level::DEBUG
    } else {
        true
    }
}

pub fn init<C: StaticLogConfig>(
    path: &Utf8Path,
    log_filter: &str,
    debug_filtering_directives: Option<&str>,
) -> anyhow::Result<LoggerGuard> {
    let log_cfg = LogPathCfg::<C>::from_path(path)?;
    let file_appender = rolling::Builder::new()
        .rotation(rolling::Rotation::max_bytes(C::MAX_BYTES_PER_LOG_FILE))
        .filename_prefix(log_cfg.prefix)
        .filename_suffix("log")
        .max_log_files(C::MAX_LOG_FILES)
        .build(log_cfg.folder)
        .context("couldn’t create file appender")?;
    let (file_non_blocking, file_guard) = tracing_appender::non_blocking(file_appender);
    let file_layer = fmt::layer().with_writer(file_non_blocking).with_ansi(false);

    let (non_blocking_stdio, stdio_guard) = tracing_appender::non_blocking(io::stdout()); // FIXME: Should be to stderr.
    let stdio_layer = fmt::layer().with_writer(non_blocking_stdio);

    let env_filter = EnvFilter::try_new(log_filter).context("invalid built-in filtering directives (this is a bug)")?;

    // Optionally add additional debugging filtering directives
    let env_filter = debug_filtering_directives
        .into_iter()
        .flat_map(|directives| directives.split(','))
        .fold(env_filter, |env_filter, directive| {
            env_filter.add_directive(directive.parse().expect("a valid log directive (debug option)"))
        });

    tracing_subscriber::registry()
        .with(file_layer)
        .with(stdio_layer)
        .with(env_filter)
        .with(filter_fn(may_log))
        .init();

    Ok(LoggerGuard {
        _file_guard: file_guard,
        _stdio_guard: stdio_guard,
    })
}

/// Finds the newest retained regular log file by modification time.
///
/// Uses the same file filter and order as [`list_log_files`].
#[instrument]
pub async fn find_latest_log_file<C: StaticLogConfig>(prefix: &Utf8Path) -> anyhow::Result<std::path::PathBuf> {
    list_log_files::<C>(prefix)
        .await?
        .into_iter()
        .next()
        .map(|file| file.path)
        .context("no file found")
}

/// Lists the regular log files retained under the configured log path.
pub async fn list_log_files<C: StaticLogConfig>(path: &Utf8Path) -> anyhow::Result<Vec<LogFile>> {
    let cfg = LogPathCfg::<C>::from_path(path)?;
    let mut read_dir = fs::read_dir(cfg.folder).await.context("couldn't read log directory")?;
    let mut files = Vec::new();

    while let Some(entry) = read_dir.next_entry().await.context("couldn't read log entry")? {
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };

        if !name.starts_with(cfg.prefix) || !name.ends_with(".log") {
            continue;
        }

        let file_type = match entry.file_type().await {
            Ok(file_type) => file_type,
            Err(error) => {
                warn!(%error, name, "Couldn't read log file type");
                continue;
            }
        };
        if !file_type.is_file() {
            continue;
        }

        let metadata = match entry.metadata().await {
            Ok(metadata) => metadata,
            Err(error) => {
                warn!(%error, name, "Couldn't read log metadata");
                continue;
            }
        };
        let modified = match metadata.modified() {
            Ok(modified) => modified,
            Err(error) => {
                warn!(%error, name, "Couldn't read log modification time");
                continue;
            }
        };
        files.push(LogFile {
            path: entry.path(),
            name,
            size: metadata.len(),
            modified,
        });
    }

    files.sort_by(|left, right| {
        right
            .modified
            .cmp(&left.modified)
            .then_with(|| compare_log_file_names(&right.name, &left.name))
    });
    Ok(files)
}

fn compare_log_file_names(left: &str, right: &str) -> std::cmp::Ordering {
    let rotations = left
        .strip_suffix(".log")
        .and_then(|name| name.rsplit_once('.'))
        .zip(right.strip_suffix(".log").and_then(|name| name.rsplit_once('.')));

    if let Some(((left_base, left_rotation), (right_base, right_rotation))) = rotations
        && left_base == right_base
        && let (Ok(left_rotation), Ok(right_rotation)) = (left_rotation.parse::<u64>(), right_rotation.parse::<u64>())
    {
        return left_rotation.cmp(&right_rotation).then_with(|| left.cmp(right));
    }

    left.cmp(right)
}

/// File deletion task (by age)
///
/// Given path is used to filter out by file name prefix.
pub struct LogDeleterTask<C: StaticLogConfig> {
    path: Utf8PathBuf,
    _phantom: std::marker::PhantomData<C>,
}

impl<C: StaticLogConfig> LogDeleterTask<C> {
    pub fn new(path: Utf8PathBuf) -> Self {
        Self {
            path,
            _phantom: std::marker::PhantomData,
        }
    }
}

#[async_trait]
impl<C: StaticLogConfig + Send> Task for LogDeleterTask<C> {
    type Output = anyhow::Result<()>;

    const NAME: &'static str = "log deleter";

    async fn run(self, shutdown_signal: ShutdownSignal) -> Self::Output {
        log_deleter_task::<C>(&self.path, shutdown_signal).await
    }
}

#[instrument(skip(shutdown_signal))]
async fn log_deleter_task<C: StaticLogConfig>(
    path: &Utf8Path,
    mut shutdown_signal: ShutdownSignal,
) -> anyhow::Result<()> {
    const TASK_INTERVAL: Duration = Duration::from_secs(60 * 60 * 24); // once per day
    const MAX_AGE: Duration = Duration::from_secs(60 * 60 * 24 * 90); // 90 days

    debug!("Task started");

    let cfg = LogPathCfg::<C>::from_path(path)?;

    loop {
        match fs::read_dir(cfg.folder).await {
            Ok(mut read_dir) => {
                while let Ok(Some(entry)) = read_dir.next_entry().await {
                    match entry.file_name().to_str() {
                        Some(file_name) if file_name.starts_with(cfg.prefix) && file_name.contains("log") => {
                            debug!(file_name, "Found a log file");
                            match entry
                                .metadata()
                                .await
                                .and_then(|metadata| metadata.modified())
                                .and_then(|time| time.elapsed().map_err(io::Error::other))
                            {
                                Ok(modified) if modified > MAX_AGE => {
                                    info!(file_name, "Delete log file");
                                    if let Err(error) = fs::remove_file(entry.path()).await {
                                        warn!(%error, file_name, "Couldn't delete log file");
                                    }
                                }
                                Ok(_) => {
                                    trace!(file_name, "Keep this log file");
                                }
                                Err(error) => {
                                    warn!(%error, file_name, "Couldn't retrieve metadata for file");
                                }
                            }
                        }
                        _ => continue,
                    }
                }
            }
            Err(error) => {
                warn!(%error, "Couldn't read log folder");
            }
        }

        tokio::select! {
            _ = sleep(TASK_INTERVAL) => {}
            _ = shutdown_signal.wait() => {
                break;
            }
        }
    }

    debug!("Task terminated");

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Output {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().expect("not poisoned").write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[tracing::instrument(target = "sspi::ntlm", level = "debug", ret)]
    fn call(argument: &str) -> &'static str {
        info!("The span of the caller holds its argument");
        "secret 3"
    }

    // oracle: reference the records of the `sspi`, `ironrdp-connector`, `ironrdp-acceptor`, `ngrok` and `tungstenite` crates
    #[test]
    fn login_data_is_left_out_whatever_the_directives_are() {
        let output = Output::default();
        let writer = output.clone();
        let directives =
            "trace,sspi=trace,ironrdp_connector=trace,ironrdp_acceptor=trace,ngrok=trace,tungstenite=trace";
        let subscriber = tracing_subscriber::registry()
            .with(fmt::layer().with_ansi(false).with_writer(move || writer.clone()))
            .with(EnvFilter::new(directives))
            .with(filter_fn(may_log));

        tracing::subscriber::with_default(subscriber, || {
            trace!(target: "sspi::ntlm", "secret 1");
            call("secret 2");
            debug!(target: "ironrdp_connector::credssp", "secret 4");
            debug!(target: "ironrdp_acceptor::credssp", "secret 5");
            debug!(target: "ngrok::internals::raw_session", "secret 6");
            trace!(target: "tungstenite::protocol", "secret 7");

            debug!(target: "sspi::ntlm", "kept 1");
            debug!(target: "ironrdp_connector::connection", "kept 2");
            info!(target: "ngrok", "kept 3");
            debug!(target: "tungstenite::protocol", "kept 4");
            trace!(target: "sspi_other", "kept 5");
        });

        let output = String::from_utf8(output.0.lock().expect("not poisoned").clone()).expect("UTF-8");
        assert!(!output.contains("secret"), "{output}");
        assert_eq!(output.matches("kept").count(), 5, "{output}");
    }
}
