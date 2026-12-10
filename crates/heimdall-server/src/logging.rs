//! Log setup.
//!
//! Logs always go to standard error, which systemd forwards to the journal
//! (`journalctl -u heimdall`). With `logging.directory` set they also go to
//! a file per day there, keeping the last 14. `RUST_LOG` overrides the configured level.
//!
//! What gets logged at `info`: startup and settings, logins and logouts with
//! the client's address, failed logins, new accounts, channel and contact
//! changes, and talk turns being cut by the time limit. `debug` adds every
//! talk turn and dropped frames.

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::writer::MakeWriterExt;

use crate::config::{LogFormat, LoggingSection};

/// Daily log files kept; older ones are deleted.
const KEEP_DAYS: usize = 14;

/// Keeps the log file writer flushing; hold it until the program exits.
pub struct LogGuard(#[allow(dead_code)] Option<WorkerGuard>);

pub fn init(settings: &LoggingSection) -> anyhow::Result<LogGuard> {
    let filter =
        EnvFilter::try_from_default_env().or_else(|_| EnvFilter::try_new(&settings.level))?;

    let (file, guard) = match &settings.directory {
        Some(dir) => {
            std::fs::create_dir_all(dir)?;
            let appender = tracing_appender::rolling::RollingFileAppender::builder()
                .rotation(tracing_appender::rolling::Rotation::DAILY)
                .filename_prefix("heimdall.log")
                .max_log_files(KEEP_DAYS)
                .build(dir)?;
            let (writer, guard) = tracing_appender::non_blocking(appender);
            (Some(writer), Some(guard))
        }
        None => (None, None),
    };

    // Standard error always; the file as well when configured.
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match (settings.format, file) {
        (LogFormat::Text, Some(file)) => builder
            .with_writer(std::io::stderr.and(file))
            .with_ansi(false)
            .init(),
        (LogFormat::Text, None) => builder.with_writer(std::io::stderr).init(),
        (LogFormat::Json, Some(file)) => {
            builder.json().with_writer(std::io::stderr.and(file)).init()
        }
        (LogFormat::Json, None) => builder.json().with_writer(std::io::stderr).init(),
    }
    Ok(LogGuard(guard))
}

/// Plain stderr logging for admin commands, which talk to the user on
/// standard output and only need warnings.
pub fn init_for_commands() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}
