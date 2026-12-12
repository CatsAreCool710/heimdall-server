//! Log setup.
//!
//! Logs always go to standard error, which systemd forwards to the journal
//! (`journalctl -u heimdall`). With `logging.directory` set they also go to
//! a file per day there, keeping the last 14 (`KEEP_DAYS`). `RUST_LOG`
//! overrides the configured level.
//!
//! What gets logged: at `warn`, failed logins and what the server turned
//! away or could not do. `info` adds starting and stopping, logins and
//! sign-ups, new accounts, staff requests carried out or refused, and
//! password and two-step verification changes. No line at `info` or above
//! names an account: [`crate::who!`] gives the name only while `debug`
//! lines are kept. `debug` adds which account each line was about, what a
//! staff request did, talking starting and stopping, and dropped audio.
//! `trace` adds the libraries' own detail. Which lines carry the client's
//! address is `[logging] addresses`, failed logins only to start with. No
//! level logs what is said, keys, passwords, tokens or login links: the
//! WebSocket library, whose own trace output prints whole messages, is
//! held at `info` ([`QUIET`]). docs/operating.md, "Logs", says the same
//! for operators.
//!
//! Each connection's lines carry a span with a short random id
//! (`conn{id=7f3a}`), so they can be read together.
//!
//! The level can change while the server runs ([`LogGuard::set_level`]):
//! the program re-reads `[logging] level` on SIGHUP.

use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::fmt::writer::MakeWriterExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry, reload};

use crate::config::{LogFormat, LoggingSection};

/// An account's name for a log line, given only while debug lines are
/// kept: info and warning lines name no account. Use it as a field,
/// `tracing::info!(user = who!(&name), "...")`; at info the field is left
/// out of the line.
#[macro_export]
macro_rules! who {
    ($name:expr) => {
        if ::tracing::enabled!(::tracing::Level::DEBUG) {
            ::core::option::Option::Some(::tracing::field::display($name))
        } else {
            ::core::option::Option::None
        }
    };
}

/// Daily log files kept; older ones are deleted.
const KEEP_DAYS: usize = 14;

/// Keeps the log file writer flushing, and changes the level; hold it
/// until the program exits. Dropping it writes out what is still waiting.
pub struct LogGuard {
    _writer: Option<WorkerGuard>,
    level: reload::Handle<EnvFilter, Registry>,
    /// `RUST_LOG` is set: it wins over the config's level, now and later.
    from_env: bool,
}

impl LogGuard {
    /// Changes the level to `level` (as `[logging] level`: a level or a
    /// filter) at once. False if `RUST_LOG` is set, which keeps winning.
    pub fn set_level(&self, level: &str) -> anyhow::Result<bool> {
        if self.from_env {
            return Ok(false);
        }
        self.level.reload(quiet(EnvFilter::try_new(level)?))?;
        Ok(true)
    }
}

/// Libraries held at `info` whatever level is asked for: at trace the
/// WebSocket library prints every message it carries, which would put
/// login tokens and people's sealed messages in the log.
pub const QUIET: [&str; 2] = ["tungstenite", "tokio_tungstenite"];

/// `filter` with the libraries in [`QUIET`] held at `info`, if it asks
/// for more than that anywhere.
fn quiet(mut filter: EnvFilter) -> EnvFilter {
    use tracing_subscriber::filter::LevelFilter;
    if filter
        .max_level_hint()
        .is_none_or(|most| most > LevelFilter::INFO)
    {
        for library in QUIET {
            if let Ok(directive) = format!("{library}=info").parse() {
                filter = filter.add_directive(directive);
            }
        }
    }
    filter
}

pub fn init(settings: &LoggingSection) -> anyhow::Result<LogGuard> {
    let (filter, from_env) = match EnvFilter::try_from_default_env() {
        Ok(filter) => (filter, true),
        Err(_) => (EnvFilter::try_new(&settings.level)?, false),
    };
    let (filter, level) = reload::Layer::new(quiet(filter));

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
    let layer = tracing_subscriber::fmt::layer();
    let output = match (settings.format, file) {
        (LogFormat::Text, Some(file)) => layer
            .with_writer(std::io::stderr.and(file))
            .with_ansi(false)
            .boxed(),
        (LogFormat::Text, None) => layer.with_writer(std::io::stderr).boxed(),
        (LogFormat::Json, Some(file)) => {
            layer.json().with_writer(std::io::stderr.and(file)).boxed()
        }
        (LogFormat::Json, None) => layer.json().with_writer(std::io::stderr).boxed(),
    };
    tracing_subscriber::registry()
        .with(filter)
        .with(output)
        .init();
    Ok(LogGuard {
        _writer: guard,
        level,
        from_env,
    })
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

#[cfg(test)]
mod tests {
    use super::*;

    /// What one log line at `level` says, written by `log`.
    fn logged(level: &str, log: impl FnOnce()) -> String {
        use std::sync::{Arc, Mutex};
        let out = Arc::new(Mutex::new(Vec::<u8>::new()));
        let writer = out.clone();
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new(level))
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(move || SharedBuf(writer.clone())),
            );
        tracing::subscriber::with_default(subscriber, log);
        String::from_utf8(out.lock().unwrap().clone()).unwrap()
    }

    struct SharedBuf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn info_lines_name_an_account_only_at_debug() {
        let name = String::from("Kim");
        let info = logged("info", || {
            tracing::info!(user = crate::who!(&name), addr = "a", "logged in")
        });
        assert!(info.contains("logged in"), "{info}");
        assert!(!info.contains("Kim") && !info.contains("user"), "{info}");
        let debug = logged("debug", || {
            tracing::info!(user = crate::who!(&name), addr = "a", "logged in")
        });
        assert!(debug.contains("user=Kim"), "{debug}");
        assert_eq!(debug.matches("logged in").count(), 1, "{debug}");
    }

    #[test]
    fn the_websocket_library_stays_quiet_at_trace() {
        let all = quiet(EnvFilter::new("trace")).to_string();
        for library in QUIET {
            assert!(all.contains(&format!("{library}=info")), "{all}");
        }
        // At info and below nothing is added: nothing could say more.
        let info = quiet(EnvFilter::new("info")).to_string();
        assert!(!info.contains("tungstenite"), "{info}");
    }
}
