//! What a panic leaves behind: a line in the log and a crash file.
//!
//! A panic in one connection's task ends only that connection (release
//! builds unwind), and one that ends the program is restarted by systemd.
//! Either way the hook writes the panic's message, where in the code it
//! happened and a backtrace to the log, and to `crash-DATE-TIME.txt` in
//! the log directory if there is one. The file is written at once, by the
//! panicking thread: the log's own writer works in the background and may
//! not get to it before the program ends.
//!
//! Crash files hold the panic's text and code locations, nothing else: no
//! account, address, key or message.

use std::backtrace::Backtrace;
use std::io::Write;
use std::path::{Path, PathBuf};

/// Sets the panic hook. With `dir`, crash files go there. The hook that
/// was there before (the standard one prints to standard error, which
/// systemd sends to the journal) still runs after.
pub fn install(dir: Option<PathBuf>) {
    let before = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let report = report(info);
        tracing::error!("panic: {report}");
        if let Some(dir) = &dir {
            match write(dir, &report) {
                Ok(path) => tracing::error!("crash report written to {}", path.display()),
                Err(e) => tracing::error!("could not write a crash report: {e}"),
            }
        }
        before(info);
    }));
}

/// The panic as text: the message, where, on which thread, the version,
/// and a backtrace.
fn report(info: &std::panic::PanicHookInfo<'_>) -> String {
    let message = info
        .payload()
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| info.payload().downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic without a message".into());
    let place = info
        .location()
        .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
        .unwrap_or_else(|| "an unknown place".into());
    let thread = std::thread::current();
    format!(
        "{message}\nat {place}\nthread: {}\nHeimdall server {} on {} {}\n\nbacktrace:\n{}",
        thread.name().unwrap_or("unnamed"),
        crate::BUILD_INFO,
        std::env::consts::OS,
        std::env::consts::ARCH,
        Backtrace::force_capture()
    )
}

/// Writes `report` to a new crash file in `dir`, and waits for it to be
/// on disk.
fn write(dir: &Path, report: &str) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let stamp = chrono::Local::now().format("%Y-%m-%d-%H%M%S");
    // Two panics in one second: the later one gets a number.
    let mut n = 0;
    loop {
        let name = match n {
            0 => format!("crash-{stamp}.txt"),
            n => format!("crash-{stamp}-{n}.txt"),
        };
        let path = dir.join(name);
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(report.as_bytes())?;
                file.sync_all()?;
                return Ok(path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 100 => n += 1,
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test only sets the hook: it is the whole program's.
    #[test]
    fn a_panic_writes_a_crash_file() {
        let dir = tempfile::tempdir().unwrap();
        install(Some(dir.path().to_path_buf()));
        let panicked = std::thread::Builder::new()
            .name("crash-test".into())
            .spawn(|| panic!("a deliberate panic, for the test"))
            .unwrap()
            .join();
        let _ = std::panic::take_hook();
        assert!(panicked.is_err());
        let files: Vec<PathBuf> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|f| f.unwrap().path())
            .collect();
        assert_eq!(files.len(), 1, "{files:?}");
        let name = files[0].file_name().unwrap().to_string_lossy().to_string();
        assert!(
            name.starts_with("crash-") && name.ends_with(".txt"),
            "{name}"
        );
        let text = std::fs::read_to_string(&files[0]).unwrap();
        assert!(
            text.starts_with("a deliberate panic, for the test\nat "),
            "{text}"
        );
        assert!(text.contains("crash.rs"), "{text}");
        assert!(text.contains("thread: crash-test"), "{text}");
        assert!(text.contains("backtrace:"), "{text}");
    }
}
