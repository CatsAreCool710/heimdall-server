//! What the commands write for the operator to read.
//!
//! `println!` panics when standard output is closed, as it is for
//! `heimdall-server config check | head -1` once `head` has read its
//! line. A command whose reader has gone has nothing left to say: it
//! ends quietly, as other command-line programs do.

use std::io::Write;

/// Writes a line to standard output, as `println!` does, and ends the
/// command quietly when nobody reads it any more.
macro_rules! say {
    () => {
        $crate::output::line(format_args!(""))
    };
    ($($arg:tt)*) => {
        $crate::output::line(format_args!($($arg)*))
    };
}

/// One line to standard output.
pub(crate) fn line(text: std::fmt::Arguments<'_>) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = writeln!(out, "{text}") {
        gone(&e);
    }
}

/// Words with no line end after them, written at once: a question
/// that is answered on the same line.
pub(crate) fn ask(text: std::fmt::Arguments<'_>) {
    let mut out = std::io::stdout().lock();
    if let Err(e) = write!(out, "{text}").and_then(|()| out.flush()) {
        gone(&e);
    }
}

/// Standard output cannot be written to. With the reader gone the
/// command ends with the status a shell gives a program that a closed
/// pipe stopped; anything else is a fault, as it is for `println!`.
fn gone(e: &std::io::Error) -> ! {
    if e.kind() == std::io::ErrorKind::BrokenPipe {
        std::process::exit(CLOSED_PIPE);
    }
    panic!("failed printing to stdout: {e}");
}

/// 128 and the number of the signal for a closed pipe, which is what a
/// shell reports for a program the signal ended.
const CLOSED_PIPE: i32 = 141;
