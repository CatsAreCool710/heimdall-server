//! Whether the wall clock can be trusted to delete by.
//!
//! History, logins, invitations and old commits are deleted once they are
//! older than their time, by the wall clock. A clock that is wrong, or
//! jumps, would delete them for good: a server that starts with its clock
//! years ahead, then has it corrected, has nothing left. So deleting by
//! time waits while the clock reads before this server was made, and for a
//! day after it jumps while the server runs. The last time the clock was
//! trusted is kept in the database, so a server that starts with its
//! clock far from it (stopped a long while, or set wrong while stopped)
//! waits a day too. Every delete by time asks [`may_delete_by_time`]
//! first. Nothing else waits: what is kept is only kept longer.

use std::time::{Duration, Instant};

use parking_lot::Mutex;

/// Before this, in seconds since 1970 (1 January 2026), the clock is
/// surely wrong: a dead clock battery reads 1970.
const EARLIEST: i64 = 1_767_225_600;

/// A jump this big, either way, between two looks at the clock, counts:
/// smaller ones are the clock being set right.
const JUMP: Duration = Duration::from_secs(3600);

/// How long deleting by time waits after a jump.
const HOLD: Duration = Duration::from_secs(86_400);

/// The last look at the wall clock, against the steady one.
struct Look {
    steady: Instant,
    wall: i64,
    /// Deleting by time waits until then.
    held_until: Option<Instant>,
}

static LAST: Mutex<Option<Look>> = Mutex::new(None);

/// A time as the server's own output words it, in UTC: "17 December
/// 2026, 14:00 UTC". The apps say times in the person's own time; the
/// server does not know it.
pub fn utc_words(at: i64) -> String {
    match jiff::Timestamp::from_second(at) {
        Ok(time) => time.strftime("%-d %B %Y, %H:%M UTC").to_string(),
        Err(_) => "a time too far off to write".into(),
    }
}

/// A time for an operator to read, on the command line and the web
/// pages: `2026-12-11 14:03 UTC`.
pub fn when(at: i64) -> String {
    jiff::Timestamp::from_second(at)
        .map(|time| time.strftime("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|_| at.to_string())
}

/// A day for an operator to read: `11 December 2026`.
pub fn day(at: i64) -> String {
    jiff::Timestamp::from_second(at)
        .map(|time| time.strftime("%-d %B %Y").to_string())
        .unwrap_or_else(|_| at.to_string())
}

/// The setting the last trusted wall clock time is kept under.
const LAST_TRUSTED: &str = "clock_last_trusted";

/// At startup: holds deleting by time for a day if the clock is far from
/// when it was last trusted, before this server stopped.
pub async fn load(db: &crate::Db) -> anyhow::Result<()> {
    let last = db
        .setting(LAST_TRUSTED)
        .await?
        .and_then(|s| s.parse::<i64>().ok());
    let wall = crate::history::now();
    let steady = Instant::now();
    let held_until = restart_jumped(last, wall).then(|| {
        tracing::warn!(
            "the clock is far from when this server last ran: nothing is deleted by time for a day, in case it is wrong"
        );
        steady + HOLD
    });
    *LAST.lock() = Some(Look {
        steady,
        wall,
        held_until,
    });
    Ok(())
}

/// Keeps the clock's time as trusted, if it is, for [`load`] after a
/// restart.
pub async fn remember(db: &crate::Db) -> anyhow::Result<()> {
    if may_delete_by_time() {
        db.set_setting(LAST_TRUSTED, &crate::history::now().to_string())
            .await?;
    }
    Ok(())
}

/// Whether the clock at a start, `wall`, is far from the time it was last
/// trusted: back by more than a jump, or ahead by more than a day (a
/// server is not often stopped that long; when it was, deleting only
/// waits).
fn restart_jumped(last: Option<i64>, wall: i64) -> bool {
    last.is_some_and(|last| {
        wall < last - JUMP.as_secs() as i64 || wall > last + HOLD.as_secs() as i64
    })
}

/// Whether deleting by the wall clock may go ahead now. Says in the log
/// why not, when it may not.
pub fn may_delete_by_time() -> bool {
    check(&mut LAST.lock(), crate::history::now(), Instant::now())
}

fn check(last: &mut Option<Look>, wall: i64, steady: Instant) -> bool {
    if wall < EARLIEST {
        tracing::warn!(
            wall,
            "the clock reads before this server was made: nothing is deleted by time until it is set right"
        );
        return false;
    }
    let mut held_until = None;
    if let Some(before) = last.as_ref() {
        held_until = before.held_until;
        let expected = before.wall + steady.duration_since(before.steady).as_secs() as i64;
        let jumped = wall - expected;
        if jumped.unsigned_abs() > JUMP.as_secs() {
            tracing::warn!(
                seconds = jumped,
                "the clock jumped: nothing is deleted by time for a day, in case it was wrong"
            );
            held_until = Some(steady + HOLD);
        }
    }
    *last = Some(Look {
        steady,
        wall,
        held_until,
    });
    held_until.is_none_or(|until| steady >= until)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wrong_or_jumping_clock_holds_deleting_by_time() {
        let mut last = None;
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);
        let now = 1_800_000_000;
        // A dead clock battery.
        assert!(!check(&mut last, 0, at(0)));
        assert!(check(&mut last, now, at(10)));
        // Set right by a minute: fine.
        assert!(check(&mut last, now + 60 + 60, at(70)));
        // Forward a year: held for a day.
        assert!(!check(&mut last, now + 31_536_000, at(130)));
        assert!(!check(&mut last, now + 31_536_000 + 3600, at(130 + 3600)));
        assert!(check(
            &mut last,
            now + 31_536_000 + 86_400,
            at(130 + 86_400)
        ));
        // Back a day: held again.
        assert!(!check(&mut last, now, at(130 + 86_460)));
    }

    #[test]
    fn a_start_far_from_the_last_trusted_time_holds_deleting() {
        let last = 1_800_000_000;
        assert!(!restart_jumped(None, last), "a new server");
        assert!(!restart_jumped(Some(last), last + 3_600), "restarted");
        assert!(restart_jumped(Some(last), last + 31_536_000), "a year on");
        assert!(restart_jumped(Some(last), last - 86_400), "back a day");
    }
}
