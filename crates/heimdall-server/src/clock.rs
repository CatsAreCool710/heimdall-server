//! Whether the wall clock can be trusted to delete by.
//!
//! History, logins, invitations and old commits are deleted once they are
//! older than their time, by the wall clock. A clock that is wrong, or
//! jumps, would delete them for good: a server that starts with its clock
//! years ahead, then has it corrected, has nothing left. So deleting by
//! time waits while the clock reads before this server was made, and for a
//! day after it jumps while the server runs. Nothing else waits: what is
//! kept is only kept longer.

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
}
