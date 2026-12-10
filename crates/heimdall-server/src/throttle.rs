//! Limits on how fast one account may ask for what costs the server or
//! other people something: commits, notes for someone's inbox, push
//! watches and password guesses. All kept in memory only, so they record
//! nothing about who does what, and start over when the server restarts.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use parking_lot::Mutex;

/// Commits one account may make per minute. A device makes one when it
/// joins a room or tidies it, so even a busy account makes a few.
pub(crate) const COMMITS_PER_MINUTE: u32 = 30;

/// Notes one account may leave for any one other account per minute, after
/// a burst: contact requests and invitations are rare.
const DELIVERIES_PER_PAIR_PER_MINUTE: u32 = 6;
const DELIVERY_PAIR_BURST: u32 = 20;
/// Notes one account may leave for everyone together per minute, after a
/// burst (inviting a whole list to a channel at once).
const DELIVERIES_PER_MINUTE: u32 = 60;
const DELIVERY_BURST: u32 = 100;

/// Push watches one account may set per hour, after a burst. Watches are
/// stored without their account, so this is how many it may set, not how
/// many it has.
const WATCHES_PER_HOUR: u32 = 600;
const WATCH_BURST: u32 = 600;

/// Failed logins one username may have in [`FAILURE_WINDOW`] before more
/// tries are refused until the window ends, whoever makes them.
pub(crate) const MAX_LOGIN_FAILURES: u32 = 10;
pub(crate) const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("limits are not zero")
}

pub(crate) struct Throttle {
    commits: DefaultKeyedRateLimiter<i64>,
    delivery_pairs: DefaultKeyedRateLimiter<(i64, String)>,
    deliveries: DefaultKeyedRateLimiter<i64>,
    watches: DefaultKeyedRateLimiter<i64>,
    /// Lowercased username to its failures and when the first of them was.
    failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Default for Throttle {
    fn default() -> Self {
        Throttle {
            commits: RateLimiter::keyed(Quota::per_minute(nz(COMMITS_PER_MINUTE))),
            delivery_pairs: RateLimiter::keyed(
                Quota::per_minute(nz(DELIVERIES_PER_PAIR_PER_MINUTE))
                    .allow_burst(nz(DELIVERY_PAIR_BURST)),
            ),
            deliveries: RateLimiter::keyed(
                Quota::per_minute(nz(DELIVERIES_PER_MINUTE)).allow_burst(nz(DELIVERY_BURST)),
            ),
            watches: RateLimiter::keyed(
                Quota::per_hour(nz(WATCHES_PER_HOUR)).allow_burst(nz(WATCH_BURST)),
            ),
            failures: Mutex::new(HashMap::new()),
        }
    }
}

impl Throttle {
    /// Whether account `user_id` may make another commit now.
    pub(crate) fn commit(&self, user_id: i64) -> bool {
        self.commits.check_key(&user_id).is_ok()
    }

    /// Whether account `from` may leave another note for `to` now.
    pub(crate) fn deliver(&self, from: i64, to: &str) -> bool {
        // The pair first: a refusal there must not use up the overall one.
        self.delivery_pairs
            .check_key(&(from, to.trim().to_lowercase()))
            .is_ok()
            && self.deliveries.check_key(&from).is_ok()
    }

    /// Whether account `user_id` may set another push watch now.
    pub(crate) fn watch(&self, user_id: i64) -> bool {
        self.watches.check_key(&user_id).is_ok()
    }

    /// Whether `username` has failed to log in too often lately for
    /// another try.
    pub(crate) fn login_locked(&self, username: &str) -> bool {
        let key = username.trim().to_lowercase();
        let mut failures = self.failures.lock();
        match failures.get(&key) {
            Some((_, since)) if since.elapsed() >= FAILURE_WINDOW => {
                failures.remove(&key);
                false
            }
            Some((count, _)) => *count >= MAX_LOGIN_FAILURES,
            None => false,
        }
    }

    /// Counts a failed login for `username`.
    pub(crate) fn login_failed(&self, username: &str) {
        let key = username.trim().to_lowercase();
        let mut failures = self.failures.lock();
        let entry = failures.entry(key).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Forgets what no longer counts, so memory does not grow.
    pub(crate) fn tidy(&self) {
        self.commits.retain_recent();
        self.delivery_pairs.retain_recent();
        self.deliveries.retain_recent();
        self.watches.retain_recent();
        self.failures
            .lock()
            .retain(|_, (_, since)| since.elapsed() < FAILURE_WINDOW);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commits_are_limited_per_account() {
        let t = Throttle::default();
        for _ in 0..COMMITS_PER_MINUTE {
            assert!(t.commit(1));
        }
        assert!(!t.commit(1));
        assert!(t.commit(2));
    }

    #[test]
    fn deliveries_are_limited_per_pair_and_per_sender() {
        let t = Throttle::default();
        for _ in 0..DELIVERY_PAIR_BURST {
            assert!(t.deliver(1, "Kim"));
        }
        assert!(!t.deliver(1, "kim"), "names are compared without case");
        assert!(t.deliver(1, "Sam"));
        assert!(t.deliver(2, "Kim"));
        // Spread over many names, the sender's own limit is reached.
        let mut sent = DELIVERY_PAIR_BURST + 1;
        let mut n = 0;
        while t.deliver(1, &format!("name{n}")) {
            sent += 1;
            n += 1;
        }
        assert_eq!(sent, DELIVERY_BURST);
    }

    #[test]
    fn watches_are_limited_per_account() {
        let t = Throttle::default();
        for _ in 0..WATCH_BURST {
            assert!(t.watch(1));
        }
        assert!(!t.watch(1));
        assert!(t.watch(2));
    }

    #[test]
    fn failed_logins_lock_a_name() {
        let t = Throttle::default();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(!t.login_locked("Kim"));
            t.login_failed("Kim");
        }
        assert!(t.login_locked("kim"));
        assert!(!t.login_locked("Sam"));
        t.tidy();
        assert!(t.login_locked("KIM"));
    }
}
