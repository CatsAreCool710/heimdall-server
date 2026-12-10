//! Limits on how fast one account may ask for what costs the server or
//! other people something: commits, notes for someone's inbox, push
//! watches, stored history and password guesses. All kept in memory only,
//! so they record nothing about who does what, and start over when the
//! server restarts.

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

/// Text messages one account may send per minute.
pub(crate) const MESSAGES_PER_MINUTE: u32 = 30;

/// One nudge per account this often.
const NUDGE_EVERY: Duration = Duration::from_secs(5);

/// One nudge to a whole channel this often.
const CHANNEL_NUDGE_EVERY: Duration = Duration::from_secs(60);

/// History, missed-voice and turn requests one account may make per
/// minute, after a burst: catching up on many conversations at once.
const HISTORY_PER_MINUTE: u32 = 120;
const HISTORY_BURST: u32 = 600;

/// Removals of stored items and changes to a conversation's history
/// setting one account may make per minute, after a burst: someone
/// clearing out what they sent.
const EDITS_PER_MINUTE: u32 = 60;
const EDIT_BURST: u32 = 300;

/// Kibibytes of text and voice one account may have stored per hour, after
/// a burst. Past it, what it sends is still relayed live, but not kept.
const STORED_KIB_PER_HOUR: u32 = 64 * 1024;
const STORED_KIB_BURST: u32 = 16 * 1024;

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
    messages: DefaultKeyedRateLimiter<i64>,
    nudges: DefaultKeyedRateLimiter<i64>,
    channel_nudges: DefaultKeyedRateLimiter<String>,
    history: DefaultKeyedRateLimiter<i64>,
    edits: DefaultKeyedRateLimiter<i64>,
    stored: DefaultKeyedRateLimiter<i64>,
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
            messages: RateLimiter::keyed(Quota::per_minute(nz(MESSAGES_PER_MINUTE))),
            nudges: RateLimiter::keyed(Quota::with_period(NUDGE_EVERY).expect("not zero")),
            channel_nudges: RateLimiter::keyed(
                Quota::with_period(CHANNEL_NUDGE_EVERY).expect("not zero"),
            ),
            history: RateLimiter::keyed(
                Quota::per_minute(nz(HISTORY_PER_MINUTE)).allow_burst(nz(HISTORY_BURST)),
            ),
            edits: RateLimiter::keyed(
                Quota::per_minute(nz(EDITS_PER_MINUTE)).allow_burst(nz(EDIT_BURST)),
            ),
            stored: RateLimiter::keyed(
                Quota::per_hour(nz(STORED_KIB_PER_HOUR)).allow_burst(nz(STORED_KIB_BURST)),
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
            .check_key(&(from, heimdall_proto::user_key(to)))
            .is_ok()
            && self.deliveries.check_key(&from).is_ok()
    }

    /// Whether account `user_id` may set another push watch now.
    pub(crate) fn watch(&self, user_id: i64) -> bool {
        self.watches.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may send another text message now.
    pub(crate) fn message(&self, user_id: i64) -> bool {
        self.messages.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may nudge now, from any of its
    /// connections, and, for a channel, whether the channel may be nudged.
    pub(crate) fn nudge(&self, user_id: i64, channel: Option<&str>) -> bool {
        // The account first: a refusal there must not use up the channel's.
        self.nudges.check_key(&user_id).is_ok()
            && channel.is_none_or(|room| self.channel_nudges.check_key(&room.to_string()).is_ok())
    }

    /// Whether account `user_id` may ask for more stored history now.
    pub(crate) fn history(&self, user_id: i64) -> bool {
        self.history.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may remove a stored item or change a
    /// conversation's history setting now.
    pub(crate) fn edit(&self, user_id: i64) -> bool {
        self.edits.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may have `bytes` more stored now. If not,
    /// what it sends is relayed but not kept.
    pub(crate) fn store(&self, user_id: i64, bytes: usize) -> bool {
        let kib = u32::try_from(bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .max(1);
        matches!(self.stored.check_key_n(&user_id, nz(kib)), Ok(Ok(())))
    }

    /// Whether `username` has failed to log in too often lately for
    /// another try.
    pub(crate) fn login_locked(&self, username: &str) -> bool {
        let key = heimdall_proto::user_key(username);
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
        let key = heimdall_proto::user_key(username);
        let mut failures = self.failures.lock();
        let entry = failures.entry(key).or_insert((0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Takes back one failure counted for `username`: an OPAQUE login is
    /// counted when it starts (each start lets one password be tried,
    /// whether or not the client comes back to finish), and taken back
    /// when it turns out right.
    pub(crate) fn login_succeeded(&self, username: &str) {
        let key = heimdall_proto::user_key(username);
        let mut failures = self.failures.lock();
        if let Some(entry) = failures.get_mut(&key) {
            entry.0 = entry.0.saturating_sub(1);
            if entry.0 == 0 {
                failures.remove(&key);
            }
        }
    }

    /// Forgets what no longer counts, so memory does not grow.
    pub(crate) fn tidy(&self) {
        self.commits.retain_recent();
        self.delivery_pairs.retain_recent();
        self.deliveries.retain_recent();
        self.watches.retain_recent();
        self.messages.retain_recent();
        self.nudges.retain_recent();
        self.channel_nudges.retain_recent();
        self.history.retain_recent();
        self.edits.retain_recent();
        self.stored.retain_recent();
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
    fn stored_bytes_are_limited_per_account() {
        let t = Throttle::default();
        let item = 640 * 1024;
        let fit = (STORED_KIB_BURST as usize * 1024) / item;
        for _ in 0..fit {
            assert!(t.store(1, item));
        }
        assert!(!t.store(1, item));
        assert!(t.store(2, item));
        assert!(
            !t.store(3, (STORED_KIB_BURST as usize + 1) * 1024),
            "never fits"
        );
    }

    #[test]
    fn nudges_are_limited_per_account() {
        let t = Throttle::default();
        assert!(t.nudge(1, None));
        assert!(!t.nudge(1, None));
        assert!(t.nudge(2, Some("room")));
        assert!(!t.nudge(3, Some("room")), "a channel is nudged once");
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
