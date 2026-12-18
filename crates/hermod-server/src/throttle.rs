//! Limits on how fast one account may ask for what costs the server or
//! other people something: commits, notes for someone's inbox, push
//! watches, stored history and password guesses. All kept in memory only,
//! so they record nothing about who does what, and start over when the
//! server restarts.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hermod_proto::moderation::{PacketLength, VoiceQuality};
use parking_lot::Mutex;

use crate::db::AuthError;

/// New group changes per account. Checking an existing receipt is free.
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

/// Messages one account may send per minute, from all its connections
/// together: everything, not just room requests. Many of them reach
/// everyone in a room, so more connections must not mean more.
pub(crate) const REQUESTS_PER_MINUTE: u32 = 600;

/// Audio frames one account may send per second, from all its
/// connections together: the shortest packets, 10 ms, make 100, and
/// half as many again is room for uneven sending. A talk is held to
/// what the server's own settings allow besides ([`talk_limit`]).
pub(crate) const FRAMES_PER_SECOND: u32 = 150;

/// Audio frames one account may send at once, beyond the steady rate: two
/// seconds' worth, the network handing over what it held after a stall.
pub(crate) const FRAME_BURST: u32 = 200;

/// Text messages one account may send per minute.
pub(crate) const MESSAGES_PER_MINUTE: u32 = 30;

/// Saves of an account's read marks a minute, from all its devices: a
/// device gathers changes for 10 seconds, so a few devices stay well
/// within it.
pub(crate) const MARKS_PER_MINUTE: u32 = 60;
/// Read notes a minute, from all an account's devices: a device sends
/// one at most every 2 seconds while it reads.
pub(crate) const MARKS_NOTES_PER_MINUTE: u32 = 90;

/// Read receipts an account may send a minute, over all its rooms: one
/// a couple of seconds in each of a few conversations. Past it, they are
/// dropped: the next one says as much.
pub(crate) const SEEN_PER_MINUTE: u32 = 60;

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

/// Invite links and contact links one account may make per hour, after
/// a burst: more than anyone shares by hand, and too few to fill the
/// server with links that end at once.
const TICKETS_PER_HOUR: u32 = 60;
const TICKET_BURST: u32 = 20;

/// Kibibytes of text and voice one account may have stored per hour, after
/// a burst. Past it, what it sends is still relayed live, but not kept.
const STORED_KIB_PER_HOUR: u32 = 64 * 1024;
const STORED_KIB_BURST: u32 = 16 * 1024;

/// How long an account that is younger than this waits between its
/// reports to the server's admins.
const NEW_ACCOUNT: Duration = Duration::from_secs(86_400);

/// Failed logins one username may have from one address (an IPv6 /64
/// counts as one) in [`FAILURE_WINDOW`] before more tries from there are
/// refused until the window ends.
pub(crate) const MAX_LOGIN_FAILURES: u32 = 10;
pub(crate) const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);

/// Password tries at one username from all addresses together, after a
/// burst: past it, guesses spread over many addresses come slowly rather
/// than lock the name, so nobody can lock someone out by guessing.
/// Addresses the name logged in from lately are not slowed.
const NAME_GUESS_BURST: u32 = 20;
const NAME_GUESS_EVERY: Duration = Duration::from_secs(30);

/// How long an address a name logged in from stays one it is not slowed
/// from, and how many such addresses are kept per name.
const KNOWN_FOR: Duration = Duration::from_secs(30 * 86_400);
const KNOWN_PER_NAME: usize = 8;

/// What one account's talks may send: so many bytes of sound, in so
/// many packets.
pub(crate) struct TalkLimit {
    sound: governor::DefaultDirectRateLimiter,
    packets: governor::DefaultDirectRateLimiter,
}

/// A limit for an account's talks. In sound: the most that the highest
/// voice quality the server allows, or any below it, sends in a
/// second, and a quarter as much again
/// ([`VoiceQuality::most_sound_a_second`]), counted in each
/// packet as its size without what sealing adds
/// ([`hermod_proto::moderation::sound_in`]). That is the same in
/// packets of any length, so a talk may change its packets as it goes.
/// In packets: as many as there are of the shortest the server allows
/// in a second, and half as many again
/// ([`VoiceQuality::most_packets_a_second`]). Both after two seconds'
/// worth at once, for what a device held while it waited for the floor
/// and what a network hands over after a stall. Sound is sealed, so
/// how much of it there is, and in how many packets, is all the server
/// sees of its quality.
pub(crate) fn talk_limit(highest: VoiceQuality, shortest: PacketLength) -> TalkLimit {
    let sound = highest.most_sound_a_second();
    let packets = highest.most_packets_a_second(shortest);
    let at_once = 2000 / highest.packet_ms(shortest);
    TalkLimit {
        sound: RateLimiter::direct(Quota::per_second(nz(sound)).allow_burst(nz(sound * 2))),
        packets: RateLimiter::direct(Quota::per_second(nz(packets)).allow_burst(nz(at_once))),
    }
}

impl TalkLimit {
    /// Whether one more sealed packet of `bytes` is within the limit.
    pub(crate) fn fits(&self, bytes: usize) -> bool {
        self.packets.check().is_ok()
            && NonZeroU32::new(hermod_proto::moderation::sound_in(bytes))
                .is_none_or(|n| matches!(self.sound.check_n(n), Ok(Ok(()))))
    }
}

fn nz(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("limits are not zero")
}

/// Shared by every writer on this database, including room restarts.
/// Charge only after verifying the request and checking for a receipt.
#[derive(Clone)]
pub(crate) struct CommitLimit(std::sync::Arc<DefaultKeyedRateLimiter<i64>>);

impl Default for CommitLimit {
    fn default() -> Self {
        Self(std::sync::Arc::new(RateLimiter::keyed(Quota::per_minute(
            nz(COMMITS_PER_MINUTE),
        ))))
    }
}

impl CommitLimit {
    pub(crate) fn take(&self, user: i64) -> bool {
        self.0.check_key(&user).is_ok()
    }
    pub(crate) fn tidy(&self) {
        self.0.retain_recent();
    }
}

pub(crate) struct Throttle {
    requests: DefaultKeyedRateLimiter<i64>,
    frames: DefaultKeyedRateLimiter<i64>,
    delivery_pairs: DefaultKeyedRateLimiter<(i64, String)>,
    deliveries: DefaultKeyedRateLimiter<i64>,
    watches: DefaultKeyedRateLimiter<i64>,
    messages: DefaultKeyedRateLimiter<i64>,
    nudges: DefaultKeyedRateLimiter<i64>,
    channel_nudges: DefaultKeyedRateLimiter<String>,
    history: DefaultKeyedRateLimiter<i64>,
    edits: DefaultKeyedRateLimiter<i64>,
    tickets: DefaultKeyedRateLimiter<i64>,
    marks: DefaultKeyedRateLimiter<i64>,
    marks_notes: DefaultKeyedRateLimiter<i64>,
    seen: DefaultKeyedRateLimiter<i64>,
    stored: DefaultKeyedRateLimiter<i64>,
    /// Reports to the server's admins, per account: an hour, a day,
    /// and for an account made in the last day.
    reports: DefaultKeyedRateLimiter<i64>,
    reports_a_day: DefaultKeyedRateLimiter<i64>,
    reports_when_new: DefaultKeyedRateLimiter<i64>,
    /// (username key, address key) to its failures and when the first of
    /// them was.
    failures: Mutex<HashMap<(String, String), (u32, Instant)>>,
    /// Password tries per username key, from anywhere.
    name_guesses: DefaultKeyedRateLimiter<String>,
    /// Per username key, the address keys it logged in from lately.
    known: Mutex<HashMap<String, Vec<(String, Instant)>>>,
}

/// The key a login from `addr` for `username` is counted under.
fn failure_key(username: &str, addr: &str) -> (String, String) {
    (
        hermod_proto::user_key(username),
        crate::login_limits::limit_key(addr),
    )
}

impl Default for Throttle {
    fn default() -> Self {
        Throttle::new(&crate::config::ReportsSection::default())
    }
}

impl Throttle {
    /// The limits, with those on reports as the configuration sets
    /// them.
    pub(crate) fn new(reports: &crate::config::ReportsSection) -> Self {
        Throttle {
            requests: RateLimiter::keyed(Quota::per_minute(nz(REQUESTS_PER_MINUTE))),
            frames: RateLimiter::keyed(
                Quota::per_second(nz(FRAMES_PER_SECOND)).allow_burst(nz(FRAME_BURST)),
            ),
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
            marks: RateLimiter::keyed(Quota::per_minute(nz(MARKS_PER_MINUTE))),
            marks_notes: RateLimiter::keyed(Quota::per_minute(nz(MARKS_NOTES_PER_MINUTE))),
            seen: RateLimiter::keyed(Quota::per_minute(nz(SEEN_PER_MINUTE))),
            tickets: RateLimiter::keyed(
                Quota::per_hour(nz(TICKETS_PER_HOUR)).allow_burst(nz(TICKET_BURST)),
            ),
            stored: RateLimiter::keyed(
                Quota::per_hour(nz(STORED_KIB_PER_HOUR)).allow_burst(nz(STORED_KIB_BURST)),
            ),
            reports: RateLimiter::keyed(Quota::per_hour(nz(reports.per_hour.max(1)))),
            reports_a_day: RateLimiter::keyed(
                Quota::with_period(NEW_ACCOUNT / reports.per_day.max(1))
                    .expect("not zero")
                    .allow_burst(nz(reports.per_day.max(1))),
            ),
            reports_when_new: RateLimiter::keyed(
                Quota::with_period(NEW_ACCOUNT).expect("not zero"),
            ),
            failures: Mutex::new(HashMap::new()),
            name_guesses: RateLimiter::keyed(
                Quota::with_period(NAME_GUESS_EVERY)
                    .expect("not zero")
                    .allow_burst(nz(NAME_GUESS_BURST)),
            ),
            known: Mutex::new(HashMap::new()),
        }
    }
}

impl Throttle {
    /// Whether account `user_id` may send another message now.
    pub(crate) fn request(&self, user_id: i64) -> bool {
        self.requests.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may send another audio frame now.
    pub(crate) fn frame(&self, user_id: i64) -> bool {
        self.frames.check_key(&user_id).is_ok()
    }

    /// Whether account `from` may leave another note for `to` now.
    pub(crate) fn deliver(&self, from: i64, to: &str) -> bool {
        // The pair first: a refusal there must not use up the overall one.
        self.delivery_pairs
            .check_key(&(from, hermod_proto::user_key(to)))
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

    /// Whether account `user_id` may save its read marks now.
    pub(crate) fn marks(&self, user_id: i64) -> bool {
        self.marks.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may send a read note now.
    pub(crate) fn marks_note(&self, user_id: i64) -> bool {
        self.marks_notes.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may send a read receipt now.
    pub(crate) fn seen(&self, user_id: i64) -> bool {
        self.seen.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may make another invite link or
    /// contact link now. An account of another server is counted by
    /// the number this server gave it.
    pub(crate) fn ticket(&self, user_id: i64) -> bool {
        self.tickets.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may send another report now. An
    /// account made in the last day (`new`) sends one a day.
    ///
    /// Three limits are asked one after the other, and one that says
    /// yes has counted the report even when a later one says no. The
    /// order is the one in which that costs nothing: a new account's
    /// one report a day first, which the other two never refuse; then
    /// the hour, then the day. A report the day refuses has been
    /// counted against the hour, and the day is over later than the
    /// hour is. The other way round, reports the hour refuses would
    /// use up the day.
    pub(crate) fn report(&self, user_id: i64, new: bool) -> bool {
        if new && self.reports_when_new.check_key(&user_id).is_err() {
            return false;
        }
        self.reports.check_key(&user_id).is_ok() && self.reports_a_day.check_key(&user_id).is_ok()
    }

    /// Whether account `user_id` may have `bytes` more stored now. If not,
    /// what it sends is relayed but not kept.
    pub(crate) fn store(&self, user_id: i64, bytes: usize) -> bool {
        let kib = u32::try_from(bytes.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .max(1);
        matches!(self.stored.check_key_n(&user_id, nz(kib)), Ok(Ok(())))
    }

    /// Whether `username` may try a password from `addr` now: not if it
    /// failed too often from there lately (`Locked`), nor if the name has
    /// been tried too often from everywhere and `addr` is not one it
    /// logged in from lately (`TooMany`, which passes in a while). A try
    /// that may go ahead is counted toward the name's slowing.
    pub(crate) fn login_try(&self, username: &str, addr: &str) -> Result<(), AuthError> {
        let key = failure_key(username, addr);
        {
            let mut failures = self.failures.lock();
            match failures.get(&key) {
                Some((_, since)) if since.elapsed() >= FAILURE_WINDOW => {
                    failures.remove(&key);
                }
                Some((count, _)) if *count >= MAX_LOGIN_FAILURES => {
                    return Err(AuthError::Locked);
                }
                _ => {}
            }
        }
        let known = self.known.lock().get(&key.0).is_some_and(|addrs| {
            addrs
                .iter()
                .any(|(a, at)| *a == key.1 && at.elapsed() < KNOWN_FOR)
        });
        if !known && self.name_guesses.check_key(&key.0).is_err() {
            return Err(AuthError::TooMany);
        }
        Ok(())
    }

    /// Counts a failed login for `username` from `addr`.
    pub(crate) fn login_failed(&self, username: &str, addr: &str) {
        let mut failures = self.failures.lock();
        let entry = failures
            .entry(failure_key(username, addr))
            .or_insert((0, Instant::now()));
        if entry.1.elapsed() >= FAILURE_WINDOW {
            *entry = (0, Instant::now());
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Counts a wrong code typed by someone logged in as `username`
    /// (turning a second factor off, say) toward the name's slowing.
    pub(crate) fn code_failed(&self, username: &str) {
        let _ = self
            .name_guesses
            .check_key(&hermod_proto::user_key(username));
    }

    /// Takes back one failure counted for `username` from `addr`, and
    /// remembers the address as one the name logs in from: an OPAQUE
    /// login is counted when it starts (each start lets one password be
    /// tried, whether or not the client comes back to finish), and taken
    /// back when it turns out right.
    pub(crate) fn login_succeeded(&self, username: &str, addr: &str) {
        let key = failure_key(username, addr);
        {
            let mut failures = self.failures.lock();
            if let Some(entry) = failures.get_mut(&key) {
                entry.0 = entry.0.saturating_sub(1);
                if entry.0 == 0 {
                    failures.remove(&key);
                }
            }
        }
        let (name, addr) = key;
        let mut known = self.known.lock();
        let addrs = known.entry(name).or_default();
        addrs.retain(|(a, at)| *a != addr && at.elapsed() < KNOWN_FOR);
        if addrs.len() >= KNOWN_PER_NAME {
            addrs.remove(0);
        }
        addrs.push((addr, Instant::now()));
    }

    /// Forgets what no longer counts, so memory does not grow.
    pub(crate) fn tidy(&self) {
        self.requests.retain_recent();
        self.frames.retain_recent();
        self.delivery_pairs.retain_recent();
        self.deliveries.retain_recent();
        self.watches.retain_recent();
        self.messages.retain_recent();
        self.nudges.retain_recent();
        self.channel_nudges.retain_recent();
        self.history.retain_recent();
        self.marks.retain_recent();
        self.marks_notes.retain_recent();
        self.seen.retain_recent();
        self.edits.retain_recent();
        self.tickets.retain_recent();
        self.stored.retain_recent();
        self.reports.retain_recent();
        self.reports_a_day.retain_recent();
        self.reports_when_new.retain_recent();
        self.failures
            .lock()
            .retain(|_, (_, since)| since.elapsed() < FAILURE_WINDOW);
        self.name_guesses.retain_recent();
        self.known.lock().retain(|_, addrs| {
            addrs.retain(|(_, at)| at.elapsed() < KNOWN_FOR);
            !addrs.is_empty()
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_and_audio_are_limited_per_account_not_connection() {
        let t = Throttle::default();
        // However many connections send them, they count as one.
        let sent = (0..REQUESTS_PER_MINUTE * 3)
            .filter(|_| t.request(1))
            .count();
        assert_eq!(sent as u32, REQUESTS_PER_MINUTE);
        assert!(t.request(2));
        // A talk's sound, by the highest quality: two seconds' worth at
        // once, and no more until time has passed. A sealed packet of
        // 145 bytes holds 100 of sound.
        let (short, long) = (PacketLength::Ms10, PacketLength::Ms20);
        let limit = talk_limit(VoiceQuality::Standard, short);
        let most = VoiceQuality::Standard.most_sound_a_second() as usize * 2;
        let through = (0..100).filter(|_| limit.fits(145)).count();
        assert_eq!(through, most / 100);
        // Two seconds at high, in packets of every length: 60 bytes of
        // sound every 10 ms, and what sealing adds.
        for (length, packets, sound) in [
            (PacketLength::Ms10, 200, 60),
            (PacketLength::Ms20, 100, 120),
            (PacketLength::Ms40, 50, 240),
        ] {
            let limit = talk_limit(VoiceQuality::High, short);
            assert!(
                (0..packets).all(|_| limit.fits(sound + 45)),
                "two seconds at high in {length:?}"
            );
        }
        // Standard is held to its limit whatever the packets: high in
        // long ones is as much too much as in short ones. (The limit
        // is what medium sends, which is more than standard does, and
        // a quarter as much again: 5,000 bytes a second.)
        assert_eq!(most, 10_000);
        for (packets, sound) in [(200, 60), (33, 360)] {
            let limit = talk_limit(VoiceQuality::Standard, short);
            let through = (0..packets).filter(|_| limit.fits(sound + 45)).count();
            assert_eq!(through, most / sound, "{sound}");
        }
        // Two seconds at medium go through where medium, or standard,
        // is the highest: 160 bytes of sound every 40 ms.
        for highest in [VoiceQuality::Medium, VoiceQuality::Standard] {
            let limit = talk_limit(highest, short);
            assert!((0..50).all(|_| limit.fits(160 + 45)), "{highest:?}");
        }
        // Where only long packets are allowed, short ones are too many,
        // however little is in them.
        let limit = talk_limit(VoiceQuality::High, long);
        let through = (0..200).filter(|_| limit.fits(75)).count();
        assert_eq!(through, 100);
        // A quality's own packets are the shortest it is counted in:
        // ultra low's are 120 ms, and minimal's 240.
        let limit = talk_limit(VoiceQuality::UltraLow, short);
        let through = (0..200).filter(|_| limit.fits(45)).count();
        assert_eq!(through, 16);
        let limit = talk_limit(VoiceQuality::Minimal, short);
        let through = (0..200).filter(|_| limit.fits(45)).count();
        assert_eq!(through, 8);
        // Two seconds of minimal: 72 bytes of sound every 240 ms.
        let limit = talk_limit(VoiceQuality::Minimal, short);
        assert!((0..8).all(|_| limit.fits(72 + 45)));
        let frames = (0..FRAME_BURST * 3).filter(|_| t.frame(1)).count();
        assert_eq!(frames as u32, FRAME_BURST);
        assert!(t.frame(2));
    }

    #[test]
    fn read_marks_saves_are_limited_per_account() {
        let t = Throttle::default();
        for _ in 0..MARKS_PER_MINUTE {
            assert!(t.marks(1));
        }
        assert!(!t.marks(1));
        assert!(t.marks(2));
    }

    #[test]
    fn read_notes_are_limited_per_account_apart_from_saves() {
        let t = Throttle::default();
        for _ in 0..MARKS_NOTES_PER_MINUTE {
            assert!(t.marks_note(1));
        }
        assert!(!t.marks_note(1));
        assert!(t.marks(1), "saves are counted apart");
        assert!(t.marks_note(2));
    }

    #[test]
    fn read_receipts_are_limited_per_account() {
        let t = Throttle::default();
        for _ in 0..SEEN_PER_MINUTE {
            assert!(t.seen(1));
        }
        assert!(!t.seen(1));
        assert!(t.marks_note(1), "read notes are counted apart");
        assert!(t.seen(2));
    }

    #[test]
    fn links_are_limited_per_account() {
        let t = Throttle::default();
        for _ in 0..TICKET_BURST {
            assert!(t.ticket(1));
        }
        assert!(!t.ticket(1));
        // Another account, and one of another server, have their own.
        assert!(t.ticket(2));
        assert!(t.ticket(-1));
    }

    #[test]
    fn commits_are_limited_per_account() {
        assert_eq!(COMMITS_PER_MINUTE, 30);
        let t = CommitLimit::default();
        let other_login = t.clone();
        for _ in 0..COMMITS_PER_MINUTE {
            assert!(t.take(1));
        }
        assert!(!t.take(1));
        assert!(!other_login.take(1));
        assert!(t.take(2));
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
    fn failed_logins_lock_a_name_from_one_address() {
        let t = Throttle::default();
        for _ in 0..MAX_LOGIN_FAILURES {
            assert!(t.login_try("Kim", "192.0.2.1").is_ok());
            t.login_failed("Kim", "192.0.2.1");
        }
        assert!(matches!(
            t.login_try("kim", "192.0.2.1"),
            Err(AuthError::Locked)
        ));
        assert!(t.login_try("Kim", "192.0.2.2").is_ok(), "only from there");
        assert!(t.login_try("Sam", "192.0.2.1").is_ok());
        t.tidy();
        assert!(matches!(
            t.login_try("KIM", "192.0.2.1"),
            Err(AuthError::Locked)
        ));
    }

    #[test]
    fn guesses_from_many_addresses_slow_a_name_but_not_where_it_logs_in() {
        let t = Throttle::default();
        assert!(t.login_try("Kim", "198.51.100.1").is_ok());
        t.login_succeeded("Kim", "198.51.100.1");
        let tried = (0..100)
            .take_while(|n| t.login_try("Kim", &format!("192.0.2.{n}")).is_ok())
            .count();
        assert_eq!(tried as u32, NAME_GUESS_BURST - 1);
        assert!(matches!(
            t.login_try("Kim", "192.0.2.200"),
            Err(AuthError::TooMany)
        ));
        assert!(t.login_try("kim", "198.51.100.1").is_ok(), "known address");
        assert!(t.login_try("Sam", "192.0.2.200").is_ok());
    }
}
