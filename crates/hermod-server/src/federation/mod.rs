//! Federation: talking to the servers of other domains, so that people
//! on different servers can be contacts and share channels. Off unless
//! `federation.enabled` is set.
//!
//! This is the server's identity to other servers and the signed
//! requests between them: its signing keys ([`keys`]), the `federation`
//! object of its discovery document ([`Federation::info`]), signing and
//! checking requests ([`sign`]), what is known of other servers
//! ([`peers`]), which of them it talks to ([`policy`]), and the
//! server-to-server API itself ([`routes`]). The rules are in
//! `docs/federation.md` of the protocol repository.
//!
//! The command line changes keys and lists in the database while the
//! server runs; [`Federation::watch`] sees that and reads them again.

mod follow;
pub(crate) use follow::{put_out_local, put_out_restricted};
mod host;
pub(crate) mod keys;
mod pair;
mod peers;
mod policy;
mod remote;
mod reports;
mod routes;
mod sign;
#[cfg(test)]
mod tests;
mod voice;

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use governor::clock::{Clock, DefaultClock};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use hermod_proto::federation::{
    FederationInfo, LINK_PATH, MAX_SIGNATURE_AGE, PAIR_ANSWER_TAG, PAIR_PATH, PairAnswer,
    PairRequest, PairingTicket, Ping, Pong, REVOKED_LISTED, Refusal, S2S_PATH, ServerKey, refusal,
};
use http::StatusCode;
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::Config;
use crate::config::FederationSection;
use crate::db::{Db, Traffic};
use crate::history::now;

pub(crate) use follow::route as route_room;
pub use keys::{DOCUMENT_MAX_AGE, NEW_KEY_WAIT, rotate as rotate_key, signing as signing_key};
pub use pair::{did as pair_did, keep_ticket, make_ticket, pair_with};
pub use policy::read_block_file;
pub(crate) use remote::problem as lookup_problem;
pub(crate) use routes::routes;
pub use voice::Voice;
pub(crate) use voice::accept as accept_voice;

/// How long the first-day limits last for a server not talked to before,
/// in seconds.
const NEW_PEER_SECONDS: i64 = 86_400;

/// How often the database is read for what the command line changed, at
/// most this far apart.
const CHECK_EVERY: Duration = Duration::from_secs(5);

/// How often traffic counts are written down.
const COUNT_EVERY: Duration = Duration::from_secs(60);

/// How often a server that did not answer is told again that a report
/// it holds a copy of was withdrawn.
const WITHDRAWALS_EVERY: Duration = Duration::from_secs(300);

/// The most nonces remembered from every server together: what a crowd
/// of servers, each within its own limits, can make this one keep.
const MAX_NONCES: usize = 500_000;

/// The most of them that servers first seen in the last day hold
/// together. A crowd of new servers costs one machine and one wildcard
/// name. Without a share of their own they could fill the table, and
/// with it full no server's request is taken.
const MAX_NEW_NONCES: usize = MAX_NONCES / 4;

/// The nonces of the requests taken, by domain, each until its
/// signature is too old to be taken again.
#[derive(Default)]
struct Nonces {
    /// When each may be forgotten, and whether a server first seen in
    /// the last day sent it.
    kept: HashMap<(String, String), (i64, bool)>,
    /// How many of them servers first seen in the last day sent.
    new: usize,
    /// When it was last logged that there is no room.
    said: Option<Instant>,
}

/// Why a nonce is not taken.
#[derive(Debug, PartialEq, Eq)]
enum NonceRefusal {
    Replayed,
    Full,
}

impl Nonces {
    /// Remembers the nonce `key` of a request signed at `created` and
    /// taken at `at`, from a server first seen in the last day if
    /// `new`. With as many remembered as there is room for, nothing
    /// new is taken until the oldest may be forgotten.
    fn take(
        &mut self,
        key: (String, String),
        created: i64,
        new: bool,
        at: i64,
    ) -> Result<(), NonceRefusal> {
        if self.kept.contains_key(&key) {
            return Err(NonceRefusal::Replayed);
        }
        let full = |nonces: &Nonces| {
            nonces.kept.len() >= MAX_NONCES || (new && nonces.new >= MAX_NEW_NONCES)
        };
        if full(self) {
            self.forget(at);
            if full(self) {
                if self
                    .said
                    .is_none_or(|said| said.elapsed() >= Duration::from_secs(60))
                {
                    self.said = Some(Instant::now());
                    tracing::warn!(
                        kept = self.kept.len(),
                        from_new_servers = self.new,
                        "no room to remember another request from another server: requests are refused until the oldest are forgotten"
                    );
                }
                return Err(NonceRefusal::Full);
            }
        }
        // A signature is taken until it is `MAX_SIGNATURE_AGE` old
        // ([`sign::check_age`]), and not after.
        self.kept
            .insert(key, (created + MAX_SIGNATURE_AGE + 1, new));
        self.new += usize::from(new);
        Ok(())
    }

    /// Forgets those whose signature is too old at `at` to be taken
    /// again.
    fn forget(&mut self, at: i64) {
        let mut new = 0;
        self.kept.retain(|_, (forget_at, from_new)| {
            let keep = at < *forget_at;
            new += usize::from(keep && *from_new);
            keep
        });
        self.new = new;
    }
}

/// The fewest accounts not seen before that a server may name on its
/// link in an hour, however few it may have connected at once.
pub(crate) const LEAST_NEW_ACCOUNTS: u32 = 100;

/// How long a request to another server may take.
const SEND_TIMEOUT: Duration = Duration::from_secs(15);

/// A request from another server that checked out.
#[derive(Debug)]
pub(crate) struct Accepted {
    /// The domain it is from.
    pub(crate) origin: String,
    /// The id of the key it was signed with.
    pub(crate) key: String,
    /// The server is on its first day with this one, and its lower
    /// limits.
    pub(crate) new: bool,
}

/// A request from another server that is refused: the status, one of
/// [`refusal`]'s reasons, and for a server over its limits, how many
/// seconds until it may try again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refused {
    pub(crate) status: StatusCode,
    pub(crate) reason: &'static str,
    pub(crate) retry_after: Option<u64>,
}

/// What a server over its limits is told.
pub(crate) const OVER_LIMIT: &str = "too many requests";

impl Refused {
    fn unsigned(reason: &'static str) -> Refused {
        Refused {
            status: StatusCode::UNAUTHORIZED,
            reason,
            retry_after: None,
        }
    }

    fn not_federating() -> Refused {
        Refused {
            status: StatusCode::FORBIDDEN,
            reason: refusal::NOT_FEDERATING,
            retry_after: None,
        }
    }
}

/// Why a request to another server came to nothing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SendError {
    /// This server's own lists keep it from talking to that one.
    #[error("this server does not talk to {0}")]
    NotAllowed(String),
    /// Nothing is known of the server, or it did not answer.
    #[error("{domain} could not be reached: {why}")]
    Unreachable { domain: String, why: String },
    /// The server refused the request, and said why.
    #[error("{domain} refused: {reason}")]
    Refused {
        domain: String,
        status: u16,
        reason: String,
    },
    /// The server takes no more from this one for now.
    #[error("{domain} is taking no more requests from this server for {seconds} seconds")]
    Busy { domain: String, seconds: u64 },
    /// The server answered something that makes no sense.
    #[error("{domain} gave an answer that could not be read")]
    BadAnswer { domain: String },
    /// The answer had to be signed by the server, and was not signed
    /// well.
    #[error("the answer of {domain} was not signed as it must be: {why}")]
    Unproven { domain: String, why: String },
}

/// The answer to a request that was taken, with what came with it.
pub(crate) struct Answered {
    /// The server that answered, as it was known when it was asked.
    peer: Arc<peers::Peer>,
    status: StatusCode,
    headers: http::HeaderMap,
    body: Bytes,
}

/// One limit, for a server that has been talked to for a while and for
/// one on its first day.
struct Limit<K: std::hash::Hash + Eq + Clone> {
    full: DefaultKeyedRateLimiter<K>,
    new: DefaultKeyedRateLimiter<K>,
    /// The most each lets through at once.
    full_burst: u32,
    new_burst: u32,
}

impl<K: std::hash::Hash + Eq + Clone> Limit<K> {
    /// `amount` each `per`, with `burst` times that at once; a server on
    /// its first day gets `percent` of it.
    fn new(amount: u32, per: Duration, burst: u32, percent: u32) -> Limit<K> {
        let share =
            u32::try_from((u64::from(amount) * u64::from(percent) / 100).max(1)).unwrap_or(amount);
        let quota = |amount: u32| {
            let amount = NonZeroU32::new(amount).unwrap_or(NonZeroU32::MIN);
            let at_once = amount.saturating_mul(NonZeroU32::new(burst).unwrap_or(NonZeroU32::MIN));
            let quota = Quota::with_period(per / amount.get())
                .expect("a period longer than nothing")
                .allow_burst(at_once);
            (RateLimiter::keyed(quota), at_once.get())
        };
        let (full, full_burst) = quota(amount);
        let (new, new_burst) = quota(share);
        Limit {
            full,
            new,
            full_burst,
            new_burst,
        }
    }

    /// Counts `count` of what is limited for `key`. Over the limit, gives
    /// the seconds until it may try again.
    fn check(&self, key: &K, count: u32, new: bool) -> Result<(), u64> {
        let (limiter, burst) = if new {
            (&self.new, self.new_burst)
        } else {
            (&self.full, self.full_burst)
        };
        // More at once than the limit ever lets through counts as all of
        // it, so that it is let through when nothing else was.
        let count = NonZeroU32::new(count.min(burst)).unwrap_or(NonZeroU32::MIN);
        match limiter.check_key_n(key, count) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(not_until)) => Err(not_until
                .wait_time_from(DefaultClock::default().now())
                .as_secs()
                .max(1)),
            Err(_) => Err(60),
        }
    }

    fn tidy(&self) {
        self.full.retain_recent();
        self.new.retain_recent();
    }
}

/// What each server may ask of this one.
struct Limits {
    /// Requests, by domain.
    requests: Limit<String>,
    /// Accounts and channels looked up, by domain.
    lookups: Limit<String>,
    /// Notes left in inboxes, by domain.
    notes: Limit<String>,
    /// Notes left by one account, by domain and the account's address.
    senders: Limit<(String, String)>,
    /// Room requests passed on over the live link, by domain.
    link_requests: Limit<String>,
    /// Bytes sent over the live link, by domain.
    link_bytes: Limit<String>,
    /// Reports passed on by its staff, by domain.
    reports: Limit<String>,
    /// Accounts it names on its link that this server has not seen
    /// before, by domain: each is written down.
    new_accounts: Limit<String>,
    /// Room events a server that hosts conversations sends for this
    /// server's people over its link, by domain.
    hub_events: Limit<String>,
    /// Bytes it sends over that link, by domain.
    hub_bytes: Limit<String>,
    /// Stored items it delivers, by domain.
    hub_deliveries: Limit<String>,
    /// Bytes of ratchet trees one server sends over its link, by domain:
    /// as a follower ([`hermod_proto::RoomRequest::Tree`]) and as a hub
    /// ([`hermod_proto::RoomEvent::Tree`]).
    link_tree_bytes: Limit<String>,
    hub_tree_bytes: Limit<String>,
    /// Conversations started here by one account on another server, by
    /// its address: as many a day as this server's own accounts may.
    rooms_made: DefaultKeyedRateLimiter<String>,
}

impl Limits {
    fn new(section: &FederationSection) -> Limits {
        let limits = &section.limits;
        let (second, minute) = (Duration::from_secs(1), Duration::from_secs(60));
        let percent = limits.new_peer_percent;
        Limits {
            // Ten seconds' worth at once.
            requests: Limit::new(limits.requests_per_second, second, 10, percent),
            lookups: Limit::new(limits.lookups_per_minute, minute, 1, percent),
            notes: Limit::new(limits.notes_per_minute, minute, 1, percent),
            senders: Limit::new(limits.notes_per_sender_per_minute, minute, 1, percent),
            link_requests: Limit::new(limits.link_requests_per_second, second, 10, percent),
            link_bytes: Limit::new(
                limits.link_kilobytes_per_second.saturating_mul(1024),
                second,
                10,
                percent,
            ),
            reports: Limit::new(
                limits.reports_per_hour,
                Duration::from_secs(3600),
                1,
                percent,
            ),
            // As many an hour as it may have connected at once, and
            // never fewer than a small server brings.
            new_accounts: Limit::new(
                limits.link_connections.max(LEAST_NEW_ACCOUNTS),
                Duration::from_secs(3600),
                1,
                percent,
            ),
            // A server this one's people chose to open conversations on:
            // its first day counts as any other.
            hub_events: Limit::new(limits.hub_events_per_second, second, 10, 100),
            hub_bytes: Limit::new(
                limits.hub_kilobytes_per_second.saturating_mul(1024),
                second,
                10,
                100,
            ),
            hub_deliveries: Limit::new(limits.hub_deliveries_per_minute, minute, 1, 100),
            link_tree_bytes: Limit::new(
                limits.tree_kilobytes_per_second.saturating_mul(1024),
                second,
                10,
                percent,
            ),
            hub_tree_bytes: Limit::new(
                limits.tree_kilobytes_per_second.saturating_mul(1024),
                second,
                10,
                100,
            ),
            rooms_made: {
                let a_day = u32::try_from(crate::db::MAX_ROOMS_PER_DAY).unwrap_or(u32::MAX);
                let a_day = NonZeroU32::new(a_day).unwrap_or(NonZeroU32::MIN);
                RateLimiter::keyed(
                    Quota::with_period(Duration::from_secs(86_400) / a_day.get())
                        .expect("a period longer than nothing")
                        .allow_burst(a_day),
                )
            },
        }
    }

    fn tidy(&self) {
        self.requests.tidy();
        self.lookups.tidy();
        self.notes.tidy();
        self.senders.tidy();
        self.link_requests.tidy();
        self.reports.tidy();
        self.new_accounts.tidy();
        self.link_bytes.tidy();
        self.hub_events.tidy();
        self.hub_bytes.tidy();
        self.hub_deliveries.tidy();
    }
}

/// This server as other servers see it, and what it knows of them.
pub struct Federation {
    /// This server's domain.
    domain: String,
    section: FederationSection,
    db: Db,
    /// Where other servers reach this one.
    endpoint: String,
    /// The authorities requests to this server may be signed for: its
    /// endpoint's and its domain.
    names: Vec<String>,
    keys: RwLock<keys::Keys>,
    // A pairing reload must never publish an older read over a revocation.
    key_reload: tokio::sync::Mutex<()>,
    policy: RwLock<policy::Policy>,
    peers: peers::Peers,
    /// Nonces seen, by domain, and when each may be forgotten.
    nonces: Mutex<Nonces>,
    limits: Limits,
    lookups: remote::Lookups,
    /// Traffic not yet written down, by domain.
    counts: Mutex<HashMap<String, Traffic>>,
    /// The database's generation as last read
    /// ([`Db::federation_generation`]).
    generation: AtomicU64,
    /// How many times the lists were read again ([`Federation::reload`]):
    /// counted once the new ones are in place, so whoever sees it change
    /// reads the new lists and never the ones before.
    lists_read: AtomicU64,
    /// How often [`Federation::watch`] looks at the database.
    check_every: Duration,
    /// The rooms this server hosts that another server follows.
    followed: Arc<RwLock<HashMap<String, Arc<()>>>>,
    /// Proofs that opened rooms here for accounts on other servers, by
    /// their hash, and when each may be forgotten.
    proofs: Mutex<HashMap<[u8; 32], u64>>,
    /// The links other servers have open here, and the queues to them.
    host: host::Host,
    /// What this server's devices have open at other servers.
    follow: follow::Follow,
    /// Where this server takes voice links, once its QUIC is up.
    quic: std::sync::OnceLock<hermod_proto::federation::FederationQuic>,
    /// Tells [`reports::work`] that a report another server passed on,
    /// or a withdrawal, is written down and waits for it.
    report_jobs: tokio::sync::Notify,
    /// Whether [`reports::work`] was started.
    report_worker: std::sync::atomic::AtomicBool,
}

/// The host of a URL, with its port if it names one.
fn authority(url: &str) -> Option<String> {
    let url = url::Url::parse(url).ok()?;
    let host = url.host_str()?.to_string();
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Where other servers reach a server with this config: what
/// `federation.endpoint` says, or `/s2s/1` on the host the apps connect
/// to, or on the domain.
pub fn endpoint(config: &Config) -> String {
    if let Some(endpoint) = &config.federation.endpoint {
        return endpoint.trim_end_matches('/').to_string();
    }
    let host = config
        .websocket_url
        .as_deref()
        .and_then(authority)
        .unwrap_or_else(|| config.domain.clone());
    format!("https://{host}{S2S_PATH}")
}

impl Federation {
    /// Sends `due`, about one of this server's accounts, to every hub
    /// that hosts rooms this server's people opened: now, over a live
    /// link, or once a link is up to it again, as it is kept until then.
    /// Otherwise a device list signed while the hub could not be
    /// reached would leave a delisted device in its groups.
    pub(crate) async fn tell_hubs(
        &self,
        db: &crate::db::Db,
        due: &hermod_proto::due::Due,
    ) -> anyhow::Result<()> {
        let told = self.follow.tell_hubs(due);
        let json = serde_json::to_string(due)?;
        for hub in db.hubs().await? {
            if !told.contains(&hub) {
                db.keep_hub_due(&hub, &json, crate::history::now()).await?;
            }
        }
        Ok(())
    }

    /// The keys `domain` publishes in its discovery document: what its
    /// closures of its accounts are checked against. None if it could
    /// not be asked.
    pub(crate) async fn published_keys(&self, domain: &str) -> Vec<ServerKey> {
        match self.peers.get(domain).await {
            Ok(peer) => peer.info.keys.clone(),
            Err(e) => {
                tracing::debug!(peer = domain, "reading another server's keys: {e}");
                Vec::new()
            }
        }
    }

    /// Reads this server's keys and lists, making its first signing key
    /// if it has none. For a server whose config turns federation on.
    pub async fn open(db: &Db, config: &Config) -> anyhow::Result<Arc<Federation>> {
        let section = config.federation.clone();
        anyhow::ensure!(section.enabled, "federation is off");
        db.number_deliveries_from(host::delivery_floor()).await?;
        let endpoint = endpoint(config);
        let mut names = vec![config.domain.clone()];
        if let Some(authority) = authority(&endpoint)
            && !names.contains(&authority)
        {
            names.insert(0, authority);
        }
        // Kept in release builds on purpose: two test servers on one
        // machine, or on a private network, are tried with the
        // program as it ships. Only names under `.test` and
        // `.localhost` are taken, which no real server has, and only
        // the operator's own configuration sets it. It is said loudly
        // so that it is not left in by mistake.
        if !section.test_peers.is_empty() {
            tracing::warn!(
                servers = section.test_peers.len(),
                "federation.test_peers is set: these test servers are reached at the addresses given, over plain HTTP where an address says so. This is for tests only"
            );
        }
        Ok(Arc::new(Federation {
            report_jobs: tokio::sync::Notify::new(),
            report_worker: std::sync::atomic::AtomicBool::new(false),
            domain: config.domain.clone(),
            keys: RwLock::new(keys::load(db, &section, now()).await?),
            key_reload: tokio::sync::Mutex::new(()),
            policy: RwLock::new(policy::load(db, &section).await?),
            peers: peers::Peers::new(&config.domain, db.clone(), section.test_peers.clone())?,
            nonces: Mutex::default(),
            limits: Limits::new(&section),
            lookups: remote::Lookups::default(),
            counts: Mutex::default(),
            generation: AtomicU64::new(db.federation_generation().await?),
            lists_read: AtomicU64::new(0),
            check_every: config.session_check.min(CHECK_EVERY),
            followed: Arc::default(),
            proofs: Mutex::default(),
            host: host::Host::default(),
            follow: follow::Follow::default(),
            quic: std::sync::OnceLock::new(),
            db: db.clone(),
            endpoint,
            names,
            section,
        }))
    }

    /// The `federation` object of this server's discovery document.
    pub fn info(&self) -> FederationInfo {
        let keys = self.keys.read();
        FederationInfo {
            endpoint: self.endpoint.clone(),
            keys: keys.published.clone(),
            revoked: keys.revoked.clone(),
            quic: self.quic.get().cloned(),
            contact: self.section.contact.clone(),
            max_frame: hermod_proto::MAX_FRAME,
        }
    }

    /// This server takes QUIC there: other servers open their voice
    /// links to it.
    pub(crate) fn set_quic(&self, quic: hermod_proto::federation::FederationQuic) {
        let _ = self.quic.set(quic);
    }

    /// The id of the key this server signs with now.
    pub fn signing_key(&self) -> String {
        self.keys.read().signer.id.clone()
    }

    /// Whether this server talks to `domain`.
    pub fn allows(&self, domain: &str) -> bool {
        domain != self.domain && self.policy.read().allows(domain)
    }

    /// Whether `domain` is blocked here: in the config, the block file
    /// or with the command line.
    pub fn blocks(&self, domain: &str) -> bool {
        self.policy.read().blocks(domain)
    }

    /// Whether a pairing request from `origin`, which is not on the
    /// allow list, is looked at: it is not blocked, this server has a
    /// pairing ticket that still pairs, and the request's `body` holds
    /// a pairing ticket this server made, open or ended.
    ///
    /// The ticket is looked at before the sender's keys are fetched,
    /// and takes no use here. Without that, every server there is could
    /// make this one fetch its keys and keep a row about it for as long
    /// as a ticket is open, and could tell from the answer that one is.
    /// A sender with no ticket of this server's is answered as any
    /// server it does not talk to.
    async fn may_pair(&self, origin: &str, body: &[u8]) -> bool {
        if origin == self.domain || self.blocks(origin) {
            return false;
        }
        let Ok(asked) = serde_json::from_slice::<hermod_proto::federation::PairRequest>(body)
        else {
            return false;
        };
        let looked = async {
            Ok::<_, anyhow::Error>(
                !self
                    .db
                    .tickets(crate::db::PAIR_SCOPE, None)
                    .await?
                    .is_empty()
                    && self
                        .db
                        .is_ticket(crate::db::PAIR_SCOPE, &asked.ticket)
                        .await?,
            )
        };
        looked.await.unwrap_or_else(|e| {
            tracing::error!("reading the pairing tickets: {e:#}");
            false
        })
    }

    /// Whether the operator cut the account at `address` off from this
    /// server (`federation block-account`).
    pub fn blocks_account(&self, address: &str) -> bool {
        let (name, domain) = hermod_proto::split_address(address);
        domain.is_some_and(|domain| {
            self.policy
                .read()
                .blocks_account(&hermod_proto::address_key(name, domain))
        })
    }

    /// The largest body a request from another server may have.
    pub(crate) fn max_body(&self) -> usize {
        hermod_proto::MAX_FRAME
    }

    // --- requests from other servers ----------------------------------------

    /// Checks a request from another server: who it says it is from,
    /// whether this server talks to them, its signature, age, nonce and
    /// digest, and that server's limits.
    pub(crate) async fn accept(&self, received: &sign::Received<'_>) -> Result<Accepted, Refused> {
        self.accept_from(received, false).await
    }

    /// As [`Federation::accept`], for a pairing request: the one
    /// request taken from a server that is not on the allow list, and
    /// only while a pairing ticket is open. A blocked server is refused
    /// as ever.
    pub(crate) async fn accept_pairing(
        &self,
        received: &sign::Received<'_>,
    ) -> Result<Accepted, Refused> {
        self.accept_from(received, true).await
    }

    async fn accept_from(
        &self,
        received: &sign::Received<'_>,
        pairing: bool,
    ) -> Result<Accepted, Refused> {
        let claim = sign::claim(received).map_err(Refused::unsigned)?;
        let origin = claim.origin.as_str();
        // Before anything is fetched: a blocked server costs nothing.
        if !self.allows(origin) && !(pairing && self.may_pair(origin, received.body).await) {
            return Err(self.refuse(origin, Refused::not_federating()));
        }
        let peer = match self.check(received, &claim).await {
            Ok(peer) => peer,
            Err(reason) => return Err(self.refuse(origin, Refused::unsigned(reason))),
        };
        let new = now() < peer.first_seen + NEW_PEER_SECONDS;
        // The limit before the nonce is kept: a server over its limit
        // must not grow what this one remembers.
        self.limited(origin, self.limits.requests.check(&claim.origin, 1, new))?;
        if let Err(reason) = self.take_nonce(&claim, new) {
            return Err(self.refuse(origin, reason));
        }
        self.count(origin, |t| t.requests_in += 1);
        Ok(Accepted {
            origin: claim.origin,
            key: claim.key_id,
            new,
        })
    }

    /// Turns a limit's answer into what the server over it is told.
    fn limited(&self, origin: &str, checked: Result<(), u64>) -> Result<(), Refused> {
        checked.map_err(|seconds| {
            self.count(origin, |t| t.refused += 1);
            Refused {
                status: StatusCode::TOO_MANY_REQUESTS,
                reason: OVER_LIMIT,
                retry_after: Some(seconds),
            }
        })
    }

    /// Counts `names` accounts or channels that `origin` looks up.
    pub(crate) fn may_look_up(&self, origin: &str, new: bool, names: usize) -> Result<(), Refused> {
        let names = u32::try_from(names).unwrap_or(u32::MAX);
        self.limited(
            origin,
            self.limits.lookups.check(&origin.to_string(), names, new),
        )
    }

    /// Counts a note that `sender`, an account of `origin`, leaves here.
    pub(crate) fn may_leave_note(
        &self,
        origin: &str,
        new: bool,
        sender: &str,
    ) -> Result<(), Refused> {
        // The account first: a refusal there must not use up the server's.
        let pair = (origin.to_string(), sender.to_string());
        self.limited(origin, self.limits.senders.check(&pair, 1, new))?;
        self.limited(origin, self.limits.notes.check(&origin.to_string(), 1, new))
    }

    /// Counts a report that the staff of `origin` pass on to this
    /// server's.
    pub(crate) fn may_report(&self, origin: &str, new: bool) -> Result<(), Refused> {
        self.limited(
            origin,
            self.limits.reports.check(&origin.to_string(), 1, new),
        )
    }

    /// Counts the bytes of a batch of deliveries that `origin`, a hub,
    /// posts: against the same limit as what it sends on its link, so
    /// that a hub with no link open is held to it too.
    pub(crate) fn may_deliver(&self, origin: &str, bytes: usize) -> Result<(), Refused> {
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        self.limited(
            origin,
            self.limits
                .hub_bytes
                .check(&origin.to_string(), bytes, false),
        )
    }

    /// Notes a refusal for the operator, who is the one to act on it.
    fn refuse(&self, origin: &str, refused: Refused) -> Refused {
        tracing::info!(
            peer = origin,
            reason = refused.reason,
            "refused a request from another server"
        );
        refused
    }

    /// The signature, age, nonce and digest of a request from a server
    /// this one talks to. Gives what is known of that server.
    async fn check(
        &self,
        received: &sign::Received<'_>,
        claim: &sign::Claim,
    ) -> Result<Arc<peers::Peer>, &'static str> {
        let origin = claim.origin.as_str();
        let at = now();
        let mut peer = self
            .peers
            .named(origin)
            .await
            .map_err(|_| refusal::UNREACHABLE)?;
        if peer.info.key(&claim.key_id, at).is_none() {
            // A key made since the document was fetched, perhaps.
            peer = self.peers.again(origin).await.ok_or(refusal::UNKNOWN_KEY)?;
        }
        let key = peer
            .info
            .key(&claim.key_id, at)
            .ok_or(refusal::UNKNOWN_KEY)?;
        sign::verify(received, claim, &key.key, &self.names)?;
        sign::check_age(claim.created, at)?;
        sign::check_digest(received).await?;
        Ok(peer)
    }

    /// Uses up a request's nonce: last, so that only a request good in
    /// every other way, and within its server's limits, uses it up. With
    /// as many remembered as there is room for, nothing new is taken
    /// until the oldest may be forgotten.
    ///
    /// The servers first seen in the last day (`new`) hold a share of
    /// the room together, so a crowd of them cannot take it all.
    fn take_nonce(&self, claim: &sign::Claim, new: bool) -> Result<(), Refused> {
        let key = (claim.origin.clone(), claim.nonce.clone());
        self.nonces
            .lock()
            .take(key, claim.created, new, now())
            .map_err(|refusal| match refusal {
                NonceRefusal::Replayed => Refused::unsigned(refusal::REPLAYED),
                NonceRefusal::Full => Refused {
                    status: StatusCode::SERVICE_UNAVAILABLE,
                    reason: OVER_LIMIT,
                    retry_after: Some(60),
                },
            })
    }

    /// The sender of an accepted request said its keys changed: fetch its
    /// discovery document again, one fetch at a time for each server.
    pub(crate) async fn keys_changed(&self, origin: &str) {
        if !self.peers.keys_changed(origin).await {
            tracing::info!(
                peer = origin,
                "a server said its keys changed, but its discovery document could not be fetched"
            );
        }
    }

    fn count(&self, domain: &str, add: impl FnOnce(&mut Traffic)) {
        add(self.counts.lock().entry(domain.to_string()).or_default());
    }

    // --- requests to other servers ------------------------------------------

    /// Sends a signed request to `domain`: a `POST` of `body` to `path`
    /// under its endpoint (`/ping`). Gives the answer's body.
    pub async fn post_bytes(
        &self,
        domain: &str,
        path: &str,
        body: Bytes,
    ) -> Result<Bytes, SendError> {
        self.post_signed(domain, path, body, &sign::Signing::now())
            .await
    }

    pub(crate) async fn post_signed(
        &self,
        domain: &str,
        path: &str,
        body: Bytes,
        how: &sign::Signing,
    ) -> Result<Bytes, SendError> {
        if !self.allows(domain) {
            return Err(SendError::NotAllowed(domain.to_string()));
        }
        Ok(self.exchange(domain, path, body, how).await?.body)
    }

    /// Sends a signed request to `domain` and gives the answer of one
    /// that was taken. It asks none of this server's lists: its callers
    /// do.
    async fn exchange(
        &self,
        domain: &str,
        path: &str,
        body: Bytes,
        how: &sign::Signing,
    ) -> Result<Answered, SendError> {
        let unreachable = |why: String| SendError::Unreachable {
            domain: domain.to_string(),
            why,
        };
        let peer = self.peers.get(domain).await.map_err(unreachable)?;
        let url = url::Url::parse(&format!(
            "{}{path}",
            peer.info.endpoint.trim_end_matches('/')
        ))
        .map_err(|_| unreachable("its endpoint is not a URL".into()))?;
        let signer = self.keys.read().signer.clone();
        let headers = sign::sign(&signer, &self.domain, &url, &body, how)
            .await
            .map_err(|e| unreachable(format!("{e:#}")))?;
        self.count(domain, |t| t.requests_out += 1);
        let response = self
            .peers
            .http(domain)
            .post(url)
            .headers(headers)
            .body(body)
            .timeout(SEND_TIMEOUT)
            .send()
            .await
            .map_err(|e| {
                unreachable(if e.is_timeout() {
                    "it took too long to answer".into()
                } else {
                    "it did not answer".into()
                })
            })?;
        let status = response.status();
        let headers = response.headers().clone();
        let retry_after = headers
            .get(http::header::RETRY_AFTER)
            .and_then(|h| h.to_str().ok())
            .and_then(|h| h.parse::<u64>().ok());
        let most = peer.info.max_frame.min(hermod_proto::MAX_FRAME);
        let answer = read_capped(response, most)
            .await
            .ok_or_else(|| SendError::BadAnswer {
                domain: domain.to_string(),
            })?;
        if status.is_success() {
            return Ok(Answered {
                peer,
                status,
                headers,
                body: answer,
            });
        }
        Err(refused(domain, status, retry_after, &answer))
    }

    /// Asks the server that made `ticket` to pair with this one, and
    /// checks its signed answer: its signature against the keys its
    /// discovery document lists, and that it names both servers and
    /// carries this request's nonce. This server's allow list is not
    /// asked, since the other is not on it yet; a block is.
    pub async fn pair(&self, ticket: &PairingTicket) -> Result<PairAnswer, SendError> {
        let domain = ticket.domain.as_str();
        if domain == self.domain || self.blocks(domain) {
            return Err(SendError::NotAllowed(domain.to_string()));
        }
        let bad = || SendError::BadAnswer {
            domain: domain.to_string(),
        };
        let unproven = |why: &str| SendError::Unproven {
            domain: domain.to_string(),
            why: why.to_string(),
        };
        let nonce = rand::random::<[u8; 16]>().to_vec();
        let body = serde_json::to_vec(&PairRequest {
            ticket: ticket.ticket.clone(),
            nonce: nonce.clone(),
        })
        .map_err(|_| bad())?;
        let answered = self
            .exchange(domain, PAIR_PATH, body.into(), &sign::Signing::now())
            .await?;
        let claim = sign::answer_claim(answered.status, &answered.headers, PAIR_ANSWER_TAG)
            .map_err(unproven)?;
        let at = now();
        let mut peer = answered.peer;
        if peer.info.key(&claim.key_id, at).is_none() {
            // A key made since the document was fetched, perhaps.
            peer = self
                .peers
                .again(domain)
                .await
                .ok_or_else(|| unproven(refusal::UNKNOWN_KEY))?;
        }
        let key = peer
            .info
            .key(&claim.key_id, at)
            .ok_or_else(|| unproven(refusal::UNKNOWN_KEY))?;
        sign::verify_answer(
            answered.status,
            &answered.headers,
            &answered.body,
            &claim,
            &key.key,
        )
        .await
        .map_err(unproven)?;
        sign::check_age(claim.created, at).map_err(unproven)?;
        let answer: PairAnswer = serde_json::from_slice(&answered.body).map_err(|_| bad())?;
        if answer.domain != domain || answer.peer != self.domain || answer.nonce != nonce {
            return Err(bad());
        }
        Ok(answer)
    }

    /// The headers of the signed answer to a pairing request.
    pub(crate) async fn sign_pair_answer(&self, body: &Bytes) -> anyhow::Result<http::HeaderMap> {
        let signer = self.keys.read().signer.clone();
        let how = sign::Signing {
            tag: PAIR_ANSWER_TAG,
            ..sign::Signing::now()
        };
        sign::sign_answer(&signer, StatusCode::OK, body, &how).await
    }

    /// Opens a live link to `domain`: a WebSocket under its endpoint,
    /// with the upgrade request signed. Gives the connection once the
    /// other server has switched protocols.
    pub(crate) async fn open_link(&self, domain: &str) -> Result<reqwest::Upgraded, SendError> {
        use tokio_tungstenite::tungstenite::handshake::{client::generate_key, derive_accept_key};
        if !self.allows(domain) {
            return Err(SendError::NotAllowed(domain.to_string()));
        }
        let unreachable = |why: String| SendError::Unreachable {
            domain: domain.to_string(),
            why,
        };
        let peer = self.peers.get(domain).await.map_err(unreachable)?;
        let url = url::Url::parse(&format!(
            "{}{LINK_PATH}",
            peer.info.endpoint.trim_end_matches('/')
        ))
        .map_err(|_| unreachable("its endpoint is not a URL".into()))?;
        let signer = self.keys.read().signer.clone();
        let mut headers = sign::sign_get(&signer, &self.domain, &url, &sign::Signing::now())
            .await
            .map_err(|e| unreachable(format!("{e:#}")))?;
        let key = generate_key();
        let value = |v: &str| http::HeaderValue::from_str(v).expect("a header value");
        headers.insert(http::header::CONNECTION, value("Upgrade"));
        headers.insert(http::header::UPGRADE, value("websocket"));
        headers.insert(http::header::SEC_WEBSOCKET_VERSION, value("13"));
        headers.insert(http::header::SEC_WEBSOCKET_KEY, value(&key));
        self.count(domain, |t| t.requests_out += 1);
        let sent = self
            .peers
            .link_http(domain)
            .get(url)
            .headers(headers)
            .send();
        let response = tokio::time::timeout(SEND_TIMEOUT, sent)
            .await
            .map_err(|_| unreachable("it took too long to answer".into()))?
            .map_err(|_| unreachable("it did not answer".into()))?;
        let status = response.status();
        if status == StatusCode::SWITCHING_PROTOCOLS {
            let accepted = response
                .headers()
                .get(http::header::SEC_WEBSOCKET_ACCEPT)
                .is_some_and(|accept| {
                    accept.as_bytes() == derive_accept_key(key.as_bytes()).as_bytes()
                });
            if !accepted {
                return Err(SendError::BadAnswer {
                    domain: domain.to_string(),
                });
            }
            return response
                .upgrade()
                .await
                .map_err(|_| unreachable("it did not answer".into()));
        }
        let answer = read_capped(response, 4096).await.unwrap_or_default();
        Err(refused(domain, status, None, &answer))
    }

    /// Sends `body` as JSON to `path` at `domain` and reads the answer as
    /// JSON.
    pub async fn post<B: Serialize, R: DeserializeOwned>(
        &self,
        domain: &str,
        path: &str,
        body: &B,
    ) -> Result<R, SendError> {
        let bad = || SendError::BadAnswer {
            domain: domain.to_string(),
        };
        let body = serde_json::to_vec(body).map_err(|_| bad())?;
        let answer = self.post_bytes(domain, path, body.into()).await?;
        serde_json::from_slice(&answer).map_err(|_| bad())
    }

    /// Proves that this server and `domain` accept each other's
    /// signatures. Gives the answer and how long it took.
    pub async fn ping(&self, domain: &str) -> Result<(Pong, Duration), SendError> {
        let nonce = rand::random::<[u8; 16]>().to_vec();
        let started = Instant::now();
        let ping = Ping {
            nonce: nonce.clone(),
        };
        let pong: Pong = self.post(domain, "/ping", &ping).await?;
        if pong.nonce != nonce || pong.domain != domain || pong.key != self.signing_key() {
            return Err(SendError::BadAnswer {
                domain: domain.to_string(),
            });
        }
        Ok((pong, started.elapsed()))
    }

    /// Waits until the server running on this machine, listening on
    /// `bind`, publishes the key this process signs with: the command
    /// line reads a new key from the database a few seconds before the
    /// running server does, and a request signed with a key the
    /// discovery document does not list yet is refused. An error says
    /// what is wrong.
    pub async fn wait_until_published(
        &self,
        bind: std::net::SocketAddr,
        wait: Duration,
    ) -> Result<(), String> {
        let mut local = bind;
        if local.ip().is_unspecified() {
            local.set_ip(match local {
                std::net::SocketAddr::V4(_) => std::net::Ipv4Addr::LOCALHOST.into(),
                std::net::SocketAddr::V6(_) => std::net::Ipv6Addr::LOCALHOST.into(),
            });
        }
        let http = peers::client(true).map_err(|e| format!("{e:#}"))?;
        let key = self.signing_key();
        let started = Instant::now();
        loop {
            let response = http
                .get(format!("http://{local}/.well-known/hermod"))
                .timeout(Duration::from_secs(5))
                .send()
                .await
                .map_err(|_| {
                    format!(
                        "the server is not running: nothing answers on {local}. Other servers check this one's requests against its discovery document, so it must be running"
                    )
                })?;
            let published = read_capped(response, 1 << 20)
                .await
                .and_then(|body| serde_json::from_slice::<serde_json::Value>(&body).ok())
                .and_then(|document| {
                    serde_json::from_value::<Option<FederationInfo>>(document["federation"].clone())
                        .ok()?
                });
            match published {
                None => {
                    return Err(
                        "the running server has federation off; restart it to turn it on".into(),
                    );
                }
                Some(info) if info.keys.iter().any(|k| k.id == key) => return Ok(()),
                Some(_) if started.elapsed() >= wait => {
                    return Err(format!(
                        "the running server does not publish this server's signing key {key}"
                    ));
                }
                Some(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            }
        }
    }

    /// Tells every server talked to in the last 30 days that this
    /// server's keys changed, so they fetch its discovery document
    /// again: after a key is revoked. Gives each server and how it went.
    pub(crate) async fn announce_keys(
        &self,
    ) -> anyhow::Result<Vec<(String, Result<(), SendError>)>> {
        let peers = self
            .db
            .federation_peers_since(now() - REVOKED_LISTED)
            .await?;
        let mut told = Vec::new();
        for domain in peers {
            if !self.allows(&domain) {
                continue;
            }
            let result = self
                .post_bytes(&domain, "/keys-changed", Bytes::new())
                .await
                .map(|_| ());
            told.push((domain, result));
        }
        Ok(told)
    }

    /// [`Federation::announce_keys`], with how it went in the log.
    async fn announce_keys_logged(&self) {
        match self.announce_keys().await {
            Ok(told) => {
                for (domain, result) in told {
                    match result {
                        Ok(()) => {
                            tracing::info!(peer = %domain, "told a server that this one's keys changed")
                        }
                        Err(e) => tracing::warn!(
                            peer = %domain,
                            "could not tell a server that this one's keys changed; it finds out within a day: {e}"
                        ),
                    }
                }
            }
            Err(e) => tracing::error!("telling other servers that the keys changed: {e:#}"),
        }
    }

    // --- keeping up -----------------------------------------------------------

    async fn reload_keys(&self) -> anyhow::Result<()> {
        let _writing = self.key_reload.lock().await;
        let keys = keys::load(&self.db, &self.section, now()).await?;
        *self.keys.write() = keys;
        Ok(())
    }

    /// Reads the keys and lists again.
    pub async fn reload(&self) -> anyhow::Result<()> {
        self.reload_keys().await?;
        let policy = policy::load(&self.db, &self.section).await?;
        *self.policy.write() = policy;
        self.lists_read.fetch_add(1, Ordering::SeqCst);
        // `federation forget` took a server's cached document away.
        self.peers.clear();
        // Nothing is kept from a server just blocked.
        self.drop_unwelcome().await?;
        Ok(())
    }

    /// Replaces the signing key when it is old enough, and drops keys
    /// long gone. True if a new key signs now.
    pub(crate) async fn rotate_if_due(&self) -> anyhow::Result<bool> {
        let at = now();
        keys::sweep(&self.db, at).await?;
        let made = self.keys.read().newest_made;
        if !keys::due(&self.section, made, at) {
            return Ok(false);
        }
        let (key, _) = keys::rotate(&self.db, &self.section, at).await?;
        tracing::info!(
            key = %key.id,
            "federation has a new signing key; the old one signs for two hours more and stays published for the overlap"
        );
        Ok(true)
    }

    /// Writes down the traffic counted since last time.
    pub async fn flush_counts(&self) {
        let counts = std::mem::take(&mut *self.counts.lock());
        let at = now();
        for (domain, traffic) in counts {
            if let Err(e) = self
                .db
                .federation_count(&domain, at / 3600, traffic, at)
                .await
            {
                tracing::warn!("counting traffic with another server: {e:#}");
            }
        }
    }

    /// Runs beside the server: reads the keys and lists again when the
    /// command line or the block file changed them, replaces the signing
    /// key when it is due, writes traffic counts down and forgets nonces
    /// too old to be replayed.
    pub(crate) async fn watch(self: Arc<Self>, state: crate::AppState) {
        let mut tick = tokio::time::interval(self.check_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut counted = Instant::now();
        let mut hourly = None::<Instant>;
        let mut withdrawals = None::<Instant>;
        loop {
            tick.tick().await;
            // At the start and every few minutes: a server that did not
            // answer when a report it holds a copy of was withdrawn is
            // told again.
            if withdrawals.is_none_or(|at| at.elapsed() >= WITHDRAWALS_EVERY) {
                withdrawals = Some(Instant::now());
                self.send_withdrawals().await;
            }
            let generation = match self.db.federation_generation().await {
                Ok(generation) => generation,
                Err(e) => {
                    tracing::warn!("reading federation's settings: {e:#}");
                    continue;
                }
            };
            let mut changed = self.generation.swap(generation, Ordering::SeqCst) != generation;
            changed |= policy::file_changed(&self.section) != self.policy.read().file_changed;
            // Once an hour, and at the start.
            if hourly.is_none_or(|at| at.elapsed() >= Duration::from_secs(3600)) {
                hourly = Some(Instant::now());
                if let Err(e) = self.rotate_if_due().await {
                    tracing::error!("replacing federation's signing key: {e:#}");
                }
                // A key that ran out since is no longer published.
                changed = true;
                self.peers.tidy();
                self.limits.tidy();
                self.tidy_remote().await;
                self.tidy_hosting(true).await;
                self.tidy_following().await;
            }
            self.tidy_hosting(false).await;
            let mut published = true;
            if changed {
                if let Err(e) = self.reload().await {
                    published = false;
                    tracing::error!("reading federation's keys and lists again: {e:#}");
                }
                // A server blocked since has its links closed.
                self.drop_refused_links();
                self.drop_refused_hubs();
                if let Err(e) = self.drop_unlisted(&state).await {
                    tracing::error!("holding channels to their lists of servers: {e:#}");
                }
            } else if let Err(e) = self.reload_keys().await {
                // A key that replaced another starts to sign some time
                // after it was made.
                published = false;
                tracing::error!("reading federation's keys again: {e:#}");
            }
            // A key was revoked: the discovery document says so now, and
            // the servers that may hold the old one are told to look.
            if published {
                match self.db.take_federation_announce(generation).await {
                    Ok(true) => {
                        let federation = self.clone();
                        tokio::spawn(async move { federation.announce_keys_logged().await });
                    }
                    Ok(false) => {}
                    Err(e) => tracing::warn!("reading federation's settings: {e:#}"),
                }
            }
            let at = now();
            self.nonces.lock().forget(at);
            if counted.elapsed() >= COUNT_EVERY {
                counted = Instant::now();
                self.flush_counts().await;
            }
        }
    }
}

/// What an answer that is not a success means.
fn refused(domain: &str, status: StatusCode, retry_after: Option<u64>, answer: &[u8]) -> SendError {
    if status == StatusCode::TOO_MANY_REQUESTS {
        return SendError::Busy {
            domain: domain.to_string(),
            seconds: retry_after.unwrap_or(60),
        };
    }
    let reason = serde_json::from_slice::<Refusal>(answer)
        .map(|r| r.reason)
        // What a proxy in front of it says, or a server that is not
        // Hermod: only the status means anything.
        .unwrap_or_else(|_| format!("status {}", status.as_u16()));
    SendError::Refused {
        domain: domain.to_string(),
        status: status.as_u16(),
        // Another server's words go to the log and to an operator's
        // terminal: on one line, with nothing that moves the cursor
        // or turns the text around.
        reason: hermod_proto::text::plain(&reason)
            .chars()
            .take(200)
            .collect(),
    }
}

/// Reads a response's body, up to `max` bytes; none if it is longer or
/// breaks off.
async fn read_capped(response: reqwest::Response, max: usize) -> Option<Bytes> {
    use http_body_util::BodyExt;
    let body = http_body_util::Limited::new(reqwest::Body::from(response), max);
    Some(body.collect().await.ok()?.to_bytes())
}

/// The waits between tries to reach another server: `first`, then twice
/// as long each time, at most `longest`, and on top of each a random
/// part of up to as much again (backon's jitter). Servers that lost
/// one peer at the same moment then do not all come back to it at the
/// same moment. A wait is so at most twice `longest`. It never gives
/// up.
pub(crate) fn pauses(first: Duration, longest: Duration) -> impl Iterator<Item = Duration> {
    use backon::BackoffBuilder;
    backon::ExponentialBuilder::default()
        .with_min_delay(first)
        .with_max_delay(longest)
        .with_factor(2.0)
        .with_jitter()
        .without_max_times()
        .build()
}

/// Counts how often another server went past a limit on one link.
/// governor's limiter does the counting: `most` at once, and one more
/// for each `window / most` that passes.
pub(crate) struct Strikes(governor::DefaultDirectRateLimiter);

impl Strikes {
    pub(crate) fn new(most: u32, window: Duration) -> Self {
        let most = NonZeroU32::new(most).unwrap_or(NonZeroU32::MIN);
        let quota = Quota::with_period(window / most.get())
            .unwrap_or_else(|| Quota::per_minute(most))
            .allow_burst(most);
        Self(RateLimiter::direct(quota))
    }

    /// Counts one more. True when that is more than the link is let.
    pub(crate) fn strike(&self) -> bool {
        self.0.check().is_err()
    }
}

/// What was noted in the last `SECONDS` seconds, and when. moka
/// forgets each entry when its time is over.
pub(crate) struct Lately<K, const SECONDS: u64>(moka::sync::Cache<K, Instant>);

impl<K, const SECONDS: u64> Default for Lately<K, SECONDS>
where
    K: std::hash::Hash + Eq + Send + Sync + 'static,
{
    fn default() -> Self {
        Self(
            moka::sync::Cache::builder()
                .time_to_live(Duration::from_secs(SECONDS))
                .build(),
        )
    }
}

impl<K, const SECONDS: u64> Lately<K, SECONDS>
where
    K: std::hash::Hash + Eq + Send + Sync + 'static,
{
    /// Notes `key`, unless it was noted in the last `SECONDS` seconds.
    /// True if it is noted now.
    pub(crate) fn first(&self, key: K) -> bool {
        self.0.entry(key).or_insert_with(Instant::now).is_fresh()
    }

    /// Notes `key` now, whether or not it was noted before.
    pub(crate) fn note(&self, key: K) {
        self.0.insert(key, Instant::now());
    }

    /// How long ago `key` was noted, if that was in the last `SECONDS`
    /// seconds.
    pub(crate) fn since<Q>(&self, key: &Q) -> Option<Duration>
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        self.0.get(key).map(|at| at.elapsed())
    }
}
