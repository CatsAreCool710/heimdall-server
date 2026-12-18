//! Hosting rooms for people on other servers: this server as a room's
//! hub.
//!
//! A server whose people have rooms open here keeps one live link to
//! this server ([`link`]). Each of their devices' connections becomes a
//! room connection here, as if the device had connected itself: its
//! requests come over the link and are handled by [`crate::rooms`], and
//! the events it would get go back over the link, one copy for each
//! server.
//!
//! What a room keeps (sealed messages, deletions, its history setting,
//! its closing) goes to each server that follows the room through a
//! queue in the database, so a server that is down gets it when it is
//! back: over the link when there is one, otherwise as a signed request
//! ([`deliver`]). The rules are in `docs/federation.md` of the protocol
//! repository.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{OriginalUri, State};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use hermod_proto::federation::{
    DELIVERY_SECONDS, Deliveries, DeliveriesAnswer, Delivery, DeliveryItem, LinkFrame,
    MAX_DELIVERIES, TALK_END_WAIT_MS, WAKE_SECONDS, Wake,
};
use hermod_proto::{MAX_FRAME, RoomEvent, RoomRequest, split_address};
use http::{HeaderMap, Method, StatusCode};
use parking_lot::Mutex;
use tokio::sync::{Notify, watch};

use super::routes::{Signed, bad_request};
use super::voice::Voice;
use super::{Federation, sign};
use crate::AppState;
use crate::history::now;
use crate::hub::{OutTx, Outbound, out_queue};
use crate::rooms::{self, Kept, Relay, RoomConnId, Sink};

/// How much may wait to be written to one link: every device of a whole
/// server reads through it.
pub(crate) const LINK_BUDGET: usize = 16 * 1024 * 1024;

/// How often each end of a link pings the other.
pub(crate) const LINK_PING: Duration = Duration::from_secs(20);

/// A link that says nothing for this long is closed.
pub(crate) const LINK_IDLE: Duration = Duration::from_secs(70);

/// How long one write to a link may take.
pub(crate) const LINK_WRITE: Duration = Duration::from_secs(20);

/// The most proofs of other servers' accounts that are remembered at
/// once, as ones that were taken and could still be sent again. A
/// proof is good for four minutes, so this is far more than the links
/// let through in that time.
const MAX_PROOFS: usize = 500_000;

/// How long a follower has to say that a batch sent over the link
/// arrived.
const ACK_WAIT: Duration = Duration::from_secs(15);

/// The first wait before a follower that could not be reached is tried
/// again; it doubles each time, up to [`MAX_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY: Duration = Duration::from_secs(300);

/// Most bytes of items in one batch, well under the largest request.
const MAX_BATCH_BYTES: usize = MAX_FRAME / 2;

/// The links followers have open to this server, and the queues to them.
#[derive(Default)]
pub(crate) struct Host {
    next_link: AtomicU64,
    /// The newest link from each server.
    links: Mutex<HashMap<String, HostLink>>,
    /// What sends each server its queue.
    deliverers: Deliverers,
    /// The servers with no link that were woken about a room lately.
    woken: super::Lately<(String, String), WAKE_SECONDS>,
    /// Servers whose link was closed for sending past their limits, and
    /// may not open another yet.
    barred: super::Lately<String, LINK_BARRED_SECONDS>,
    /// Each server's voice link, where audio for it goes.
    voices: Mutex<HashMap<String, Voice>>,
    /// The servers that were asked, since this server started, which
    /// deliveries they have: what waits for one is sent only after.
    asked: Mutex<std::collections::HashSet<String>>,
    /// The tickets for voice links given out and not yet spent.
    pub(super) tickets: super::voice::Tickets,
    /// The bytes queued since the queues were last held to their total
    /// ([`Federation::hold_queues`]).
    queued: AtomicU64,
}

/// The queues are held to their total each time this many bytes were
/// queued: adding them all up reads every queue.
const QUEUE_CHECK_BYTES: u64 = 4 * 1024 * 1024;

impl Host {
    /// Where audio for `origin` goes: its voice link, while it has one.
    pub(super) fn voice(&self, origin: &str) -> Voice {
        self.voices
            .lock()
            .entry(origin.to_string())
            .or_default()
            .clone()
    }

    /// Pin this turn before releasing the link locks. Never hold
    /// either lock while checking limits or entering the room.
    pub(super) fn hear_frame(&self, origin: &str, conn: u64, relay: impl FnOnce(RoomConnId, i64)) {
        let (talker, frames) = {
            let links = self.links.lock();
            let Some(link) = links.get(origin) else {
                return;
            };
            let Some(talker) = link.talkers.lock().get(&conn).cloned() else {
                return;
            };
            (talker, link.frames.clone())
        };
        talker.process(&frames, relay);
    }
}

/// A device that a follower told of on its live link: whose audio its
/// voice link may carry.
#[derive(Clone)]
struct Talker {
    room_conn: RoomConnId,
    user_id: i64,
    /// Completion belongs to this turn even if the wait expires
    /// and the same connection starts another one.
    processed: Arc<AtomicU64>,
}

impl Talker {
    fn process(&self, frames: &Notify, relay: impl FnOnce(RoomConnId, i64)) {
        // Count a frame only after the room has processed it or a
        // limit discarded it. The live link can end the turn as
        // soon as it observes the count, even before notification.
        relay(self.room_conn, self.user_id);
        self.processed.fetch_add(1, Ordering::Release);
        frames.notify_one();
    }

    fn complete(&self, sent: u32) -> bool {
        self.processed.load(Ordering::Acquire) >= u64::from(sent)
    }
}

type Talkers = Arc<Mutex<HashMap<u64, Talker>>>;

/// How long a follower's `talk_end` waits for frames of the turn that
/// have not come.
const TALK_END_WAIT: Duration = Duration::from_millis(TALK_END_WAIT_MS);

/// Ends the turn of the device a follower knows as `conn`, if it has one.
async fn end_talk(state: &AppState, conns: &HashMap<u64, Remote>, conn: u64) {
    if let Some(remote) = conns.get(&conn) {
        rooms::handle_remote(
            state,
            remote.conn,
            remote.user_id,
            &remote.challenge,
            RoomRequest::TalkEnd,
        )
        .await;
    }
}

/// The device a frame from a follower is about, if it names one.
fn conn_of(frame: &LinkFrame) -> Option<u64> {
    match frame {
        LinkFrame::Conn { conn, .. }
        | LinkFrame::Request { conn, .. }
        | LinkFrame::TalkEnd { conn, .. }
        | LinkFrame::Gone { conn } => Some(*conn),
        _ => None,
    }
}

/// What a link's device is told when its server is over its limits.
const TOO_FAST: &str = "Your server is sending too fast. Slow down.";

/// What a link's device is told when its server has named too many
/// accounts this server had not seen before.
const TOO_MANY_NEW: &str =
    "Too many new people from your server joined there in the last hour. Try again later.";

/// A server refused this many times within [`LINK_STRIKE_WINDOW`] for
/// being over its limits on its link keeps at it: the link is closed.
pub(crate) const LINK_STRIKES: u32 = 200;
pub(super) const LINK_STRIKE_WINDOW: Duration = Duration::from_secs(60);

/// How long a server whose link was closed for that may not open
/// another.
const LINK_BARRED_SECONDS: u64 = 300;

#[derive(Clone)]
struct HostLink {
    id: u64,
    tx: OutTx,
    /// How many batches of deliveries the follower answered for over
    /// this link, and the last delivery it said it has. It answers
    /// each batch once, in order.
    acked: Arc<watch::Sender<(u64, u64)>>,
    /// How many batches were sent over this link.
    asked: Arc<AtomicU64>,
    /// The devices it has told of, by its number for each.
    talkers: Talkers,
    /// Told each time a frame of one of them comes.
    frames: Arc<Notify>,
}

/// Wakes the task that sends one server its queue.
#[derive(Default)]
struct Deliverer {
    /// The server is back: try now, whatever the wait.
    retry: Notify,
    /// Woken since it last looked. Set and read with the deliverers
    /// held, so that a task with nothing to send ends only when nobody
    /// woke it meanwhile.
    woken: std::sync::atomic::AtomicBool,
}

/// The tasks that send servers their queues: one for each server that
/// has something waiting, and none for the others. A task for every
/// server that ever followed a room would be kept for good otherwise.
#[derive(Default)]
struct Deliverers(Mutex<HashMap<String, Arc<Deliverer>>>);

impl Deliverers {
    /// Something waits for `domain`. Gives its task's waker, and
    /// whether the task is to be started: it has none.
    fn wake(&self, domain: &str) -> (Arc<Deliverer>, bool) {
        let mut all = self.0.lock();
        let (deliverer, start) = match all.get(domain) {
            Some(deliverer) => (deliverer.clone(), false),
            None => {
                let deliverer = Arc::new(Deliverer::default());
                all.insert(domain.to_string(), deliverer.clone());
                (deliverer, true)
            }
        };
        deliverer.woken.store(true, Ordering::SeqCst);
        (deliverer, start)
    }

    /// The task of `deliverer` is about to look at what waits: a wake
    /// from now on is for something it may not see.
    fn looking(deliverer: &Deliverer) {
        deliverer.woken.store(false, Ordering::SeqCst);
    }

    /// The task of `deliverer` found nothing waiting for `domain`.
    /// True if it is to end: nobody woke it since it looked. It is
    /// forgotten then, and the next wake starts another.
    fn idle(&self, domain: &str, deliverer: &Arc<Deliverer>) -> bool {
        let mut all = self.0.lock();
        if deliverer.woken.load(Ordering::SeqCst) {
            return false;
        }
        if all.get(domain).is_some_and(|d| Arc::ptr_eq(d, deliverer)) {
            all.remove(domain);
        }
        true
    }
}

/// One device of another server's account, as this server knows it.
struct Remote {
    conn: RoomConnId,
    user_id: i64,
    challenge: Vec<u8>,
    /// Its account's address.
    account: String,
}

/// Tells one device at the other end of a link that something failed.
fn link_error(tx: &OutTx, conn: u64, message: String) {
    link_event(
        tx,
        conn,
        RoomEvent::Error {
            room: None,
            request: None,
            message,
        },
    );
}

/// Sends one event to one device at the other end of a link.
fn link_event(tx: &OutTx, conn: u64, event: RoomEvent) {
    let frame = LinkFrame::Events {
        to: vec![conn],
        event,
    };
    if let Ok(frame) = serde_json::to_string(&frame) {
        let _ = tx.send(Outbound::Text(frame));
    }
}

impl Federation {
    /// Starts passing what rooms keep to the servers that follow them.
    pub(crate) async fn start_hosting(
        state: &AppState,
        background: &mut tokio::task::JoinSet<()>,
    ) -> anyhow::Result<()> {
        let Some(federation) = state.federation.clone() else {
            return Ok(());
        };
        *federation.followed.write() = state
            .db
            .followed_rooms()
            .await?
            .into_iter()
            .map(|r| (r, Arc::new(())))
            .collect();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Kept>();
        state.rooms.lock().set_relay(Relay {
            tx,
            followed: federation.followed.clone(),
        });
        // The total may have been set lower since.
        federation.hold_queues().await?;
        // What waited when the server stopped goes out now.
        for domain in state.db.delivery_domains().await? {
            federation.kick(state, &domain, false);
        }
        // The reports other servers pass on, one after the other, those
        // that waited when the server stopped first.
        if !federation
            .report_worker
            .swap(true, std::sync::atomic::Ordering::SeqCst)
        {
            background.spawn(super::reports::work(state.clone(), federation.clone()));
        }
        let state = state.clone();
        background.spawn(async move {
            while let Some(kept) = rx.recv().await {
                if let Err(e) = queue(&state, &federation, kept).await {
                    tracing::error!("queueing for other servers: {e:#}");
                }
            }
        });
        Ok(())
    }

    /// Holds what waits for all servers together to
    /// `queue_total_megabytes`. Each server's queue has its own limit,
    /// but any number of servers can follow a public channel and then
    /// not answer, and each gets its own copy of what the channel
    /// keeps: without a total, they fill the disk between them.
    ///
    /// Past the total, the server most waits for loses its oldest
    /// items, and is told of the gap, until all of it fits. A server
    /// that takes what it is sent has next to nothing waiting, and
    /// loses nothing. Returns the servers that lost items, and how many
    /// each.
    pub(crate) async fn hold_queues(&self) -> anyhow::Result<Vec<(String, u64)>> {
        let most = u64::from(self.section.limits.queue_total_megabytes) * 1024 * 1024;
        let mut sizes = self.db.queue_sizes().await?;
        let mut total: u64 = sizes.iter().map(|(_, bytes)| bytes).sum();
        // The queues are added up once, however many servers lose
        // something: it is when there are many that this matters.
        sizes.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let mut lost = Vec::new();
        for (domain, bytes) in sizes {
            if total <= most {
                break;
            }
            // This one's share of what is too much: all of it, if it
            // has that much waiting.
            let keep = bytes.saturating_sub(total - most);
            let dropped = self
                .db
                .expire_deliveries(&domain, i64::MIN, keep, |from, to| {
                    serde_json::to_vec(&DeliveryItem::Gap { from, to }).expect("a gap is JSON")
                })
                .await?;
            total -= bytes - keep;
            if dropped > 0 {
                tracing::warn!(
                    peer = %domain,
                    dropped,
                    "too much is held for other servers together: dropped the oldest items held for the one most is held for"
                );
                lost.push((domain, dropped));
            }
        }
        Ok(lost)
    }

    /// Someone of `account`'s server opened `room`: what it keeps goes
    /// there too from now on.
    pub(crate) async fn follow(&self, room: &str, account: &str) -> anyhow::Result<()> {
        let (_, Some(domain)) = split_address(account) else {
            return Ok(());
        };
        self.db.follow_room(room, domain, now()).await?;
        self.followed.write().entry(room.to_string()).or_default();
        Ok(())
    }

    /// Whether `proof`, made at `at`, opens a room for the first time:
    /// each is taken once, and remembered for as long as it could be
    /// sent again.
    ///
    /// Kept by hand: a cache that drops entries to make room would let
    /// a proof that fell out be taken a second time. This one takes no
    /// new proof when it is full of ones that could still be sent
    /// again, and the open is refused.
    pub(crate) fn fresh_proof(&self, proof: &[u8], at: u64) -> bool {
        use sha2::Digest;
        let seen: [u8; 32] = sha2::Sha256::digest(proof).into();
        let forget_at = at + 2 * hermod_proto::REMOTE_PROOF_SECONDS;
        let mut proofs = self.proofs.lock();
        if proofs.len() >= MAX_PROOFS && !proofs.contains_key(&seen) {
            let now = u64::try_from(now()).unwrap_or(0);
            proofs.retain(|_, forget_at| now < *forget_at);
            if proofs.len() >= MAX_PROOFS {
                return false;
            }
        }
        proofs.insert(seen, forget_at).is_none()
    }

    /// Keeps `origin` from opening a link for a while: it kept sending
    /// past its limits, on its live link or its voice link. How many
    /// seconds that is.
    pub(super) fn bar(&self, origin: &str) -> u64 {
        self.host.barred.note(origin.to_string());
        LINK_BARRED_SECONDS
    }

    /// How many seconds `origin` must wait before it may open a link
    /// again, if its last was closed for sending past its limits.
    pub(crate) fn barred(&self, origin: &str) -> Option<u64> {
        self.host
            .barred
            .since(origin)
            .map(|ago| LINK_BARRED_SECONDS.saturating_sub(ago.as_secs()).max(1))
    }

    /// Wakes what sends `domain` its queue, starting it if need be.
    /// `at_once`: the server is known to be back, so do not wait out a
    /// retry.
    pub(crate) fn kick(self: &Arc<Self>, state: &AppState, domain: &str, at_once: bool) {
        let (deliverer, start) = self.host.deliverers.wake(domain);
        if start {
            tokio::spawn(run_deliverer(
                state.clone(),
                self.clone(),
                domain.to_string(),
                deliverer.clone(),
            ));
        }
        if at_once {
            deliverer.retry.notify_one();
        }
    }

    /// Closes the links of servers this one no longer talks to.
    pub(crate) fn drop_refused_links(&self) {
        let policy = self.policy.read();
        self.host.links.lock().retain(|domain, link| {
            let keep = policy.allows(domain);
            if !keep {
                let _ = link.tx.send(Outbound::Close);
            }
            keep
        });
        for (domain, voice) in self.host.voices.lock().iter() {
            if !policy.allows(domain) {
                voice.close(b"this server no longer talks to yours");
            }
        }
    }

    /// Someone started talking in `room`, which this server hosts: the
    /// servers that follow it wake their own people's devices. One with
    /// a link is told on it; one without, by a request, and not again
    /// for a while.
    pub(crate) async fn wake(self: Arc<Self>, state: AppState, room: String) {
        let domains = match state.db.room_followers(&room).await {
            Ok(domains) => domains,
            Err(e) => return tracing::error!("the servers that follow a room: {e:#}"),
        };
        for domain in domains.into_iter().filter(|d| self.allows(d)) {
            let link = self.host.links.lock().get(&domain).map(|l| l.tx.clone());
            if let Some(tx) = link {
                if let Ok(frame) = serde_json::to_string(&LinkFrame::Wake { room: room.clone() }) {
                    let _ = tx.send(Outbound::Text(frame));
                }
                continue;
            }
            if !self.host.woken.first((domain.clone(), room.clone())) {
                continue;
            }
            let (federation, room) = (self.clone(), room.clone());
            tokio::spawn(async move {
                let sent: Result<serde_json::Value, _> =
                    federation.post(&domain, "/wake", &Wake { room }).await;
                if let Err(e) = sent {
                    tracing::debug!(peer = %domain, "could not wake a server about a room: {e}");
                }
            });
        }
    }

    /// Holds the rooms this server hosts to its operator's lists of
    /// servers for channels, after the command line changed one: people
    /// of a server a list leaves out are put out of the channel's room,
    /// and that server follows the room no more. Nor does a server
    /// whose only people in a channel the operator cut off.
    pub(crate) async fn drop_unlisted(&self, state: &AppState) -> anyhow::Result<()> {
        for room in state.db.rooms_with_server_lists().await? {
            let listed = state.db.channel_servers(&room).await?;
            let _ = state
                .rooms
                .lock()
                .put_out_servers(&room, |domain| listed.iter().any(|l| l == domain));
        }
        for (room, domain) in state.db.unlisted_followers().await? {
            state.rooms.lock().stop_following(&room, &domain);
        }
        // An account the operator cut off since may have been the only
        // one of its server in a channel.
        for room in state.db.followed_rooms().await? {
            crate::rooms::drop_emptied_alone(state, &room).await?;
        }
        Ok(())
    }

    /// Forgets proofs too old to be sent again, and followers that are
    /// gone.
    pub(crate) async fn tidy_hosting(&self, hourly: bool) {
        let at = u64::try_from(now()).unwrap_or(0);
        self.proofs.lock().retain(|_, forget_at| at < *forget_at);
        self.host.tickets.tidy();
        if !hourly {
            return;
        }
        let before = now() - hermod_proto::federation::FOLLOWER_SECONDS;
        let tidied = async {
            self.db.tidy_followers(before).await?;
            self.db.followed_rooms().await
        };
        match tidied.await {
            // A room followed since the list was read stays in it.
            Ok(rooms) => {
                let mut followed = self.followed.write();
                for room in rooms {
                    followed.entry(room).or_default();
                }
            }
            Err(e) => tracing::warn!("tidying the rooms other servers follow: {e:#}"),
        }
    }
}

/// Puts something a room keeps in the queue of each server that follows
/// the room, and wakes what sends them.
async fn queue(state: &AppState, federation: &Arc<Federation>, kept: Kept) -> anyhow::Result<()> {
    if kept.only.is_none() && matches!(kept.item, DeliveryItem::Closed) {
        // Already queued by the closing transaction. Never modify the
        // current subscriptions from a delayed retirement signal.
        for domain in state.db.closure_destinations(&kept.room).await? {
            if federation.allows(&domain) {
                federation.kick(state, &domain, false);
            }
        }
        return Ok(());
    }
    let _writing = state.room_locks.lock(&kept.room).await;
    if !federation
        .followed
        .read()
        .get(&kept.room)
        .is_some_and(|token| Arc::ptr_eq(token, &kept.lifetime))
    {
        return Ok(());
    }
    if let Some(domain) = &kept.only {
        // That server follows the room no more: what waited for it of
        // the room goes, and it is told to delete what it kept.
        let item = serde_json::to_vec(&kept.item)?;
        state
            .db
            .stop_following(&kept.room, domain, kept.at, &item)
            .await?;
        if federation.allows(domain) {
            federation.kick(state, domain, false);
        }
        return Ok(());
    }
    let domains: Vec<String> = state
        .db
        .room_followers(&kept.room)
        .await?
        .into_iter()
        .filter(|d| federation.allows(d))
        .collect();
    if !domains.is_empty() {
        let item = serde_json::to_vec(&kept.item)?;
        state
            .db
            .queue_delivery(&domains, &kept.room, kept.at, &item)
            .await?;
        // Each server gets its own copy.
        let added = item.len() as u64 * domains.len() as u64;
        if federation.host.queued.fetch_add(added, Ordering::Relaxed) + added >= QUEUE_CHECK_BYTES {
            federation.host.queued.store(0, Ordering::Relaxed);
            federation.hold_queues().await?;
        }
        for domain in &domains {
            federation.kick(state, domain, false);
        }
    }
    Ok(())
}

/// Sends `domain` what waits for it, for as long as the server runs:
/// when something new waits, and again after a wait when it could not be
/// reached.
async fn run_deliverer(
    state: AppState,
    federation: Arc<Federation>,
    domain: String,
    deliverer: Arc<Deliverer>,
) {
    let stopping = state.stop.stopping.clone();
    let mut waits = super::pauses(FIRST_RETRY, MAX_RETRY);
    loop {
        if stopping.is_cancelled() {
            return;
        }
        Deliverers::looking(&deliverer);
        match deliver_batch(&state, &federation, &domain).await {
            Ok(true) => waits = super::pauses(FIRST_RETRY, MAX_RETRY),
            Ok(false) => {
                // Nothing waits, and nobody woke this since it looked:
                // it ends, and is started again when something waits.
                if federation.host.deliverers.idle(&domain, &deliverer) {
                    return;
                }
                waits = super::pauses(FIRST_RETRY, MAX_RETRY);
            }
            Err(e) => {
                tracing::debug!(peer = %domain, "could not deliver to another server: {e:#}");
                tokio::select! {
                    _ = tokio::time::sleep(waits.next().unwrap_or(MAX_RETRY)) => {}
                    _ = deliverer.retry.notified() => {}
                    _ = stopping.cancelled() => return,
                }
            }
        }
    }
}

/// Sends `domain` the first batch of what waits for it. False if nothing
/// waits.
async fn deliver_batch(
    state: &AppState,
    federation: &Arc<Federation>,
    domain: &str,
) -> anyhow::Result<bool> {
    let db = &state.db;
    if !federation.allows(domain) {
        db.drop_follower(domain).await?;
        return Ok(false);
    }
    let max_bytes = u64::from(federation.section.limits.queue_megabytes) * 1024 * 1024;
    let dropped = db
        .expire_deliveries(domain, now() - DELIVERY_SECONDS, max_bytes, |from, to| {
            serde_json::to_vec(&DeliveryItem::Gap { from, to }).expect("a gap is JSON")
        })
        .await?;
    if dropped > 0 {
        tracing::info!(
            peer = domain,
            dropped,
            "dropped items held for a server that could not be reached"
        );
    }
    if db.deliveries_waiting(domain).await?.0 == 0 {
        return Ok(false);
    }
    // Before the first batch since this server started, the follower is
    // asked which deliveries it has. This server's database may have
    // been put back from a copy since it last heard: what waits under a
    // number that server has passed would be dropped there as old, and
    // then deleted here as delivered.
    if !federation.host.asked.lock().contains(domain) {
        let has = hand_over(federation, domain, Vec::new()).await?;
        settle(db, domain, has, None).await?;
        federation.host.asked.lock().insert(domain.to_string());
    }
    let waiting = db.waiting_deliveries(domain, MAX_DELIVERIES).await?;
    let Some(last) = waiting.last().map(|w| w.id) else {
        return Ok(false);
    };
    let mut deliveries = Vec::with_capacity(waiting.len());
    let mut bytes = 0;
    let mut through = last;
    for w in waiting {
        bytes += w.item.len();
        if !deliveries.is_empty() && bytes > MAX_BATCH_BYTES {
            break;
        }
        through = w.id;
        // Written by this server: one that does not read is skipped.
        if let Ok(item) = serde_json::from_slice(&w.item) {
            deliveries.push(Delivery {
                id: w.id,
                room: w.room,
                at: w.at,
                item,
            });
        }
    }
    // Written down before they go.
    let sent = db.deliveries_sent(domain).await?;
    db.sending_deliveries(domain, through).await?;
    let has = hand_over(federation, domain, deliveries).await?;
    // It has taken deliveries past the ones just sent, so it dropped
    // them as old: this server's numbers fell below that server's.
    // What of them it was never sent before is numbered anew.
    if has > through {
        settle(db, domain, has, Some(sent)).await?;
        return Ok(true);
    }
    db.delivered(domain, has).await?;
    anyhow::ensure!(has >= through, "it did not take the whole batch");
    Ok(true)
}

/// Sends `domain` a batch of deliveries, over its link if it has one,
/// and gives the last delivery it then says it has. An empty batch only
/// asks.
async fn hand_over(
    federation: &Arc<Federation>,
    domain: &str,
    deliveries: Vec<Delivery>,
) -> anyhow::Result<u64> {
    let link = federation.host.links.lock().get(domain).cloned();
    match link {
        Some(link) => {
            let frame = serde_json::to_string(&LinkFrame::Deliver { deliveries })?;
            let mut acked = link.acked.subscribe();
            // It answers each batch once and in order, so the answer to
            // this one is the one that makes as many answers as batches.
            let batch = link.asked.fetch_add(1, Ordering::SeqCst) + 1;
            link.tx
                .send(Outbound::Text(frame))
                .map_err(|()| anyhow::anyhow!("its link is closing"))?;
            let reached =
                tokio::time::timeout(ACK_WAIT, acked.wait_for(|(answers, _)| *answers >= batch))
                    .await
                    .map_err(|_| anyhow::anyhow!("it did not say the batch arrived"))?
                    .map_err(|_| anyhow::anyhow!("its link closed"))?;
            Ok(reached.1)
        }
        None => {
            let answer: DeliveriesAnswer = federation
                .post(domain, "/deliver", &Deliveries { deliveries })
                .await?;
            Ok(answer.through)
        }
    }
}

/// The time in microseconds: where a hub starts numbering deliveries
/// when it starts, so that no number comes twice even if its database
/// is made anew or put back from a backup.
pub(crate) fn delivery_floor() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_micros()).unwrap_or(u64::MAX))
}

/// How far past the time in microseconds a follower may say it has
/// taken deliveries and still be believed: a day, for clocks that
/// differ. Numbers start at the time and rise by one, so none is past
/// it. Without this, a follower could push the numbers to their end.
const NUMBER_SLACK: u64 = 86_400_000_000;

/// `domain` says it has deliveries up to `has`: what it was handed up
/// to there is deleted, and if anything it was never handed waits under
/// such a number, what waits for it is numbered anew, past `has`
/// ([`crate::db::Db::settle_deliveries`]). That happens when this
/// server's numbers fell below ones it gave before: its database was
/// put back and its clock was behind, or the numbers had been pushed
/// ahead of the clock.
async fn settle(
    db: &crate::db::Db,
    domain: &str,
    has: u64,
    sent: Option<u64>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        has <= delivery_floor().saturating_add(NUMBER_SLACK),
        "it says it has deliveries numbered past any this server could have sent"
    );
    let (_, renumbered) = db.settle_deliveries(domain, has, sent).await?;
    if renumbered > 0 {
        tracing::warn!(
            peer = domain,
            renumbered,
            "another server had deliveries numbered past this server's: what waits for it was numbered anew"
        );
    }
    Ok(())
}

/// `POST /s2s/1/since`: the sender has everything up to a delivery, and
/// is back to take what waits.
pub(crate) async fn since(State(state): State<AppState>, signed: Signed) -> Response {
    let answer: DeliveriesAnswer = match signed.json() {
        Ok(answer) => answer,
        Err(refused) => return refused,
    };
    let Some(federation) = state.federation.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Err(e) = settle(&state.db, &signed.origin, answer.through, None).await {
        tracing::error!("noting what another server has: {e:#}");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    federation.host.asked.lock().insert(signed.origin.clone());
    federation.kick(&state, &signed.origin, true);
    axum::Json(serde_json::json!({})).into_response()
}

/// `GET /s2s/1/ws`: a follower's live link. The upgrade request is
/// signed like any other.
pub(crate) async fn link(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    method: Method,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
) -> Response {
    let Some(federation) = state.federation.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let target = uri.path_and_query().map_or(uri.path(), |t| t.as_str());
    let body = Bytes::new();
    let received = sign::Received {
        method: &method,
        target,
        headers: &headers,
        body: &body,
    };
    let accepted = match federation.accept(&received).await {
        Ok(accepted) => accepted,
        Err(refused) => return refused.into_response(),
    };
    // Its last link was closed for sending past its limits.
    if let Some(seconds) = federation.barred(&accepted.origin) {
        return super::Refused {
            status: StatusCode::TOO_MANY_REQUESTS,
            reason: super::OVER_LIMIT,
            retry_after: Some(seconds),
        }
        .into_response();
    }
    ws.max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| serve(state, federation, accepted.origin, accepted.new, socket))
}

/// Writes what is queued for a link to its socket, and pings it. Ends
/// when the queue closes, runs over, or the socket stops taking.
pub(crate) async fn write_link<S, M>(
    mut sink: S,
    mut rx: crate::hub::OutRx,
    text: impl Fn(String) -> M,
    binary: impl Fn(bytes::Bytes) -> M,
    ping: impl Fn() -> M,
) where
    S: futures_util::Sink<M> + Unpin,
{
    let mut tick = tokio::time::interval(LINK_PING);
    tick.tick().await;
    loop {
        let msg = tokio::select! {
            out = rx.recv() => match out {
                Some(Outbound::Text(s)) => text(s),
                Some(Outbound::Binary(b)) => binary(b),
                Some(Outbound::Close | Outbound::GoingAway) | None => break,
            },
            _ = tick.tick() => ping(),
        };
        match tokio::time::timeout(LINK_WRITE, sink.send(msg)).await {
            Ok(Ok(())) => {}
            _ => break,
        }
    }
    let _ = tokio::time::timeout(LINK_WRITE, sink.close()).await;
}

/// Serves one follower's link until it closes.
async fn serve(
    state: AppState,
    federation: Arc<Federation>,
    origin: String,
    new: bool,
    socket: WebSocket,
) {
    let _serving = state.stop.connections.token();
    let stopping = state.stop.stopping.clone();
    let (sink, mut stream) = socket.split();
    let (tx, rx) = out_queue(LINK_BUDGET, &state.send_budget);
    let mut writer = tokio::spawn(write_link(
        sink,
        rx,
        |s| Message::Text(s.into()),
        Message::Binary,
        || Message::Ping(Default::default()),
    ));
    let id = federation.host.next_link.fetch_add(1, Ordering::SeqCst) + 1;
    let (acked, _) = watch::channel((0u64, 0u64));
    let acked = Arc::new(acked);
    let talkers: Talkers = Arc::default();
    let frames = Arc::new(Notify::new());
    let older = federation.host.links.lock().insert(
        origin.clone(),
        HostLink {
            id,
            tx: tx.clone(),
            acked: acked.clone(),
            asked: Arc::default(),
            talkers: talkers.clone(),
            frames: frames.clone(),
        },
    );
    // A server has one link here. The one before this is closed, so
    // that its devices leave their rooms and nothing is left that a
    // block or a limit would not reach.
    if let Some(older) = older {
        let _ = older.tx.send(Outbound::Close);
    }
    // Audio for its devices goes on its voice link.
    let voice = federation.host.voice(&origin);
    tracing::info!(peer = %origin, "another server opened its link");
    // What waits for it goes over the link now.
    federation.kick(&state, &origin, true);

    let mut conns: HashMap<u64, Remote> = HashMap::new();
    let mut controls = super::control::Incoming::default();
    // However the link ends, its connections leave their rooms.
    let most = {
        let limit = federation.section.limits.link_connections as usize;
        if new {
            (limit * federation.section.limits.new_peer_percent as usize / 100).max(1)
        } else {
            limit
        }
    };
    let mut writer_done = false;
    let cut_off = || format!("{} has blocked your account.", state.config.domain);
    // Whether the link's byte limit lets this much more through.
    let within = |bytes: usize| {
        let bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        federation
            .limits
            .link_bytes
            .check(&origin, bytes, new)
            .is_ok()
    };
    // Refusals for being over a limit.
    let strikes = super::Strikes::new(LINK_STRIKES, LINK_STRIKE_WINDOW);
    let strike = |kept_at_it: &mut bool| {
        federation.count(&origin, |t| t.refused += 1);
        *kept_at_it |= strikes.strike();
    };
    let mut lists = federation.lists_read.load(Ordering::SeqCst);
    let mut kept_at_it = false;
    // Turns the follower let go of, waiting for their last frames: how
    // many frames the follower sent, and until when ([`TALK_END_WAIT`]).
    let mut ending: HashMap<u64, (u32, tokio::time::Instant)> = HashMap::new();
    let why = loop {
        if kept_at_it {
            let seconds = federation.bar(&origin);
            voice.close(b"your server kept sending past its limits");
            tracing::warn!(
                peer = %origin,
                seconds,
                "closed the link of a server that kept sending past its limits; it may open another after that long"
            );
            break "it kept sending past its limits";
        }
        let first_due = ending.values().map(|(_, until)| *until).min();
        let msg = tokio::select! {
            msg = tokio::time::timeout(LINK_IDLE, stream.next()) => msg,
            // A turn being ended has had its frames, or waited long enough.
            _ = frames.notified(), if !ending.is_empty() => {
                let now = tokio::time::Instant::now();
                let done: Vec<u64> = {
                    let talkers = talkers.lock();
                    ending
                        .iter()
                        .filter(|(conn, (sent, until))| {
                            *until <= now
                                || talkers.get(conn).is_some_and(|t| t.complete(*sent))
                        })
                        .map(|(conn, _)| *conn)
                        .collect()
                };
                for conn in done {
                    ending.remove(&conn);
                    end_talk(&state, &conns, conn).await;
                }
                continue;
            }
            _ = tokio::time::sleep_until(first_due.unwrap_or_else(tokio::time::Instant::now)), if first_due.is_some() => {
                let now = tokio::time::Instant::now();
                let done: Vec<u64> = ending
                    .iter()
                    .filter(|(_, (_, until))| *until <= now)
                    .map(|(conn, _)| *conn)
                    .collect();
                for conn in done {
                    ending.remove(&conn);
                    end_talk(&state, &conns, conn).await;
                }
                continue;
            }
            _ = &mut writer => {
                writer_done = true;
                break "its queue closed";
            }
            _ = stopping.cancelled() => break "this server is stopping",
        };
        // Whatever arrived, a ping's answer too: a server blocked since
        // has no link here.
        if !federation.allows(&origin) {
            break "this server no longer talks to it";
        }
        // Its voice link was closed for sending audio past its limits:
        // this link goes with it.
        if federation.barred(&origin).is_some() {
            break "it kept sending past its limits";
        }
        // The operator's lists changed: an account cut off since leaves
        // its rooms.
        let now_lists = federation.lists_read.load(Ordering::SeqCst);
        if now_lists != lists {
            lists = now_lists;
            conns.retain(|conn, remote| {
                let keep = !federation.blocks_account(&remote.account);
                if !keep {
                    state.rooms.lock().disconnect(remote.conn);
                    talkers.lock().remove(conn);
                    link_error(&tx, *conn, cut_off());
                }
                keep
            });
        }
        let text = match msg {
            Err(_) => break "it went quiet",
            Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))) => break "it closed",
            Ok(Some(Ok(Message::Text(text)))) => text,
            // Audio goes on the voice link, never here.
            Ok(Some(Ok(Message::Binary(_)))) => break "it sent audio on the live link",
            Ok(Some(Ok(_))) => continue,
        };
        // What tells this server that a device went, or that deliveries
        // arrived, is taken whatever the link's limits say, and counted
        // against the server all the same.
        let Ok(frame) = serde_json::from_str::<LinkFrame>(text.as_str()) else {
            break "it sent what could not be read";
        };
        // A group's ratchet tree, for a device that joins it, counts
        // apart: one near the largest is several megabytes.
        let over = if matches!(&frame,LinkFrame::Request{
            request:RoomRequest::Group{action,..},..
        } if matches!(action.as_ref(),hermod_proto::wire::Request::Upload{part} if part.manifest.object==hermod_proto::objects::Object::PublicTree))
        {
            let bytes = u32::try_from(text.len()).unwrap_or(u32::MAX);
            federation
                .limits
                .link_tree_bytes
                .check(&origin, bytes, new)
                .is_err()
        } else {
            !within(text.len())
        };
        let error = |conn: u64, message: &str| link_error(&tx, conn, message.into());
        // Nothing from a device is taken before the end of its turn
        // that came first.
        if let Some(conn) = conn_of(&frame)
            && ending.remove(&conn).is_some()
        {
            end_talk(&state, &conns, conn).await;
        }
        match frame {
            LinkFrame::Conn {
                conn,
                login,
                account,
                challenge,
                hidden,
            } => {
                // Only its own accounts, named as addresses are compared.
                let own = hermod_proto::account_of_server(&account, &origin)
                    .is_some_and(|key| key == account);
                if !own
                    || challenge.len() != 32
                    || login
                        .as_ref()
                        .is_some_and(|l| !l.belongs_to(&origin, &account))
                {
                    break "it named an account that is not its own";
                }
                if let Some(old) = conns.remove(&conn) {
                    state.rooms.lock().disconnect(old.conn);
                    talkers.lock().remove(&conn);
                }
                if over {
                    strike(&mut kept_at_it);
                    error(conn, TOO_FAST);
                    continue;
                }
                if federation.blocks_account(&account) {
                    error(conn, &cut_off());
                    continue;
                }
                if conns.len() >= most {
                    federation.count(&origin, |t| t.refused += 1);
                    error(
                        conn,
                        "Too many people from your server are connected there.",
                    );
                    continue;
                }
                // An account not seen before is written down: only so
                // many an hour, or a server could fill the database
                // with names it makes up.
                let may_be_new = || {
                    federation
                        .limits
                        .new_accounts
                        .check(&origin, 1, new)
                        .is_ok()
                };
                let user_id = match state.db.remote_member(&account, now(), may_be_new).await {
                    Ok(Some(id)) => -id,
                    Ok(None) => {
                        federation.count(&origin, |t| t.refused += 1);
                        error(conn, TOO_MANY_NEW);
                        continue;
                    }
                    Err(e) => {
                        tracing::error!("numbering an account on another server: {e:#}");
                        break "the database failed";
                    }
                };
                let address = account.clone();
                let room_conn = {
                    let mut rooms = state.rooms.lock();
                    let room_conn = rooms.connect(
                        Sink::Link {
                            link: id,
                            tx: tx.clone(),
                            conn,
                            voice: voice.clone(),
                        },
                        account,
                        user_id,
                        login.as_ref().map(|l| l.device.clone()),
                    );
                    rooms.remote_login(room_conn, login);
                    rooms.set_hidden(room_conn, hidden);
                    room_conn
                };
                talkers.lock().insert(
                    conn,
                    Talker {
                        room_conn,
                        user_id,
                        processed: Arc::default(),
                    },
                );
                conns.insert(
                    conn,
                    Remote {
                        conn: room_conn,
                        user_id,
                        challenge,
                        account: address,
                    },
                );
            }
            LinkFrame::Request { conn, request } => {
                // The end of a turn says how many frames it had.
                if matches!(request, RoomRequest::TalkEnd) {
                    break "it ended a turn without saying how many frames it sent";
                }
                // Keep the reply tied to the original request even
                // when it never reaches the room.
                let refuse = |message: &str| {
                    let reply = rooms::reply_to(&request);
                    link_event(&tx, conn, rooms::turned_away(reply, message.into()));
                };
                let Some(remote) = conns.get(&conn) else {
                    refuse("Open the conversation again.");
                    continue;
                };
                if over
                    || federation
                        .limits
                        .link_requests
                        .check(&origin, 1, new)
                        .is_err()
                {
                    strike(&mut kept_at_it);
                    refuse(TOO_FAST);
                    continue;
                }
                federation.count(&origin, |t| t.requests_in += 1);
                // Its frames are counted from here.
                if matches!(request, RoomRequest::TalkStart { .. })
                    && let Some(talker) = talkers.lock().get_mut(&conn)
                {
                    talker.processed = Arc::default();
                }
                rooms::handle_remote(
                    &state,
                    remote.conn,
                    remote.user_id,
                    &remote.challenge,
                    request,
                )
                .await;
            }
            LinkFrame::TalkEnd { conn, frames: sent } => {
                // Taken whatever the limits say, as a device going is:
                // a turn must be able to end.
                if over {
                    strike(&mut kept_at_it);
                }
                if !conns.contains_key(&conn) {
                    continue;
                }
                let complete =
                    sent == 0 || talkers.lock().get(&conn).is_some_and(|t| t.complete(sent));
                if complete {
                    end_talk(&state, &conns, conn).await;
                } else {
                    ending.insert(conn, (sent, tokio::time::Instant::now() + TALK_END_WAIT));
                }
            }
            LinkFrame::Gone { conn } => {
                if over {
                    strike(&mut kept_at_it);
                }
                if let Some(remote) = conns.remove(&conn) {
                    state.rooms.lock().disconnect(remote.conn);
                    talkers.lock().remove(&conn);
                }
            }
            LinkFrame::Delivered { through } => {
                if over {
                    strike(&mut kept_at_it);
                }
                acked.send_modify(|(answers, has)| {
                    *answers += 1;
                    *has = through;
                });
            }
            LinkFrame::ControlPart { part } => {
                if over {
                    strike(&mut kept_at_it);
                    controls = super::control::Incoming::default();
                    continue;
                }
                if controls
                    .receive(&state, &federation, &origin, part, &tx)
                    .await
                    .is_err()
                {
                    break "could not accept control delivery";
                }
            }
            LinkFrame::ControlReceipt { .. } => break "unexpected control receipt",
            LinkFrame::Events { .. } | LinkFrame::Deliver { .. } | LinkFrame::Wake { .. } => {
                break "it sent what only a room's own server sends";
            }
        }
    };
    tracing::info!(peer = %origin, why, "another server's link closed");
    {
        let mut rooms = state.rooms.lock();
        for remote in conns.values() {
            rooms.disconnect(remote.conn);
        }
    }
    talkers.lock().clear();
    {
        let mut links = federation.host.links.lock();
        if links.get(&origin).is_some_and(|l| l.id == id) {
            links.remove(&origin);
        }
    }
    if !writer_done {
        // What is queued goes out first.
        let _ = tx.send(Outbound::Close);
        let _ = tokio::time::timeout(LINK_WRITE, &mut writer).await;
        writer.abort();
    }
}

/// `POST /s2s/1/deliver`: what rooms the sender hosts keep, for this
/// server's people ([`super::follow`]).
pub(crate) async fn deliver(State(state): State<AppState>, signed: Signed) -> Response {
    let deliveries: Deliveries = match signed.json() {
        Ok(deliveries) => deliveries,
        Err(refused) => return refused,
    };
    if deliveries.deliveries.len() > MAX_DELIVERIES {
        return bad_request("too many deliveries at once");
    }
    // What a hub may send in a second counts here as on its link. A
    // batch over it is not taken: the hub keeps it and sends it again.
    if let Some(federation) = &state.federation
        && let Err(refused) = federation.may_deliver(&signed.origin, signed.body.len())
    {
        return refused.into_response();
    }
    match super::follow::deliveries(&state, &signed.origin, deliveries.deliveries).await {
        Ok(through) => axum::Json(DeliveriesAnswer { through }).into_response(),
        Err(e) => {
            tracing::error!("taking deliveries from another server: {e:#}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_live_end_never_counts_a_frame_still_on_its_way_to_the_room() {
        let frames = Notify::new();
        let mut live = Talker {
            room_conn: 7,
            user_id: -1,
            processed: Arc::default(),
        };
        let audio = live.clone();
        for _ in 0..4 {
            audio.process(&frames, |_, _| {});
        }
        audio.process(&frames, |conn, user| {
            assert_eq!((conn, user), (7, -1));
            // Simulate the live link reading the end between packet
            // receipt and the room accepting the final frame.
            assert!(live.complete(4));
            assert!(!live.complete(5));
        });
        assert!(live.complete(5));
        // A timeout can start another turn during processing.
        audio.process(&frames, |_, _| live.processed = Arc::default());
        assert!(!live.complete(1));
        assert!(audio.complete(6));
    }

    /// A server with nothing waiting for it has no task. One is started
    /// when something waits, and it ends when it has sent all of it,
    /// but never while something was queued behind its back.
    #[test]
    fn a_task_sends_a_servers_queue_only_while_something_waits() {
        let all = Deliverers::default();
        let (first, start) = all.wake("example.net");
        assert!(start, "nothing sent it its queue yet");
        // More waits before the task has looked: the same task.
        let (same, start) = all.wake("example.net");
        assert!(!start && Arc::ptr_eq(&first, &same));
        // Another server has its own.
        let (other, start) = all.wake("example.com");
        assert!(start && !Arc::ptr_eq(&first, &other));

        // It looks, sends what waits, looks again and finds nothing:
        // it ends, and the server is forgotten.
        Deliverers::looking(&first);
        assert!(all.idle("example.net", &first));
        assert!(!all.0.lock().contains_key("example.net"));
        assert!(all.0.lock().contains_key("example.com"));
        // The next thing that waits starts a new one.
        let (second, start) = all.wake("example.net");
        assert!(start && !Arc::ptr_eq(&first, &second));

        // Something is queued after the task looked and before it
        // ends: it stays, and looks again.
        Deliverers::looking(&second);
        let (same, start) = all.wake("example.net");
        assert!(!start && Arc::ptr_eq(&second, &same));
        assert!(!all.idle("example.net", &second));
        assert!(all.0.lock().contains_key("example.net"));
        Deliverers::looking(&second);
        assert!(all.idle("example.net", &second));

        // A task that ended does not take its successor with it.
        let (third, _) = all.wake("example.net");
        Deliverers::looking(&first);
        assert!(all.idle("example.net", &first));
        assert!(
            all.0
                .lock()
                .get("example.net")
                .is_some_and(|d| Arc::ptr_eq(d, &third))
        );
        assert_eq!(all.0.lock().len(), 2);
    }
}
