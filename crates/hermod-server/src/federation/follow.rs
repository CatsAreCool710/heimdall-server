//! Rooms other servers host: this server as a follower.
//!
//! A device opens a room on another server, its hub, through this
//! server ([`route`]). This server checks the device's proof, keeps one
//! live link to each hub its devices have rooms at, passes the devices'
//! requests on and the hub's events back, and never invents a request
//! of its own. It answers history requests itself, from what the hub
//! delivered ([`deliveries`]), under numbers of its own, and it keeps
//! push watches to itself: the hub says when someone starts talking,
//! and this server wakes its own devices. A turn's audio passes both
//! ways as it comes, under stream numbers of this server's own, and a
//! device's own audio goes straight to this server's other devices in
//! the room. The rules are in `docs/federation.md` of the protocol
//! repository.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use hermod_proto::federation::{
    Delivery, DeliveryItem, FOLLOWER_SECONDS, LinkFrame, MAX_DELIVERIES, Wake, federation_domain,
    link_audio_up,
};
use hermod_proto::keys::RoomKind;
use hermod_proto::moderation::{PacketLength, VoiceQuality};
use hermod_proto::{
    AudioDown, AudioUp, LookupProblem, MAX_FRAME, MAX_HISTORY_BATCH, MAX_HISTORY_ITEM, MAX_MESSAGE,
    MAX_NOTE, MAX_STORED_TURN, REMOTE_PROOF_SECONDS, RoomEvent, RoomRequest, valid_room,
    verify_remote_room_proof,
};
use parking_lot::Mutex;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};

use super::host::{LINK_BUDGET, LINK_IDLE, write_link};
use super::routes::Signed;
use super::voice::{VOICE_WAIT, Voice};
use super::{Federation, lookup_problem};
use crate::AppState;
use crate::db::{NewTurn, Window, hub_key};
use crate::history::{self, now};
use crate::hub::{OutTx, Outbound, out_queue};
use crate::rooms::{self, RoomConnId};

/// The first wait before a hub that could not be reached is tried again;
/// it doubles each time, up to [`MAX_REDIAL`].
const FIRST_REDIAL: Duration = Duration::from_secs(1);
const MAX_REDIAL: Duration = Duration::from_secs(60);

/// How long a link that came back stays open with no room open on it,
/// for the devices that were told to open theirs again.
const REOPEN_WAIT: Duration = Duration::from_secs(30);

/// How long a turn that ended is remembered, for what the hub still
/// says of it: that it ended, to the one who talked.
const ENDED_KEPT: Duration = Duration::from_secs(3);

/// How many turns a hub may have going beyond one for each room this
/// server's devices have open there.
const SPARE_STREAMS: usize = 16;

/// How long audio from a hub waits for the start of its turn. Audio
/// comes on the voice link and the start on the live link, so the first
/// frames of a turn can come first.
const EARLY_KEPT: Duration = Duration::from_secs(1);

/// Most frames from one hub that wait for their turn's start at once:
/// a second of audio in the shortest packets.
const MOST_EARLY: usize = 100;

/// What a talk may send in a room whose hub has not said what it
/// allows: the most there is.
const ANY_VOICE: (VoiceQuality, PacketLength) = (VoiceQuality::High, PacketLength::Ms10);

/// How long a link with no room open on it is kept. A device that
/// leaves one room and opens another at the same server right after,
/// as when a channel moves, does not find the link closing.
const IDLE_KEPT: Duration = Duration::from_secs(3);

/// What this server's devices have open at other servers, and its links
/// to them.
#[derive(Default)]
pub(crate) struct Follow {
    state: Mutex<Following>,
    /// One batch of deliveries at a time from each hub, so they are
    /// taken in order.
    taking: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// The voice message each hub is delivering in parts, by hub: the
    /// parts that came so far. A hub sends the parts of one voice message
    /// one after another, so there is at most one for each hub.
    parts: Mutex<HashMap<String, PartTurn>>,
}

/// The parts of a hub's voice message that came so far.
struct PartTurn {
    /// The room, by the name it is filed under here, and the hub's number.
    key: String,
    seq: u64,
    epoch: u64,
    note: Vec<u8>,
    frames: Vec<Vec<u8>>,
    bytes: usize,
}

#[derive(Default)]
struct Following {
    /// The rooms each device connection has open at other servers: room
    /// to hub.
    opens: HashMap<RoomConnId, HashMap<String, Arc<str>>>,
    /// The connections with each room open, by the name the room is
    /// filed under here ([`hub_key`]).
    rooms: HashMap<String, BTreeSet<RoomConnId>>,
    links: HashMap<Arc<str>, Uplink>,
    /// The device connections that hold the floor at another server.
    talking: HashMap<RoomConnId, Talking>,
    /// The floor each device connection asked another server for and
    /// has no answer about yet: the hub, and the room by the name it
    /// is filed under here. A hub's grant counts only for a connection
    /// that asked it, once.
    asked: HashMap<RoomConnId, (Arc<str>, String)>,
    /// What each open room's hub allows a talk there: the highest
    /// voice quality and the shortest voice packets, as its `opened`
    /// and `limits` said. By the name the room is filed under here.
    limits: HashMap<String, (VoiceQuality, PacketLength)>,
    /// The push watch each connection listens with, by the name the
    /// room is filed under here: not pushed to while it has the room
    /// open.
    watching: HashMap<RoomConnId, HashMap<String, String>>,
    /// The open rooms that are public channels, by the name each is
    /// filed under here: an account this server's staff keep out of
    /// public channels is put out of them.
    public: HashSet<String>,
}

/// A device's talk turn in a room another server hosts.
struct Talking {
    hub: Arc<str>,
    /// The room, by the name it is filed under here.
    key: String,
    /// This server's number for the turn's stream.
    stream: u32,
    /// How much sound the talk may send: what the hub allows in the
    /// room. The hub holds what it passes on to this; this server
    /// holds what it gives its own devices to it.
    limit: Option<Arc<crate::throttle::TalkLimit>>,
    /// The frames of the turn sent on the hub's voice link, for the
    /// hub to wait for when the turn ends ([`LinkFrame::TalkEnd`]).
    sent: u32,
}

/// A talk turn going on in a room another server hosts.
struct Stream {
    /// This server's number for it: the hub's means nothing here.
    own: u32,
    /// The room, by the name it is filed under here.
    key: String,
    /// When the hub said it ended.
    ended: Option<Instant>,
    /// What one talking device may send there, and no more.
    limit: crate::throttle::TalkLimit,
}

/// This server's link to one hub.
struct Uplink {
    /// Device-selected anchors only, scoped to a connection on this link.
    reviews: HashMap<RoomConnId, HashMap<hermod_proto::binding::Id, PendingReview>>,
    /// Only the row number waits in memory while dialing.
    control: Option<i64>,
    state: LinkState,
    /// The connections the hub has been told of.
    told: HashSet<RoomConnId>,
    /// Rooms asked for and not yet answered, as (connection, room).
    opening: HashMap<(RoomConnId, String), RoomKind>,
    /// Rooms that are open.
    open: HashSet<(RoomConnId, String)>,
    /// Rooms devices want that could not be opened: they are told when
    /// the hub answers again.
    waiting: HashSet<(RoomConnId, String)>,
    /// The turns going on there, by the hub's number for each stream.
    streams: HashMap<u32, Stream>,
    /// Audio that came before the start of its turn, and when
    /// ([`EARLY_KEPT`]).
    early: Vec<(Instant, AudioDown)>,
    /// Told when no room is open on the link, or being opened.
    idle: Arc<tokio::sync::Notify>,
    /// The voice link beside it, where audio for the hub goes.
    voice: Voice,
}

struct PendingReview {
    asked: Instant,
    attempt: hermod_proto::binding::Attempt,
    anchor: Box<hermod_proto::restart::replay::Anchor>,
    account: hermod_proto::binding::Account,
}

impl PendingReview {
    fn fresh(&self) -> bool {
        self.asked.elapsed().as_secs() < hermod_proto::binding::CHALLENGE_SECONDS as u64
    }
}

enum LinkState {
    /// Being opened for the first time: what to ask once it is.
    Dialing(Vec<Ask>),
    Up(OutTx),
    /// It could not be opened, or it broke. Tried again while anyone
    /// waits.
    Down(LookupProblem),
}

/// A device's first request, held until the link is up.
struct Ask {
    conn: RoomConnId,
    intro: LinkFrame,
    request: RoomRequest,
}

fn frame(frame: &LinkFrame) -> Outbound {
    Outbound::Text(serde_json::to_string(frame).expect("a link frame is JSON"))
}

impl Following {
    /// Passes a frame of a turn the hub started to this server's
    /// devices that have its room open, under this server's number for
    /// the turn.
    fn pass_audio(&self, state: &AppState, hub: &str, down: AudioDown) {
        let Some(stream) = self
            .links
            .get(hub)
            .and_then(|link| link.streams.get(&down.stream))
        else {
            return;
        };
        if stream.ended.is_some() || !stream.limit.fits(down.payload.len()) {
            return;
        }
        let frame = AudioDown {
            stream: stream.own,
            seq: down.seq,
            payload: down.payload,
        }
        .encode();
        let frame = bytes::Bytes::from(frame);
        if let Some(conns) = self.rooms.get(&stream.key) {
            let rooms = state.rooms.lock();
            for conn in conns {
                rooms.send_audio(*conn, &frame);
            }
        }
    }

    /// Passes on the audio that came before the start of the hub's turn
    /// `theirs`, now that its start has gone to the devices.
    fn pass_early(&mut self, state: &AppState, hub: &str, theirs: u32) {
        let Some(link) = self.links.get_mut(hub) else {
            return;
        };
        let (waited, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut link.early)
            .into_iter()
            .filter(|(at, _)| at.elapsed() < EARLY_KEPT)
            .partition(|(_, down)| down.stream == theirs);
        link.early = rest;
        for (_, down) in waited {
            self.pass_audio(state, hub, down);
        }
    }

    /// The hub `conn` has `room` open at, if it is another server.
    fn hub_of(&self, conn: RoomConnId, room: &str) -> Option<Arc<str>> {
        self.opens.get(&conn)?.get(room).cloned()
    }

    /// Takes `room` at `hub` away from `conn`.
    fn drop_open(&mut self, conn: RoomConnId, room: &str, hub: &str) {
        if let Some(opens) = self.opens.get_mut(&conn) {
            opens.remove(room);
            if opens.is_empty() {
                self.opens.remove(&conn);
            }
        }
        let key = hub_key(room, hub);
        if let Some(conns) = self.rooms.get_mut(&key) {
            conns.remove(&conn);
            if conns.is_empty() {
                self.rooms.remove(&key);
                self.public.remove(&key);
                self.limits.remove(&key);
            }
        }
        if self.talking.get(&conn).is_some_and(|t| t.key == key) {
            self.talking.remove(&conn);
        }
        if self
            .asked
            .get(&conn)
            .is_some_and(|(_, asked)| *asked == key)
        {
            self.asked.remove(&conn);
        }
        if let Some(watching) = self.watching.get_mut(&conn) {
            watching.remove(&key);
            if watching.is_empty() {
                self.watching.remove(&conn);
            }
        }
        if let Some(link) = self.links.get_mut(hub) {
            link.open.remove(&(conn, room.to_string()));
            link.opening.remove(&(conn, room.to_string()));
            link.went_idle();
        }
    }

    /// This server's number for the stream `hub` numbers `theirs`, of a
    /// turn in the room filed under `key`: a new one for a turn that
    /// starts. `None` when the hub has more turns going than it has
    /// rooms open here.
    fn own_stream(&mut self, state: &AppState, hub: &str, theirs: u32, key: String) -> Option<u32> {
        let link = self.links.get_mut(hub)?;
        link.streams
            .retain(|_, s| s.ended.is_none_or(|at| at.elapsed() < ENDED_KEPT));
        if let Some(stream) = link.streams.get_mut(&theirs) {
            stream.ended = None;
            return Some(stream.own);
        }
        // Those that ended are not counted against it, while there are
        // not too many of them either.
        let most = link.open.len() + SPARE_STREAMS;
        let going = link.streams.values().filter(|s| s.ended.is_none()).count();
        if going >= most || link.streams.len() >= most * 4 {
            return None;
        }
        let own = state.rooms.lock().new_stream();
        let (highest, shortest) = self.limits.get(&key).copied().unwrap_or(ANY_VOICE);
        link.streams.insert(
            theirs,
            Stream {
                own,
                key,
                ended: None,
                limit: crate::throttle::talk_limit(highest, shortest),
            },
        );
        Some(own)
    }
}

impl Uplink {
    /// Sends to the hub. False if the link is not up.
    fn send(&self, frame_: &LinkFrame) -> bool {
        match &self.state {
            LinkState::Up(tx) => tx.send(frame(frame_)).is_ok(),
            _ => false,
        }
    }

    fn knows(&self, conn: RoomConnId) -> bool {
        self.told.contains(&conn)
            || matches!(&self.state, LinkState::Dialing(asks) if asks.iter().any(|ask| ask.conn == conn))
    }

    /// Whether no device has a room open on the link, or is opening one.
    fn is_idle(&self) -> bool {
        self.open.is_empty() && self.opening.is_empty()
    }

    /// A room was left: a link no device has a room on is closed, unless
    /// one is opened on it soon ([`IDLE_KEPT`]).
    fn went_idle(&self) {
        if self.is_idle() {
            self.idle.notify_one();
        }
    }

    /// Closes a link no device has a room on.
    fn close_if_idle(&self) {
        if self.is_idle()
            && let LinkState::Up(tx) = &self.state
        {
            let _ = tx.send(Outbound::Close);
        }
    }
}

/// The room a request names, for those a hub takes or this server
/// answers for it.
fn room_of(request: &RoomRequest) -> Option<&str> {
    use RoomRequest as R;
    Some(match request {
        R::Group { .. } => return None,
        R::Open { room, .. }
        | R::Leave { room }
        | R::LeaveChannel { room, .. }
        | R::Close { room }
        | R::DueRefused { room, .. }
        | R::Post { room, .. }
        | R::TalkStart { room, .. }
        | R::SetPolicy { room, .. }
        | R::SetAdmins { room, .. }
        | R::CloseChannel { room, .. }
        | R::Kick { room, .. }
        | R::Nudge { room, .. }
        | R::Seen { room, .. }
        | R::SeenGet { room }
        | R::Message { room, .. }
        | R::HistoryKey { room, .. }
        | R::HistoryBundle { room, .. }
        | R::HistoryBundleBad { room, .. }
        | R::History { room, .. }
        | R::Missed { room, .. }
        | R::FetchTurn { room, .. }
        | R::Remove { room, .. }
        | R::SetRetention { room, .. }
        | R::SetWelcome { room, .. }
        | R::MoveChannel { room, .. }
        | R::CreateTicket { room, .. }
        | R::ListTickets { room, .. }
        | R::RevokeTicket { room, .. }
        | R::RevokeTickets { room, .. }
        | R::KeepGuest { room, .. }
        | R::ClearListener { room, .. }
        | R::ListChannel { room, .. }
        | R::UnlistChannel { room, .. }
        | R::AnswerJoinRequest { room, .. }
        | R::Watch { room, .. }
        | R::Unwatch { room, .. } => room,
        R::Directory { .. }
        | R::LogEntries { .. }
        | R::LogConsistency { .. }
        | R::ChannelFind { .. }
        | R::ChannelList { .. }
        | R::AskToJoin { .. }
        | R::ChannelCreate { .. }
        | R::PrivateChannelCreate { .. }
        | R::Deliver { .. }
        | R::Visibility { .. }
        | R::TalkEnd => return None,
    })
}

/// The room an event from a hub is about, for those a hub may send a
/// device. `Err` for an event a hub never sends: this server makes those
/// itself.
fn event_room(event: &RoomEvent) -> Result<Option<&str>, ()> {
    use RoomEvent as E;
    Ok(Some(match event {
        E::Group { hub: None, answer }
            if !matches!(answer.as_ref(), hermod_proto::wire::Event::Ownership { .. }) =>
        {
            return Ok(None);
        }
        E::Group { .. } => return Err(()),
        E::Opened { room, .. }
        | E::Limits { room, .. }
        | E::ChannelChanged { room, .. }
        | E::RulesOutdated { room, .. }
        | E::Banned { room, .. }
        | E::Restricted { room, .. }
        | E::ChannelSuspended { room, .. }
        | E::ChannelFull { room, .. }
        | E::TicketRefused { room, .. }
        | E::TicketCreated { room, .. }
        | E::Tickets { room, .. }
        | E::TicketsRevoked { room, .. }
        | E::Passes { room, .. }
        | E::Due { room, .. }
        | E::HistoryBundle { room, .. }
        | E::GuestEnded { room }
        | E::ListenOnly { room }
        | E::ChannelListed { room, .. }
        | E::JoinRequests { room, .. }
        | E::Kicked { room }
        | E::Joined { room, .. }
        | E::Left { room, .. }
        | E::Closed { room }
        | E::Posted { room, .. }
        | E::TalkGranted { room, .. }
        | E::Busy { room, .. }
        | E::TalkStarted { room, .. }
        | E::TalkEnded { room, .. }
        | E::Nudged { room, .. }
        | E::Seen { room, .. }
        | E::Moved { room, .. }
        | E::PrivateChannel { room }
        | E::Welcome { room, .. }
        | E::Removed { room, .. } => room,
        E::Error { room, .. } => return Ok(room.as_deref()),
        E::Ready { .. }
        | E::DirectoryEntry { .. }
        | E::LogEntries { .. }
        | E::LogConsistency { .. }
        | E::Channel { .. }
        | E::ChannelOpen { .. }
        | E::ChannelList { .. }
        | E::Asked { .. }
        | E::Delivered { .. }
        | E::Message { .. }
        | E::History { .. }
        | E::Missed { .. }
        | E::Turn { .. }
        | E::TurnStored { .. }
        | E::RetentionChanged { .. }
        | E::Unreachable { .. }
        | E::Reachable { .. }
        | E::Gap { .. } => return Err(()),
    }))
}

/// Answer locally when a group request cannot reach its selected host.
/// Never turn a transport failure into an authoritative rejection.
fn unavailable(hub: &str, digest: Option<hermod_proto::record::Digest>) -> RoomEvent {
    let mut event = rooms::turned_away(
        digest,
        "Check this device and its connection to the hosting server.".into(),
    );
    if let RoomEvent::Group { hub: source, .. } = &mut event {
        *source = Some(hub.to_owned());
    }
    event
}

/// Takes a device's room request if it is about a room another server
/// hosts, and gives it back if it is this server's to handle.
pub(crate) async fn route(
    state: &AppState,
    conn: RoomConnId,
    user_id: i64,
    challenge: &[u8],
    request: RoomRequest,
) -> Option<RoomRequest> {
    let send = |event: RoomEvent| state.rooms.lock().send(conn, &event);
    let federation = state.federation.clone();
    match request {
        RoomRequest::Group {
            hub: Some(hub),
            session,
            action,
        } if hub != state.config.domain => {
            let local = &state.config.domain;
            let digest = if let hermod_proto::wire::Request::Submit { mutation } = action.as_ref() {
                Some(mutation.digest())
            } else {
                None
            };
            let refused = || {
                send(unavailable(&hub, digest));
                None
            };
            let Some(federation) = federation else {
                return refused();
            };
            if state.db.is_local_account(user_id).await.unwrap_or(true) || !federation.allows(&hub)
            {
                return refused();
            }
            let Some(intro) = introduction(state, conn, user_id, challenge).await else {
                return refused();
            };
            let LinkFrame::Conn {
                login: Some(login), ..
            } = &intro
            else {
                return refused();
            };
            if !action.routed(&hub, local, login, session) {
                return refused();
            }
            // Remember the destination before forwarding a mutation that
            // can establish a place, including a lost consent reply.
            use hermod_proto::{binding::Operation, wire::Request};
            let record = match action.as_ref() {
                Request::ConfirmContact { agreement } => {
                    if !agreement
                        .acceptance
                        .open(&login.account.identity)
                        .is_some_and(|a| a.invitation == agreement.invitation.digest())
                    {
                        return refused();
                    }
                    true
                }
                Request::Submit { mutation } => matches!(
                    mutation.attempt.operation,
                    Operation::Create | Operation::Adopt | Operation::Join | Operation::StartOver
                ),
                _ => false,
            };
            if record {
                let known = federation
                    .follow
                    .state
                    .lock()
                    .links
                    .get(hub.as_str())
                    .is_some_and(|link| link.told.contains(&conn));
                if !known
                    || !state
                        .db
                        .remember_host(user_id, local, &login.account, &hub)
                        .await
                        .unwrap_or(false)
                {
                    return refused();
                }
            }
            if let hermod_proto::wire::Request::Bind { proof } = action.as_ref() {
                let Ok(Some(list)) = state.db.device_list(user_id).await else {
                    return refused();
                };
                if !proof.binding.current(&list) {
                    return refused();
                }
            }
            let can_dial = matches!(
                action.as_ref(),
                hermod_proto::wire::Request::Challenge { .. }
                    | hermod_proto::wire::Request::ContactIdentity { .. }
                    | hermod_proto::wire::Request::Proposer { .. }
                    | hermod_proto::wire::Request::Leave { .. }
            );
            let review = match action.as_ref() {
                Request::RestartProof { attempt, anchor } => Some(PendingReview {
                    asked: Instant::now(),
                    attempt: attempt.clone(),
                    anchor: anchor.clone(),
                    account: login.account.clone(),
                }),
                _ => None,
            };
            let request = RoomRequest::Group {
                hub: Some(hub.clone()),
                session,
                action,
            };
            let name: Arc<str> = hub.as_str().into();
            let mut following = federation.follow.state.lock();
            if !can_dial
                && !following
                    .links
                    .get(&name)
                    .is_some_and(|l| l.told.contains(&conn))
            {
                drop(following);
                return refused();
            }
            let most = state.config.limits.rooms_per_connection;
            if !following
                .links
                .get(&name)
                .is_some_and(|link| link.knows(conn))
                && following
                    .links
                    .values()
                    .filter(|link| link.knows(conn))
                    .count()
                    >= most
            {
                drop(following);
                return refused();
            }
            let link = uplink(&mut following, state, &federation, &name);
            if let Some(pending) = review {
                let reviews = link.reviews.entry(conn).or_default();
                reviews.retain(|_, r| r.fresh());
                let id = pending.attempt.attempt;
                if reviews.len() >= most && !reviews.contains_key(&id) {
                    drop(following);
                    return refused();
                }
                reviews.insert(id, pending);
            }
            match &mut link.state {
                LinkState::Dialing(asks)
                    if asks.iter().filter(|a| a.conn == conn).count() < most =>
                {
                    asks.push(Ask {
                        conn,
                        intro,
                        request,
                    });
                    return None;
                }
                LinkState::Up(tx)
                    if (link.told.contains(&conn) || tx.send(frame(&intro)).is_ok())
                        && tx
                            .send(frame(&LinkFrame::Request { conn, request }))
                            .is_ok() =>
                {
                    link.told.insert(conn);
                    return None;
                }
                _ => {}
            }
            drop(following);
            refused()
        }
        RoomRequest::Open {
            room,
            hub: Some(hub),
            at,
            auth_key,
            proof,
            watch,
            accept,
            keep,
        } if !hermod_proto::same_domain(&hub, &state.config.domain) => {
            // An account that is local to this server opens nothing at
            // another. A failed lookup refuses too.
            if state.db.is_local_account(user_id).await.unwrap_or(true) {
                send(RoomEvent::Unreachable {
                    room,
                    hub,
                    problem: LookupProblem::LocalAccount,
                });
                return None;
            }
            let Some(federation) = federation else {
                send(RoomEvent::Unreachable {
                    room,
                    hub,
                    problem: LookupProblem::NotFederating,
                });
                return None;
            };
            let wanted = Wanted {
                room,
                hub,
                at,
                auth_key,
                proof,
                watch,
                accept,
                keep,
            };
            if let Some(intro) = introduction(state, conn, user_id, challenge).await {
                open(state, &federation, conn, user_id, challenge, wanted, intro).await;
            } else {
                send(RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Check this device and sign in again.".into(),
                });
            }
            None
        }
        RoomRequest::Visibility { hidden } => {
            // Every hub it has rooms at hears it too.
            if let Some(federation) = &federation {
                let following = federation.follow.state.lock();
                for link in following.links.values().filter(|l| l.told.contains(&conn)) {
                    link.send(&LinkFrame::Request {
                        conn,
                        request: RoomRequest::Visibility { hidden },
                    });
                }
            }
            Some(RoomRequest::Visibility { hidden })
        }
        RoomRequest::TalkEnd => {
            // It names no room: it is for the hub this connection holds
            // the floor at, if it holds one there.
            if let Some(federation) = &federation {
                let mut following = federation.follow.state.lock();
                // A floor it asked a hub for and gave up on before the
                // answer came: the hub hears that too, and a grant that
                // comes later is not taken.
                let asked = following.asked.remove(&conn);
                if let Some(talk) = following.talking.remove(&conn) {
                    if let Some(link) = following.links.get(&talk.hub) {
                        link.send(&LinkFrame::TalkEnd {
                            conn,
                            frames: talk.sent,
                        });
                    }
                    return None;
                }
                if let Some((hub, _)) = asked
                    && let Some(link) = following.links.get(&hub)
                {
                    link.send(&LinkFrame::TalkEnd { conn, frames: 0 });
                }
            }
            Some(RoomRequest::TalkEnd)
        }
        request => {
            let Some(federation) = federation else {
                return Some(request);
            };
            let hub = room_of(&request)
                .and_then(|room| federation.follow.state.lock().hub_of(conn, room));
            let Some(hub) = hub else {
                // It asks for the floor in a room on this server: it
                // waits for no hub's floor any more.
                if matches!(request, RoomRequest::TalkStart { .. }) {
                    federation.follow.state.lock().asked.remove(&conn);
                }
                return Some(request);
            };
            if let RoomRequest::Open { room, .. } = &request {
                // Opened here now: it is no longer open there.
                let mut following = federation.follow.state.lock();
                if let Some(link) = following.links.get(&hub) {
                    link.send(&LinkFrame::Request {
                        conn,
                        request: RoomRequest::Leave { room: room.clone() },
                    });
                }
                following.drop_open(conn, room, &hub);
                return Some(request);
            }
            let change = rooms::submission(&request);
            if let Err(e) = for_hub(state, &federation, conn, user_id, &hub, request).await {
                tracing::error!("a request about a room on another server: {e:#}");
                send(rooms::turned_away(change, "server error".into()));
            }
            None
        }
    }
}

/// Take the device from the login, never from the proof the client
/// is asking us to forward. The host verifies that proof separately.
async fn introduction(
    state: &AppState,
    conn: RoomConnId,
    user: i64,
    challenge: &[u8],
) -> Option<LinkFrame> {
    let (account, hidden, device) = {
        let rooms = state.rooms.lock();
        (
            rooms.account(conn),
            rooms.hidden(conn),
            rooms.login_device(conn, user),
        )
    };
    let host = &state.config.domain;
    if hermod_proto::account_of_server(&account, host).as_ref() != Some(&account) {
        return None;
    }
    let login = if let Some(device) = device {
        state
            .db
            .federating_principal(user, &account, host)
            .await
            .ok()?
            .map(|account| Box::new(hermod_proto::binding::RemoteLogin { account, device }))
    } else {
        None
    };
    Some(LinkFrame::Conn {
        conn,
        account,
        login,
        challenge: challenge.to_vec(),
        hidden,
    })
}

/// Dial for durable work even if no device is online. A failed send
/// leaves the same signed request in the outbox for the next attempt.
pub(super) async fn deliver_controls(
    state: &AppState,
    federation: &Arc<Federation>,
) -> anyhow::Result<()> {
    if state.db.queue_notices(&state.config).await.is_err() {
        tracing::warn!("Could not prepare member notices.");
    }
    for (seq, hub) in state.db.waiting_controls().await? {
        if !federation.allows(&hub) {
            state.db.defer_control(seq).await?;
            continue;
        }
        if !state.db.schedule_control(seq, &hub).await? {
            continue;
        }
        let name: Arc<str> = hub.as_str().into();
        let tx = {
            let mut following = federation.follow.state.lock();
            let link = uplink(&mut following, state, federation, &name);
            if let LinkState::Up(tx) = &link.state {
                Some(tx.clone())
            } else {
                link.control.get_or_insert(seq);
                None
            }
        };
        if let Some(tx) = tx
            && super::control::send(state, &hub, seq, &tx).await.is_err()
        {
            tracing::warn!("Could not queue an account update.");
        }
    }
    Ok(())
}

fn uplink<'a>(
    following: &'a mut Following,
    state: &AppState,
    federation: &Arc<Federation>,
    hub: &Arc<str>,
) -> &'a mut Uplink {
    following.links.entry(hub.clone()).or_insert_with(|| {
        tokio::spawn(run_uplink(state.clone(), federation.clone(), hub.clone()));
        Uplink {
            reviews: HashMap::new(),
            control: None,
            state: LinkState::Dialing(Vec::new()),
            told: HashSet::new(),
            opening: HashMap::new(),
            open: HashSet::new(),
            waiting: HashSet::new(),
            streams: HashMap::new(),
            early: Vec::new(),
            idle: Arc::default(),
            voice: Voice::default(),
        }
    })
}

/// A room a device asks to open at another server.
struct Wanted {
    room: String,
    hub: String,
    at: Option<u64>,
    auth_key: Vec<u8>,
    proof: Vec<u8>,
    /// The push watch the device listens with. It stays here: the hub
    /// never learns of it.
    watch: Option<String>,
    /// What the device signed to join with a join ticket, for the hub
    /// to check and keep for a private room only. The ticket secret
    /// is sent to no server.
    accept: Option<hermod_proto::JoinAccept>,
    /// The most history the device keeps, passed on as it came.
    keep: Option<hermod_proto::Retention>,
}

/// Opens a room at another server for `conn`, or says why not.
async fn open(
    state: &AppState,
    federation: &Arc<Federation>,
    conn: RoomConnId,
    user: i64,
    challenge: &[u8],
    wanted: Wanted,
    intro: LinkFrame,
) {
    let Wanted {
        room,
        hub: named,
        at,
        auth_key,
        proof,
        watch,
        accept,
        keep,
    } = wanted;
    let send = |event: RoomEvent| state.rooms.lock().send(conn, &event);
    let refuse = |message: &str| {
        send(RoomEvent::Error {
            room: None,
            request: None,
            message: message.into(),
        })
    };
    if !valid_room(&room) {
        return refuse("Invalid conversation ID.");
    }
    let Ok(hub) = federation_domain(&named) else {
        return refuse("That is not a server's domain.");
    };
    // Checked here as the hub will: nothing that fails is passed on.
    let account = state.rooms.lock().account(conn);
    let at_now = u64::try_from(now()).unwrap_or(0);
    let proved = at.is_some_and(|at| {
        at.abs_diff(at_now) <= REMOTE_PROOF_SECONDS
            && verify_remote_room_proof(&auth_key, challenge, &room, &named, &account, at, &proof)
    });
    if !proved {
        return refuse("You do not have access to that conversation.");
    }
    let Some(kind) = RoomKind::identify(&auth_key, &room) else {
        return refuse("You do not have access to that conversation.");
    };
    let accept = accept.filter(|_| kind == RoomKind::Private);
    if !federation.allows(&hub) {
        return send(RoomEvent::Unreachable {
            room,
            hub,
            problem: LookupProblem::NotFederating,
        });
    }
    // An accepted ticket can establish a place before the device
    // submits its MLS join. Record the route before forwarding it.
    if let (
        Some(pass),
        LinkFrame::Conn {
            login: Some(login), ..
        },
    ) = (&accept, &intro)
        && hermod_proto::same_address(&pass.address, &login.account.address)
        && pass.holds(&room, &login.account.identity)
        && !state
            .db
            .remember_host(user, &state.config.domain, &login.account, &hub)
            .await
            .unwrap_or(false)
    {
        return refuse("Could not confirm this account.");
    }
    let hub: Arc<str> = hub.into();
    let mut following = federation.follow.state.lock();
    let most = state.config.limits.rooms_per_connection;
    if following.opens.get(&conn).is_some_and(|o| o.len() >= most)
        || (!following
            .links
            .get(&hub)
            .is_some_and(|link| link.knows(conn))
            && following
                .links
                .values()
                .filter(|link| link.knows(conn))
                .count()
                >= most)
    {
        return refuse("Too many conversations open.");
    }
    if let Some(watch) = watch.filter(|w| w.len() <= rooms::MAX_WATCH) {
        // Not pushed to about the room while it has it open.
        let watching = following.watching.entry(conn).or_default();
        if watching.len() < most {
            watching.insert(hub_key(&room, &hub), watch);
        }
    }
    let request = RoomRequest::Open {
        room: room.clone(),
        hub: Some(named),
        at,
        auth_key,
        proof,
        watch: None,
        accept,
        keep,
    };
    let link = uplink(&mut following, state, federation, &hub);
    let problem = match &mut link.state {
        LinkState::Dialing(asks) => {
            if asks.iter().filter(|a| a.conn == conn).count() >= most {
                return refuse("Too many conversations open.");
            }
            asks.push(Ask {
                conn,
                intro,
                request,
            });
            return;
        }
        LinkState::Up(tx) => {
            let told = link.told.contains(&conn) || tx.send(frame(&intro)).is_ok();
            if told
                && tx
                    .send(frame(&LinkFrame::Request { conn, request }))
                    .is_ok()
            {
                link.told.insert(conn);
                link.opening.insert((conn, room), kind);
                return;
            }
            // It is closing: the device is told when it is back.
            LookupProblem::Unreachable
        }
        LinkState::Down(problem) => *problem,
    };
    link.waiting.insert((conn, room.clone()));
    drop(following);
    send(RoomEvent::Unreachable {
        room,
        hub: hub.to_string(),
        problem,
    });
}

/// Handles a request about a room `conn` has open at `hub`: history and
/// push watches here, everything else passed on.
async fn for_hub(
    state: &AppState,
    federation: &Arc<Federation>,
    conn: RoomConnId,
    user_id: i64,
    hub: &Arc<str>,
    request: RoomRequest,
) -> anyhow::Result<()> {
    let db = &state.db;
    let send = |event: RoomEvent| state.rooms.lock().send(conn, &event);
    let pass = |request: RoomRequest| {
        let change = rooms::submission(&request);
        let following = federation.follow.state.lock();
        let sent = following
            .links
            .get(hub)
            .is_some_and(|link| link.send(&LinkFrame::Request { conn, request }));
        drop(following);
        if !sent {
            send(rooms::turned_away(
                change,
                format!("Could not reach {hub}. Try again later."),
            ));
        }
    };
    // What this server keeps of the room for this person.
    let window = |voice: bool| async move {
        if !state.throttle.history(user_id) {
            state.rooms.lock().send(
                conn,
                &RoomEvent::Error {
                    room: None,
                    request: None,
                    message: "Too many history requests. Wait a minute.".into(),
                },
            );
            return anyhow::Ok(None);
        }
        Ok(Some(voice))
    };
    let kept = |key: String, voice: bool| async move {
        let retention = history::retention(state, &key, None).await?;
        let keep = history::person(retention, state.db.keep(user_id).await?);
        anyhow::Ok(if voice {
            Window::voice(keep, now())
        } else {
            Window::text(keep, now())
        })
    };
    match request {
        RoomRequest::History { room, after, limit } => {
            if window(false).await?.is_none() {
                return Ok(());
            }
            let key = hub_key(&room, hub);
            let window = kept(key.clone(), false).await?;
            let limit = limit.clamp(1, MAX_HISTORY_BATCH);
            let (messages, more) = db.history(&key, after, limit, window).await?;
            send(RoomEvent::History {
                room,
                messages,
                more,
            });
        }
        RoomRequest::Missed { room, after } => {
            if window(true).await?.is_none() {
                return Ok(());
            }
            let key = hub_key(&room, hub);
            let window = kept(key.clone(), true).await?;
            let (turns, more) = db.missed(&key, after, MAX_HISTORY_BATCH, window).await?;
            send(RoomEvent::Missed { room, turns, more });
        }
        RoomRequest::FetchTurn { room, seq } => {
            if window(true).await?.is_none() {
                return Ok(());
            }
            let key = hub_key(&room, hub);
            let window = kept(key.clone(), true).await?;
            match db.turn(&key, seq, window).await? {
                Some(turn) => {
                    for part in history::turn_answer(&room, &turn) {
                        send(part);
                    }
                }
                None => send(RoomEvent::Removed { room, seq }),
            }
        }
        // Push watches are this server's alone: the hub says when
        // someone starts talking, and this server pushes.
        RoomRequest::Watch {
            room,
            watch,
            endpoint,
            p256dh,
            auth,
        } => match rooms::checked_watch(state, user_id, &watch, &endpoint, &p256dh, &auth) {
            Ok((p256dh, auth)) => {
                if db
                    .watch_hub_room(&room, hub, &watch, &endpoint, (&p256dh, &auth))
                    .await?
                {
                    // Set while listening: no pushes until it leaves.
                    let mut following = federation.follow.state.lock();
                    if following.hub_of(conn, &room).is_some() {
                        following
                            .watching
                            .entry(conn)
                            .or_default()
                            .insert(hub_key(&room, hub), watch);
                    }
                } else {
                    send(RoomEvent::Error {
                        room: None,
                        request: None,
                        message: rooms::NO_MORE_WATCHES.into(),
                    });
                }
            }
            Err(message) => send(RoomEvent::Error {
                room: None,
                request: None,
                message,
            }),
        },
        RoomRequest::Unwatch { room, watch } => {
            let key = hub_key(&room, hub);
            db.unwatch(&key, &watch).await?;
            let mut following = federation.follow.state.lock();
            if let Some(watching) = following.watching.get_mut(&conn) {
                watching.remove(&key);
            }
        }
        RoomRequest::Remove {
            room,
            seq,
            admin,
            token,
        } => {
            // The hub knows the item by its own number.
            match db.hub_seq_of(&hub_key(&room, hub), seq).await? {
                Some(hub_seq) => pass(RoomRequest::Remove {
                    room,
                    seq: hub_seq,
                    admin,
                    token,
                }),
                None => send(RoomEvent::Removed { room, seq }),
            }
        }
        RoomRequest::Leave { room } => {
            pass(RoomRequest::Leave { room: room.clone() });
            federation.follow.state.lock().drop_open(conn, &room, hub);
        }
        // The account leaves the channel for good: its server there
        // forgets the membership. Here the room closes as for `leave`.
        RoomRequest::LeaveChannel { room } => {
            pass(RoomRequest::LeaveChannel { room: room.clone() });
            federation.follow.state.lock().drop_open(conn, &room, hub);
        }
        RoomRequest::TalkStart {
            ref room, quality, ..
        } => {
            let key = hub_key(room, hub);
            // Above what the hub allows: refused here as there, and
            // nothing waits for the voice link.
            let highest = federation
                .follow
                .state
                .lock()
                .limits
                .get(&key)
                .map(|(highest, _)| *highest);
            if let Some(highest) = highest
                && quality > highest
            {
                send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("talk_start".into()),
                    message: format!(
                        "That voice quality is above the highest allowed here: {}.",
                        highest.name()
                    ),
                });
                return Ok(());
            }
            // Audio crosses on the voice link only: with none, nobody
            // there would hear a word.
            let voice = federation
                .follow
                .state
                .lock()
                .links
                .get(hub)
                .map(|link| link.voice.clone());
            let up = match voice {
                Some(voice) => voice.wait_up(VOICE_WAIT).await,
                None => false,
            };
            if up {
                // Noted before it is sent: the hub's grant counts only
                // for a connection that asked.
                federation
                    .follow
                    .state
                    .lock()
                    .asked
                    .insert(conn, (hub.clone(), key));
                pass(request);
            } else {
                send(RoomEvent::Error {
                    room: Some(room.clone()),
                    request: Some("talk_start".into()),
                    message: format!("Cannot talk: the voice link to {hub} is not open."),
                });
            }
        }
        request => pass(request),
    }
    Ok(())
}

impl Federation {
    /// A device's connection closed: the hubs it had rooms at are told,
    /// and nothing more is passed to it.
    pub(crate) fn left(&self, conn: RoomConnId) {
        let mut following = self.follow.state.lock();
        following.talking.remove(&conn);
        following.asked.remove(&conn);
        following.watching.remove(&conn);
        if let Some(opens) = following.opens.remove(&conn) {
            for (room, hub) in opens {
                let key = hub_key(&room, &hub);
                if let Some(conns) = following.rooms.get_mut(&key) {
                    conns.remove(&conn);
                    if conns.is_empty() {
                        following.rooms.remove(&key);
                        following.limits.remove(&key);
                    }
                }
            }
        }
        for link in following.links.values_mut() {
            link.open.retain(|(c, _)| *c != conn);
            link.opening.retain(|(c, _), _| *c != conn);
            link.waiting.retain(|(c, _)| *c != conn);
            if let LinkState::Dialing(asks) = &mut link.state {
                asks.retain(|ask| ask.conn != conn);
            }
            link.reviews.remove(&conn);
            if link.told.remove(&conn) {
                link.send(&LinkFrame::Gone { conn });
            }
            link.went_idle();
        }
    }

    /// Closes the links to servers this one no longer talks to; their
    /// rooms are closed for the devices that had them open.
    pub(crate) fn drop_refused_hubs(&self) {
        let policy = self.policy.read();
        let following = self.follow.state.lock();
        for (hub, link) in &following.links {
            if !policy.allows(hub)
                && let LinkState::Up(tx) = &link.state
            {
                let _ = tx.send(Outbound::Close);
            }
        }
    }

    /// Tells every hub this server's people have rooms at that it is
    /// back, so what waits for it comes now, and forgets rooms nobody
    /// here opened for a long time.
    pub(crate) async fn start_following(self: &Arc<Self>) {
        let hubs = match self.db.hubs().await {
            Ok(hubs) => hubs,
            Err(e) => return tracing::warn!("reading the servers that host rooms: {e:#}"),
        };
        for hub in hubs {
            if !self.allows(&hub) {
                continue;
            }
            let federation = self.clone();
            tokio::spawn(async move {
                let Ok(through) = federation.db.delivered_through(&hub).await else {
                    return;
                };
                let body = hermod_proto::federation::DeliveriesAnswer { through };
                let said: Result<serde_json::Value, _> =
                    federation.post(&hub, "/since", &body).await;
                if let Err(e) = said {
                    tracing::debug!(peer = %hub, "could not ask another server for what waits: {e}");
                }
            });
        }
    }

    /// Forgets rooms at other servers that nobody here opened for a long
    /// time and of which nothing is kept any more, and old gaps.
    pub(crate) async fn tidy_following(&self) {
        let before = now() - FOLLOWER_SECONDS;
        let tidied = async {
            for (room, hub) in self.db.stale_hub_rooms(before).await? {
                self.db.forget_hub_room(&room, &hub).await?;
            }
            self.db.tidy_hub_gaps(before).await
        };
        if let Err(e) = tidied.await {
            tracing::warn!("tidying rooms on other servers: {e:#}");
        }
    }

    /// Takes a device's audio frame if its connection holds the floor
    /// in a room another server hosts: it goes to the hub, and straight
    /// to this server's other devices in the room, which do not wait
    /// for the hub. False if the frame is not for another server.
    ///
    /// Audio goes on the hub's voice link and nowhere else: with none,
    /// the hub hears nothing, and the device was refused the floor.
    pub(crate) fn audio(&self, state: &AppState, conn: RoomConnId, bytes: &[u8]) -> bool {
        let mut following = self.follow.state.lock();
        let Some(talk) = following.talking.get(&conn) else {
            return false;
        };
        let Ok(up) = AudioUp::decode(bytes) else {
            return true;
        };
        // More than the hub allows in the room: dropped here, before
        // this server's own devices get it. The hub drops it too.
        if talk
            .limit
            .as_ref()
            .is_some_and(|limit| !limit.fits(up.payload.len()))
        {
            return true;
        }
        let sent = following
            .links
            .get(&talk.hub)
            .is_some_and(|link| link.voice.send(link_audio_up(conn, bytes).into()));
        let frame = AudioDown {
            stream: talk.stream,
            seq: up.seq,
            payload: up.payload,
        }
        .encode();
        let frame = bytes::Bytes::from(frame);
        if let Some(conns) = following.rooms.get(&talk.key) {
            let rooms = state.rooms.lock();
            for other in conns.iter().filter(|c| **c != conn) {
                rooms.send_audio(*other, &frame);
            }
        }
        if sent && let Some(talk) = following.talking.get_mut(&conn) {
            talk.sent = talk.sent.saturating_add(1);
        }
        true
    }

    /// Passes an audio frame from `hub` to this server's devices in the
    /// room its turn is in, under this server's number for the stream.
    pub(super) fn heard(&self, state: &AppState, hub: &str, bytes: &[u8]) {
        let Ok(down) = AudioDown::decode(bytes) else {
            return;
        };
        let mut following = self.follow.state.lock();
        let Some(link) = following.links.get_mut(hub) else {
            return;
        };
        if !link.streams.contains_key(&down.stream) {
            // Its turn's start is still on its way: it waits a moment.
            link.early.retain(|(at, _)| at.elapsed() < EARLY_KEPT);
            if link.early.len() < MOST_EARLY {
                link.early.push((Instant::now(), down));
            }
            return;
        }
        following.pass_audio(state, hub, down);
    }

    /// `hub` says someone started talking in `room`, which it hosts:
    /// this server's devices that watch the room and do not have it
    /// open are pushed to.
    pub(crate) async fn woken(
        &self,
        state: &AppState,
        hub: &str,
        room: &str,
    ) -> anyhow::Result<()> {
        if !valid_room(room)
            || !state
                .db
                .is_hub_room(room, hub, now() - FOLLOWER_SECONDS)
                .await?
        {
            return Ok(());
        }
        // Each device is woken at most once a while about the hub's rooms
        // ([`crate::push::HUB_WAKE_GAP`]), whatever the hub asks.
        let key = hub_key(room, hub);
        let listening: HashSet<String> = {
            let following = self.follow.state.lock();
            following
                .rooms
                .get(&key)
                .into_iter()
                .flatten()
                .filter_map(|conn| following.watching.get(conn)?.get(&key).cloned())
                .collect()
        };
        tokio::spawn(crate::push::talk_in(
            state.clone(),
            Some(hub.to_string()),
            key,
            room.to_string(),
            listening,
        ));
        Ok(())
    }
}

/// `POST /s2s/1/wake`: someone started talking in a room the sender
/// hosts.
pub(crate) async fn wake(State(state): State<AppState>, signed: Signed) -> Response {
    let wake: Wake = match signed.json() {
        Ok(wake) => wake,
        Err(refused) => return refused,
    };
    let Some(federation) = state.federation.clone() else {
        return http::StatusCode::NOT_FOUND.into_response();
    };
    if let Err(e) = federation.woken(&state, &signed.origin, &wake.room).await {
        tracing::error!("waking devices about a room on another server: {e:#}");
        return http::StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    axum::Json(serde_json::json!({})).into_response()
}

/// Keeps this server's link to `hub`: opens it, serves it, and opens it
/// again when it breaks, for as long as a device wants a room there.
async fn run_uplink(state: AppState, federation: Arc<Federation>, hub: Arc<str>) {
    let stopping = state.stop.stopping.clone();
    let mut waits = super::pauses(FIRST_REDIAL, MAX_REDIAL);
    loop {
        let dialed = tokio::select! {
            dialed = federation.open_link(&hub) => dialed,
            _ = stopping.cancelled() => return,
        };
        let problem = match dialed {
            Ok(upgraded) => {
                waits = super::pauses(FIRST_REDIAL, MAX_REDIAL);
                let config = WebSocketConfig::default()
                    .max_message_size(Some(MAX_FRAME))
                    .max_frame_size(Some(MAX_FRAME));
                let socket =
                    WebSocketStream::from_raw_socket(upgraded, Role::Client, Some(config)).await;
                if serve_uplink(&state, &federation, &hub, socket).await {
                    // Over a limit: not at once again.
                    waits = super::pauses(MAX_REDIAL, MAX_REDIAL);
                }
                LookupProblem::Unreachable
            }
            Err(e) => {
                tracing::debug!(peer = %hub, "could not open a link to another server: {e}");
                lookup_problem(&e)
            }
        };
        // Whoever had a room there, or asked for one, is told, and told
        // again when the hub is back.
        let mut told: Vec<(RoomConnId, String)> = Vec::new();
        let mut failed = Vec::new();
        {
            let mut following = federation.follow.state.lock();
            let Some(link) = following.links.get_mut(&hub) else {
                return;
            };
            if let LinkState::Dialing(asks) = &mut link.state {
                for ask in asks.drain(..) {
                    if let RoomRequest::Open { room, .. } = ask.request {
                        told.push((ask.conn, room));
                    } else {
                        failed.push((ask.conn, unavailable(&hub, rooms::submission(&ask.request))));
                    }
                }
            }
            told.extend(link.opening.drain().map(|(pair, _)| pair));
            let open: Vec<(RoomConnId, String)> = link.open.drain().collect();
            link.reviews.clear();
            link.told.clear();
            link.streams.clear();
            link.state = LinkState::Down(problem);
            link.waiting.extend(told.iter().cloned());
            link.waiting.extend(open.iter().cloned());
            for (conn, room) in &open {
                following.drop_open(*conn, room, &hub);
            }
            following.talking.retain(|_, talk| talk.hub != hub);
            following.asked.retain(|_, (asked, _)| *asked != hub);
            told.extend(open);
        }
        {
            let rooms = state.rooms.lock();
            for (conn, event) in failed {
                rooms.send(conn, &event);
            }
            for (conn, room) in told {
                rooms.send(
                    conn,
                    &RoomEvent::Unreachable {
                        room,
                        hub: hub.to_string(),
                        problem,
                    },
                );
            }
        }
        {
            // Nobody waits any more: the link is not kept.
            let mut following = federation.follow.state.lock();
            let connected = state.rooms.lock();
            let Some(link) = following.links.get_mut(&hub) else {
                return;
            };
            link.waiting
                .retain(|(conn, _)| connected.user_id(*conn).is_some());
            if link.waiting.is_empty() {
                following.links.remove(&hub);
                return;
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(waits.next().unwrap_or(MAX_REDIAL)) => {}
            _ = stopping.cancelled() => return,
        }
    }
}

/// A hub whose deliveries were not taken this often in
/// [`HUB_STRIKE_WINDOW`], for being over the byte limit, loses the link.
/// One that waits as it should before sending again comes nowhere near.
const HUB_STRIKES: u32 = 20;
const HUB_STRIKE_WINDOW: Duration = Duration::from_secs(60);

/// Why a link to a hub is closed when the hub sends more over it than
/// this server takes from one server.
const OVER_EVENTS: &str = "it sent more room events than hub_events_per_second allows";
const OVER_BYTES: &str = "it sent more than hub_kilobytes_per_second allows";
const OVER_TREES: &str = "it sent more trees than tree_kilobytes_per_second allows";

/// Serves an open link to `hub` until it closes. True if this server
/// closed it because the hub sent more than its limits allow.
async fn serve_uplink<S>(
    state: &AppState,
    federation: &Arc<Federation>,
    hub: &Arc<str>,
    socket: WebSocketStream<S>,
) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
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
    let (idle, voice, control) = {
        // What was asked while it opened goes now; whoever was told the
        // hub could not be reached opens again.
        let mut following = federation.follow.state.lock();
        let Some(link) = following.links.get_mut(hub) else {
            return false;
        };
        // Being opened from now, so a device that opens a room or asks
        // to talk at once waits for it.
        let voice = link.voice.clone();
        voice.opening();
        let asks = match std::mem::replace(&mut link.state, LinkState::Up(tx.clone())) {
            LinkState::Dialing(asks) => asks,
            _ => Vec::new(),
        };
        for ask in asks {
            if link.told.insert(ask.conn) {
                let _ = tx.send(frame(&ask.intro));
            }
            if let RoomRequest::Open { room, auth_key, .. } = &ask.request {
                let Some(kind) = RoomKind::identify(auth_key, room) else {
                    continue;
                };
                link.opening.insert((ask.conn, room.clone()), kind);
            }
            let _ = tx.send(frame(&LinkFrame::Request {
                conn: ask.conn,
                request: ask.request,
            }));
        }
        let waiting: Vec<(RoomConnId, String)> = link.waiting.drain().collect();
        let rooms = state.rooms.lock();
        for (conn, room) in waiting {
            rooms.send(conn, &RoomEvent::Reachable { room });
        }
        (link.idle.clone(), voice, link.control.take())
    };
    tracing::info!(peer = %hub, "opened a link to another server");
    if let Some(seq) = control
        && super::control::send(state, hub, seq, &tx).await.is_err()
    {
        tracing::warn!("Could not send a pending account update.");
    }
    // The voice link lives as long as this one.
    let voice_task = tokio::spawn(super::voice::run(
        state.clone(),
        federation.clone(),
        hub.clone(),
        voice.clone(),
    ));
    // Devices told the hub is back get a while to open their rooms
    // again; a link nobody uses by then is closed.
    let unused = tokio::time::sleep(REOPEN_WAIT);
    tokio::pin!(unused);
    let mut writer_done = false;
    let hub_name = hub.to_string();
    // Deliveries not taken for being over the byte limit.
    let strikes = super::Strikes::new(HUB_STRIKES, HUB_STRIKE_WINDOW);
    let why = loop {
        let msg = tokio::select! {
            msg = tokio::time::timeout(LINK_IDLE, stream.next()) => msg,
            _ = &mut unused, if !unused.is_elapsed() => {
                if let Some(link) = federation.follow.state.lock().links.get(hub) {
                    link.close_if_idle();
                }
                continue;
            }
            _ = idle.notified() => {
                // Closed in a moment, if nothing is opened on it by then.
                unused
                    .as_mut()
                    .reset(tokio::time::Instant::now() + IDLE_KEPT);
                continue;
            }
            _ = &mut writer => {
                writer_done = true;
                break "its queue closed";
            }
            _ = stopping.cancelled() => break "this server is stopping",
        };
        let text = match msg {
            Err(_) => break "it went quiet",
            Ok(None | Some(Err(_)) | Some(Ok(Message::Close(_)))) => break "it closed",
            Ok(Some(Ok(Message::Text(text)))) => text,
            // Audio comes on the voice link, never here.
            Ok(Some(Ok(Message::Binary(_)))) => break "it sent audio on the live link",
            Ok(Some(Ok(_))) => continue,
        };
        if !federation.allows(hub) {
            break "this server no longer talks to it";
        }
        let Ok(frame_) = serde_json::from_str::<LinkFrame>(text.as_str()) else {
            break "it sent what could not be read";
        };
        // What one hub may send, whatever it is; a group's ratchet tree
        // for a device that joins it apart, as one near the largest is
        // several megabytes, and not as a room event.
        let bytes = u32::try_from(text.len()).unwrap_or(u32::MAX);
        let tree = matches!(&frame_,LinkFrame::Events{
            event:RoomEvent::Group {hub:None, answer},..
        } if matches!(answer.as_ref(),hermod_proto::wire::Event::Part{part} if part.manifest.object==hermod_proto::objects::Object::PublicTree));
        let limit = if tree {
            &federation.limits.hub_tree_bytes
        } else {
            &federation.limits.hub_bytes
        };
        let over = limit.check(&hub_name, bytes, false).is_err();
        let taken = match frame_ {
            // What a room keeps waits at the hub, which sends it again:
            // nothing is lost by not taking it now. A hub that goes on
            // sending regardless loses the link.
            LinkFrame::Deliver { .. } if over => {
                federation.count(hub, |t| t.refused += 1);
                if strikes.strike() {
                    break OVER_BYTES;
                }
                state.db.delivered_through(hub).await.map(|through| {
                    let _ = tx.send(frame(&LinkFrame::Delivered { through }));
                })
            }
            // A room event cannot be left out: this server's people
            // would see another conversation than everyone else.
            _ if over && tree => break OVER_TREES,
            _ if over => break OVER_BYTES,
            LinkFrame::Events { to, event } => {
                if !tree
                    && federation
                        .limits
                        .hub_events
                        .check(&hub_name, 1, false)
                        .is_err()
                {
                    break OVER_EVENTS;
                }
                pass_event(state, federation, hub, to, event).await
            }
            LinkFrame::Deliver { deliveries: sent } => {
                if sent.len() > MAX_DELIVERIES {
                    break "it sent too much at once";
                }
                deliveries(state, hub, sent).await.map(|through| {
                    let _ = tx.send(frame(&LinkFrame::Delivered { through }));
                })
            }
            LinkFrame::ControlReceipt { receipt } => {
                let Ok(keys) = federation.verified_history(hub).await else {
                    break "cannot verify receipt";
                };
                // A delayed receipt can name an already superseded list.
                state
                    .db
                    .confirm_control(&state.config.domain, hub, &keys, &receipt)
                    .await
                    .map(|_| ())
            }
            LinkFrame::Wake { room } => federation.woken(state, hub, &room).await,
            _ => break "it sent what only a follower sends",
        };
        if let Err(e) = taken {
            tracing::error!("taking what another server sent: {e:#}");
            break "the database failed";
        }
    };
    let over = why == OVER_EVENTS || why == OVER_BYTES || why == OVER_TREES;
    if over {
        // Dropping part of what a room sends would leave this server's
        // people with another conversation than everyone else: the
        // link is closed, and opened again after a wait.
        federation.count(hub, |t| t.refused += 1);
        tracing::warn!(
            peer = %hub,
            why,
            "closed the link to a server that hosts conversations; trying again in a minute"
        );
    } else {
        tracing::info!(peer = %hub, why, "the link to another server closed");
    }
    voice_task.abort();
    voice.close(b"bye");
    if !writer_done {
        // What is queued goes out first.
        let _ = tx.send(Outbound::Close);
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut writer).await;
        writer.abort();
    }
    over
}

/// Passes an event from `hub` to those of the connections it names that
/// have its room open there.
async fn pass_event(
    state: &AppState,
    federation: &Arc<Federation>,
    hub: &Arc<str>,
    to: Vec<u64>,
    event: RoomEvent,
) -> anyhow::Result<()> {
    let db = &state.db;
    // A hub does not send what this server makes itself.
    let Ok(room) = event_room(&event) else {
        return Ok(());
    };
    let room = room.map(str::to_string);
    let follow = &federation.follow;
    let mut event = event;
    if let RoomEvent::Group {
        hub: source,
        answer,
    } = &mut event
    {
        if let hermod_proto::wire::Event::Challenge { challenge } = answer.as_ref()
            && (challenge.hub != hub.as_ref() || challenge.home != state.config.domain)
        {
            return Ok(());
        }
        if let hermod_proto::wire::Event::RestartProof { headers, recipient } = answer.as_ref() {
            let [conn] = to.as_slice() else { return Ok(()) };
            let Some(start) = headers.request.open(&headers.starter.key) else {
                return Ok(());
            };
            let pending = follow
                .state
                .lock()
                .links
                .get_mut(hub)
                .and_then(|link| link.reviews.get_mut(conn))
                .and_then(|reviews| reviews.remove(&start.create.attempt.attempt));
            let Some(review) = pending.filter(PendingReview::fresh) else {
                return Ok(());
            };
            let Ok(keys) = federation.verified_history(hub).await else {
                return Ok(());
            };
            let at = now();
            let Some(place) = keys
                .iter()
                .filter(|k| k.valid_at(at))
                .find_map(|k| recipient.open(&k.key))
            else {
                return Ok(());
            };
            if place.account != review.account
                || !review
                    .anchor
                    .verify(hub, &review.attempt, headers, &keys, at)
                || !keys.iter().any(|k| {
                    headers
                        .state
                        .open(&k.key)
                        .is_some_and(|s| s.authority == place.authority)
                })
            {
                return Ok(());
            }
        }
        // An active public snapshot or a new creation ends this
        // authenticated host's right to ask about the old generation.
        match answer.as_ref() {
            hermod_proto::wire::Event::Snapshot { position, .. } if position.group.valid() => {
                db.finish_prior_follow(&position.group.room, hub).await?;
            }
            hermod_proto::wire::Event::Preparation {
                room, frozen: None, ..
            } => {
                db.finish_prior_follow(room, hub).await?;
            }
            hermod_proto::wire::Event::Status { status }
                if status.attempt.operation == hermod_proto::binding::Operation::Adopt
                    && matches!(
                        status.outcome,
                        hermod_proto::proposed::Outcome::Committed
                            | hermod_proto::proposed::Outcome::Accepted
                    )
                    && status.answers(&status.attempt, status.submission) =>
            {
                db.finish_prior_follow(&status.current.group.room, hub)
                    .await?;
            }
            _ => {}
        }
        *source = Some(hub.to_string());
    }
    match event {
        RoomEvent::Opened {
            room,
            sub,
            exists,
            others,
            talk_limit,
            quality,
            packet_ms,
            channel,
            retention,
            ticket,
            accept,
            ..
        } => {
            let key = hub_key(&room, hub);
            // A device told a room is open hears what is said in it: a
            // voice link that is still being opened is waited for. One
            // that failed is not: the room is as open without it.
            let voice = follow
                .state
                .lock()
                .links
                .get(hub)
                .map(|link| link.voice.clone());
            if let Some(voice) = voice {
                voice.wait_up(VOICE_WAIT).await;
            }
            for conn in to {
                // Only what was asked for.
                let Some(kind) = follow
                    .state
                    .lock()
                    .links
                    .get_mut(hub)
                    .and_then(|link| link.opening.remove(&(conn, room.clone())))
                else {
                    continue;
                };
                let public = kind == RoomKind::Public;
                // This server holds its own people to a channel's rules
                // too: the hub is not taken at its word that someone the
                // signed rules ban may come in.
                let account = state.rooms.lock().account(conn);
                if channel
                    .as_ref()
                    .and_then(|c| rooms::server_rules(c, &room))
                    .is_some_and(|rules| !rules.allows(&account))
                {
                    let following = follow.state.lock();
                    if let Some(link) = following.links.get(hub) {
                        link.send(&LinkFrame::Request {
                            conn,
                            request: RoomRequest::Leave { room: room.clone() },
                        });
                        link.went_idle();
                    }
                    drop(following);
                    state.rooms.lock().send(
                        conn,
                        &RoomEvent::Banned {
                            room: room.clone(),
                            state: channel.clone(),
                        },
                    );
                    continue;
                }
                // The device's proof determines the kind. Withholding
                // the channel or changing its policy cannot change it.
                let user_id = state.rooms.lock().user_of(conn);
                if public && user_id.is_some_and(|id| id > 0) && {
                    let id = user_id.unwrap_or_default();
                    db.is_restricted(id).await?
                } {
                    let following = follow.state.lock();
                    if let Some(link) = following.links.get(hub) {
                        link.send(&LinkFrame::Request {
                            conn,
                            request: RoomRequest::Leave { room: room.clone() },
                        });
                        link.went_idle();
                    }
                    drop(following);
                    state.rooms.lock().send(
                        conn,
                        &RoomEvent::Restricted {
                            room: room.clone(),
                            server: state.config.domain.clone(),
                        },
                    );
                    continue;
                }
                if public {
                    follow.state.lock().public.insert(key.clone());
                }
                db.opened_hub_room(&room, hub, now()).await?;
                // No more is kept here than the hub keeps, and no more
                // than this server's own settings say.
                db.set_hub_retention(&key, retention).await?;
                let kept = history::retention(state, &key, None).await?;
                let last = db.last_seq(&key).await?;
                let gaps = db.hub_gaps(&room, hub, now() - FOLLOWER_SECONDS).await?;
                {
                    let mut following = follow.state.lock();
                    let rooms = state.rooms.lock();
                    if rooms.user_id(conn).is_none() {
                        // It closed meanwhile.
                        continue;
                    }
                    let Some(link) = following.links.get_mut(hub) else {
                        continue;
                    };
                    link.open.insert((conn, room.clone()));
                    following
                        .opens
                        .entry(conn)
                        .or_default()
                        .insert(room.clone(), hub.clone());
                    following.rooms.entry(key.clone()).or_default().insert(conn);
                    following.limits.insert(key.clone(), (quality, packet_ms));
                    rooms.send(
                        conn,
                        &RoomEvent::Opened {
                            room: room.clone(),
                            sub,
                            exists,
                            others: others.clone(),
                            talk_limit,
                            quality,
                            packet_ms,
                            channel: channel.clone(),
                            retention: kept,
                            last,
                            ticket: ticket.clone().filter(|_| !public),
                            accept: accept.clone().filter(|_| !public),
                        },
                    );
                    for (from, to) in gaps {
                        rooms.send(
                            conn,
                            &RoomEvent::Gap {
                                room: room.clone(),
                                hub: hub.to_string(),
                                from,
                                to,
                            },
                        );
                    }
                }
                // What keeps an account out is written down before the
                // open rooms are looked through for it. This room was
                // not among them until now, so it is looked at once
                // more: an account made local to this server, or kept
                // out of public channels, while the hub answered.
                let Some(id) = user_id.filter(|id| *id > 0) else {
                    continue;
                };
                let out = if db.local_account(id).await?.0 {
                    Some(RoomEvent::Unreachable {
                        room: room.clone(),
                        hub: hub.to_string(),
                        problem: LookupProblem::LocalAccount,
                    })
                } else if public && db.is_restricted(id).await? {
                    Some(RoomEvent::Restricted {
                        room: room.clone(),
                        server: state.config.domain.clone(),
                    })
                } else {
                    None
                };
                if let Some(event) = out {
                    let watch = {
                        let mut following = follow.state.lock();
                        if let Some(link) = following.links.get(hub) {
                            link.send(&LinkFrame::Request {
                                conn,
                                request: RoomRequest::Leave { room: room.clone() },
                            });
                        }
                        let watch = following
                            .watching
                            .get(&conn)
                            .and_then(|w| w.get(&key))
                            .cloned();
                        following.drop_open(conn, &room, hub);
                        watch
                    };
                    state.rooms.lock().send(conn, &event);
                    if let Some(watch) = watch {
                        db.unwatch(&key, &watch).await?;
                    }
                }
            }
        }
        RoomEvent::Removed { room, seq } => {
            // Deleted before it could be fetched: named by this server's
            // number, if it is kept here.
            if let Some(own) = db.seq_of_hub_item(&hub_key(&room, hub), seq).await? {
                let following = follow.state.lock();
                let rooms = state.rooms.lock();
                for conn in to {
                    if following.hub_of(conn, &room).as_ref() == Some(hub) {
                        rooms.send(
                            conn,
                            &RoomEvent::Removed {
                                room: room.clone(),
                                seq: own,
                            },
                        );
                    }
                }
            }
        }
        mut event => {
            // A hub speaks for its own staff only: whatever it wrote,
            // the device is told it was that server's.
            if let RoomEvent::Restricted { server, .. }
            | RoomEvent::ChannelSuspended { server, .. } = &mut event
            {
                *server = hub.to_string();
            }
            let out = matches!(
                event,
                RoomEvent::Banned { .. }
                    | RoomEvent::Restricted { .. }
                    | RoomEvent::ChannelSuspended { .. }
                    | RoomEvent::ChannelFull { .. }
                    | RoomEvent::TicketRefused { .. }
                    | RoomEvent::GuestEnded { .. }
                    | RoomEvent::Kicked { .. }
                    | RoomEvent::Closed { .. }
            );
            let banned = matches!(
                event,
                RoomEvent::Banned { .. } | RoomEvent::Restricted { .. }
            );
            // New rules for a channel: this server puts out those of its
            // own people they ban, whatever the hub does.
            let rules = match &event {
                RoomEvent::ChannelChanged { room, state, .. } => rooms::server_rules(state, room),
                _ => None,
            };
            // The watches of those banned: they are not woken about the
            // room any more.
            let mut unwatch: Vec<(String, String)> = Vec::new();
            {
                let mut following = follow.state.lock();
                // A turn's stream has a number of this server's own.
                let mut granted = None;
                // The hub's number for a turn that starts, whose early
                // audio goes once the devices are told.
                let mut started = None;
                match &mut event {
                    RoomEvent::TalkGranted { room, stream } => {
                        let key = hub_key(room, hub);
                        let Some(own) = following.own_stream(state, hub, *stream, key.clone())
                        else {
                            return Ok(());
                        };
                        *stream = own;
                        granted = Some(key);
                    }
                    RoomEvent::TalkStarted { room, stream, .. } => {
                        let key = hub_key(room, hub);
                        let Some(own) = following.own_stream(state, hub, *stream, key) else {
                            return Ok(());
                        };
                        started = Some(*stream);
                        *stream = own;
                    }
                    RoomEvent::Limits {
                        room,
                        quality,
                        packet_ms,
                        ..
                    } => {
                        let key = hub_key(room, hub);
                        if let Some(limits) = following.limits.get_mut(&key) {
                            *limits = (*quality, *packet_ms);
                        }
                    }
                    RoomEvent::TalkEnded { stream, .. } => {
                        // Kept a while: the one who talked may be told
                        // after the others.
                        let Some(ended) = following
                            .links
                            .get_mut(hub)
                            .and_then(|link| link.streams.get_mut(stream))
                        else {
                            return Ok(());
                        };
                        ended.ended.get_or_insert_with(Instant::now);
                        let own = ended.own;
                        following
                            .talking
                            .retain(|_, talk| !(talk.hub == *hub && talk.stream == own));
                        *stream = own;
                    }
                    _ => {}
                }
                for conn in to {
                    let known = following.links.get(hub).is_some_and(|link| {
                        link.told.contains(&conn)
                            && room.as_ref().is_none_or(|room| {
                                let pair = (conn, room.clone());
                                link.open.contains(&pair) || link.opening.contains_key(&pair)
                            })
                    });
                    if !known {
                        continue;
                    }
                    // Only a refusal for the requested floor settles it.
                    let refused = match &event {
                        RoomEvent::Busy { room, .. } | RoomEvent::ListenOnly { room } => Some(room),
                        RoomEvent::Error {
                            room: Some(room),
                            request: Some(action),
                            ..
                        } if action == "talk_start" => Some(room),
                        _ => None,
                    };
                    if let Some(room) = refused {
                        let key = hub_key(room, hub);
                        if following
                            .asked
                            .get(&conn)
                            .is_some_and(|(asked, room)| asked == hub && *room == key)
                        {
                            following.asked.remove(&conn);
                        }
                    }
                    if let (Some(key), RoomEvent::TalkGranted { stream, .. }) = (&granted, &event) {
                        // The floor is this connection's only if it
                        // asked this hub for it, in this room, and has
                        // no answer yet. A grant nobody asked for would
                        // take the audio of a device that talks in
                        // another conversation, and the end of its
                        // talking with it.
                        let asked = following
                            .asked
                            .get(&conn)
                            .is_some_and(|(asked, room)| asked == hub && room == key);
                        if !asked {
                            tracing::warn!(
                                peer = %hub,
                                "a hub gave the floor to a device that did not ask for it"
                            );
                            continue;
                        }
                        following.asked.remove(&conn);
                        let (highest, shortest) =
                            following.limits.get(key).copied().unwrap_or(ANY_VOICE);
                        let limit = state.rooms.lock().talk_limit(conn, highest, shortest);
                        following.talking.insert(
                            conn,
                            Talking {
                                hub: hub.clone(),
                                key: key.clone(),
                                stream: *stream,
                                limit,
                                sent: 0,
                            },
                        );
                    }
                    if out && let Some(room) = &room {
                        let key = hub_key(room, hub);
                        if banned
                            && let Some(watch) =
                                following.watching.get(&conn).and_then(|w| w.get(&key))
                        {
                            unwatch.push((key, watch.clone()));
                        }
                        following.drop_open(conn, room, hub);
                    }
                    state.rooms.lock().send(conn, &event);
                    let account = state.rooms.lock().account(conn);
                    if let (Some(rules), Some(room)) = (&rules, &room)
                        && !rules.allows(&account)
                    {
                        // After the rules, so the device can check them.
                        let key = hub_key(room, hub);
                        if let Some(watch) = following.watching.get(&conn).and_then(|w| w.get(&key))
                        {
                            unwatch.push((key, watch.clone()));
                        }
                        if let Some(link) = following.links.get(hub) {
                            link.send(&LinkFrame::Request {
                                conn,
                                request: RoomRequest::Leave { room: room.clone() },
                            });
                        }
                        following.drop_open(conn, room, hub);
                        state.rooms.lock().send(
                            conn,
                            &RoomEvent::Banned {
                                room: room.clone(),
                                state: None,
                            },
                        );
                    }
                }
                // The turn's audio that came before its start goes now,
                // after the start.
                if let Some(theirs) = started {
                    following.pass_early(state, hub, theirs);
                }
            }
            for (key, watch) in unwatch {
                db.unwatch(&key, &watch).await?;
            }
        }
    }
    Ok(())
}

/// Puts this server's accounts `local`, which its staff keep out of
/// public channels, out of the public channels they have open at other
/// servers: each is left at its hub, and the device told.
pub(crate) async fn put_out_restricted(
    state: &AppState,
    federation: &Arc<Federation>,
    local: &[i64],
) -> anyhow::Result<()> {
    put_out(state, federation, local, true, |room, _| {
        RoomEvent::Restricted {
            room,
            server: state.config.domain.clone(),
        }
    })
    .await
}

/// Puts this server's accounts `local`, which became local to it, out of
/// every room they have open at other servers: each is left at its hub,
/// and the device told.
pub(crate) async fn put_out_local(
    state: &AppState,
    federation: &Arc<Federation>,
    local: &[i64],
) -> anyhow::Result<()> {
    put_out(state, federation, local, false, |room, hub| {
        RoomEvent::Unreachable {
            room,
            hub: hub.to_string(),
            problem: LookupProblem::LocalAccount,
        }
    })
    .await
}

/// Leaves, for this server's accounts `local`, the rooms they have open
/// at other servers (the public channels only, if `public_only`), and
/// tells each device with `event`, made from the room and its hub.
async fn put_out(
    state: &AppState,
    federation: &Arc<Federation>,
    local: &[i64],
    public_only: bool,
    event: impl Fn(String, &str) -> RoomEvent,
) -> anyhow::Result<()> {
    let conns = state.rooms.lock().conns_of_users(local);
    let mut unwatch: Vec<(String, String)> = Vec::new();
    let mut told: Vec<(RoomConnId, String, Arc<str>)> = Vec::new();
    let mut failed = Vec::new();
    {
        let mut following = federation.follow.state.lock();
        for conn in conns {
            let open: Vec<(String, Arc<str>)> = following
                .opens
                .get(&conn)
                .map(|opens| opens.iter().map(|(r, h)| (r.clone(), h.clone())).collect())
                .unwrap_or_default();
            for (room, hub) in open {
                let key = hub_key(&room, &hub);
                if public_only && !following.public.contains(&key) {
                    continue;
                }
                if let Some(watch) = following.watching.get(&conn).and_then(|w| w.get(&key)) {
                    unwatch.push((key, watch.clone()));
                }
                if let Some(link) = following.links.get(&hub) {
                    link.send(&LinkFrame::Request {
                        conn,
                        request: RoomRequest::Leave { room: room.clone() },
                    });
                }
                following.drop_open(conn, &room, &hub);
                told.push((conn, room, hub));
            }
            if public_only {
                continue;
            }
            // An account that became local has nothing left at another
            // server: what it asked to open and has no answer to yet
            // is dropped too, on a link that is up, down or still
            // being opened, and each hub forgets the connection.
            for (hub, link) in &mut following.links {
                let mut asked: Vec<String> = link
                    .opening
                    .keys()
                    .chain(&link.waiting)
                    .filter(|(c, _)| *c == conn)
                    .map(|(_, room)| room.clone())
                    .collect();
                link.opening.retain(|(c, _), _| *c != conn);
                link.waiting.retain(|(c, _)| *c != conn);
                if let LinkState::Dialing(asks) = &mut link.state {
                    asks.retain(|ask| {
                        if ask.conn != conn {
                            return true;
                        }
                        if let RoomRequest::Open { room, .. } = &ask.request {
                            asked.push(room.clone());
                        } else {
                            failed.push((conn, unavailable(hub, rooms::submission(&ask.request))));
                        }
                        false
                    });
                }
                link.reviews.remove(&conn);
                if link.told.remove(&conn) {
                    link.send(&LinkFrame::Gone { conn });
                }
                link.went_idle();
                told.extend(asked.into_iter().map(|room| (conn, room, hub.clone())));
            }
        }
    }
    for (conn, reply) in failed {
        state.rooms.lock().send(conn, &reply);
    }
    for (conn, room, hub) in told {
        state.rooms.lock().send(conn, &event(room, &hub));
    }
    for (key, watch) in unwatch {
        state.db.unwatch(&key, &watch).await?;
    }
    Ok(())
}

/// Takes what `hub` delivers of rooms it hosts: keeps it for this
/// server's people and tells those connected. Returns the last delivery
/// this server now has from it.
pub(crate) async fn deliveries(
    state: &AppState,
    hub: &str,
    deliveries: Vec<Delivery>,
) -> anyhow::Result<u64> {
    let Some(federation) = state.federation.clone() else {
        anyhow::bail!("federation is off");
    };
    let one = federation
        .follow
        .taking
        .lock()
        .entry(hub.to_string())
        .or_default()
        .clone();
    let _one = one.lock().await;
    let had = state.db.delivered_through(hub).await?;
    let mut through = had;
    let hub_name = hub.to_string();
    for delivery in deliveries {
        if delivery.id <= through {
            continue;
        }
        // Over what one hub may deliver a minute: the rest is not
        // taken. The hub keeps it and sends it again after a wait.
        if federation
            .limits
            .hub_deliveries
            .check(&hub_name, 1, false)
            .is_err()
        {
            federation.count(hub, |t| t.refused += 1);
            tracing::debug!(
                peer = hub,
                "a server delivers more than hub_deliveries_per_minute allows; the rest waits there"
            );
            break;
        }
        through = delivery.id;
        take(state, &federation, hub, delivery).await?;
    }
    if through != had {
        state.db.set_delivered_through(hub, through).await?;
    }
    Ok(through)
}

/// Takes one delivery.
async fn take(
    state: &AppState,
    federation: &Arc<Federation>,
    hub: &str,
    delivery: Delivery,
) -> anyhow::Result<()> {
    let db = &state.db;
    let Delivery { room, at, item, .. } = delivery;
    // Only rooms someone here opened there: anything else is dropped.
    if !valid_room(&room) || !db.is_hub_room(&room, hub, now() - FOLLOWER_SECONDS).await? {
        return Ok(());
    }
    let key = hub_key(&room, hub);
    let tell = |event: RoomEvent| {
        let conns: Vec<RoomConnId> = federation
            .follow
            .state
            .lock()
            .rooms
            .get(&key)
            .map(|conns| conns.iter().copied().collect())
            .unwrap_or_default();
        let rooms = state.rooms.lock();
        for conn in conns {
            rooms.send(conn, &event);
        }
    };
    match item {
        DeliveryItem::Message { seq, data, item } => {
            if data.len() > MAX_MESSAGE || item.data.len() > MAX_HISTORY_ITEM {
                return Ok(());
            }
            // A hub's clock does not put a message in the future here.
            let at = at.min(now());
            let retention = history::retention(state, &key, None).await?;
            // Kept only if the hub keeps it, so that a deletion there
            // always reaches the copy here.
            let own = if seq != 0 && retention.keeps_text() {
                let own = db
                    .store_hub_text(&key, seq, at, item.epoch, &item.data)
                    .await?
                    .unwrap_or(0);
                db.prune_room(&key, retention, now()).await?;
                own
            } else {
                0
            };
            tell(RoomEvent::Message {
                room,
                seq: own,
                at,
                data,
                kept: (own != 0).then(|| hermod_proto::keys::item_hash(&item.data)),
            });
        }
        DeliveryItem::Turn {
            seq,
            epoch,
            millis,
            note,
            from,
            frames,
            more,
        } => {
            // Put together from its parts: each follows the one before
            // it, of the same voice message. Anything else, such as a part
            // after a gap, drops what came so far.
            let whole = {
                let mut parts = federation.follow.parts.lock();
                let mut part = match parts.remove(hub) {
                    Some(p) if p.key == key && p.seq == seq && p.frames.len() == from as usize => p,
                    _ if from == 0 => PartTurn {
                        key: key.clone(),
                        seq,
                        epoch,
                        note,
                        frames: Vec::new(),
                        bytes: 0,
                    },
                    _ => return Ok(()),
                };
                part.bytes += frames.iter().map(Vec::len).sum::<usize>();
                part.frames.extend(frames);
                // No more than this server would keep of a turn of its own.
                if seq == 0
                    || part.frames.len() > history::MAX_TURN_FRAMES
                    || part.bytes > MAX_STORED_TURN
                    || part.note.len() > MAX_NOTE
                {
                    return Ok(());
                }
                if more {
                    parts.insert(hub.to_string(), part);
                    return Ok(());
                }
                part
            };
            let PartTurn {
                epoch,
                note,
                frames,
                ..
            } = whole;
            if frames.is_empty() {
                return Ok(());
            }
            let at = at.min(now());
            let retention = history::retention(state, &key, None).await?;
            if !retention.keeps_voice() {
                return Ok(());
            }
            let turn = NewTurn {
                room: &key,
                // Deleted at the hub, with the talker's token.
                owner: None,
                at,
                note: &note,
                frames: &frames,
                epoch,
                millis,
            };
            if let Some(turn) = db.store_hub_turn(seq, turn).await? {
                db.prune_room(&key, retention, now()).await?;
                tell(RoomEvent::TurnStored { room, turn });
            }
        }
        DeliveryItem::Removed { seq } => {
            if let Some(own) = db.seq_of_hub_item(&key, seq).await? {
                db.remove_item(&key, own).await?;
                tell(RoomEvent::Removed { room, seq: own });
            }
        }
        DeliveryItem::Retention { retention } => {
            db.set_hub_retention(&key, retention).await?;
            let kept = history::retention(state, &key, None).await?;
            db.prune_room(&key, kept, now()).await?;
            tell(RoomEvent::RetentionChanged {
                room,
                retention: kept,
            });
        }
        DeliveryItem::Closed | DeliveryItem::Moved => {
            // The devices that had it open heard from the hub on the
            // link, and it is closed for them. One that has it open now
            // opened it after that, as when a channel comes back to the
            // room its name gives: what was kept of the room before goes,
            // and the room stays.
            let wanted = {
                let following = federation.follow.state.lock();
                following.rooms.contains_key(&key)
                    || following
                        .links
                        .get(hub)
                        .is_some_and(|link| link.opening.keys().any(|(_, r)| *r == room))
            };
            if wanted {
                db.forget_hub_items(&room, hub).await?;
            } else {
                db.forget_hub_room(&room, hub).await?;
            }
        }
        DeliveryItem::Gap { from, to } => {
            let to = to.min(now());
            if from <= to {
                db.add_hub_gap(&room, hub, from, to).await?;
                tell(RoomEvent::Gap {
                    room,
                    hub: hub.to_string(),
                    from,
                    to,
                });
            }
        }
    }
    Ok(())
}
